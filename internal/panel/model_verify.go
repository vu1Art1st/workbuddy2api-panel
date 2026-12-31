package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

const modelVerifyAttemptTimeout = 25 * time.Second

type modelVerifyResult struct {
	OK        bool   `json:"ok"`
	Model     string `json:"model"`
	Available bool   `json:"available"`
	Kind      string `json:"kind,omitempty"`
	Status    int    `json:"status,omitempty"`
	Attempts  int    `json:"attempts"`
	Reason    string `json:"reason,omitempty"`
	TestedAt  string `json:"tested_at"`
}

type modelVerifyAttempt struct {
	status int
	body   []byte
	err    error
	kind   upstream.ErrKind
}

// modelVerify 对单个 global 模型做一次真实可用性探测。
//
// 面板一次只提交一个模型，前端用两个 worker 推进进度；这样不会把几十条上游请求
// 压进一个长 HTTP 响应，也能在页面上实时显示验证进度。探测会依次尝试当前健康的
// global 账号，任一账号真实返回 2xx 流即判定可用。显式验证不使用模型锁过滤：
// 用户重新验证的目的正是确认之前的锁是否仍成立。
func (p *Panel) modelVerifyList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"results": p.verifyStore.snapshot(),
	})
}

func (p *Panel) modelVerify(w http.ResponseWriter, r *http.Request) {
	if p.cfg.Pool == nil || p.cfg.Upstream == nil {
		writeErr(w, http.StatusServiceUnavailable, "模型验证未配置")
		return
	}
	if !p.cfg.Upstream.GlobalEnabled {
		writeErr(w, http.StatusConflict, "国际域路由未启用")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req struct {
		Model string `json:"model"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	fullModel := strings.TrimSpace(req.Model)
	if !strings.HasPrefix(fullModel, "global:") {
		writeErr(w, http.StatusBadRequest, "only global:* models can be verified")
		return
	}
	bareModel := strings.TrimSpace(strings.TrimPrefix(fullModel, "global:"))
	if bareModel == "" {
		writeErr(w, http.StatusBadRequest, "model is required")
		return
	}

	newRes := func() modelVerifyResult {
		return modelVerifyResult{
			OK:       true,
			Model:    fullModel,
			TestedAt: time.Now().UTC().Format(time.RFC3339),
		}
	}
	// 默认全暂停选号后，参与选号的健康账号可能为空；验证改用未禁用（含暂停）的 global 账号。
	uids := p.cfg.Pool.ProbeUIDsForRealm("global")
	if len(uids) == 0 {
		// 没有可探测账号不是模型本身的验证结论：不覆盖服务端已保存的历史验证状态。
		res := newRes()
		res.Kind = "no_account"
		res.Reason = "没有可执行验证的 global 账号（全部禁用或不存在）"
		writeJSON(w, http.StatusOK, res)
		return
	}

	attempts := 0
	var lastRes modelVerifyResult
	hasFailure := false
	for _, uid := range uids {
		acct := p.cfg.Pool.AuthByUID(uid)
		if acct == nil {
			continue
		}
		attempts++
		attempt := p.verifyGlobalModelOnce(r.Context(), acct, bareModel)
		if attempt.status >= http.StatusOK && attempt.status < http.StatusMultipleChoices && attempt.err == nil {
			p.cfg.Pool.BlockModelClear(uid, bareModel)
			res := newRes()
			res.Attempts = attempts
			res.Available = true
			res.Status = attempt.status
			p.verifyStore.put(res)
			writeJSON(w, http.StatusOK, res)
			return
		}

		kind, reason := modelVerifyFailure(attempt)
		if kind == "denied" || kind == "missing" {
			p.cfg.Pool.BlockModelBackoff(uid, bareModel, upstream.ModelBlockReasonFor(string(attempt.body)))
		}
		res := newRes()
		res.Kind = kind
		res.Status = attempt.status
		res.Reason = reason
		lastRes = res
		hasFailure = true
	}

	if hasFailure {
		lastRes.Attempts = attempts
		// 暂时性失败（限流/上游错误/探测错误）不永久覆盖已验证「可用」的结论：
		// 只有明确拒绝（denied/missing/unsupported）或原本非可用结论时才覆盖存储。
		prev, hadPrev := p.verifyStore.snapshot()[fullModel]
		persistable := lastRes.Kind == "denied" || lastRes.Kind == "missing" || lastRes.Kind == "unsupported" || !hadPrev || !prev.Available
		if persistable {
			p.verifyStore.put(lastRes)
		}
		writeJSON(w, http.StatusOK, lastRes)
		return
	}

	// 走到这里只可能是全部账号凭证不可用：属于环境问题，不覆盖历史结论。
	res := newRes()
	res.Attempts = attempts
	res.Kind = "no_account"
	res.Reason = "global 账号凭证不可用"
	writeJSON(w, http.StatusOK, res)
}

func (p *Panel) verifyGlobalModelOnce(ctx context.Context, acct *auth.Auth, model string) modelVerifyAttempt {
	body, _ := json.Marshal(map[string]any{
		"model": model,
		"messages": []map[string]any{
			{"role": "user", "content": "只回复 OK"},
		},
		"stream": true,
	})

	attemptCtx, cancel := context.WithTimeout(ctx, modelVerifyAttemptTimeout)
	defer cancel()
	rc, status, respBody, err := p.cfg.Upstream.ChatStreamContext(attemptCtx, acct, body, "", upstream.ChatMeta{})
	if rc != nil {
		defer rc.Close()
	}
	if err != nil || status < http.StatusOK || status >= http.StatusMultipleChoices {
		return modelVerifyAttempt{status: status, body: respBody, err: err, kind: modelVerifyErrKind(err)}
	}

	// 上游是流式响应。读取前 32 KiB 足以拿到首帧并确认通道真的吐出了模型输出；
	// 不把整段回答读完，避免验证动作因为长输出而拖住。
	raw, readErr := io.ReadAll(io.LimitReader(rc, 32<<10))
	if readErr != nil && len(raw) == 0 {
		return modelVerifyAttempt{status: status, err: readErr, kind: upstream.ErrNone}
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return modelVerifyAttempt{status: status, body: raw, err: errors.New("empty upstream response"), kind: upstream.ErrNone}
	}
	if code := modelVerifyBusinessCode(raw); code != "" && strings.HasPrefix(code, "111") {
		return modelVerifyAttempt{
			status: status,
			body:   raw,
			err:    errors.New("upstream business error " + code),
			kind:   upstream.Classify(http.StatusBadRequest, string(raw)),
		}
	}
	return modelVerifyAttempt{status: status, body: raw, kind: upstream.ErrNone}
}

func modelVerifyErrKind(err error) upstream.ErrKind {
	var ue *upstream.Error
	if errors.As(err, &ue) {
		return ue.Kind
	}
	return upstream.ErrNone
}

func modelVerifyFailure(a modelVerifyAttempt) (kind, reason string) {
	body := string(a.body)
	code := modelVerifyBusinessCode(a.body)
	reason = modelVerifyReason(a.body, a.status, a.err)
	switch code {
	case "11158":
		return "denied", reason
	case "11102":
		return "missing", reason
	case "11103":
		return "unsupported", reason
	case "11133":
		return "unsupported", reason
	}
	if upstream.IsModelBlocked(a.status, body) {
		if strings.HasPrefix(upstream.ModelBlockReasonFor(body), "11158") {
			return "denied", reason
		}
		return "missing", reason
	}
	switch a.kind {
	case upstream.ErrSoftRate:
		return "rate", reason
	case upstream.ErrModelBlocked:
		return "denied", reason
	case upstream.ErrServer, upstream.ErrUpstreamBusy:
		return "upstream", reason
	}
	if a.status == http.StatusTooManyRequests {
		return "rate", reason
	}
	if a.status >= http.StatusInternalServerError {
		return "upstream", reason
	}
	if a.err != nil || a.status == 0 {
		return "probe_error", reason
	}
	return "failed", reason
}

func modelVerifyReason(body []byte, status int, err error) string {
	if msg := modelVerifyMessage(body); msg != "" {
		return truncateStr(msg, 240)
	}
	if err != nil {
		return truncateStr(err.Error(), 240)
	}
	if status > 0 {
		return "HTTP " + strconv.Itoa(status)
	}
	return "上游未返回可用响应"
}

// modelVerifyBusinessCode 从上游普通 JSON 或流式帧里的首个雪花信封提取业务码。
func modelVerifyBusinessCode(body []byte) string {
	text := strings.TrimSpace(string(body))
	if i := strings.Index(text, "data:"); i >= 0 {
		text = strings.TrimSpace(strings.TrimPrefix(text[i:], "data:"))
	}
	var root map[string]any
	if json.Unmarshal([]byte(text), &root) != nil {
		return ""
	}
	nodes := []map[string]any{root}
	if inner, ok := root["error"].(map[string]any); ok {
		nodes = append(nodes, inner)
	}
	for _, node := range nodes {
		for _, key := range []string{"code", "errCode", "error_code"} {
			if v, ok := node[key]; ok && v != nil {
				return strings.TrimSpace(fmt.Sprint(v))
			}
		}
	}
	return ""
}

func modelVerifyMessage(body []byte) string {
	var root map[string]any
	if json.Unmarshal(body, &root) != nil {
		return ""
	}
	nodes := []map[string]any{root}
	if inner, ok := root["error"].(map[string]any); ok {
		nodes = append(nodes, inner)
	}
	for _, node := range nodes {
		for _, key := range []string{"msg", "message", "displayMsg"} {
			if v, ok := node[key]; ok && v != nil {
				if msg := strings.TrimSpace(fmt.Sprint(v)); msg != "" {
					return msg
				}
			}
		}
	}
	return ""
}
