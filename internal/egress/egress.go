// Package egress 提供与 WorkBuddy 账号池解耦的 OpenAI 兼容通用出口。
//
// 第二个 listener 只做协议透传和用量提取：入站仍复用 wb2api 的 Bearer
// 鉴权，出站使用配置里的静态 Bearer API Key。请求记录写入同一个
// reqlog.Recorder，因此 Token Monitor 的 wb2api UA 采集源可以原样消费。
package egress

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/httpauth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/livecfg"
	"github.com/linguo2625469/workbuddy2api-panel/internal/logfmt"
	"github.com/linguo2625469/workbuddy2api-panel/internal/reqlog"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
	"github.com/linguo2625469/workbuddy2api-panel/internal/usage"
)

const maxUserAgentLen = 200
const EgressName = "mobile-cloud"

// Config 通用出口运行参数。
type Config struct {
	BaseURL          string
	UpstreamAPIKey   string
	APIKey           string
	Live             *livecfg.Holder
	RequestLog       *reqlog.Recorder
	Usage            *usage.Recorder
	RecordClientInfo bool
	HeaderTimeout    time.Duration
}

// Handler 通用 OpenAI 兼容转发器。
type Handler struct {
	cfg    Config
	base   *url.URL
	client *http.Client
	mux    *http.ServeMux
}

type traceKey struct{}

type trace struct {
	id               string
	start            time.Time
	path             string
	model            string
	promptTokens     int64
	completionTokens int64
	totalTokens      int64
	cacheHit         int64
	cacheMiss        int64
	ttfbMs           int64
	outcome          string
	status           int
	egress           string
	clientIP         string
	userAgent        string
}

// New 构建通用出口 handler。
func New(cfg Config) (*Handler, error) {
	rawBase := strings.TrimSpace(cfg.BaseURL)
	base, err := url.Parse(rawBase)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil, fmt.Errorf("invalid egress base_url: %q", cfg.BaseURL)
	}
	if base.Scheme != "http" && base.Scheme != "https" {
		return nil, fmt.Errorf("egress base_url must be http(s): %q", cfg.BaseURL)
	}
	base.Path = strings.TrimRight(base.Path, "/")
	base.RawPath = ""
	base.RawQuery = ""
	base.Fragment = ""

	transport := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.HeaderTimeout > 0 {
		transport.ResponseHeaderTimeout = cfg.HeaderTimeout
	}
	h := &Handler{
		cfg:    cfg,
		base:   base,
		client: &http.Client{Transport: transport},
		mux:    http.NewServeMux(),
	}
	h.mux.HandleFunc("/v1/", h.withAuth(h.proxy))
	h.mux.HandleFunc("GET /healthz", h.healthz)
	return h, nil
}

func (h *Handler) apiKey() string {
	if h.cfg.Live != nil {
		return h.cfg.Live.Load().APIKey
	}
	return h.cfg.APIKey
}

func (h *Handler) recordClientInfo() bool {
	if h.cfg.Live != nil {
		return h.cfg.Live.Load().RecordClientInfo
	}
	return h.cfg.RecordClientInfo
}

func (h *Handler) upstreamAPIKey() string {
	if h.cfg.Live != nil {
		if key := h.cfg.Live.Load().EgressAPIKey; key != "" {
			return key
		}
	}
	return h.cfg.UpstreamAPIKey
}

// ServeHTTP 为 /v1/* 请求建立统一请求记录，再交给鉴权与转发。
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if (h.cfg.RequestLog == nil && h.cfg.Usage == nil) || !strings.HasPrefix(r.URL.Path, "/v1/") {
		h.mux.ServeHTTP(w, r)
		return
	}
	tr := &trace{
		id:     reqlog.NewRequestID(),
		start:  time.Now(),
		path:   r.URL.Path,
		egress: EgressName,
	}
	if h.recordClientInfo() {
		tr.clientIP = clientIPForLog(r)
		tr.userAgent = logfmt.Truncate(r.UserAgent(), maxUserAgentLen)
	}
	w.Header().Set("X-Request-Id", tr.id)
	if h.cfg.RequestLog != nil {
		h.cfg.RequestLog.Begin()
	}
	r = r.WithContext(context.WithValue(r.Context(), traceKey{}, tr))
	sw := &statusWriter{ResponseWriter: w}
	if h.cfg.RequestLog != nil {
		defer func() {
			h.cfg.RequestLog.Record(tr.event(sw.status))
		}()
	}
	h.mux.ServeHTTP(sw, r)
}

func (h *Handler) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !httpauth.VerifyBearer(r, h.apiKey()) {
			writeOpenAIError(w, http.StatusUnauthorized, "invalid_api_key", "missing or invalid API key")
			return
		}
		next(w, r)
	}
}

func (h *Handler) healthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte(`{"status":"ok","service":"workbuddy2api-egress"}` + "\n"))
}

func (h *Handler) proxy(w http.ResponseWriter, r *http.Request) {
	tr := traceFrom(r.Context())
	start := time.Now()
	if tr != nil {
		start = tr.start
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "read request body: "+err.Error())
		return
	}
	var requestMeta struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	if len(body) > 0 {
		_ = json.Unmarshal(body, &requestMeta)
	}
	if tr != nil {
		tr.model = strings.TrimSpace(requestMeta.Model)
	}
	if tr != nil && h.cfg.Usage != nil {
		defer h.recordUsage(tr, start)
	}
	target := h.upstreamURL(r.URL)
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, bytes.NewReader(body))
	if err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "upstream_error", "build upstream request: "+err.Error())
		if tr != nil {
			tr.outcome = reqlog.OutcomeHTTPError
			tr.status = http.StatusBadGateway
		}
		return
	}
	copyRequestHeaders(outReq.Header, r.Header)
	if key := h.upstreamAPIKey(); key != "" {
		outReq.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := h.client.Do(outReq)
	if err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "upstream_error", err.Error())
		if tr != nil {
			tr.outcome = reqlog.OutcomeHTTPError
			tr.status = http.StatusBadGateway
		}
		return
	}
	defer resp.Body.Close()

	if tr != nil {
		tr.ttfbMs = time.Since(start).Milliseconds()
		tr.status = resp.StatusCode
	}
	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)

	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(contentType, "text/event-stream") {
		h.proxySSE(w, resp.Body, tr)
	} else {
		h.proxyBody(w, resp.Body, tr)
	}
	if tr != nil {
		switch {
		case resp.StatusCode < 200 || resp.StatusCode >= 300:
			tr.outcome = reqlog.OutcomeHTTPError
		case tr.outcome == "":
			tr.outcome = reqlog.OutcomeSuccess
		}
	}
}

func (h *Handler) recordUsage(tr *trace, start time.Time) {
	if h.cfg.Usage == nil || tr == nil || strings.TrimSpace(tr.model) == "" {
		return
	}
	elapsed := time.Since(start)
	latency := elapsed.Milliseconds()
	if latency < 1 {
		latency = 1
	}
	d := usage.Delta{
		PromptTokens:     tr.promptTokens,
		HasPromptTokens:  tr.promptTokens > 0,
		CompletionTokens: tr.completionTokens,
		HasCompletion:    tr.completionTokens > 0,
		TotalTokens:      tr.totalTokens,
		HasTotal:         tr.totalTokens > 0,
		CacheHitTokens:   tr.cacheHit,
		CacheMissTokens:  tr.cacheMiss,
		HasCacheTokens:   tr.totalTokens > 0,
		LatencyMs:        latency,
		HasLatency:       true,
	}
	if tr.completionTokens > 0 && latency > tr.ttfbMs {
		d.TokensPerSecond = float64(tr.completionTokens) / float64(latency-tr.ttfbMs) * 1000
		d.HasTPS = true
	}
	ok := tr.status >= 200 && tr.status < 300 && (tr.outcome == "" || tr.outcome == reqlog.OutcomeSuccess)
	h.cfg.Usage.Add(tr.start, EgressName, EgressName, tr.model, d, ok)
}

func (h *Handler) proxyBody(w http.ResponseWriter, body io.Reader, tr *trace) {
	data, err := io.ReadAll(body)
	if err != nil && tr != nil && tr.outcome == "" {
		tr.outcome = reqlog.OutcomeStreamError
	}
	if len(data) > 0 {
		applyUsageJSON(tr, data)
		_, _ = w.Write(data)
	}
}

func (h *Handler) proxySSE(w http.ResponseWriter, body io.Reader, tr *trace) {
	reader := bufio.NewReader(body)
	flusher, _ := w.(http.Flusher)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if bytes.HasPrefix(trimmed, []byte("data:")) {
				payload := bytes.TrimSpace(trimmed[len("data:"):])
				if len(payload) > 0 && !bytes.Equal(payload, []byte("[DONE]")) {
					applyUsageJSON(tr, payload)
				}
			}
			if _, werr := w.Write(line); werr != nil {
				if tr != nil && tr.outcome == "" {
					tr.outcome = reqlog.OutcomeInterrupted
				}
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && tr != nil && tr.outcome == "" {
				tr.outcome = reqlog.OutcomeStreamError
			}
			return
		}
	}
}

type usageEnvelope struct {
	Usage *upstreamUsage  `json:"usage"`
	Error json.RawMessage `json:"error"`
}

type upstreamUsage struct {
	PromptTokens          int64 `json:"prompt_tokens"`
	CompletionTokens      int64 `json:"completion_tokens"`
	TotalTokens           int64 `json:"total_tokens"`
	PromptCacheHitTokens  int64 `json:"prompt_cache_hit_tokens"`
	PromptCacheMissTokens int64 `json:"prompt_cache_miss_tokens"`
	CachedTokens          int64 `json:"cached_tokens"`
	PromptTokensDetails   *struct {
		CachedTokens     int64 `json:"cached_tokens"`
		CacheWriteTokens int64 `json:"cache_write_tokens"`
	} `json:"prompt_tokens_details"`
	CompletionTokensDetails *struct {
		ReasoningTokens int64 `json:"reasoning_tokens"`
	} `json:"completion_tokens_details"`
}

func (u *upstreamUsage) cacheReadTokens() int64 {
	if u == nil {
		return 0
	}
	best := u.CachedTokens
	if u.PromptCacheHitTokens > best {
		best = u.PromptCacheHitTokens
	}
	if u.PromptTokensDetails != nil && u.PromptTokensDetails.CachedTokens > best {
		best = u.PromptTokensDetails.CachedTokens
	}
	return maxInt64(0, best)
}

func (u *upstreamUsage) cacheMissTokens() int64 {
	if u == nil {
		return 0
	}
	if u.PromptCacheMissTokens > 0 {
		return u.PromptCacheMissTokens
	}
	return maxInt64(0, u.PromptTokens-u.cacheReadTokens())
}

func applyUsageJSON(tr *trace, raw []byte) {
	if tr == nil || len(raw) == 0 {
		return
	}
	var env usageEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return
	}
	if len(env.Error) > 0 && string(bytes.TrimSpace(env.Error)) != "null" {
		if tr.outcome == "" {
			tr.outcome = reqlog.OutcomeStreamError
		}
	}
	if env.Usage == nil {
		return
	}
	u := env.Usage
	total := u.TotalTokens
	if total <= 0 {
		total = u.PromptTokens + u.CompletionTokens
	}
	if total <= 0 {
		return
	}
	tr.promptTokens = maxInt64(0, u.PromptTokens)
	tr.completionTokens = maxInt64(0, u.CompletionTokens)
	tr.totalTokens = total
	tr.cacheHit = u.cacheReadTokens()
	tr.cacheMiss = u.cacheMissTokens()
}

func (t *trace) event(status int) reqlog.Event {
	if status == 0 {
		status = http.StatusOK
	}
	e := reqlog.Event{
		Time:             t.start,
		RequestID:        t.id,
		Path:             t.path,
		Model:            t.model,
		Status:           status,
		Outcome:          t.outcome,
		TTFBMs:           t.ttfbMs,
		PromptTokens:     t.promptTokens,
		CompletionTokens: t.completionTokens,
		TotalTokens:      t.totalTokens,
		CacheHitTokens:   t.cacheHit,
		CacheMissTokens:  t.cacheMiss,
		ClientIP:         t.clientIP,
		UserAgent:        t.userAgent,
		Egress:           t.egress,
	}
	duration := time.Since(t.start)
	e.DurationMs = duration.Milliseconds()
	if e.DurationMs < 1 {
		e.DurationMs = 1
	}
	if e.Outcome == "" {
		if status >= 200 && status < 300 {
			e.Outcome = reqlog.OutcomeSuccess
		} else {
			e.Outcome = reqlog.OutcomeHTTPError
		}
	}
	e.OK = status >= 200 && status < 300 && e.Outcome == reqlog.OutcomeSuccess
	return e
}

func (h *Handler) upstreamURL(in *url.URL) string {
	target := *h.base
	basePath := strings.TrimRight(h.base.Path, "/")
	path := in.Path
	if strings.HasSuffix(basePath, "/v1") {
		if path == "/v1" {
			path = "/"
		} else if strings.HasPrefix(path, "/v1/") {
			path = strings.TrimPrefix(path, "/v1")
		}
	}
	target.Path = basePath + "/" + strings.TrimLeft(path, "/")
	target.RawQuery = in.RawQuery
	return target.String()
}

func traceFrom(ctx context.Context) *trace {
	if ctx == nil {
		return nil
	}
	tr, _ := ctx.Value(traceKey{}).(*trace)
	return tr
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func clientIPForLog(r *http.Request) string {
	if r == nil {
		return ""
	}
	if ip := upstream.ExtractClientIP(r); ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

func copyRequestHeaders(dst, src http.Header) {
	for key, values := range src {
		if isHopByHopHeader(key) || strings.EqualFold(key, "Authorization") ||
			strings.EqualFold(key, "Accept-Encoding") || strings.EqualFold(key, "Content-Length") {
			continue
		}
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for key, values := range src {
		if isHopByHopHeader(key) || strings.EqualFold(key, "Content-Length") {
			continue
		}
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func isHopByHopHeader(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
		"proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func writeOpenAIError(w http.ResponseWriter, status int, errType, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"message": message,
			"type":    errType,
		},
	})
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
