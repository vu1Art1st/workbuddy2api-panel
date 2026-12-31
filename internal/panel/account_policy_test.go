package panel

import (
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestAccountResumeLimitConflictAndReplace(t *testing.T) {
	pl := pool.New("")
	for _, uid := range []string{"a", "b", "c"} {
		pl.Add(&auth.Auth{UID: uid})
		pl.Pause(uid)
	}
	p := New(Config{APIKey: "k", Pool: pl})

	resume := func(uid, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/panel/api/accounts/"+uid+"/resume", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer k")
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		return rec
	}
	if rec := resume("a", "{}"); rec.Code != http.StatusOK {
		t.Fatalf("resume a: %d %s", rec.Code, rec.Body)
	}
	if rec := resume("b", "{}"); rec.Code != http.StatusOK {
		t.Fatalf("resume b: %d %s", rec.Code, rec.Body)
	}
	rec := resume("c", "{}")
	if rec.Code != http.StatusConflict {
		t.Fatalf("resume c 应返回 409, got %d body=%s", rec.Code, rec.Body)
	}
	var conflict struct {
		Code           string `json:"code"`
		ActiveAccounts []struct {
			UID string `json:"uid"`
		} `json:"active_accounts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &conflict); err != nil || conflict.Code != "domain_active_limit" || len(conflict.ActiveAccounts) != 2 {
		t.Fatalf("冲突响应不符合契约: %+v err=%v body=%s", conflict, err, rec.Body)
	}
	if rec := resume("c", `{"replace_uid":"a"}`); rec.Code != http.StatusOK {
		t.Fatalf("replace resume c: %d %s", rec.Code, rec.Body)
	}
	if st, _ := pl.Status("a"); !st.Paused {
		t.Fatal("a 应被替换为暂停")
	}
	if st, _ := pl.Status("c"); st.Paused {
		t.Fatal("c 应已恢复参与选号")
	}
}

func TestLoginPollMakesNewAccountSoleActive(t *testing.T) {
	dir := t.TempDir()
	pl := pool.New("")
	for _, uid := range []string{"cn-a", "cn-b"} {
		pl.Add(&auth.Auth{UID: uid, AccessToken: "at-" + uid, Domain: "www.codebuddy.cn"})
	}
	pl.Add(&auth.Auth{UID: "g-existing", AccessToken: "at-g", Domain: "workbuddy.ai"})

	origLoginTransport := loginHTTP.Transport
	loginHTTP.Transport = panelRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		var body string
		switch r.URL.Path {
		case "/v2/plugin/auth/token":
			body = `{"code":0,"data":{"accessToken":"new-at","refreshToken":"new-rt","expiresIn":3600,"domain":"www.codebuddy.cn"}}`
		case "/v2/plugin/login/account":
			body = `{"code":0,"data":{"uid":"cn-login","nickname":"扫码新号"}}`
		default:
			body = `{"code":1,"msg":"mock other"}`
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	t.Cleanup(func() { loginHTTP.Transport = origLoginTransport })

	up := upstream.New()
	up.HTTP = &http.Client{Transport: panelRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 400, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"code":1,"msg":"mock"}`)), Request: r}, nil
	})}
	p := New(Config{APIKey: "k", Pool: pl, Upstream: up, AuthDir: dir})
	p.logins["st-1"] = loginSession{created: time.Now(), realm: "cn"}

	req := httptest.NewRequest("GET", "/panel/api/login/poll?state=st-1", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"done":true`) {
		t.Fatalf("login poll code=%d body=%s", rec.Code, rec.Body)
	}
	for _, uid := range []string{"cn-a", "cn-b"} {
		if st, _ := pl.Status(uid); !st.Paused {
			t.Fatalf("扫码登录后同域已有账号 %s 应为暂停选号", uid)
		}
	}
	if st, _ := pl.Status("cn-login"); st.Paused {
		t.Fatal("扫码新登录账号应成为当前唯一恢复选号的账号")
	}
	if st, _ := pl.Status("g-existing"); st.Paused {
		t.Fatal("扫码登录 cn 账号不应影响 global 域已有账号")
	}
}

func TestImportCockpitMakesNewAccountSoleActive(t *testing.T) {
	dir := t.TempDir()
	authDir := filepath.Join(dir, "auths")
	if err := os.MkdirAll(authDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pl := pool.New("")
	existing := &auth.Auth{
		UID: "old-1", AccessToken: "old-at", RefreshToken: "old-rt",
		Domain: "www.codebuddy.cn", FilePath: filepath.Join(authDir, "workbuddy-old-1.json"),
	}
	if err := existing.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	pl.Add(existing)

	up := upstream.New()
	up.HTTP = &http.Client{Transport: panelRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 400, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"code":1,"msg":"mock"}`)), Request: r}, nil
	})}
	p := New(Config{APIKey: "k", Pool: pl, Upstream: up, AuthDir: authDir})

	var body strings.Builder
	mw := multipart.NewWriter(&body)
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", `form-data; name="file"; filename="accounts.json"`)
	part, _ := mw.CreatePart(h)
	_, _ = part.Write([]byte(`[{"uid":"new-1","access_token":"at","refresh_token":"rt","domain":"www.codebuddy.cn","nickname":"newbie"}]`))
	_ = mw.Close()

	req := httptest.NewRequest("POST", "/panel/api/import/cockpit", strings.NewReader(body.String()))
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("import code=%d body=%s", rec.Code, rec.Body)
	}
	if st, _ := pl.Status("old-1"); !st.Paused {
		t.Fatal("导入后已有账号 old-1 应为暂停选号")
	}
	if st, _ := pl.Status("new-1"); st.Paused {
		t.Fatal("新导入账号 new-1 应为唯一恢复选号账号")
	}
}

func TestModelVerifyPersistsAcrossPanelInstancesAndKeepsStateOnNoAccount(t *testing.T) {
	fp := filepath.Join(t.TempDir(), "model_verify.json")
	var fail atomic.Bool
	transport := panelRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if fail.Load() {
			return &http.Response{StatusCode: 400, Header: make(http.Header),
				Body: io.NopCloser(strings.NewReader(`{"code":11158,"msg":"model not allowed for user type"}`)), Request: r}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header),
			Body: io.NopCloser(strings.NewReader("data: {\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\n")), Request: r}, nil
	})

	p1 := newModelVerifyTestPanel(t, transport, "g1")
	p1.verifyStore.path = fp
	if got := callModelVerify(t, p1, "global:glm-5.3"); !got.Available {
		t.Fatalf("首次验证应可用: %+v", got)
	}

	pl2 := pool.New("")
	g1 := &auth.Auth{UID: "g1", AccessToken: "access-g1", Domain: "www.workbuddy.ai"}
	pl2.Add(g1)
	pl2.Pause("g1")
	up := upstream.New()
	up.GlobalEnabled = true
	up.ChatBaseGlobal = "http://global.test"
	up.ChatHTTP = &http.Client{Transport: transport}
	probeDir := filepath.Dir(fp)
	p2 := New(Config{
		APIKey: "test-key", Pool: pl2, Upstream: up,
		ProbeFile: filepath.Join(probeDir, "output_probes.json"),
	})

	req := httptest.NewRequest("GET", "/panel/api/models/verify", nil)
	req.Header.Set("Authorization", "Bearer test-key")
	rec := httptest.NewRecorder()
	p2.ServeHTTP(rec, req)
	var listed struct {
		Results map[string]modelVerifyResult `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if vr, ok := listed.Results["global:glm-5.3"]; !ok || !vr.Available {
		t.Fatalf("跨实例应读取到持久化的可用结果（含暂停账号）：%+v", listed.Results)
	}

	fail.Store(true)
	disReq := httptest.NewRequest("POST", "/panel/api/accounts/g1/disable", nil)
	disReq.Header.Set("Authorization", "Bearer test-key")
	p2.ServeHTTP(httptest.NewRecorder(), disReq)
	noAcct := callModelVerify(t, p2, "global:glm-5.3")
	if noAcct.Kind != "no_account" {
		t.Fatalf("全部禁用后应返回 no_account: %+v", noAcct)
	}
	if prev := p2.verifyStore.snapshot()["global:glm-5.3"]; !prev.Available {
		t.Fatalf("no_account 不应覆盖服务端已保存的可用结果: %+v", prev)
	}
}
