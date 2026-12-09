package panel

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

type panelRoundTripFunc func(*http.Request) (*http.Response, error)

func (f panelRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func newModelVerifyTestPanel(t *testing.T, transport http.RoundTripper, uids ...string) *Panel {
	t.Helper()
	oldGlobal := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	t.Cleanup(func() { auth.SetGlobalEnabled(oldGlobal) })

	p := pool.New(filepath.Join(t.TempDir(), "state.json"))
	t.Cleanup(p.Close)
	for _, uid := range uids {
		p.Add(&auth.Auth{
			UID:         uid,
			AccessToken: "access-" + uid,
			Domain:      "www.workbuddy.ai",
			Nickname:    uid,
		})
	}
	up := upstream.New()
	up.GlobalEnabled = true
	up.ChatBaseGlobal = "http://global.test"
	up.ChatHTTP = &http.Client{Transport: transport}
	up.IdleTimeout = time.Second
	return New(Config{
		APIKey:   "test-key",
		Pool:     p,
		Upstream: up,
		Version:  "test",
	})
}

func callModelVerify(t *testing.T, p *Panel, model string) modelVerifyResult {
	t.Helper()
	req := httptest.NewRequest("POST", "/panel/api/models/verify",
		strings.NewReader(`{"model":"`+model+`"}`))
	req.Header.Set("Authorization", "Bearer test-key")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var got modelVerifyResult
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestModelVerifySuccess(t *testing.T) {
	p := newModelVerifyTestPanel(t, panelRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("data: {\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\n")),
			Request:    r,
		}, nil
	}), "g1")

	got := callModelVerify(t, p, "global:glm-5.3")
	if !got.Available || got.Attempts != 1 || got.Kind != "" {
		t.Fatalf("result=%+v", got)
	}
}

func TestModelVerifyDeniedLocksModel(t *testing.T) {
	p := newModelVerifyTestPanel(t, panelRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusBadRequest,
			Header:     make(http.Header),
			Body: io.NopCloser(strings.NewReader(
				`{"code":11158,"msg":"model [gpt-5.6-sol] is not allowed for user type [personal_free_user]"}`)),
			Request: r,
		}, nil
	}), "g1")

	got := callModelVerify(t, p, "global:gpt-5.6-sol")
	if got.Available || got.Kind != "denied" || got.Attempts != 1 {
		t.Fatalf("result=%+v", got)
	}
	st := p.cfg.Pool.ModelBlockedForRealm("gpt-5.6-sol", "global")
	if !st.Blocked || !strings.HasPrefix(st.Reason, "11158") {
		t.Fatalf("model lock=%+v", st)
	}
}

func TestModelVerifyFallsThroughToSecondGlobalAccount(t *testing.T) {
	calls := 0
	p := newModelVerifyTestPanel(t, panelRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		status := http.StatusBadRequest
		body := `{"code":11158,"msg":"model not allowed for this account"}`
		if calls == 2 {
			status = http.StatusOK
			body = "data: {\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\n"
		}
		return &http.Response{
			StatusCode: status,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    r,
		}, nil
	}), "g1", "g2")

	got := callModelVerify(t, p, "global:glm-5.3")
	if !got.Available || got.Attempts != 2 || calls != 2 {
		t.Fatalf("result=%+v calls=%d", got, calls)
	}
	if st := p.cfg.Pool.ModelBlockedForRealm("glm-5.3", "global"); st.Blocked {
		t.Fatalf("successful fallback account should not leave the model globally blocked: %+v", st)
	}
}
