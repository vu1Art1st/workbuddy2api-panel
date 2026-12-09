package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/prompt"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestChannelCheckMovesSystemToUserAndRetries(t *testing.T) {
	var bodies [][]byte
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(r.Body)
			bodies = append(bodies, append([]byte(nil), raw...))
			status := http.StatusOK
			body := sseOK
			if len(bodies) == 1 {
				status = http.StatusBadRequest
				body = `{"code":"11-128","msg":"request illegal"}`
			}
			contentType := "application/json"
			if status == http.StatusOK {
				contentType = "text/event-stream"
			}
			return &http.Response{
				StatusCode: status,
				Header:     http.Header{"Content-Type": []string{contentType}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		})},
		ChatBaseCN: "https://fake.example",
	}
	p := testPoolWith(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999})
	h := NewHandler(Config{Pool: p, Upstream: up, PromptMode: "passthrough"})

	req := httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"deepseek-v4.1-flash","stream":true,"messages":[`+
			`{"role":"system","content":"ORIGINAL SYSTEM"},`+
			`{"role":"user","content":"hello"}]}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s, want 200 after channel-check rescue", rec.Code, rec.Body)
	}
	if len(bodies) != 2 {
		t.Fatalf("upstream calls=%d, want 2", len(bodies))
	}
	var out struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(bodies[1], &out); err != nil {
		t.Fatalf("second request is not JSON: %v", err)
	}
	if len(out.Messages) < 2 || out.Messages[0].Role != "system" || out.Messages[0].Content != prompt.Degraded {
		t.Fatalf("second request should use degraded system prompt: %+v", out.Messages)
	}
	if out.Messages[1].Role != "user" ||
		!strings.Contains(out.Messages[1].Content, "ORIGINAL SYSTEM") ||
		!strings.HasSuffix(out.Messages[1].Content, "hello") {
		t.Fatalf("system text was not moved into first user message: %+v", out.Messages[1])
	}
}

func TestChannelCheckStopsRotationAfterOneRescue(t *testing.T) {
	var calls int
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{
				StatusCode: http.StatusBadRequest,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"code":"11-128","msg":"request illegal","requestId":"req-channel"}`)),
			}, nil
		})},
		ChatBaseCN: "https://fake.example",
	}
	p := testPoolWith(
		&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999},
		&auth.Auth{UID: "u2", AccessToken: "at2", ExpiresAt: 9999999999},
	)
	h := NewHandler(Config{Pool: p, Upstream: up, PromptMode: "passthrough", MaxRotate: 4})

	req := httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"deepseek-v4.1-flash","messages":[`+
			`{"role":"system","content":"ORIGINAL SYSTEM"},`+
			`{"role":"user","content":"hello"}]}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code=%d body=%s, want 400", rec.Code, rec.Body)
	}
	if calls != 2 {
		t.Fatalf("upstream calls=%d, want initial rejection + one rescue retry", calls)
	}
	if !strings.Contains(rec.Body.String(), `"code":"channel_check_rejected"`) ||
		!strings.Contains(rec.Body.String(), "req-channel") {
		t.Fatalf("response should preserve the channel-check error: %s", rec.Body)
	}
	for _, uid := range []string{"u1", "u2"} {
		st, _ := p.Status(uid)
		if st.Cooling || st.Disabled || st.ErrTotal != 0 {
			t.Errorf("channel check must not penalize account %s: %+v", uid, st)
		}
	}
}
