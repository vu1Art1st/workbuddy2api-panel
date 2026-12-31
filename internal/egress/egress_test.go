package egress

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/livecfg"
	"github.com/linguo2625469/workbuddy2api-panel/internal/reqlog"
	"github.com/linguo2625469/workbuddy2api-panel/internal/usage"
)

func newTestHandler(t *testing.T, upstreamURL string, rec *reqlog.Recorder) *Handler {
	t.Helper()
	h, err := New(Config{
		BaseURL:          upstreamURL + "/tokenplan/v1",
		UpstreamAPIKey:   "upstream-secret",
		APIKey:           "gateway-key",
		RequestLog:       rec,
		RecordClientInfo: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h
}

func TestProxyNonStreamForwardsAuthAndRecordsUsage(t *testing.T) {
	var gotPath, gotAuth, gotUA string
	var gotBody []byte
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotUA = r.UserAgent()
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"chatcmpl-1",
			"model":"deepseek-v4.1-flash-1017",
			"choices":[{"index":0,"message":{"role":"assistant","content":"OK"}}],
			"usage":{
				"prompt_tokens":35,
				"completion_tokens":8,
				"total_tokens":43,
				"prompt_tokens_details":{"cached_tokens":10},
				"prompt_cache_hit_tokens":10,
				"prompt_cache_miss_tokens":25
			}
		}`))
	}))
	defer upstream.Close()

	rec := reqlog.New(reqlog.Config{})
	usageRec := usage.New("")
	h := newTestHandler(t, upstream.URL, rec)
	h.cfg.Usage = usageRec
	body := `{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"OK"}],"stream":false}`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer gateway-key")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "OpenAI/JS 7.59.0")
	req.RemoteAddr = "192.0.2.10:12345"
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", resp.Code, resp.Body.String())
	}
	if gotPath != "/tokenplan/v1/chat/completions" {
		t.Fatalf("upstream path = %q", gotPath)
	}
	if gotAuth != "Bearer upstream-secret" {
		t.Fatalf("upstream auth = %q", gotAuth)
	}
	if gotUA != "OpenAI/JS 7.59.0" {
		t.Fatalf("upstream UA = %q", gotUA)
	}
	var sent map[string]any
	if err := json.Unmarshal(gotBody, &sent); err != nil {
		t.Fatalf("upstream body: %v", err)
	}
	if sent["model"] != "deepseek-v4.1-flash" {
		t.Fatalf("upstream model = %v", sent["model"])
	}

	events := rec.Snapshot().Recent
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Model != "deepseek-v4.1-flash" || ev.Status != 200 || !ev.OK || ev.Outcome != reqlog.OutcomeSuccess {
		t.Fatalf("event = %+v", ev)
	}
	if ev.PromptTokens != 35 || ev.CompletionTokens != 8 || ev.TotalTokens != 43 {
		t.Fatalf("token fields = prompt:%d completion:%d total:%d", ev.PromptTokens, ev.CompletionTokens, ev.TotalTokens)
	}
	if ev.CacheHitTokens != 10 || ev.CacheMissTokens != 25 {
		t.Fatalf("cache fields = hit:%d miss:%d", ev.CacheHitTokens, ev.CacheMissTokens)
	}
	if ev.UserAgent != "OpenAI/JS 7.59.0" || ev.ClientIP != "192.0.2.10" {
		t.Fatalf("source fields = ua:%q ip:%q", ev.UserAgent, ev.ClientIP)
	}
	snap := usageRec.SnapshotWindow(usage.Window{}, nil, nil)
	if snap.Totals.TotalTokens != 43 || snap.Totals.Requests != 1 {
		t.Fatalf("usage totals = %+v", snap.Totals)
	}
	if len(snap.ByRealm) != 1 || snap.ByRealm[0].Key != EgressName || snap.ByRealm[0].TotalTokens != 43 {
		t.Fatalf("usage by realm = %+v", snap.ByRealm)
	}
}

func TestProxyStreamPassesThroughAndRecordsFinalUsage(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"id\":\"chatcmpl-s\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"OK\"}}]}\n\n"))
		_, _ = w.Write([]byte("data: {\"id\":\"chatcmpl-s\",\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20,\"total_tokens\":120,\"prompt_tokens_details\":{\"cached_tokens\":60}}}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer upstream.Close()

	rec := reqlog.New(reqlog.Config{})
	h := newTestHandler(t, upstream.URL, rec)
	body := `{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"OK"}],"stream":true,"stream_options":{"include_usage":true}}`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer gateway-key")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "OpenAI/JS 7.59.0")
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", resp.Code, resp.Body.String())
	}
	out := resp.Body.String()
	if !strings.Contains(out, `"content":"OK"`) || !strings.Contains(out, "data: [DONE]") {
		t.Fatalf("stream body not passed through: %q", out)
	}
	events := rec.Snapshot().Recent
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.PromptTokens != 100 || ev.CompletionTokens != 20 || ev.TotalTokens != 120 || ev.CacheHitTokens != 60 {
		t.Fatalf("token fields = %+v", ev)
	}
	if !ev.OK || ev.Outcome != reqlog.OutcomeSuccess {
		t.Fatalf("event outcome = %+v", ev)
	}
}

func TestProxyRejectsWrongInboundKey(t *testing.T) {
	called := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	rec := reqlog.New(reqlog.Config{})
	h := newTestHandler(t, upstream.URL, rec)
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
	req.Header.Set("Authorization", "Bearer wrong-key")
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, req)
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.Code)
	}
	if called {
		t.Fatal("upstream should not be called")
	}
	events := rec.Snapshot().Recent
	if len(events) != 1 || events[0].Status != http.StatusUnauthorized || events[0].OK {
		t.Fatalf("events = %+v", events)
	}
}

func TestUpstreamAPIKeyHotReload(t *testing.T) {
	var got []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
	defer upstream.Close()
	live := livecfg.New(livecfg.Snapshot{APIKey: "gateway-key", EgressAPIKey: "key-a"})
	h, err := New(Config{
		BaseURL:        upstream.URL + "/v1",
		UpstreamAPIKey: "fallback",
		Live:           live,
	})
	if err != nil {
		t.Fatal(err)
	}
	do := func() {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m","messages":[]}`))
		req.Header.Set("Authorization", "Bearer gateway-key")
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
		}
	}
	do()
	live.Store(livecfg.Snapshot{APIKey: "gateway-key", EgressAPIKey: "key-b"})
	do()
	if len(got) != 2 || got[0] != "Bearer key-a" || got[1] != "Bearer key-b" {
		t.Fatalf("upstream auth = %v", got)
	}
}
