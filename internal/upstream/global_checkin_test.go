package upstream

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func globalCheckinAuth(t *testing.T) *auth.Auth {
	t.Helper()
	old := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	t.Cleanup(func() { auth.SetGlobalEnabled(old) })

	a := &auth.Auth{
		UID:          "g1",
		AccessToken:  "at",
		RefreshToken: "rt",
		Domain:       "www.workbuddy.ai",
		DeviceToken:  "dt",
	}
	if _, err := auth.BackfillRealmFor(a, "global"); err != nil {
		t.Fatalf("set global realm: %v", err)
	}
	return a
}

// TestGlobalDailyCheckinUsesV2PathAndDesktopHeaders 锁定 2026-12-16 官方
// WorkBuddy AI 5.12.5 国际版桌面端抓包形态：/v2 路径 + 完整桌面 UA +
// X-Client-* 头 + 每次独立的 X-Request-ID，不携带通用 billing/chat 头。
func TestGlobalDailyCheckinUsesV2PathAndDesktopHeaders(t *testing.T) {
	var calls int
	var gotPath, gotMethod, gotBody string
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		gotPath = r.URL.Path
		gotMethod = r.Method
		got = r.Header.Clone()
		raw, _ := io.ReadAll(r.Body)
		gotBody = string(raw)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"msg":"OK","data":{"credit":25}}`))
	}))
	defer srv.Close()

	c := &Client{
		HTTP:              srv.Client(),
		BillingBaseCN:     "https://cn.invalid",
		BillingBaseGlobal: srv.URL,
		GlobalEnabled:     true,
		ClientVersion:     "5.12.5",
		DeviceToken:       "dt",
	}
	a := globalCheckinAuth(t)
	if err := c.DailyCheckin(a); err != nil {
		t.Fatalf("global DailyCheckin: %v", err)
	}
	if calls != 1 || gotPath != "/v2/billing/meter/daily-checkin" || gotMethod != http.MethodPost {
		t.Fatalf("calls=%d method=%s path=%q want 1 POST /v2/billing/meter/daily-checkin",
			calls, gotMethod, gotPath)
	}
	if strings.TrimSpace(gotBody) != "{}" {
		t.Errorf("body=%q want {}", gotBody)
	}
	wantUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) " +
		"WorkBuddyAI/5.12.5 workbuddy-ai/5.12.5 Chrome/138.0.7204.251 Electron/37.10.3 Safari/537.36"
	want := map[string]string{
		"Authorization":     "Bearer at",
		"X-User-Id":         "g1",
		"X-Domain":          "www.workbuddy.ai",
		"X-Device-Token":    "dt",
		"X-Client-Version":  "5.12.5",
		"X-Client-Platform": "windows",
		"X-Client-Product":  "workbuddy-ai",
		"User-Agent":        wantUA,
	}
	for k, v := range want {
		if got.Get(k) != v {
			t.Errorf("%s=%q want %q", k, got.Get(k), v)
		}
	}
	rid := got.Get("X-Request-ID")
	if len(rid) != 32 {
		t.Fatalf("X-Request-ID=%q want 32 hex chars", rid)
	}
	for _, ch := range rid {
		if !strings.ContainsRune("0123456789abcdef", ch) {
			t.Errorf("X-Request-ID=%q contains non-hex char %q", rid, ch)
		}
	}
	for _, k := range []string{
		"Origin", "Referer", "X-CodeBuddy-Request", "X-Requested-With",
		"Accept-Language", "X-Machine-ID", "X-Session-ID",
	} {
		if got.Get(k) != "" {
			t.Errorf("global checkin should not send %s=%q", k, got.Get(k))
		}
	}
}

// TestGlobalCheckinWithoutDeviceTokenUsesStableIdentity 真实 X-Device-Token
// 不可得时，不能既没有设备 token 又没有稳定设备头；版本与内核必须成套固定
// 为官方 5.12.5 抓包画像，不能混用通用默认 5.11.3。
func TestGlobalCheckinWithoutDeviceTokenUsesStableIdentity(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"msg":"OK","data":{"credit":25}}`))
	}))
	defer srv.Close()

	c := &Client{
		HTTP:              srv.Client(),
		BillingBaseCN:     "https://cn.invalid",
		BillingBaseGlobal: srv.URL,
		GlobalEnabled:     true,
		ClientVersion:     "5.11.3",
	}
	a := globalCheckinAuth(t)
	a.DeviceToken = ""
	if err := c.DailyCheckin(a); err != nil {
		t.Fatalf("global DailyCheckin: %v", err)
	}
	if got.Get("X-Device-Token") != "" {
		t.Errorf("没有真实 device token 时不应伪造 X-Device-Token: %q", got.Get("X-Device-Token"))
	}
	if got.Get("X-Client-Version") != globalCheckinClientVersion {
		t.Errorf("X-Client-Version=%q want pinned %q", got.Get("X-Client-Version"), globalCheckinClientVersion)
	}
	if ua := got.Get("User-Agent"); strings.Contains(ua, "5.11.3") || !strings.Contains(ua, "WorkBuddyAI/5.12.5 workbuddy-ai/5.12.5") {
		t.Errorf("User-Agent=%q 应使用成套的 5.12.5 桌面画像", ua)
	}
	if got.Get("X-Machine-ID") != deriveAccountStableID("g1", "machine") ||
		got.Get("X-Session-ID") != deriveAccountStableID("g1", "session") {
		t.Errorf("缺少稳定派生设备头：Machine=%q Session=%q", got.Get("X-Machine-ID"), got.Get("X-Session-ID"))
	}
	for _, k := range []string{"Origin", "Referer", "X-CodeBuddy-Request", "X-Requested-With", "Accept-Language"} {
		if got.Get(k) != "" {
			t.Errorf("回退稳定设备头不应带回通用头 %s=%q", k, got.Get(k))
		}
	}
}

func TestGlobalDailyCheckinFallsBackToLegacyPathOn404(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v2/billing/meter/daily-checkin" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":404,"msg":"not found"}`))
			return
		}
		_, _ = w.Write([]byte(`{"code":0,"msg":"OK","data":{}}`))
	}))
	defer srv.Close()

	c := &Client{
		HTTP:              srv.Client(),
		BillingBaseCN:     "https://cn.invalid",
		BillingBaseGlobal: srv.URL,
		GlobalEnabled:     true,
	}
	if err := c.DailyCheckin(globalCheckinAuth(t)); err != nil {
		t.Fatalf("global DailyCheckin fallback: %v", err)
	}
	want := []string{"/v2/billing/meter/daily-checkin", "/billing/meter/daily-checkin"}
	if len(paths) != len(want) || paths[0] != want[0] || paths[1] != want[1] {
		t.Fatalf("paths=%v want %v", paths, want)
	}
}

func TestGlobalAlreadyCheckedInEnglishIsIdempotentWithoutRetry(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":10001,"msg":"Already checked in today"}`))
	}))
	defer srv.Close()

	c := &Client{
		HTTP:              srv.Client(),
		BillingBaseCN:     "https://cn.invalid",
		BillingBaseGlobal: srv.URL,
		GlobalEnabled:     true,
	}
	err := c.DailyCheckin(globalCheckinAuth(t))
	if err == nil || !IsAlreadyCheckin(err) {
		t.Fatalf("err=%v want already-checkin business error", err)
	}
	if calls != 1 {
		t.Fatalf("calls=%d want 1（业务软拒绝不自动重试）", calls)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "already") {
		t.Fatalf("unexpected error: %v", err)
	}
}
