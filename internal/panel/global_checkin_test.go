package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

func TestPanelAccountCheckinSupportsGlobal(t *testing.T) {
	old := auth.GlobalEnabled()
	auth.SetGlobalEnabled(true)
	t.Cleanup(func() { auth.SetGlobalEnabled(old) })

	var mu sync.Mutex
	var paths []string
	var checkinHeader http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/v2/billing/meter/daily-checkin" {
			checkinHeader = r.Header.Clone()
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v2/billing/meter/daily-checkin":
			_, _ = w.Write([]byte(`{"code":0,"msg":"OK","data":{"credit":25}}`))
		case "/billing/meter/get-user-resource":
			_, _ = w.Write([]byte(`{"code":0,"data":{"Response":{"Data":{"Accounts":[
				{"CycleCapacitySize":1000,"CycleCapacityRemain":100,"CycleCapacityUsed":0}
			]}}}}`))
		default:
			http.Error(w, "unexpected path: "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	a := &auth.Auth{
		UID: "g1", AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999,
		Domain: "www.workbuddy.ai",
	}
	if _, err := auth.BackfillRealmFor(a, "global"); err != nil {
		t.Fatalf("set global realm: %v", err)
	}
	pl := pool.New("")
	pl.Add(a)
	up := &upstream.Client{
		HTTP:              srv.Client(),
		BillingBaseCN:     "https://cn.invalid",
		BillingBaseGlobal: srv.URL,
		GlobalEnabled:     true,
	}
	p := New(Config{Version: "test", Pool: pl, Upstream: up})

	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/panel/api/accounts/g1/checkin", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("checkin status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK          bool  `json:"ok"`
		CheckinDone bool  `json:"checkin_done"`
		Credits     int64 `json:"credits"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.OK || !resp.CheckinDone || resp.Credits != 100 {
		t.Errorf("response=%+v want ok/checkin_done/credits=100", resp)
	}

	mu.Lock()
	gotPaths := append([]string(nil), paths...)
	gotHeader := checkinHeader.Clone()
	mu.Unlock()
	if len(gotPaths) != 2 ||
		gotPaths[0] != "/v2/billing/meter/daily-checkin" ||
		gotPaths[1] != "/billing/meter/get-user-resource" {
		t.Fatalf("paths=%v want [/v2/billing/meter/daily-checkin /billing/meter/get-user-resource]", gotPaths)
	}
	if gotHeader.Get("X-Client-Version") != "5.12.5" ||
		!strings.Contains(gotHeader.Get("User-Agent"), "WorkBuddyAI/5.12.5 workbuddy-ai/5.12.5") {
		t.Errorf("global checkin headers not desktop profile: version=%q UA=%q",
			gotHeader.Get("X-Client-Version"), gotHeader.Get("User-Agent"))
	}
}
