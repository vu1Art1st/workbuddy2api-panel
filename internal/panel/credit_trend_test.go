package panel

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/credithist"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/usage"
)

func trendPanel(t *testing.T) (*Panel, *credithist.Ledger, *usage.Recorder) {
	t.Helper()
	ledger := credithist.New("", 100)
	rec := usage.New("")
	p := New(Config{
		Version:       "test",
		APIKey:        "test-key",
		Pool:          pool.New(""),
		CreditHistory: ledger,
		Usage:         rec,
	})
	return p, ledger, rec
}

func trendGet(t *testing.T, p *Panel, query string) (int, string) {
	t.Helper()
	req := httptest.NewRequest("GET", "/panel/api/credit_trend"+query, nil)
	req.Header.Set("Authorization", "Bearer test-key")
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	return rr.Code, rr.Body.String()
}

func TestCreditTrendDefaultAndRealmTotals(t *testing.T) {
	p, ledger, rec := trendPanel(t)
	now := time.Now()
	ledger.ObserveRealm("u1", credithist.RealmCN, 0)
	ledger.ObserveRealm("u1", credithist.RealmCN, 100)
	ledger.ObserveRealm("g1", credithist.RealmGlobal, 0)
	ledger.ObserveRealm("g1", credithist.RealmGlobal, 50)
	rec.Add(now, "cn", "u1", "m", usage.Delta{Credit: 12.5, HasCredit: true}, true)
	rec.Add(now, "global", "g1", "m", usage.Delta{Credit: 4, HasCredit: true}, true)

	code, body := trendGet(t, p, "")
	if code != 200 {
		t.Fatalf("GET credit_trend -> %d %s", code, body)
	}
	var out creditTrendResponse
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("响应非法: %v\n%s", err, body)
	}
	if out.Days != 30 || len(out.Series) != 30 {
		t.Fatalf("默认应为 30 日，得到 days=%d series=%d", out.Days, len(out.Series))
	}
	if out.From == "" || out.To == "" || out.From > out.To {
		t.Fatalf("区间回显异常: %q → %q", out.From, out.To)
	}
	if out.Totals.CN.Added != 100 || out.Totals.CN.Consumed != 12.5 || out.Totals.CN.Net != 87.5 {
		t.Fatalf("国内汇总不符: %+v", out.Totals.CN)
	}
	if out.Totals.Global.Added != 50 || out.Totals.Global.Consumed != 4 || out.Totals.Global.Net != 46 {
		t.Fatalf("国际汇总不符: %+v", out.Totals.Global)
	}
	if out.Coverage.AddedSince == "" || out.Coverage.ConsumedSince == "" {
		t.Fatalf("覆盖信息缺失: %+v", out.Coverage)
	}
}

func TestCreditTrendCustomRangeZeroFillsAndUnknownCoverage(t *testing.T) {
	p, ledger, rec := trendPanel(t)
	today := time.Now()
	start := today.AddDate(0, 0, -2)
	ledger.ObserveRealm("u1", credithist.RealmCN, 0)
	ledger.ObserveRealm("u1", credithist.RealmCN, 30)
	ledger.ObserveRealm("ghost", credithist.RealmUnknown, 0)
	ledger.ObserveRealm("ghost", credithist.RealmUnknown, 7)
	rec.Add(today, "unknown", "x", "m", usage.Delta{Credit: 2.5, HasCredit: true}, true)

	query := "?from=" + start.Format("2006-01-02") + "&to=" + today.Format("2006-01-02")
	code, body := trendGet(t, p, query)
	if code != 200 {
		t.Fatalf("custom -> %d %s", code, body)
	}
	var out creditTrendResponse
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if out.Days != 3 || len(out.Series) != 3 {
		t.Fatalf("自定义 3 日应补成 3 点，得到 %+v", out.Series)
	}
	if out.Series[0].Date != start.Format("2006-01-02") ||
		out.Series[1].CN.Added != 0 || out.Series[2].Date != today.Format("2006-01-02") {
		t.Fatalf("日期补零不符: %+v", out.Series)
	}
	if out.Coverage.UnknownAdded != 7 || out.Coverage.UnknownConsumed != 2.5 {
		t.Fatalf("未知域覆盖统计不符: %+v", out.Coverage)
	}
}

func TestCreditTrendValidation(t *testing.T) {
	p, _, _ := trendPanel(t)
	today := time.Now()
	future := today.AddDate(0, 0, 1).Format("2006-01-02")
	old := today.AddDate(-11, 0, 0).Format("2006-01-02")
	cases := []struct {
		query string
		want  int
	}{
		{"?days=14", 400},
		{"?days=abc", 400},
		{"?from=2026-01-01", 400},
		{"?from=bad&to=2026-01-01", 400},
		{"?from=2026-01-02&to=2026-01-01", 400},
		{"?from=" + today.Format("2006-01-02") + "&to=" + future, 400},
		{"?from=" + old + "&to=" + today.Format("2006-01-02"), 400},
	}
	for _, c := range cases {
		code, body := trendGet(t, p, c.query)
		if code != c.want {
			t.Fatalf("credit_trend%s -> %d want %d: %s", c.query, code, c.want, body)
		}
	}
}

func TestCreditTrendUnavailableAndAuth(t *testing.T) {
	p := New(Config{Version: "test", APIKey: "test-key", Pool: pool.New("")})
	code, body := trendGet(t, p, "")
	if code != 501 || !strings.Contains(body, "credit trend not available") {
		t.Fatalf("未装配应回 501，得到 %d %s", code, body)
	}
	req := httptest.NewRequest("GET", "/panel/api/credit_trend", nil)
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	if rr.Code != 401 {
		t.Fatalf("无密钥应回 401，得到 %d", rr.Code)
	}
}
