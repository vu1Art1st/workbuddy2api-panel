package upstream

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestIsModelBlockedIncludes11136(t *testing.T) {
	body := `{"code":11136,"msg":"model not allowed","displayMsg":{"zh":"无该模型权限"}}`
	if !IsModelBlocked(400, body) {
		t.Fatal("400 + 11136 应判定为模型级拒绝")
	}
	if got := Classify(400, body); got != ErrModelBlocked {
		t.Fatalf("Classify(400, 11136)=%v want ErrModelBlocked", got)
	}
	if got := ModelBlockReasonFor(body); got != ModelAccountForbiddenReason {
		t.Fatalf("ModelBlockReasonFor=%q want %q", got, ModelAccountForbiddenReason)
	}
	if IsModelBlocked(429, body) {
		t.Fatal("429 + 11136 不应按模型级拒绝处理（保持限流语义）")
	}
}

func TestModelAccessCatalogSeparatesEnterpriseAndPersonal(t *testing.T) {
	cat := NewModelAccessCatalog(func(a *auth.Auth) ([]ModelInfo, error) {
		if a.IsEnterprise() {
			return []ModelInfo{{ID: "deepseek-v4.1-flash"}}, nil
		}
		return []ModelInfo{{ID: "deepseek-v4.1-flash"}, {ID: "hy4.1-flash"}}, nil
	})
	ent := &auth.Auth{UID: "e", EnterpriseID: "ent-1"}
	per := &auth.Auth{UID: "p"}
	// 首次触发异步刷新，未知先放行。
	cat.Supports(ent, "hy4.1-flash")
	cat.Supports(per, "hy4.1-flash")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cat.mu.Lock()
		loaded := len(cat.buckets) == 2 && len(cat.refreshing) == 0
		cat.mu.Unlock()
		if loaded {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if cat.Supports(ent, "hy4.1-flash") {
		t.Fatal("企业版目录未包含 hy4.1-flash，应返回 false")
	}
	if !cat.Supports(per, "hy4.1-flash") {
		t.Fatal("个人版目录包含 hy4.1-flash，应返回 true")
	}
	if !cat.Supports(ent, "deepseek-v4.1-flash") {
		t.Fatal("企业版目录包含 deepseek-v4.1-flash，应返回 true")
	}
}

func TestModelAccessCatalogRefreshesOnceWhenEmpty(t *testing.T) {
	var calls int32
	cat := NewModelAccessCatalog(func(a *auth.Auth) ([]ModelInfo, error) {
		atomic.AddInt32(&calls, 1)
		return []ModelInfo{{ID: "m1"}}, nil
	})
	a := &auth.Auth{UID: "u"}
	cat.Supports(a, "m1")
	cat.Supports(a, "m2")
	time.Sleep(50 * time.Millisecond)
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("并发首次查询应合并为 1 次目录刷新, got %d", calls)
	}
}
