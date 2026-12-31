package pool

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

func TestSyncToDirDefaultsNewAccountsPausedAndMigration(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "state.json")
	p := New(fp)
	p.SyncToDir([]*auth.Auth{{UID: "cn1"}, {UID: "ent1", EnterpriseID: "e1"}, {UID: "g1", Domain: "workbuddy.ai"}})
	for _, uid := range []string{"cn1", "ent1", "g1"} {
		if st, _ := p.Status(uid); !st.Paused {
			t.Fatalf("SyncToDir 新账号 %s 默认应为暂停选号: %+v", uid, st)
		}
	}
	if _, err := p.ResumeChecked("cn1"); err != nil {
		t.Fatal(err)
	}
	p.Close()

	p2 := New(fp)
	defer p2.Close()
	if st, _ := p2.Status("cn1"); st.Paused {
		t.Fatalf("迁移完成后重启不应再次强制暂停已手动恢复的账号: %+v", st)
	}
	if st, _ := p2.Status("g1"); !st.Paused {
		t.Fatalf("未恢复的账号重启后仍应暂停: %+v", st)
	}
}

func TestResumeEnforcesTwoPerRealmIncludingEnterprise(t *testing.T) {
	p := New("")
	p.Add(&auth.Auth{UID: "cn1"})
	p.Add(&auth.Auth{UID: "cn2"})
	p.Add(&auth.Auth{UID: "ent", EnterpriseID: "e1"})
	p.Add(&auth.Auth{UID: "g1", Domain: "workbuddy.ai"})
	p.Pause("cn1")
	p.Pause("cn2")
	p.Pause("ent")
	p.Pause("g1")

	if ok, err := p.ResumeChecked("cn1"); !ok || err != nil {
		t.Fatalf("第一个恢复应成功: ok=%v err=%v", ok, err)
	}
	if ok, err := p.ResumeChecked("cn2"); !ok || err != nil {
		t.Fatalf("第二个恢复应成功: ok=%v err=%v", ok, err)
	}
	ok, err := p.ResumeChecked("ent")
	if ok {
		t.Fatal("第 3 个 cn 域（含企业版）账号恢复应失败")
	}
	var limitErr *ErrDomainActiveLimit
	if !errors.As(err, &limitErr) || limitErr.Realm != "cn" || limitErr.Active != 2 {
		t.Fatalf("期望 ErrDomainActiveLimit(realm=cn, active=2), got %v", err)
	}
	if ok, err := p.ResumeChecked("g1"); !ok || err != nil {
		t.Fatalf("global 域第 1 个账号恢复应成功: ok=%v err=%v", ok, err)
	}
	if ok, err := p.ResumeWithReplace("ent", "cn1"); !ok || err != nil {
		t.Fatalf("ResumeWithReplace 应成功: ok=%v err=%v", ok, err)
	}
	if st, _ := p.Status("cn1"); !st.Paused {
		t.Fatal("被替换的 cn1 应进入暂停")
	}
	if st, _ := p.Status("ent"); st.Paused {
		t.Fatal("ent 应已恢复参与选号")
	}
}

func TestAddManagedAccountPausesExistingSameRealmOnly(t *testing.T) {
	p := New("")
	p.Add(&auth.Auth{UID: "cn1"})
	p.Add(&auth.Auth{UID: "cn2"})
	p.Add(&auth.Auth{UID: "ent", EnterpriseID: "e1"})
	p.Add(&auth.Auth{UID: "g1", Domain: "workbuddy.ai"})

	p.AddManagedAccount(&auth.Auth{UID: "cn-new", Nickname: "new"})
	for _, uid := range []string{"cn1", "cn2", "ent"} {
		if st, _ := p.Status(uid); !st.Paused {
			t.Fatalf("导入新 cn 号后已有同域账号 %s 应被暂停", uid)
		}
	}
	if st, _ := p.Status("cn-new"); st.Paused {
		t.Fatal("新导入账号应成为当前唯一恢复选号的账号")
	}
	if st, _ := p.Status("g1"); st.Paused {
		t.Fatal("导入 cn 号不应影响 global 域账号的暂停状态")
	}
}

func TestModelAccessSkipsUnconfiguredEnterpriseModel(t *testing.T) {
	p := New("")
	p.Add(&auth.Auth{UID: "per", AccessToken: "at"})
	p.Add(&auth.Auth{UID: "ent", EnterpriseID: "e1", AccessToken: "at"})
	p.SetModelAccess(func(a *auth.Auth, model string) bool {
		if a.IsEnterprise() && model == "hy4.1-flash" {
			return false
		}
		return true
	})
	p.Pause("per")
	for i := 0; i < 5; i++ {
		if got := p.PickExcludingForRealm(nil, "hy4.1-flash", "cn"); got != nil {
			t.Fatalf("企业号未配置该模型时不应被选中, got %+v", got)
		}
	}
	if got := p.PickExcludingForRealm(nil, "deepseek-v4.1-flash", "cn"); got == nil || got.UID != "ent" {
		t.Fatalf("企业号支持的模型应正常选中: %+v", got)
	}
}
