package upstream

import (
	"encoding/json"
	"strings"
	"testing"
)

const dshWebGUIBlock = `You are interacting with the user through the DeepSeek Harness Web GUI whose URL the runtime context names. When the user refers to "this page", "this GUI", or "this app" without naming another target, they mean this GUI.`

func TestDshIdentityRewrite(t *testing.T) {
	cases := []string{
		"You are an AI agent powered by DeepSeek Harness.",
		"You are a coding agent powered by the deepseek-v4.1-flash model.",
		"You are an AI assistant built on DeepSeek Harness.",
		"You are an assistant built on the deepseek-v4.1-flash model.",
	}
	for _, in := range cases {
		if out := sanitizeText(in); out != "You are a helpful AI assistant." {
			t.Errorf("DSH identity not rewritten: %q -> %q", in, out)
		}
	}
}

func TestDshIdentityVerbsAndCase(t *testing.T) {
	for _, verb := range []string{
		"powered by", "built on", "built by", "created by",
		"developed by", "made by", "trained by",
	} {
		in := "YOU ARE AN AI AGENT " + strings.ToUpper(verb) + " DEEPSEEK HARNESS."
		if !hasFingerprint(in) {
			t.Errorf("%q variant not detected", verb)
			continue
		}
		if out := sanitizeText(in); out != "You are a helpful AI assistant." {
			t.Errorf("%q variant not rewritten: %q", verb, out)
		}
	}
}

func TestDshIdentityPreservesFollowingInstructions(t *testing.T) {
	in := "You are an AI agent powered by DeepSeek Harness.\nUse the read tool to inspect files.\nDo not guess."
	out := sanitizeText(in)
	if !strings.Contains(out, "Use the read tool to inspect files.\nDo not guess.") {
		t.Errorf("following instructions changed: %q", out)
	}
	if strings.Contains(out, "DeepSeek Harness") {
		t.Errorf("DSH identity remains: %q", out)
	}
	if out2 := sanitizeText("You are an AI agent powered by DeepSeek Harness. Then answer briefly."); !strings.Contains(out2, "assistant. Then answer briefly.") {
		t.Errorf("sentence boundary not preserved: %q", out2)
	}
}

func TestDshRewriteIdempotent(t *testing.T) {
	once := sanitizeText("You are an AI agent powered by DeepSeek Harness.")
	if twice := sanitizeText(once); twice != once {
		t.Errorf("identity rewrite is not idempotent: %q -> %q", once, twice)
	}
	guiOnce := sanitizeText(dshWebGUIBlock)
	if guiTwice := sanitizeText(guiOnce); guiTwice != guiOnce {
		t.Errorf("GUI rewrite is not idempotent: %q -> %q", guiOnce, guiTwice)
	}
}

func TestDshWebGUIRewrite(t *testing.T) {
	out := sanitizeText(dshWebGUIBlock)
	if strings.Contains(out, "DeepSeek Harness Web GUI") {
		t.Errorf("Web GUI fingerprint remains: %q", out)
	}
	if !strings.Contains(out, "DeepSeek-Harness Web GUI") {
		t.Errorf("Web GUI rewrite missing: %q", out)
	}
	if restored := strings.ReplaceAll(out, "DeepSeek-Harness Web GUI", "DeepSeek Harness Web GUI"); restored != dshWebGUIBlock {
		t.Errorf("other GUI instructions changed:\n got %q\nwant %q", restored, dshWebGUIBlock)
	}
}

func TestDshFileReferenceRewrites(t *testing.T) {
	in := `Tokens prefixed with @ are paths the user explicitly referenced. Relative paths resolve from the workspace root; absolute paths identify files or directories on the host. @"..." quotes a path containing spaces.`
	if !hasFingerprint(in) {
		t.Fatal("DSH file-reference fingerprint not detected")
	}
	out := sanitizeText(in)
	if strings.Contains(out, "Tokens prefixed with @") || strings.Contains(out, "workspace root") {
		t.Fatalf("DSH file-reference fingerprint remains: %q", out)
	}
	want := `Tokens prefixed with the at-sign are paths the user explicitly referenced. Relative paths resolve from the workspace base; absolute paths identify files or directories on the host. @"..." quotes a path containing spaces.`
	if out != want {
		t.Fatalf("got %q want %q", out, want)
	}
}

func TestDshPlainTextNotTouched(t *testing.T) {
	for _, in := range []string{
		"You are a helpful assistant.",
		"You are a helpful AI assistant built for coding tasks",
		"The agent powered by the harness failed.",
		"DeepSeek Harness is a coding agent runtime.",
		"please use main branch for this repo",
	} {
		if out := sanitizeText(in); out != in {
			t.Errorf("plain text should be untouched: %q -> %q", in, out)
		}
	}
}

func TestPrepareBodySanitizesDshPromptsAndToolDescriptions(t *testing.T) {
	payload, err := json.Marshal(map[string]any{
		"model": "deepseek-v4.1-flash",
		"messages": []any{
			map[string]any{"role": "system", "content": "You are an AI agent powered by DeepSeek Harness.\n" + dshWebGUIBlock},
			map[string]any{"role": "user", "content": "inspect these files"},
		},
		"tools": []any{
			map[string]any{"type": "function", "function": map[string]any{
				"name":        "read_file",
				"description": "Relative paths resolve from the workspace root.",
			}},
		},
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	out := PrepareBodyOpt(payload, true)
	for _, fingerprint := range []string{
		"powered by DeepSeek Harness",
		"DeepSeek Harness Web GUI",
		"workspace root",
	} {
		if strings.Contains(string(out), fingerprint) {
			t.Errorf("wire body still contains %q: %s", fingerprint, out)
		}
	}
	if !strings.Contains(string(out), "You are a helpful AI assistant.") ||
		!strings.Contains(string(out), "workspace base") {
		t.Errorf("expected neutral rewrites missing: %s", out)
	}
}

func TestPrepareBodySanitizeDisabledPreservesDshPrompts(t *testing.T) {
	in := "You are an AI agent powered by DeepSeek Harness."
	payload, err := json.Marshal(map[string]any{
		"model":    "deepseek-v4.1-flash",
		"messages": []any{map[string]any{"role": "system", "content": in}},
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	out := PrepareBodyOpt(payload, false)
	if !strings.Contains(string(out), in) {
		t.Error("sanitize=false should preserve DSH prompt")
	}
}
