package prompt

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMoveSystemToUser(t *testing.T) {
	body := []byte(`{"model":"m","messages":[` +
		`{"role":"system","content":"PERSONA-A"},` +
		`{"role":"developer","content":"PERSONA-B"},` +
		`{"role":"user","content":"hello"},` +
		`{"role":"assistant","content":"hi"}]}`)
	out, ok := MoveSystemToUser(body)
	if !ok {
		t.Fatal("system and user messages should be movable")
	}
	var req struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(out, &req); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if len(req.Messages) != 3 {
		t.Fatalf("got %d messages, want 3", len(req.Messages))
	}
	if req.Messages[0].Role != "system" || req.Messages[0].Content != Degraded {
		t.Fatalf("first message should use degraded system prompt: %+v", req.Messages[0])
	}
	if req.Messages[1].Role != "user" ||
		!strings.Contains(req.Messages[1].Content, "PERSONA-A") ||
		!strings.Contains(req.Messages[1].Content, "PERSONA-B") ||
		!strings.HasSuffix(req.Messages[1].Content, "hello") {
		t.Fatalf("system text was not moved before user content: %+v", req.Messages[1])
	}
	if req.Messages[2].Content != "hi" {
		t.Fatalf("later messages should remain unchanged: %+v", req.Messages[2])
	}
}

func TestMoveSystemToUserBails(t *testing.T) {
	cases := map[string]string{
		"invalid json":      `not json`,
		"no messages":       `{}`,
		"no system":         `{"messages":[{"role":"user","content":"hi"}]}`,
		"no user":           `{"messages":[{"role":"system","content":"s"}]}`,
		"multimodal user":   `{"messages":[{"role":"system","content":"s"},{"role":"user","content":[{"type":"text","text":"hi"}]}]}`,
		"empty system text": `{"messages":[{"role":"system","content":""},{"role":"user","content":"hi"}]}`,
	}
	for name, body := range cases {
		if _, ok := MoveSystemToUser([]byte(body)); ok {
			t.Errorf("%s: expected false", name)
		}
	}
}
