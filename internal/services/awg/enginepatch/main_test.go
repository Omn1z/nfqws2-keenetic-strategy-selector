package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEngineReplyOverlay(t *testing.T) {
	source := t.TempDir()
	if err := os.Mkdir(filepath.Join(source, "conn"), 0755); err != nil {
		t.Fatal(err)
	}
	bind := filepath.Join(source, "conn", "bind_std.go")
	sourceText := "func splitCoalescedMessages() {\n" + oldSplit + "\n}"
	if err := os.WriteFile(bind, []byte(sourceText), 0644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := filepath.Join(dir, "memory.json")
	if err := os.WriteFile(base, []byte(`{"Replace":{"memory":"patched"}}`), 0644); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"", base} {
		file, err := prepare(source, dir, src)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var actual overlay
		if err := json.Unmarshal(data, &actual); err != nil {
			t.Fatal(err)
		}
		if (actual.Replace["memory"] == "patched") != (src != "") {
			t.Fatal("router and VPS profiles mixed")
		}
		modified, err := os.ReadFile(actual.Replace[bind])
		if err != nil || !strings.Contains(string(modified), newSplit) {
			t.Fatal("missing reply patch")
		}
		original, err := os.ReadFile(bind)
		if err != nil || string(original) != sourceText {
			t.Fatal("upstream file modified")
		}
	}
	if _, err := prepare(source, source, ""); err == nil {
		t.Fatal("accepted in-place output")
	}
	for _, bad := range []string{"changed", sourceText + sourceText} {
		if err := os.WriteFile(bind, []byte(bad), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := prepare(source, dir, ""); err == nil {
			t.Fatal("accepted ambiguous or missing patch")
		}
	}
}
