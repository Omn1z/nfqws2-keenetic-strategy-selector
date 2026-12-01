package config

import (
	"strings"
	"testing"
)

func TestPatchStandardValuesPreservesMultilineDataAndRuntime(t *testing.T) {
	source := "ISP_INTERFACE='wan1'\nNOTE=\"MODE_ALL=decoy\nMODE_LIST=decoy\"\nMODE_LIST=\"old\"\nMODE_ALL=\"exclude\"\nMODE_AUTO=\"$MODE_LIST\"\nEXTRA=\"$MODE_AUTO\"\n"
	values := map[string]string{"MODE_ALL": `"--exclude=new"`, "MODE_LIST": `"--include=user $MODE_ALL"`, "MODE_AUTO": `"$MODE_LIST --auto=auto"`}
	patched, err := PatchShellConfigValues(source, values)
	if err != nil {
		t.Fatal(err)
	}
	patched, err = OrderShellConfigKeys(patched, []string{"MODE_ALL", "MODE_LIST", "MODE_AUTO"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(patched, "NOTE=\"MODE_ALL=decoy\nMODE_LIST=decoy\"") || !strings.Contains(patched, "ISP_INTERFACE='wan1'") {
		t.Fatal("edited unrelated values")
	}
	parsed, err := ShellConfigValues(patched)
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range values {
		if parsed[key] != value {
			t.Fatalf("lost %s", key)
		}
	}
	if strings.Index(patched, `MODE_ALL="--exclude`) > strings.Index(patched, `MODE_LIST="--include`) || strings.Index(patched, `MODE_AUTO="$MODE_LIST`) > strings.Index(patched, `EXTRA="$MODE_AUTO`) {
		t.Fatal("wrong expansion order")
	}
	for _, bad := range []string{`"$(touch unsafe)"`, `"` + "`touch unsafe`" + `"`, `value; touch unsafe`, `"${PATH:-fallback}"`} {
		if _, err := PatchShellConfigValues(source, map[string]string{"MODE_ALL": bad}); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
