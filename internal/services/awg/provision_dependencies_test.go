package awg

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func provisionShell(t *testing.T) string {
	t.Helper()
	// These fixtures execute only POSIX heredocs and awk. Minimal Git bundles
	// can provide sh without bash; use it to keep the security checks runnable.
	if shell, err := exec.LookPath("sh"); err == nil {
		return shell
	}
	return rollbackBash(t)
}

func TestUserspaceProvisionCarriesReviewedDependencyLock(t *testing.T) {
	script := userspaceInstallScript()
	for _, want := range []string{
		"go1.26.12.linux-$arch.tar.gz",
		"625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f",
		"f9d17b1a3568a74cf5ff519f43de64dd6b90460fb0fc875324b3df8aba991428",
		`-modfile="$work/engine-deps.mod" -mod=readonly`,
		`GOTOOLCHAIN=local CGO_ENABLED=0`,
		`-tags=n2s_reply_ip_v1 -overlay="$overlay"`,
		`engine_current "$work/amneziawg-go"`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("provisioning is missing %q", want)
		}
	}
	if strings.Contains(script, "go1.25.7") || strings.Contains(script, "@latest") {
		t.Fatal("provisioning uses an obsolete compiler or unlocked dependency update")
	}
	if strings.Index(script, `engine_current "$work/amneziawg-go"`) > strings.Index(script, `install -m755 "$work/amneziawg-go"`) {
		t.Fatal("engine must be validated before replacing the installed binary")
	}

	// Execute only the two embedded-lock heredocs in a fresh directory: this
	// proves shell quoting preserves the exact bytes without network or install.
	start := strings.Index(script, `  cat > "$work/engine-deps.mod"`)
	end := strings.Index(script, `  overlay=$(GOTOOLCHAIN=local`)
	if start < 0 || end <= start {
		t.Fatal("embedded dependency lock staging is missing")
	}
	dir := t.TempDir()
	quote := "'" + strings.ReplaceAll(filepath.ToSlash(dir), "'", "'\\''") + "'"
	cmd := exec.Command(provisionShell(t))
	cmd.Stdin = strings.NewReader("set -eu\nwork=" + quote + "\n" + script[start:end])
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("staging dependency locks: %v: %s", err, out)
	}
	for name, expected := range map[string]string{"engine-deps.mod": engineDependencyLock, "engine-deps.sum": engineDependencySums, "reply.go": replyOverlaySource} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, []byte(expected)) {
			t.Fatalf("staged %s differs from embedded release lock: %v", name, err)
		}
	}
}

func TestUserspaceProvisionRebuildsEngineWithOldDependencies(t *testing.T) {
	current := fmt.Sprintf(`/usr/bin/amneziawg-go: go%s
	path	github.com/amnezia-vpn/amneziawg-go/v3
	dep	golang.org/x/crypto	%s	h1:checksum
	dep	golang.org/x/net	%s	h1:checksum
	dep	golang.org/x/sys	%s	h1:checksum
	build	vcs.revision=%s
	build	-tags=n2s_reply_ip_v1
`, engineDependencyVersion("go"), engineDependencyVersion("golang.org/x/crypto"),
		engineDependencyVersion("golang.org/x/net"), engineDependencyVersion("golang.org/x/sys"), AWGGoRevision)
	withCompiler := func(version string) string {
		// Derive the token being replaced from the fixture: a lock update must
		// not silently turn vulnerable-compiler regression cases into no-ops.
		return strings.Replace(current, ": go"+engineDependencyVersion("go")+"\n", ": "+version+"\n", 1)
	}
	tests := []struct {
		name     string
		metadata string
		accepted bool
	}{
		{"current verified build", current, true},
		{"missing multi-IP fix", strings.Replace(current, "-tags=n2s_reply_ip_v1", "-tags=other", 1), false},
		{"same source old compiler", withCompiler("go1.26.8"), false},
		{"same source vulnerable 1.26 compiler", withCompiler("go1.26.9"), false},
		{"same source vulnerable 1.26.10 compiler", withCompiler("go1.26.10"), false},
		{"same source vulnerable 1.26.11 compiler", withCompiler("go1.26.11"), false},
		{"same source unpatched next compiler", withCompiler("go1.27.1"), false},
		{"same source vulnerable 1.27 compiler", withCompiler("go1.27.2"), false},
		{"same source vulnerable 1.27.3 compiler", withCompiler("go1.27.3"), false},
		{"same source unreviewed patched compiler", withCompiler("go1.27.4"), false},
		{"same source old crypto", strings.ReplaceAll(current, "\t"+engineDependencyVersion("golang.org/x/crypto")+"\t", "\tv0.42.0\t"), false},
		{"same source old net", strings.ReplaceAll(current, "\t"+engineDependencyVersion("golang.org/x/net")+"\t", "\tv0.63.0\t"), false},
		{"same source old sys", strings.ReplaceAll(current, "\t"+engineDependencyVersion("golang.org/x/sys")+"\t", "\tv0.36.0\t"), false},
		{"old replacement", strings.ReplaceAll(current, "\t"+engineDependencyVersion("golang.org/x/crypto")+"\th1:checksum", "\t"+engineDependencyVersion("golang.org/x/crypto")+"\n\t=>\tgolang.org/x/crypto\tv0.42.0\th1:checksum"), false},
		{"local replacement", strings.ReplaceAll(current, "\t"+engineDependencyVersion("golang.org/x/crypto")+"\th1:checksum", "\t"+engineDependencyVersion("golang.org/x/crypto")+"\n\t=>\t../crypto\t(devel)"), false},
		{"wrong source", strings.ReplaceAll(current, AWGGoRevision, "other-revision"), false},
		{"wrong executable", strings.ReplaceAll(current, "github.com/amnezia-vpn/amneziawg-go/v3", "example.com/other"), false},
		{"missing metadata", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			quote := "'" + strings.ReplaceAll(tt.metadata, "'", "'\\''") + "'"
			cmd := exec.Command(provisionShell(t))
			cmd.Stdin = strings.NewReader("metadata=" + quote + "\n" + userspaceEngineMetadataCheckScript())
			out, err := cmd.CombinedOutput()
			if (err == nil) != tt.accepted {
				t.Fatalf("accepted=%v, want %v: %v: %s", err == nil, tt.accepted, err, out)
			}
		})
	}
}
