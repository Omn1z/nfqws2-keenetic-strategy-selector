//go:build linux

package app

import (
	"os/exec"
	"strings"
	"testing"
)

func TestNfqws2RestartReapsTermResistantEngineBeforeStarting(t *testing.T) {
	for _, mode := range []string{"healthy", "stuck", "unkillable"} {
		t.Run(mode, func(t *testing.T) {
			// Functions shadow all signals and process discovery. No real
			// process is touched, including when tests run on a router as root.
			stub := `alive=1
killall() { [ "$MODE" != healthy ] || alive=0; return 0; }
pidof() { [ "$alive" = 1 ] || return 1; printf '12345\n'; }
sleep() { :; }
kill() { printf 'forced:%s\n' "$*"; [ "$MODE" = unkillable ] || alive=0; }
`
			cmd := exec.Command("sh", "-c", stub+nfqws2ReapScript+"printf 'start reached\\n'\n")
			cmd.Env = []string{"PATH=/usr/bin:/bin:/opt/bin", "MODE=" + mode}
			out, err := cmd.CombinedOutput()
			if mode == "unkillable" {
				if err == nil || strings.Contains(string(out), "start reached") {
					t.Fatalf("started over stuck daemon: %v %s", err, out)
				}
			} else if err != nil || !strings.Contains(string(out), "start reached") {
				t.Fatalf("restart failed: %v %s", err, out)
			}
			if mode == "healthy" && strings.Contains(string(out), "forced:") {
				t.Fatal("healthy stop received SIGKILL")
			}
			if mode == "stuck" && !strings.Contains(string(out), "forced:-9 12345") {
				t.Fatal("TERM-resistant daemon was not reaped")
			}
		})
	}
}
