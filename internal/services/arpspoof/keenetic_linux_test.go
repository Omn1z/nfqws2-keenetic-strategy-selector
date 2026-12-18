//go:build linux

package arpspoof

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNDMCReportsNativeErrorEvenWithExitZero(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "ndmc")
	script := "#!/bin/sh\nprintf '%s\\n' 'Command::Base error[7405602]: argument parse error.'\nexit 0\n"
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := runNDMC(binary, "show interface Bridge0"); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("zero-exit native failure treated as success: %v", err)
	}
}

func TestNDMCExecPassesOneCommandArgument(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "ndmc")
	script := "#!/bin/sh\n[ \"$#\" = 2 ] && [ \"$1\" = '-c' ] || exit 2\nprintf '%s\\n' \"$2\"\n"
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	command := "show interface Bridge0"
	out, err := runNDMC(binary, command)
	if err != nil || out != command {
		t.Fatalf("unexpected native exec: %q %v", out, err)
	}
}

func TestNDMCPreservesBridgeStatusColumns(t *testing.T) {
	// With no terminal escape before the first field, its leading spaces
	// are the only thing aligning id with the other top-level fields.
	binary := filepath.Join(t.TempDir(), "ndmc")
	script := `#!/bin/sh
printf '\r\n%17s: Bridge0\r\n%17s: Home\r\n%17s: Bridge\r\n%25s: Ethernet\r\n%25s: 02:00:00:00:00:02\r\n%17s: 02:00:00:00:00:01\r\n' id interface-name type type mac mac
`
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	out, err := runNDMC(binary, "show interface Bridge0")
	if err != nil {
		t.Fatal(err)
	}
	mac, err := parseKeeneticBridgeMAC(out, "Bridge0")
	if err != nil || mac != "02:00:00:00:00:01" {
		t.Fatalf("bridge status after ndmc: got %q, err=%v", mac, err)
	}
	if _, err := parseKeeneticBridgeMAC(out, "Bridge2"); err == nil {
		t.Fatal("accepted a different bridge")
	}
}
