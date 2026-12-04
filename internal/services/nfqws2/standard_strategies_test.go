package nfqws2

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"nfqws2strategy/internal/tools/config"
)

func standardFixture(t *testing.T) (*Manager, string) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("shell required for engine validation")
	}
	m := serviceManagerFixture(t)
	base := serviceTestConf + `IPV6_ENABLED=0
POLICY_NAME="my-policy"
NFQUEUE_NUM=301
USER=nobody
MODE_LIST="--hostlist=old.list"
MODE_ALL="--hostlist-exclude=old-exclude.list"
MODE_AUTO="$MODE_LIST $MODE_ALL"
NFQWS_EXTRA_ARGS="$MODE_AUTO"
NFQWS_BASE_ARGS="--lua-init=@old.lua"
NFQWS_ARGS_QUIC="--filter-udp=443 --lua-desync=fake"
NFQWS_ARGS_UDP="--filter-udp=500 --lua-desync=fake"
NFQWS_ARGS_IPSET="--ipset=old.list"
`
	if err := os.WriteFile(m.cfg.Nfqws2Conf, []byte(base), 0644); err != nil {
		t.Fatal(err)
	}
	vendor := `ISP_INTERFACE="wan0"
IPV6_ENABLED=1
POLICY_NAME="vendor"
NFQUEUE_NUM=300
USER=nobody
NFQWS_BASE_ARGS="--lua-init=@new.lua"
NFQWS_ARGS="--filter-tcp=8443 --lua-desync=multisplit:pos=1"
NFQWS_ARGS_QUIC="--filter-udp=443 --lua-desync=fake:repeats=3"
NFQWS_ARGS_UDP="--filter-udp=600 --lua-desync=fake"
NFQWS_ARGS_IPSET="--ipset=new.list"
MODE_ALL="--hostlist-exclude=exclude.list"
MODE_LIST="--hostlist=user.list $MODE_ALL"
MODE_AUTO="$MODE_LIST --hostlist-auto=auto.list"
NFQWS_EXTRA_ARGS="$MODE_ALL"
NFQWS_ARGS_CUSTOM=""
TCP_PORTS=443,8443
UDP_PORTS=443,600
`
	if err := os.WriteFile(m.cfg.Nfqws2Conf+"-opkg", []byte(vendor), 0644); err != nil {
		t.Fatal(err)
	}
	m.cfg.NfqwsBin = filepath.Join(t.TempDir(), "engine")
	if err := os.WriteFile(m.cfg.NfqwsBin, []byte("#!/bin/sh\n[ \"$1\" = --dry-run ] || exit 91\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	return m, vendor
}

func TestStandardStrategiesMigratePreserveAndFollowNewTemplate(t *testing.T) {
	m, vendor := standardFixture(t)
	initial, err := m.ServiceStrategies()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.SaveServiceStrategies(testService(), initial.Revision); err != nil {
		t.Fatal(err)
	}
	state, err := m.StandardStrategies()
	if err != nil {
		t.Fatal(err)
	}
	if state.Enabled || !state.Available {
		t.Fatalf("initial: %+v", state)
	}
	state, err = m.SaveStandardStrategies(true, state.Revision)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Enabled || state.Modified || state.Pending || state.Snapshot == "" {
		t.Fatalf("applied: %+v", state)
	}
	conf, _ := os.ReadFile(m.cfg.Nfqws2Conf)
	for _, preserved := range []string{`ISP_INTERFACE="eth4,eth3"`, `IPV6_ENABLED=0`, `POLICY_NAME="my-policy"`, `NFQUEUE_NUM=301`, `NFQWS_EXTRA_ARGS="$MODE_AUTO"`, `NFQWS_ARGS_CUSTOM="--filter-tcp=8080 --lua-desync=fake"`} {
		if !strings.Contains(string(conf), preserved) {
			t.Fatalf("lost %s", preserved)
		}
	}
	services, err := m.ServiceStrategies()
	if err != nil || len(services.Services) != 1 || services.Profiles != 3 {
		t.Fatalf("services: %+v %v", services, err)
	}
	if !strings.Contains(services.TCPPorts, "8443") || !strings.Contains(services.UDPPorts, "27015:27050") {
		t.Fatal("lost service ports")
	}
	if _, err = m.StrategySnapshotBytes(state.Snapshot); err != nil {
		t.Fatal(err)
	}
	// The old MODE_LIST preceded MODE_ALL; verify the new exclusion actually expands.
	out, err := exec.Command("sh", "-c", `. "$1"; printf '%s' "$NFQWS_EXTRA_ARGS"`, "test", filepath.ToSlash(m.cfg.Nfqws2Conf)).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--hostlist-exclude=exclude.list") {
		t.Fatalf("mode expansion: %s %v", out, err)
	}
	vendor = strings.Replace(vendor, "multisplit:pos=1", "multisplit:pos=2", 1)
	os.WriteFile(m.cfg.Nfqws2Conf+"-opkg", []byte(vendor), 0644)
	changed, err := m.PrepareStandardStrategies()
	if err != nil || !changed {
		t.Fatalf("upgrade: %v %v", changed, err)
	}
	changed, err = m.PrepareStandardStrategies()
	if err != nil || changed {
		t.Fatalf("repeat: %v %v", changed, err)
	}
	conf, _ = os.ReadFile(m.cfg.Nfqws2Conf)
	if !strings.Contains(string(conf), "multisplit:pos=2") {
		t.Fatal("new defaults not active")
	}
}

func TestStandardStrategiesKeepManualChangesAndRejectStaleRequests(t *testing.T) {
	m, vendor := standardFixture(t)
	state, _ := m.StandardStrategies()
	if _, err := m.SaveStandardStrategies(true, "stale"); err == nil {
		t.Fatal("accepted stale apply")
	}
	state, err := m.SaveStandardStrategies(true, state.Revision)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := os.ReadFile(m.cfg.Nfqws2Conf)
	wire = []byte(strings.Replace(string(wire), "multisplit:pos=1", "multisplit:pos=3", 1))
	os.WriteFile(m.cfg.Nfqws2Conf, wire, 0644)
	os.WriteFile(m.cfg.Nfqws2Conf+"-opkg", []byte(strings.Replace(vendor, "pos=1", "pos=2", 1)), 0644)
	changed, err := m.PrepareStandardStrategies()
	if err != nil || changed {
		t.Fatalf("modified: %v %v", changed, err)
	}
	after, _ := os.ReadFile(m.cfg.Nfqws2Conf)
	if string(after) != string(wire) {
		t.Fatal("manual strategy overwritten")
	}
	state, err = m.StandardStrategies()
	if err != nil || !state.Modified || !state.Pending {
		t.Fatalf("status: %+v %v", state, err)
	}
	state, err = m.SaveStandardStrategies(false, state.Revision)
	if err != nil || state.Enabled {
		t.Fatalf("disable: %+v %v", state, err)
	}
}

func TestStandardStrategiesFailedValidationDoesNotWrite(t *testing.T) {
	m, vendor := standardFixture(t)
	before, _ := os.ReadFile(m.cfg.Nfqws2Conf)
	for _, bad := range []string{strings.Replace(vendor, `--lua-init=@new.lua`, `$(touch /tmp/nfqws-unsafe)`, 1), strings.Replace(vendor, "NFQWS_ARGS=", "MISSING=", 1), vendor} {
		os.WriteFile(m.cfg.Nfqws2Conf+"-opkg", []byte(bad), 0644)
		os.WriteFile(m.cfg.NfqwsBin, []byte("#!/bin/sh\nexit 7\n"), 0755)
		state, err := m.StandardStrategies()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = m.SaveStandardStrategies(true, state.Revision); err == nil {
			t.Fatal("accepted invalid vendor config")
		}
		after, _ := os.ReadFile(m.cfg.Nfqws2Conf)
		if string(after) != string(before) {
			t.Fatal("failed validation modified current config")
		}
	}
	if _, err := os.Stat(filepath.Join(m.cfg.DataDir, "nfqws2-standard-strategies.json")); !os.IsNotExist(err) {
		t.Fatal("failed migration enabled automation")
	}
}

func TestStandardStrategiesDisabledLeavesCustomConfigsAlone(t *testing.T) {
	m := serviceManagerFixture(t)
	if changed, err := m.PrepareStandardStrategies(); err != nil || changed {
		t.Fatalf("disabled: %v %v", changed, err)
	}
	if _, err := config.ShellConfigValues("A=\"$(echo unsafe)\"\n"); err == nil {
		t.Fatal("accepted command substitution")
	}
}

func TestStandardStrategiesArchiveRestoresAutomationPreference(t *testing.T) {
	m, _ := standardFixture(t)
	state, _ := m.StandardStrategies()
	state, err := m.SaveStandardStrategies(true, state.Revision)
	if err != nil {
		t.Fatal(err)
	}
	beforeMigration := state.Snapshot
	enabled, err := m.StrategySnapshotCreate("With automatic defaults")
	if err != nil {
		t.Fatal(err)
	}
	preview, err := m.StrategyPreview(nil, beforeMigration)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.StrategyImport(nil, beforeMigration, ArchiveImportOptions{Digest: preview.Digest, Overwrite: true}); err != nil {
		t.Fatal(err)
	}
	state, err = m.StandardStrategies()
	if err != nil || state.Enabled {
		t.Fatalf("old snapshot: %+v %v", state, err)
	}
	preview, err = m.StrategyPreview(nil, enabled.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.StrategyImport(nil, enabled.ID, ArchiveImportOptions{Digest: preview.Digest, Overwrite: true}); err != nil {
		t.Fatal(err)
	}
	state, err = m.StandardStrategies()
	if err != nil || !state.Enabled || state.Modified {
		t.Fatalf("enabled snapshot: %+v %v", state, err)
	}
	// This document also uses durable recovery, independently of service JSON.
	if err = os.WriteFile(filepath.Join(m.cfg.DataDir, standardStrategiesArchiveName), nil, 0600); err != nil {
		t.Fatal(err)
	}
	state, err = New(m.cfg).StandardStrategies()
	if err != nil || !state.Enabled {
		t.Fatalf("recovery: %+v %v", state, err)
	}
}

func TestStandardStrategiesApplyAfterLegacyServiceRecovery(t *testing.T) {
	m, _ := standardFixture(t)
	services, err := m.ServiceStrategies()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.SaveServiceStrategies(testService(), services.Revision); err != nil {
		t.Fatal(err)
	}
	if err = os.RemoveAll(filepath.Join(m.cfg.DataDir, ".store")); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(m.cfg.DataDir, serviceStrategiesArchiveName), nil, 0600); err != nil {
		t.Fatal(err)
	}
	state, err := m.StandardStrategies()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.SaveStandardStrategies(true, state.Revision); err != nil {
		t.Fatal(err)
	}
	services, err = m.ServiceStrategies()
	if err != nil || services.Profiles != 3 {
		t.Fatalf("lost recovered profiles: %+v %v", services, err)
	}
	compiled, err := CompileServiceStrategies(services.Services, filepath.ToSlash(filepath.Join(filepath.Dir(m.cfg.Nfqws2Conf), "lists")))
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range compiled.Lists {
		wire, err := os.ReadFile(filepath.Join(filepath.Dir(m.cfg.Nfqws2Conf), "lists", name))
		if err != nil || string(wire) != content {
			t.Fatalf("recovered profile list not installed: %s %v", name, err)
		}
	}
}

func TestDisabledStandardStrategiesIgnoreUnreadableVendorFiles(t *testing.T) {
	m := serviceManagerFixture(t)
	if err := os.Mkdir(m.cfg.Nfqws2Conf+"-opkg", 0755); err != nil {
		t.Fatal(err)
	}
	if changed, err := m.PrepareStandardStrategies(); err != nil || changed {
		t.Fatalf("disabled automation inspected vendor file: %v %v", changed, err)
	}
}

func TestStandardStrategiesValidationUsesExactEnginePath(t *testing.T) {
	m, _ := standardFixture(t)
	engine := filepath.Join(t.TempDir(), "engine ' $NFQWS_BIN")
	if err := os.Rename(m.cfg.NfqwsBin, engine); err != nil {
		t.Fatal(err)
	}
	m.cfg.NfqwsBin = engine
	state, err := m.StandardStrategies()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.SaveStandardStrategies(true, state.Revision); err != nil {
		t.Fatalf("exact engine path was not executed: %v", err)
	}
}
