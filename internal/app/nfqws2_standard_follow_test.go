package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"nfqws2strategy/internal/services/nfqws2"
)

func TestNfqws2StandardFollowerWaitsForStableExternalUpdate(t *testing.T) {
	var f nfqws2StandardFollower
	state := nfqws2.StandardStrategiesState{Enabled: true, Pending: true, Revision: "first"}
	applies, restarts := 0, 0
	apply := func() (bool, error) { applies++; return true, nil }
	restart := func() ServiceResult { restarts++; return ServiceResult{OK: true} }
	f.step(state, false, apply, restart)
	state.Revision = "second"
	f.step(state, false, apply, restart)
	f.step(state, true, apply, restart)
	f.step(state, false, apply, restart)
	if applies != 0 || restarts != 0 {
		t.Fatal("applied an unstable template or raced the package manager")
	}
	f.step(state, false, apply, restart)
	if applies != 1 || restarts != 1 {
		t.Fatal("stable external update was not applied and restarted once")
	}
	state.Pending = false
	f.step(state, false, apply, restart)
	if applies != 1 || restarts != 1 {
		t.Fatal("reapplied an already migrated template")
	}
}

func TestNfqws2StandardFollowerPreservesOptOutAndManualEdits(t *testing.T) {
	for _, state := range []nfqws2.StandardStrategiesState{
		{Pending: true, Revision: "disabled"},
		{Enabled: true, Pending: true, Modified: true, Revision: "manual"},
		{Enabled: true, Revision: "current"},
	} {
		var f nfqws2StandardFollower
		for i := 0; i < 3; i++ {
			f.step(state, false, func() (bool, error) { t.Fatal("unapproved apply"); return false, nil },
				func() ServiceResult { t.Fatal("unapproved restart"); return ServiceResult{} })
		}
	}
}

func TestNfqws2StandardFollowerValidationFailureAndRestartRetry(t *testing.T) {
	state := nfqws2.StandardStrategiesState{Enabled: true, Pending: true, Revision: "next"}
	var f nfqws2StandardFollower
	applies, restarts := 0, 0
	apply := func() (bool, error) { applies++; return false, errors.New("dry-run failed") }
	restart := func() ServiceResult { restarts++; return ServiceResult{OK: restarts > 1} }
	f.step(state, false, apply, restart)
	f.step(state, false, apply, restart)
	if applies != 1 || restarts != 0 {
		t.Fatal("validation failure restarted the engine")
	}
	apply = func() (bool, error) { applies++; return true, nil }
	f.step(state, false, apply, restart)
	f.step(state, false, apply, restart)
	if !f.restartPending || restarts != 1 {
		t.Fatal("lost the failed restart")
	}
	state.Pending = false
	f.step(state, true, apply, restart)
	if restarts != 1 {
		t.Fatal("restart raced an external update")
	}
	f.step(state, false, apply, restart)
	if f.restartPending || restarts != 2 || applies != 2 {
		t.Fatal("retry reapplied the template or failed to restart")
	}
}

func TestNfqws2StandardFollowerLeavesStoppedServiceOff(t *testing.T) {
	f := newNfqws2ControlFixture(t)
	f.app.nfqws2 = nfqws2.New(f.app.Cfg)
	for _, off := range []bool{false, true} {
		f.app.automation.state.Nfqws2ManualOff = off
		f.running.Store(off) // both stopped, and a package erroneously starting manual OFF
		f.app.automation.standardFollower = nfqws2StandardFollower{revision: "pending"}
		f.app.followNfqws2StandardStrategies()
		if f.app.automation.standardFollower.revision != "" || f.restarts.Load() != 0 || f.starts.Load() != 0 {
			t.Fatal("stopped/manual OFF service was changed")
		}
	}
}

func TestNfqws2PackageManagerBusy(t *testing.T) {
	root := t.TempDir()
	if nfqws2PackageManagerBusy(root) {
		t.Fatal("empty process list is busy")
	}
	proc := filepath.Join(root, "123")
	os.Mkdir(proc, 0755)
	for _, name := range []string{"opkg", "opkg-cl", "apk", "nfqws2", "opkg-helper"} {
		os.WriteFile(filepath.Join(proc, "comm"), []byte(name+"\n"), 0644)
		want := name == "opkg" || name == "opkg-cl" || name == "apk"
		if got := nfqws2PackageManagerBusy(root); got != want {
			t.Fatalf("%s: busy=%v want=%v", name, got, want)
		}
	}
	if !nfqws2PackageManagerBusy(filepath.Join(root, "missing")) {
		t.Fatal("unreadable process list allowed a migration")
	}
}
