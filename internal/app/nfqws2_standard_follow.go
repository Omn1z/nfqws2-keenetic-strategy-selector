package app

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"nfqws2strategy/internal/services/nfqws2"
	"nfqws2strategy/internal/tools/logbuf"
)

// Package updates made outside the panel leave a vendor template behind. Wait
// for two identical watchdog observations after the package manager exits.
// The manager checks the revision/manual edits again before validating/writing.
type nfqws2StandardFollower struct {
	revision       string
	restartPending bool
}

func (f *nfqws2StandardFollower) step(state nfqws2.StandardStrategiesState, busy bool, apply func() (bool, error), restart func() ServiceResult) {
	if busy {
		f.revision = ""
		return
	}
	if f.restartPending {
		f.restartPending = !restart().OK
		return
	}
	if !state.Enabled || !state.Pending || state.Modified {
		f.revision = ""
		return
	}
	if f.revision != state.Revision {
		f.revision = state.Revision
		return
	}
	f.revision = ""
	changed, err := apply()
	if err != nil {
		logbuf.Append("nfqws2", "error", "автоперенос обновлённого шаблона: "+err.Error())
		return
	}
	if changed {
		logbuf.Append("nfqws2", "info", "применён новый шаблон пакета; перезапуск NFQWS2")
		f.restartPending = !restart().OK
	}
}

func (a *App) followNfqws2StandardStrategies() {
	rt := a.automation
	if rt == nil || a.nfqws2 == nil {
		return
	}
	rt.serviceMu.Lock()
	defer rt.serviceMu.Unlock()
	select {
	case <-rt.stopCh:
		return
	default:
	}
	if a.nfqws2ManuallyOff() || !rt.standardFollower.restartPending && !a.nfqws2ServiceRunning() {
		rt.standardFollower = nfqws2StandardFollower{}
		return
	}
	state, err := a.nfqws2.StandardStrategies()
	if err != nil {
		rt.standardFollower.revision = ""
		return
	}
	busy := false
	if runtime.GOOS == "linux" && (state.Enabled && state.Pending || rt.standardFollower.restartPending) {
		busy = nfqws2PackageManagerBusy("/proc")
	}
	rt.standardFollower.step(state, busy, a.nfqws2.PrepareStandardStrategies, func() ServiceResult {
		result := a.runNfqws2ServiceOperation("restart")
		if !result.OK {
			logbuf.Append("nfqws2", "error", "перезапуск после автопереноса: "+result.Detail)
		}
		return result
	})
}

func nfqws2PackageManagerBusy(procRoot string) bool {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return true
	}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil || !entry.IsDir() {
			continue
		}
		comm, err := os.ReadFile(filepath.Join(procRoot, entry.Name(), "comm"))
		if err != nil {
			if !os.IsNotExist(err) {
				return true
			}
			continue
		}
		switch strings.TrimSpace(string(comm)) {
		case "opkg", "opkg-cl", "apk":
			return true
		}
	}
	return false
}
