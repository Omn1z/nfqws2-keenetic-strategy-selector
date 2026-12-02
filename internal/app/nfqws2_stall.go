package app

import (
	"context"
	"time"

	"nfqws2strategy/internal/tools/logbuf"
)

type nfqws2StallIdentity struct{ pid, started string }

// RecoverNfqws2StartupStall repairs the specific rawsend deadlock seen after
// loss of the DNS processed-packet guard. Two observations distinguish it from
// a brief send-buffer wait. A stopped service, workers and manual OFF are left
// alone. Normal ongoing health remains the DNS adapter's responsibility.
func (a *App) RecoverNfqws2StartupStall(ctx context.Context) {
	if ctx.Err() != nil || a.automation == nil || a.nfqws2ManuallyOff() {
		return
	}
	queue := nfqws2ServiceMainQueue(a.Cfg.Nfqws2Conf, a.Cfg.MainQueue)
	first := inspectNfqws2Stall(a.Cfg.Nfqws2Conf, "/proc", queue)
	if first.pid == "" {
		return
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		return
	case <-a.automation.stopCh:
		return
	}
	a.automation.serviceMu.Lock()
	defer a.automation.serviceMu.Unlock()
	if ctx.Err() != nil || a.nfqws2ManuallyOff() {
		return
	}
	select {
	case <-a.automation.stopCh:
		return
	default:
	}
	if next := inspectNfqws2Stall(a.Cfg.Nfqws2Conf, "/proc", queue); next != first {
		return
	}
	logbuf.Append("nfqws2", "warn", "NFQUEUE: подтверждено зависание главного движка в rawsend; восстановление после запуска панели")
	result := a.runNfqws2ServiceOperation("restart")
	if !result.OK {
		logbuf.Append("nfqws2", "error", "восстановление зависшего движка: "+result.Detail)
	}
}
