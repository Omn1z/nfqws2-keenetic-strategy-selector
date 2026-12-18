package app

import (
	"context"
	"time"

	"nfqws2strategy/internal/tools/logbuf"
)

type nfqws2StallIdentity struct{ pid, started, userTicks, systemTicks string }

// WatchNfqws2Stalls checks the main daemon after bypass restoration and
// after independent package/firewall restarts. A failed restart also incurs
// the cooldown, so bad configurations cannot trigger a fast restart loop.
func (a *App) WatchNfqws2Stalls(ctx context.Context) {
	if a.automation == nil {
		return
	}
	inspect := func() nfqws2StallIdentity {
		queue := nfqws2ServiceMainQueue(a.Cfg.Nfqws2Conf, a.Cfg.MainQueue)
		return inspectNfqws2Stall(a.Cfg.Nfqws2Conf, "/proc", queue)
	}
	for {
		delay := time.Minute
		if a.recoverNfqws2Stall(ctx, inspect, 5*time.Second) {
			delay = 15 * time.Minute
		}
		select {
		case <-ctx.Done():
			return
		case <-a.automation.stopCh:
			return
		case <-time.After(delay):
		}
	}
}

// Two samples must show the same process blocked in rawsend, a backed-up
// queue, and no CPU progress. Never act on a stopped service or test worker.
func (a *App) recoverNfqws2Stall(ctx context.Context, inspect func() nfqws2StallIdentity, wait time.Duration) bool {
	if ctx.Err() != nil || a.nfqws2ManuallyOff() {
		return false
	}
	first := inspect()
	if first.pid == "" {
		return false
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		return false
	case <-a.automation.stopCh:
		return false
	}
	a.automation.serviceMu.Lock()
	defer a.automation.serviceMu.Unlock()
	a.automation.mu.Lock()
	skip := a.automation.state.Nfqws2ManualOff || a.automation.pickRunning
	a.automation.mu.Unlock()
	if ctx.Err() != nil || skip {
		return false
	}
	select {
	case <-a.automation.stopCh:
		return false
	default:
	}
	if next := inspect(); next != first {
		return false
	}
	logbuf.Append("nfqws2", "warn", "NFQUEUE: подтверждено зависание главного движка в rawsend, перезапускаю NFQWS2")
	result := a.runNfqws2ServiceOperation("restart")
	if !result.OK {
		logbuf.Append("nfqws2", "error", "восстановление зависшего движка: "+result.Detail)
	}
	return true
}
