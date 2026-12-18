package app

import (
	"context"
	"testing"
)

func TestNfqws2StallRecoveryRequiresSameBlockedProcess(t *testing.T) {
	stuck := nfqws2StallIdentity{pid: "321", started: "100", userTicks: "33", systemTicks: "7"}
	for _, tc := range []struct {
		name string
		edit func(*nfqws2StallIdentity, *automationRuntime)
		want bool
	}{
		{"confirmed", nil, true},
		{"queue drained", func(s *nfqws2StallIdentity, _ *automationRuntime) { *s = nfqws2StallIdentity{} }, false},
		{"pid reused", func(s *nfqws2StallIdentity, _ *automationRuntime) { s.started = "101" }, false},
		{"user progress", func(s *nfqws2StallIdentity, _ *automationRuntime) { s.userTicks = "34" }, false},
		{"kernel progress", func(s *nfqws2StallIdentity, _ *automationRuntime) { s.systemTicks = "8" }, false},
		{"manual off", func(_ *nfqws2StallIdentity, rt *automationRuntime) { rt.state.Nfqws2ManualOff = true }, false},
		{"auto pick", func(_ *nfqws2StallIdentity, rt *automationRuntime) { rt.pickRunning = true }, false},
		{"shutdown", func(_ *nfqws2StallIdentity, rt *automationRuntime) { close(rt.stopCh) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newNfqws2ControlFixture(t)
			f.app.automation.stopCh = make(chan struct{})
			next := stuck
			inspect := func() nfqws2StallIdentity {
				current := next
				if tc.edit != nil && next == stuck {
					tc.edit(&next, f.app.automation)
				}
				return current
			}
			attempted := f.app.recoverNfqws2Stall(context.Background(), inspect, 0)
			if attempted != tc.want || (f.restarts.Load() == 1) != tc.want || f.starts.Load()+f.stops.Load() != 0 {
				t.Fatalf("attempted=%v, restarts=%d", attempted, f.restarts.Load())
			}
		})
	}
}
