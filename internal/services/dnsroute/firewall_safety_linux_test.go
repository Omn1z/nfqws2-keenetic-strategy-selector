//go:build linux

package dnsroute

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestMaintenanceRepairsQueueWithMissingSafetyRules(t *testing.T) {
	for _, missing := range []string{
		"-C " + postChain + " -m mark --mark 0x40000000/0x40000000 -j ACCEPT",
		"-C " + preChain + " -m mark --mark 0x40000000/0x40000000 -j ACCEPT",
		"-C " + postChain + " -j CONNMARK --set-xmark " + routeSelector(0),
		"-C " + postChain + " -j ACCEPT",
		"-C " + preChain + " -j ACCEPT",
	} {
		t.Run(missing, func(t *testing.T) {
			a, ctx := maintenanceTestAdapter(t)
			a.listen.DisableNFQWS = false
			previous := command
			t.Cleanup(func() { command = previous })
			repairs := 0
			command = func(_ context.Context, name string, args ...string) (string, error) {
				if name == "sh" {
					repairs++
					return "", nil
				}
				if name != "iptables" || !strings.Contains(strings.Join(args, " "), " -C ") {
					t.Fatalf("unexpected command: %s %v", name, args)
				}
				// Queue rules, jumps and listener are all present. Only one
				// safety rule is absent until maintenance runs the owned hook.
				if repairs == 0 && strings.Contains(strings.Join(args, " "), missing) {
					return "", errors.New("rule is absent")
				}
				return "", nil
			}
			a.maintainOnce(ctx)
			if repairs != 1 || !a.hookReady {
				t.Fatalf("damaged queue not repaired: repairs=%d ready=%v", repairs, a.hookReady)
			}
			a.maintainOnce(ctx)
			if repairs != 1 {
				t.Fatal("healthy rules were needlessly reinstalled")
			}
		})
	}
}
