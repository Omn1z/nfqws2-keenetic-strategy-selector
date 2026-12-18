package arpblock

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"nfqws2strategy/internal/tools/store"
)

const realRules = "ebtables -t filter -N N2S_ARP_br0\n" +
	"ebtables -t filter -A FORWARD -p ARP --logical-in br0 --logical-out br0 -j N2S_ARP_br0\n" +
	"ebtables -t filter -A N2S_ARP_br0 -j DROP \n"

type fakeFW struct {
	rows, calls      []string
	failAt, prepared int
}

func (f *fakeFW) prepare(_ context.Context, br, cidr string) error {
	f.prepared++
	if br != "br0" || cidr != "192.168.3.1/24" {
		return errors.New("wrong LAN")
	}
	return nil
}
func (f *fakeFW) list(context.Context) (string, error) { return strings.Join(f.rows, "\n"), nil }
func (f *fakeFW) edit(_ context.Context, args ...string) error {
	cmd := strings.Join(args, " ")
	f.calls = append(f.calls, cmd)
	if len(f.calls) == f.failAt {
		return errors.New("edit failed")
	}
	switch args[0] {
	case "-I":
		f.rows = append(f.rows, strings.Replace(cmd, "-I FORWARD 1 ", "-A FORWARD ", 1))
	case "-A", "-N":
		f.rows = append(f.rows, cmd)
	case "-D", "-X":
		target := map[string]string{"-D": "-A", "-X": "-N"}[args[0]] + cmd[2:]
		i := slices.Index(f.rows, target)
		if i < 0 {
			return fmt.Errorf("missing %q", target)
		}
		f.rows = slices.Delete(f.rows, i, i+1)
	default:
		return fmt.Errorf("unexpected operation: %q", cmd)
	}
	return nil
}

func newFilterTest(t *testing.T) (*Service, *fakeFW, *nativeFixture) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &nativeFixture{enabled: true}
	fw := &fakeFW{}
	s := testService(f)
	s.store = st
	s.firewall = fw
	return s, fw, f
}

func TestARPFilterLifecycle(t *testing.T) {
	s, fw, f := newFilterTest(t)
	ctx := context.Background()
	if err := s.RestoreFilters(); err != nil || len(f.calls) > 0 {
		t.Fatal("empty restore", err)
	}
	v, err := s.FilterView(ctx)
	if err != nil || len(v.Clients) != 0 || len(f.calls) != 1 || fw.prepared != 0 || v.Segments[0].Enabled || !v.Segments[0].PeerIsolation {
		t.Fatal("read changed LAN or inherited peer isolation", v, err)
	}
	c := Change{"Bridge0", true, v.Revision}
	on, err := s.SetFilter(ctx, c)
	if err != nil || !on.Segments[0].Active || !on.Segments[0].Enabled || !f.enabled || len(fw.calls) != 3 {
		t.Fatal(on, err, fw.calls)
	}
	if _, err = s.SetFilter(ctx, c); !errors.Is(err, ErrConflict) {
		t.Fatal("stale revision accepted", err)
	}
	if err = s.RestoreFilters(); err != nil || len(fw.calls) != 3 {
		t.Fatal("duplicate rules", err)
	}
	fw.rows = nil
	if err = s.RestoreFilters(); err != nil || len(fw.calls) != 6 {
		t.Fatal("not restored", err)
	}
	off, err := s.SetFilter(ctx, Change{"Bridge0", false, on.Revision})
	if err != nil || off.Segments[0].Enabled || off.Segments[0].Active || len(fw.rows) != 0 {
		t.Fatal(off, err)
	}
	if err = s.RestoreFilters(); err != nil || len(fw.rows) != 0 {
		t.Fatal("unexpected restore", err)
	}
	for _, c := range f.calls {
		if !strings.HasPrefix(c, "show ") {
			t.Fatal("changed native configuration", c)
		}
	}
}

func TestARPFilterOwnership(t *testing.T) {
	r, _ := ruleFor("Bridge0")
	if ok, err := r.active(realRules); err != nil || !ok {
		t.Fatal("Keenetic format", err)
	}
	for _, bad := range []string{realRules + realRules, strings.Replace(realRules, "--logical-out br0", "--logical-out br2", 1), strings.Replace(realRules, "FORWARD", "INPUT", 1), strings.Replace(realRules, "-j DROP", "-j ACCEPT", 1), "-N N2S_ARP_br0"} {
		if _, err := r.active(bad); err == nil {
			t.Fatal("accepted foreign rule", bad)
		}
	}
	for _, bad := range []string{"Bridge01", "WAN", "br0", "Bridge0 -F", "Bridge999999999"} {
		if _, err := ruleFor(bad); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestARPFilterRollback(t *testing.T) {
	ctx := context.Background()
	r, _ := ruleFor("Bridge0")
	for _, enable := range []bool{true, false} {
		for fail := 1; fail <= 4; fail++ {
			fw := &fakeFW{rows: []string{"-N other"}}
			if !enable {
				if err := r.change(ctx, fw, true, nil); err != nil {
					t.Fatal(err)
				}
			}
			if fail < 4 {
				fw.failAt = len(fw.calls) + fail
			}
			err := r.change(ctx, fw, enable, func() error { return errors.New("save failed") })
			if err == nil || r.check(ctx, fw, !enable) != nil || fw.rows[0] != "-N other" {
				t.Fatal(enable, fail, err, fw.rows)
			}
		}
	}
}

func TestARPFilterRejectsRetargetAndAdoptsExistingRule(t *testing.T) {
	s, fw, _ := newFilterTest(t)
	ctx := context.Background()
	v, _ := s.FilterView(ctx)
	fw.rows = strings.Split(realRules, "\n")
	if _, err := s.SetFilter(ctx, Change{"Bridge0", true, v.Revision}); !errors.Is(err, ErrConflict) {
		t.Fatal("missed rule change")
	}
	v, _ = s.FilterView(ctx)
	on, err := s.SetFilter(ctx, Change{"Bridge0", true, v.Revision})
	if err != nil || !on.Segments[0].Enabled || len(fw.calls) > 0 {
		t.Fatal("adopt", err)
	}
	fw.rows = nil
	if err = s.store.Save(filterFile, filterConfig{"Bridge0": "192.168.4.1/24"}); err != nil {
		t.Fatal(err)
	}
	if err = s.RestoreFilters(); err == nil || len(fw.calls) > 0 {
		t.Fatal("restored on changed LAN")
	}
	if err = s.store.Save(filterFile, filterConfig{"Bridge0": "192.168.3.1/24"}); err != nil {
		t.Fatal(err)
	}
	s.run = func(_ context.Context, cmd string) (string, error) {
		if cmd == "show running-config" {
			return fixtureConfig(false), nil
		}
		return "  id: Bridge0\ntype: Bridge\n", nil
	}
	if err = s.RestoreFilters(); err == nil || len(fw.calls) > 0 {
		t.Fatal("missing live validation")
	}
}
