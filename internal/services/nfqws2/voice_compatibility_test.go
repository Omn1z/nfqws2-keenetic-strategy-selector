package nfqws2

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nfqws2strategy/internal/tools/config"
)

func TestVoiceCompatibilityDetectsFreshKeeneticInstall(t *testing.T) {
	for _, tc := range []struct {
		name, conf, init string
		want             bool
	}{
		{"new replies", "", "iptables -C FORWARD -j $IPT_GROUP_PRE", true},
		{"legacy replies", "", "iptables -C PREROUTING -j $IPT_GROUP_PRE", false},
		{"explicit off", "N2S_DISCORD_UDP_BYPASS=0\n", "iptables -C FORWARD -j $IPT_GROUP_PRE", false},
		{"explicit on", "N2S_DISCORD_UDP_BYPASS='1'\n", "legacy", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			conf, init := filepath.Join(dir, "nfqws2.conf"), filepath.Join(dir, "init")
			if err := os.WriteFile(conf, []byte(tc.conf), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(init, []byte(tc.init), 0700); err != nil {
				t.Fatal(err)
			}
			if got := needsVoiceCompatibility(conf, init); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestVoiceCompatibilityFreshStartPreparesHooksWithoutLists(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "nfqws2")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Nfqws2Conf = filepath.Join(dir, "nfqws2.conf")
	cfg.Nfqws2Init = filepath.Join(root, "S51nfqws2")
	if err := os.WriteFile(cfg.Nfqws2Conf, []byte("NFQUEUE_NUM=300\n"), 0600); err != nil {
		t.Fatal(err)
	}
	init := "#!/bin/sh\nfirewall_iptables() { iptables -C FORWARD -j $IPT_GROUP_PRE; }\nsystem_config() { :; }\nstart() {\n  firewall_iptables\n  system_config\n}\n"
	if err := os.WriteFile(cfg.Nfqws2Init, []byte(init), 0755); err != nil {
		t.Fatal(err)
	}
	m := New(cfg)
	for i := 0; i < 2; i++ {
		if err := m.PrepareVoiceCompatibility(); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{filepath.Join(dir, "nfqws-strategy-bypass.sh"), keeneticBypassHookPath(dir)} {
		if _, err := os.Stat(p); err != nil {
			t.Fatal(err)
		}
	}
	wire, err := os.ReadFile(cfg.Nfqws2Init)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(wire), "# nfqws2-strategy: reapply NFQUEUE bypass") != 1 {
		t.Fatal("missing or duplicated startup hook")
	}
	if _, err := os.Stat(filepath.Join(dir, "lists")); !os.IsNotExist(err) {
		t.Fatal("preparation created/changed user lists")
	}
}

func TestVoiceCompatibilityBypassesQueueAndPreservesOtherTraffic(t *testing.T) {
	for _, tc := range []struct {
		name, mode, conf string
		want, fail       bool
	}{
		{"automatic after NAT", "after-nat", "", true, false},
		{"legacy unchanged", "normal", "", false, false},
		{"explicit disable", "after-nat", "N2S_DISCORD_UDP_BYPASS=0\n", false, false},
		{"quoted disable", "after-nat", "N2S_DISCORD_UDP_BYPASS=\"0\" # manual UDP strategy\n", false, false},
		{"explicit enable", "normal", "N2S_DISCORD_UDP_BYPASS='1'\n", true, false},
		{"invalid does not replace firewall", "after-nat", "N2S_DISCORD_UDP_BYPASS=2\n", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runMockBypass(t, "iptables", tc.mode, "203.0.113.7\n", "", "", tc.conf)
			if tc.fail {
				if r.err == nil || r.read(t, "chain") != "original firewall\n" {
					t.Fatalf("invalid setting changed firewall: %v %s", r.err, r.output)
				}
				return
			}
			if r.err != nil {
				t.Fatalf("%v: %s", r.err, r.output)
			}
			chain := r.read(t, "chain")
			for _, flag := range []string{"--dport", "--sport"} {
				rule := "-A nfqws2_bypass -p udp " + flag + " 19294:19344 -j ACCEPT\n"
				if got := strings.Count(chain, rule); got != 0 && !tc.want || got != 1 && tc.want {
					t.Fatalf("voice rule count %d: %s", got, chain)
				}
			}
			if strings.Contains(chain, " -p tcp ") || strings.Contains(chain, "--dport 443") || strings.Contains(chain, "49152") {
				t.Fatalf("unrelated traffic bypassed: %s", chain)
			}
			if !strings.Contains(chain, "--match-set n2s_nfqb4") {
				t.Fatal("user bypass list lost")
			}
		})
	}
}

func TestVoiceCompatibilityPreservesRawSocketMarkBeforeBypass(t *testing.T) {
	const remove = "-D nfqws_post -j nfqws2_bypass\n"
	const insert = "-I nfqws_post 2 -j nfqws2_bypass\n"
	for _, tc := range []struct {
		name, family, mode, conf, change string
	}{
		{"fresh", "iptables", "voice-fresh", "", insert + "-I nfqws_pre 1 -j nfqws2_bypass\n"},
		{"upgrade", "iptables", "voice-old", "", remove + insert},
		{"refresh", "iptables", "voice-current", "", ""},
		{"disabled", "iptables", "voice-old", "N2S_DISCORD_UDP_BYPASS=0\n", ""},
		{"different mark", "iptables", "voice-other", "", ""},
		{"custom ordering", "iptables", "voice-custom", "", ""},
		{"ipv6 unchanged", "ip6tables", "voice-old", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runMockBypass(t, tc.family, tc.mode, "", "", "", tc.conf)
			if r.err != nil {
				t.Fatalf("%v: %s", r.err, r.output)
			}
			var changes string
			for _, line := range strings.Split(r.read(t, "chain"), "\n") {
				if strings.HasPrefix(line, "-I ") || strings.HasPrefix(line, "-D ") {
					changes += line + "\n"
				}
			}
			if changes != tc.change {
				t.Fatalf("parent changes: got %q, want %q", changes, tc.change)
			}
		})
	}
	t.Run("restore failure rolls back", func(t *testing.T) {
		r := runMockBypass(t, "iptables", "voice-reject", "192.0.2.1\n", "")
		if r.err == nil || !strings.Contains(r.read(t, "pending"), remove+insert) ||
			r.read(t, "chain") != "original firewall\n" || r.read(t, "n2s_nfqb4") != "198.51.100.9\n" {
			t.Fatalf("failed migration did not preserve the old policy: %v %s", r.err, r.output)
		}
	})
}
