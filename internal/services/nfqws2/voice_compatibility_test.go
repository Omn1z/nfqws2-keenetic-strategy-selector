package nfqws2

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
