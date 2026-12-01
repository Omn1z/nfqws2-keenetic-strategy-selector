package nfqws2

import (
	"os"
	"strings"
	"testing"

	"nfqws2strategy/internal/tools/config"
)

func TestTimestampFakesProtectTLSWithoutTimestampOption(t *testing.T) {
	source := `--filter-tcp=443 --payload=tls_client_hello
# TLS and HTTP variants from the vendor template
--lua-desync=fake:blob=stun2:repeats=8:tcp_ts=-600000:tcp_ts_up:strategy=1
--lua-desync=fake:blob=tls_clienthello2:repeats=8:tcp_ts=-600000:tcp_ts_up:strategy=1
--lua-desync=multisplit:pos=1:seqovl=664:strategy=1
--lua-desync=fake:blob=tls_clienthello:repeats=8:ip_id=zero:tcp_ts=-600000:tcp_ts_up:strategy=2
--payload=http_req
--lua-desync=fake:blob=tls_clienthello2:repeats=8:tcp_ts=-600000:tcp_ts_up
`
	fixed, count := protectTimestampFakes(source)
	if count != 4 || strings.Count(fixed, ":tcp_md5") != 4 {
		t.Fatalf("protected %d fakes: %s", count, fixed)
	}
	if !strings.Contains(fixed, "--lua-desync=multisplit:pos=1:seqovl=664:strategy=1") || !strings.Contains(fixed, "--payload=http_req") {
		t.Fatal("changed variant order or payload selection")
	}
	again, count := protectTimestampFakes(fixed)
	if again != fixed || count != 0 {
		t.Fatal("protection is not idempotent")
	}
}

func TestTimestampFakesKeepIndependentFoolingAndNonFakeMethods(t *testing.T) {
	for _, extra := range []string{":tcp_md5", ":tcp_md5=0123", ":badsum", ":tcp_seq=10000", ":tcp_ack=-66000", ":ip_ttl=3", ":ip_autottl=-2,3-20", ":fool=custom"} {
		value := "--lua-desync=fake:blob=tls_clienthello:tcp_ts=-600000" + extra
		if fixed, count := protectTimestampFakes(value); count != 0 || fixed != value {
			t.Fatalf("changed existing fooling: %s", value)
		}
	}
	for _, value := range []string{"--lua-desync=multisplit:tcp_ts=-600000", "--lua-desync=fake:blob=quic_initial:repeats=11", "# --lua-desync=fake:tcp_ts=-600000", "--lua-desync=fake:tcp_ts=0"} {
		if fixed, count := protectTimestampFakes(value); count != 0 || fixed != value {
			t.Fatalf("changed unrelated strategy: %s", value)
		}
	}
}

func TestStandardStrategiesApplyTimestampFixAndRememberProtectedBaseline(t *testing.T) {
	m, vendor := standardFixture(t)
	vendor = strings.Replace(vendor, "--lua-desync=multisplit:pos=1", "--lua-desync=fake:blob=tls_clienthello:tcp_ts=-600000 --lua-desync=multisplit:pos=1", 1)
	if err := os.WriteFile(m.cfg.Nfqws2Conf+"-opkg", []byte(vendor), 0644); err != nil {
		t.Fatal(err)
	}
	state, err := m.StandardStrategies()
	if err != nil {
		t.Fatal(err)
	}
	state, err = m.SaveStandardStrategies(true, state.Revision)
	if err != nil || state.Modified || state.TimestampFixes != 1 {
		t.Fatalf("apply: %+v %v", state, err)
	}
	wire, _ := os.ReadFile(m.cfg.Nfqws2Conf)
	value, _, err := config.LiteralShellConfigValue(string(wire), "NFQWS_ARGS")
	if err != nil || !strings.Contains(value, "tcp_ts=-600000:tcp_md5") {
		t.Fatalf("fake unprotected: %s %v", value, err)
	}
	if changed, err := m.PrepareStandardStrategies(); err != nil || changed {
		t.Fatalf("repeat: %v %v", changed, err)
	}
	// A later package revision must receive the same fix without pausing as a manual edit.
	vendor = strings.Replace(vendor, "pos=1", "pos=2", 1)
	os.WriteFile(m.cfg.Nfqws2Conf+"-opkg", []byte(vendor), 0644)
	if changed, err := m.PrepareStandardStrategies(); err != nil || !changed {
		t.Fatalf("next upgrade: %v %v", changed, err)
	}
	state, err = m.StandardStrategies()
	if err != nil || state.Modified || state.TimestampFixes != 1 {
		t.Fatalf("protected baseline: %+v %v", state, err)
	}
}
