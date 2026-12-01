package nfqws2

import (
	"os"
	"path/filepath"
	"testing"
)

func TestServiceStrategiesRecoverEmptyAndTruncatedJSON(t *testing.T) {
	for _, damaged := range []string{"", `{"services":[`, "null"} {
		t.Run(damaged, func(t *testing.T) {
			m := serviceManagerFixture(t)
			state, err := m.ServiceStrategies()
			if err != nil {
				t.Fatal(err)
			}
			if _, err = m.SaveServiceStrategies(testService(), state.Revision); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(m.cfg.DataDir, "nfqws2-service-strategies.json")
			if err = os.WriteFile(path, []byte(damaged), 0600); err != nil {
				t.Fatal(err)
			}
			fresh := New(m.cfg)
			state, err = fresh.ServiceStrategies()
			if err != nil || len(state.Services) != 1 || state.Services[0].ID != "facepunch" || state.Profiles != 3 {
				t.Fatalf("recovery: %+v %v", state, err)
			}
		})
	}
}

func TestServiceStrategiesLegacyEmptyRebuildsGeneratedProfiles(t *testing.T) {
	m := serviceManagerFixture(t)
	state, _ := m.ServiceStrategies()
	if _, err := m.SaveServiceStrategies(testService(), state.Revision); err != nil {
		t.Fatal(err)
	}
	conf, _ := os.ReadFile(m.cfg.Nfqws2Conf)
	// This is an isolated fixture: emulate pre-recovery metadata installation.
	if err := os.RemoveAll(filepath.Join(m.cfg.DataDir, ".store")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.cfg.DataDir, "nfqws2-service-strategies.json"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	state, err := New(m.cfg).ServiceStrategies()
	if err != nil || len(state.Services) != 2 || state.Profiles != 3 || !state.RestartRequired {
		t.Fatalf("legacy: %+v %v", state, err)
	}
	after, _ := os.ReadFile(m.cfg.Nfqws2Conf)
	if string(after) != string(conf) {
		t.Fatal("recovery changed live config")
	}
	if state.Services[0].Groups[0].Entries[0] != "facepunch.com" || state.Services[1].Groups[0].Entries[0] != "192.0.2.0/24" {
		t.Fatal("lost target scopes")
	}
	if err = m.PrepareServiceStrategies(); err != nil {
		t.Fatal(err)
	}
}

func TestServiceStrategiesEmptyWithoutProfilesInitializesSafely(t *testing.T) {
	m := serviceManagerFixture(t)
	if err := os.MkdirAll(m.cfg.DataDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.cfg.DataDir, "nfqws2-service-strategies.json"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	state, err := m.ServiceStrategies()
	if err != nil || len(state.Services) != 0 || state.RestartRequired {
		t.Fatalf("empty: %+v %v", state, err)
	}
}

func TestServiceStrategiesUnrecoverableJSONDoesNotResetRules(t *testing.T) {
	m := serviceManagerFixture(t)
	os.MkdirAll(m.cfg.DataDir, 0755)
	path := filepath.Join(m.cfg.DataDir, "nfqws2-service-strategies.json")
	data := []byte(`{"services":[`)
	os.WriteFile(path, data, 0600)
	if _, err := m.ServiceStrategies(); err == nil {
		t.Fatal("silently reset damaged rules")
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(data) {
		t.Fatal("damaged source lost")
	}
}

func TestAbortedServiceTransactionCannotResurrectRecoveryCopies(t *testing.T) {
	m := serviceManagerFixture(t)
	err := applyServiceFiles([]serviceFileUpdate{
		{m.serviceStrategiesLocation(), []byte(`{"services":[],"restart_required":false}`), 0600},
		{m.standardLocation(), []byte(`{"enabled":true}`), 0600}, // invalid: lacks baseline and hash
	})
	if err == nil {
		t.Fatal("accepted invalid metadata")
	}
	if _, err = os.Stat(filepath.Join(m.cfg.DataDir, serviceStrategiesArchiveName)); !os.IsNotExist(err) {
		t.Fatal("first write not rolled back")
	}
	if _, err = os.Stat(filepath.Join(m.cfg.DataDir, standardStrategiesArchiveName)); !os.IsNotExist(err) {
		t.Fatal("failed write left metadata")
	}
	state, err := m.StandardStrategies()
	if err != nil || state.Enabled {
		t.Fatalf("aborted settings resurrected: %+v %v", state, err)
	}
}
