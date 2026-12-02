package nfqws2

import (
	"os"
	"path/filepath"
	"strings"

	"nfqws2strategy/internal/tools/config"
)

// PrepareVoiceCompatibility installs persistence before an explicit start too:
// a fresh/manual-OFF installation may not have had live parent chains during
// startup RestoreBypass. This only writes hooks and never starts the engine.
func (m *Manager) PrepareVoiceCompatibility() error {
	m.bypassMu.Lock()
	defer m.bypassMu.Unlock()
	if !needsVoiceCompatibility(m.cfg.Nfqws2Conf, m.cfg.Nfqws2Init) {
		return nil
	}
	dir := filepath.Dir(m.cfg.Nfqws2Conf)
	helper := filepath.Join(dir, "nfqws-strategy-bypass.sh")
	if err := ensureBypassScript(helper); err != nil {
		return err
	}
	if err := ensureBypassPersistence(dir, m.cfg.Nfqws2Init, helper); err != nil {
		return err
	}
	return ensureBypassInitHook(m.cfg.Nfqws2Init, helper)
}

// Ensure a fresh installation also installs compatibility hooks when the user
// has no bypass lists or VPN endpoints. Existing installations take the usual
// bypass refresh path. The helper confirms the live FORWARD hook at apply time.
func needsVoiceCompatibility(conf, init string) bool {
	if wire, err := os.ReadFile(conf); err == nil {
		if value, found, err := config.LiteralShellConfigValue(string(wire), "N2S_DISCORD_UDP_BYPASS"); err == nil && found {
			return value == "1"
		}
	}
	wire, err := os.ReadFile(init)
	return err == nil && strings.Contains(string(wire), "-C FORWARD -j $IPT_GROUP_PRE")
}
