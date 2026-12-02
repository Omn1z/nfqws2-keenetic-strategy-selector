package nfqws2

import (
	"os"
	"strings"

	"nfqws2strategy/internal/tools/config"
)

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
