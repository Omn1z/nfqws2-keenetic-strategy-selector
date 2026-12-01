package nfqws2

import (
	"regexp"
	"strings"

	"nfqws2strategy/internal/tools/config"
	"nfqws2strategy/internal/tools/shell"
)

var strategyWord = regexp.MustCompile(`\S+`)

// tcp_ts only alters an existing TCP timestamp option. Clients that did not
// negotiate timestamps otherwise send valid fake data to the real TLS server.
// Keep vendor ordering and add an independent discard mechanism to those fakes.
func protectTimestampFakes(strategy string) (string, int) {
	count := 0
	lines := strings.Split(strategy, "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		lines[i] = strategyWord.ReplaceAllStringFunc(line, func(word string) string {
			if !strings.HasPrefix(word, "--lua-desync=fake:") {
				return word
			}
			timestamp, independent := false, false
			for _, arg := range strings.Split(strings.TrimPrefix(word, "--lua-desync=fake:"), ":") {
				key, value, _ := strings.Cut(arg, "=")
				switch key {
				case "tcp_ts":
					timestamp = value != "" && value != "0"
				case "tcp_md5", "badsum", "fool":
					independent = true
				case "tcp_seq", "tcp_ack", "ip_ttl", "ip6_ttl", "ip_autottl", "ip6_autottl":
					if value != "" && value != "0" {
						independent = true
					}
				}
			}
			if timestamp && !independent {
				count++
				return word + ":tcp_md5"
			}
			return word
		})
	}
	return strings.Join(lines, "\n"), count
}

func standardTimestampProtection(source string, values map[string]string) (int, error) {
	count := 0
	for _, key := range []string{"NFQWS_ARGS", "NFQWS_ARGS_QUIC", "NFQWS_ARGS_UDP"} {
		value, _, err := config.LiteralShellConfigValue(source, key)
		if err != nil {
			return 0, err
		}
		value, added := protectTimestampFakes(value)
		if added > 0 {
			values[key] = shell.Quote(value)
			count += added
		}
	}
	return count, nil
}
