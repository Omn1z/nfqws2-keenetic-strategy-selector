package nfqws2

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"nfqws2strategy/internal/tools/config"
	"nfqws2strategy/internal/tools/logbuf"
	"nfqws2strategy/internal/tools/shell"
	"nfqws2strategy/internal/tools/store"
	"nfqws2strategy/internal/tools/strs"
)

// Only vendor strategy definitions are replaced. Runtime settings, custom
// profiles, the selected MODE, lists and service definitions stay user-owned.
var standardStrategyKeys = []string{"NFQWS_BASE_ARGS", "NFQWS_ARGS", "NFQWS_ARGS_QUIC", "NFQWS_ARGS_UDP", "NFQWS_ARGS_IPSET", "MODE_ALL", "MODE_LIST", "MODE_AUTO", "TCP_PORTS", "UDP_PORTS"}

type standardStrategiesDocument struct {
	Enabled        bool              `json:"enabled"`
	Values         map[string]string `json:"values"`
	SourceHash     string            `json:"source_hash"`
	Snapshot       string            `json:"snapshot"`
	TimestampFixes int               `json:"timestamp_fixes"`
}

type StandardStrategiesState struct {
	Enabled        bool   `json:"enabled"`
	Available      bool   `json:"available"`
	Pending        bool   `json:"pending"`
	Modified       bool   `json:"modified"`
	Source         string `json:"source"`
	Revision       string `json:"revision"`
	Snapshot       string `json:"snapshot"`
	TimestampFixes int    `json:"timestamp_fixes"`
}

func (m *Manager) standardLocation() assetLocation {
	return assetLocation{m.cfg.DataDir, "nfqws2-standard-strategies.json", "conf"}
}

func validateStandardDocument(data []byte) error {
	var doc standardStrategiesDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	if strings.TrimSpace(string(data)) == "null" {
		return fmt.Errorf("пустой документ стандартных стратегий")
	}
	if doc.Enabled {
		if len(doc.SourceHash) != 64 {
			return fmt.Errorf("повреждена контрольная сумма шаблона")
		}
		if _, err := hex.DecodeString(doc.SourceHash); err != nil {
			return err
		}
		if len(doc.Values) != len(standardStrategyKeys) {
			return fmt.Errorf("неполные настройки стандартных стратегий")
		}
		for _, key := range standardStrategyKeys {
			if _, ok := doc.Values[key]; !ok {
				return fmt.Errorf("отсутствует %s", key)
			}
		}
	}
	return nil
}

func standardValues(source string) (map[string]string, error) {
	values, err := config.ShellConfigValues(source)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, key := range standardStrategyKeys {
		value, ok := values[key]
		if !ok {
			return nil, fmt.Errorf("стандартные стратегии: отсутствует %s", key)
		}
		out[key] = value
	}
	return out, nil
}

func standardHash(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }

func (m *Manager) readStandardDocumentLocked() (standardStrategiesDocument, []byte, error) {
	var doc standardStrategiesDocument
	data, _, err := readAssetLocation(m.standardLocation())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return doc, nil, err
	}
	s, err := store.New(m.cfg.DataDir)
	if err != nil {
		return doc, nil, err
	}
	_, err = s.LoadConfig(m.standardLocation().name, &doc, validateStandardDocument)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return doc, nil, fmt.Errorf("стандартные стратегии: %w", err)
	}
	data, _, err = readAssetLocation(m.standardLocation())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return doc, nil, err
	}
	return doc, data, nil
}

func (m *Manager) readStandardLocked() (standardStrategiesDocument, []byte, []byte, string, []byte, error) {
	doc, data, err := m.readStandardDocumentLocked()
	if err != nil {
		return doc, nil, nil, "", nil, err
	}
	conf, err := readCapped(m.cfg.Nfqws2Conf)
	if err != nil {
		return doc, nil, nil, "", nil, err
	}
	var vendor []byte
	var source string
	var latest time.Time
	// opkg and apk preserve locally changed configs under different suffixes.
	for _, suffix := range []string{"-opkg", ".apk-new"} {
		name := m.cfg.Nfqws2Conf + suffix
		candidate, _, err := readAssetLocation(assetLocation{filepath.Dir(name), filepath.Base(name), "conf"})
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return doc, nil, nil, "", nil, err
		}
		st, err := os.Stat(name)
		if err != nil {
			return doc, nil, nil, "", nil, err
		}
		if source == "" || st.ModTime().After(latest) {
			vendor, source, latest = candidate, filepath.Base(name), st.ModTime()
		}
	}
	return doc, data, conf, source, vendor, nil
}

func standardState(doc standardStrategiesDocument, data, conf []byte, source string, vendor []byte) (StandardStrategiesState, error) {
	state := StandardStrategiesState{Enabled: doc.Enabled, Available: source != "", Source: source, Snapshot: doc.Snapshot, TimestampFixes: doc.TimestampFixes, Revision: standardHash([]byte(serviceStrategiesRevision(data, conf) + "\x00" + source + "\x00" + string(vendor)))}
	if doc.Enabled {
		current, err := standardValues(string(conf))
		if err != nil {
			return state, err
		}
		for key, value := range doc.Values {
			if current[key] != value {
				state.Modified = true
			}
		}
	}
	state.Pending = doc.Enabled && source != "" && standardHash(vendor) != doc.SourceHash
	return state, nil
}

func (m *Manager) StandardStrategies() (StandardStrategiesState, error) {
	m.assetsMu.Lock()
	defer m.assetsMu.Unlock()
	doc, data, conf, source, vendor, err := m.readStandardLocked()
	if err != nil {
		return StandardStrategiesState{}, err
	}
	return standardState(doc, data, conf, source, vendor)
}

func (m *Manager) SaveStandardStrategies(enabled bool, revision string) (StandardStrategiesState, error) {
	m.assetsMu.Lock()
	defer m.assetsMu.Unlock()
	doc, data, conf, source, vendor, err := m.readStandardLocked()
	if err != nil {
		return StandardStrategiesState{}, err
	}
	state, err := standardState(doc, data, conf, source, vendor)
	if err != nil {
		return state, err
	}
	if revision == "" || revision != state.Revision {
		return state, ErrServiceStrategiesChanged
	}
	return m.applyStandardLocked(enabled, doc, data, conf, source, vendor)
}

// PrepareStandardStrategies is called after package upgrades and before full
// service starts. A changed strategy blocks automatic replacement, preserving
// manual edits until the user explicitly reapplies the vendor defaults.
func (m *Manager) PrepareStandardStrategies() (bool, error) {
	m.assetsMu.Lock()
	defer m.assetsMu.Unlock()
	preference, _, err := m.readStandardDocumentLocked()
	if err != nil {
		return false, err
	}
	if !preference.Enabled {
		return false, nil
	}
	doc, data, conf, source, vendor, err := m.readStandardLocked()
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !doc.Enabled || source == "" || standardHash(vendor) == doc.SourceHash {
		return false, nil
	}
	state, err := standardState(doc, data, conf, source, vendor)
	if err != nil {
		return false, err
	}
	if state.Modified {
		logbuf.Append("nfqws2", "warn", "Автоперенос стандартных стратегий пропущен: стратегии изменены вручную")
		return false, nil
	}
	_, err = m.applyStandardLocked(true, doc, data, conf, source, vendor)
	return err == nil, err
}

func (m *Manager) applyStandardLocked(enabled bool, doc standardStrategiesDocument, data, conf []byte, source string, vendor []byte) (StandardStrategiesState, error) {
	if !enabled {
		doc.Enabled = false
		next, err := json.MarshalIndent(doc, "", "  ")
		if err == nil {
			err = writeServiceUpdate(m.standardLocation(), next, 0600)
		}
		if err != nil {
			return StandardStrategiesState{}, err
		}
		return standardState(doc, next, conf, source, vendor)
	}
	if source == "" {
		return StandardStrategiesState{}, fmt.Errorf("новый шаблон nfqws2.conf-opkg или nfqws2.conf.apk-new не найден; сначала обновите пакет NFQWS2")
	}
	values, err := standardValues(string(vendor))
	if err != nil {
		return StandardStrategiesState{}, err
	}
	timestampFixes, err := standardTimestampProtection(string(vendor), values)
	if err != nil {
		return StandardStrategiesState{}, err
	}
	base, err := serviceConfigBase(string(conf))
	if err != nil {
		return StandardStrategiesState{}, err
	}
	// Keep additional user ports, including those used by custom profiles.
	for _, key := range []string{"TCP_PORTS", "UDP_PORTS"} {
		old, _, e := config.LiteralShellConfigValue(base, key)
		if e != nil {
			return StandardStrategiesState{}, e
		}
		ports, _, e := config.LiteralShellConfigValue(string(vendor), key)
		if e != nil {
			return StandardStrategiesState{}, e
		}
		merged, e := MergeServicePorts(ports, old)
		if e != nil {
			return StandardStrategiesState{}, e
		}
		values[key] = "'" + merged + "'"
	}
	base, err = config.PatchShellConfigValues(base, values)
	if err != nil {
		return StandardStrategiesState{}, err
	}
	base, err = config.OrderShellConfigKeys(base, []string{"MODE_ALL", "MODE_LIST", "MODE_AUTO"})
	if err != nil {
		return StandardStrategiesState{}, err
	}
	services, _, _, err := m.serviceStrategiesRead()
	if err != nil {
		return StandardStrategiesState{}, err
	}
	listsDir := filepath.ToSlash(filepath.Join(filepath.Dir(m.cfg.Nfqws2Conf), "lists"))
	compiled, nextConf, _, _, err := compileServiceConfig(base, services.Services, listsDir)
	if err != nil {
		return StandardStrategiesState{}, err
	}
	listUpdates := []serviceFileUpdate{}
	names := make([]string, 0, len(compiled.Lists))
	for name := range compiled.Lists {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		loc := assetLocation{listsDir, name, "list"}
		old, _, e := readAssetLocation(loc)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return StandardStrategiesState{}, e
		}
		if e == nil && string(old) != compiled.Lists[name] {
			return StandardStrategiesState{}, fmt.Errorf("управляемый список %s изменён; восстановите настройки сервиса", name)
		}
		if errors.Is(e, os.ErrNotExist) {
			listUpdates = append(listUpdates, serviceFileUpdate{loc, []byte(compiled.Lists[name]), 0644})
		}
	}
	if err = m.validateStandardConfig(nextConf, listUpdates); err != nil {
		return StandardStrategiesState{}, err
	}
	files, err := m.collectArchiveLocked()
	if err != nil {
		return StandardStrategiesState{}, err
	}
	snapshot, err := m.createSnapshotLocked("Перед переносом стандартных стратегий NFQWS2", true, files)
	if err != nil {
		return StandardStrategiesState{}, err
	}
	doc = standardStrategiesDocument{Enabled: true, Values: values, SourceHash: standardHash(vendor), Snapshot: snapshot.ID, TimestampFixes: timestampFixes}
	nextData, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return StandardStrategiesState{}, err
	}
	services.RestartRequired = true
	nextServices, err := json.MarshalIndent(services, "", "  ")
	if err != nil {
		return StandardStrategiesState{}, err
	}
	updates := append(listUpdates, []serviceFileUpdate{
		{m.standardLocation(), nextData, 0600},
		{m.serviceStrategiesLocation(), nextServices, 0600},
		{assetLocation{filepath.Dir(m.cfg.Nfqws2Conf), filepath.Base(m.cfg.Nfqws2Conf), "conf"}, []byte(nextConf), 0644},
	}...)
	if err = applyServiceFiles(updates); err != nil {
		return StandardStrategiesState{}, err
	}
	return standardState(doc, nextData, []byte(nextConf), source, vendor)
}

// The scanner has already rejected shell commands and command substitutions.
// Expand only assignment words in a fresh shell, never source a vendor init.
func (m *Manager) validateStandardConfig(source string, missingLists []serviceFileUpdate) error {
	if _, err := config.ShellConfigValues(source); err != nil {
		return err
	}
	if m.cfg.NfqwsBin == "" {
		return fmt.Errorf("не задан путь движка NFQWS2 для проверки стандартных стратегий")
	}
	// The engine checks list access again after dropping to USER. Stage beside
	// its live config, whose parent must already be traversable by that user;
	// the panel data directory may deliberately be private.
	stage, err := os.MkdirTemp(filepath.Dir(m.cfg.Nfqws2Conf), ".nfqws2-standard-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err = os.Chmod(stage, 0755); err != nil {
		return err
	}
	for _, list := range missingLists {
		path := filepath.Join(stage, list.loc.name)
		if err = os.WriteFile(path, list.data, 0644); err != nil {
			return err
		}
		source = strings.ReplaceAll(source, filepath.ToSlash(filepath.Join(list.loc.root, list.loc.name)), filepath.ToSlash(path))
	}
	f, err := os.CreateTemp(stage, "check-*.conf")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(source); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	script := "set -f\n. " + shell.Quote(filepath.ToSlash(f.Name())) + "\n" +
		`args="$NFQWS_BASE_ARGS"` + "\n" +
		`[ -z "$NFQWS_ARGS_CUSTOM" ] || args="$args $NFQWS_ARGS_CUSTOM --new"` + "\n" +
		`[ -z "$NFQWS_ARGS_UDP" ] || args="$args $NFQWS_ARGS_UDP --new"` + "\n" +
		`[ -z "$NFQWS_ARGS_QUIC" ] || args="$args $NFQWS_ARGS_QUIC $NFQWS_ARGS_IPSET --new $NFQWS_ARGS_QUIC $NFQWS_EXTRA_ARGS --new"` + "\n" +
		"exec " + shell.Quote(m.cfg.NfqwsBin) + ` --dry-run --user="$USER" --qnum="$NFQUEUE_NUM" $args $NFQWS_ARGS $NFQWS_ARGS_IPSET --new $NFQWS_ARGS $NFQWS_EXTRA_ARGS`
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "sh", "-c", script, "nfqws2-standard").CombinedOutput()
	if err != nil {
		return fmt.Errorf("стандартные стратегии не прошли проверку движка: %w: %.2000s", err, strs.LastLines(strings.TrimSpace(string(out)), 10))
	}
	return nil
}
