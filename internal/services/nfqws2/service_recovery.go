package nfqws2

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"nfqws2strategy/internal/tools/config"
	"nfqws2strategy/internal/tools/store"
)

func validateServiceDocument(data []byte) error {
	var doc serviceStrategiesDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return fmt.Errorf("пустой документ сервисов")
	}
	_, err := NormalizeServiceStrategies(doc.Services)
	return err
}

// Store snapshots protect service definitions as well as credentials. The asset
// reader checks the path first, retaining the explorer's no-symlink guarantees.
func readServiceDocument(loc assetLocation, conf []byte, listsDir string) ([]byte, error) {
	original, _, readErr := readAssetLocation(loc)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nil, readErr
	}
	s, err := store.New(loc.root)
	if err != nil {
		return nil, err
	}
	var doc serviceStrategiesDocument
	_, err = s.LoadConfig(loc.name, &doc, validateServiceDocument)
	if err == nil {
		data, _, e := readAssetLocation(loc)
		return data, e
	}
	if errors.Is(err, os.ErrNotExist) {
		_, _, managed, e := config.ManagedServiceConfigRange(string(conf))
		if e != nil {
			return nil, e
		}
		if !managed {
			return nil, os.ErrNotExist
		}
	} else if !errors.Is(err, store.ErrConfigUnavailable) {
		return nil, err
	}
	// Legacy installations have no recovery generations. Rebuild only empty or
	// missing files from the exact generated profiles, never discard valid rules.
	if readErr == nil && len(bytes.Trim(original, " \t\r\n\x00")) != 0 {
		return nil, fmt.Errorf("сервисы: файл повреждён; восстановите архив стратегий: %w", err)
	}
	doc, err = recoverGeneratedServices(string(conf), listsDir)
	if err != nil {
		return nil, fmt.Errorf("сервисы: автоматическое восстановление невозможно; исходный конфиг сохранён: %w", err)
	}
	if err = s.RecoverConfig(loc.name, doc); err != nil {
		return nil, err
	}
	data, _, err := readAssetLocation(loc)
	return data, err
}

func writeServiceUpdate(loc assetLocation, data []byte, mode os.FileMode) error {
	if loc.name != "nfqws2-service-strategies.json" && loc.name != "nfqws2-standard-strategies.json" {
		return writeAssetLocation(loc, data, mode)
	}
	if _, _, err := readAssetLocation(loc); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s, err := store.New(loc.root)
	if err != nil {
		return err
	}
	var doc any
	validator := validateServiceDocument
	if loc.name == "nfqws2-standard-strategies.json" {
		validator = validateStandardDocument
	}
	if _, err = s.LoadConfig(loc.name, &doc, validator); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.WriteSecretBytes(loc.name, data)
}

func removeServiceUpdate(loc assetLocation) error {
	if loc.name != serviceStrategiesArchiveName && loc.name != standardStrategiesArchiveName {
		return removeAssetLocation(loc)
	}
	s, err := store.New(loc.root)
	if err != nil {
		return err
	}
	// An aborted first save must not reappear from its newly written recovery copy.
	return s.Delete(loc.name)
}

func recoverGeneratedServices(source, listsDir string) (serviceStrategiesDocument, error) {
	doc := serviceStrategiesDocument{Services: []ServiceStrategy{}}
	from, to, found, err := config.ManagedServiceConfigRange(source)
	if err != nil || !found {
		return doc, err
	}
	block := source[from:to]
	const prefix = `NFQWS_ARGS_CUSTOM="`
	const suffix = `${NFQWS_ARGS_CUSTOM:+ --new }${NFQWS_ARGS_CUSTOM}"`
	var args string
	for _, line := range strings.Split(block, "\n") {
		if strings.HasPrefix(line, prefix) {
			args = strings.TrimSuffix(strings.TrimPrefix(line, prefix), suffix)
		}
	}
	args = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\$`, `$`, "\\`", "`").Replace(args)
	seen := map[string]int{}
	for _, profile := range strings.Split(args, " --new ") {
		target, strategy, ok := strings.Cut(profile, " ")
		key, name, assigned := strings.Cut(target, "=")
		kind := "domains"
		if key == "--ipset" {
			kind = "ips"
		} else if key != "--hostlist" {
			return doc, fmt.Errorf("неизвестный список профиля")
		}
		if !ok || !assigned || !managedServiceList(filepath.Base(name)) {
			return doc, fmt.Errorf("неизвестный профиль")
		}
		if filepath.Clean(filepath.Dir(name)) != filepath.Clean(listsDir) {
			return doc, fmt.Errorf("список вне каталога NFQWS2")
		}
		if index, exists := seen[name]; exists {
			if index != len(doc.Services)-1 {
				return doc, fmt.Errorf("неоднозначный порядок профилей")
			}
			doc.Services[index].Groups[0].Strategy += " --new " + strategy
			continue
		}
		hash := sha256.Sum256([]byte(name))
		id := "recovered-" + hex.EncodeToString(hash[:6])
		list, _, err := readAssetLocation(assetLocation{listsDir, filepath.Base(name), "list"})
		if err != nil {
			return doc, err
		}
		seen[name] = len(doc.Services)
		doc.Services = append(doc.Services, ServiceStrategy{ID: id, Name: "Восстановленный сервис " + fmt.Sprint(len(doc.Services)+1), Enabled: true, Groups: []ServiceStrategyGroup{{ID: "restored", Name: filepath.Base(name), Kind: kind, Entries: strings.Split(string(list), "\n"), Strategy: strategy}}})
	}
	if _, err := CompileServiceStrategies(doc.Services, listsDir); err != nil {
		return doc, err
	}
	doc.RestartRequired = true
	return doc, nil
}
