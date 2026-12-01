package app

import (
	"fmt"

	"nfqws2strategy/internal/services/nfqws2"
)

// The nfqws2 engine's file management + version/update/reload now lives in
// internal/nfqws2. These type aliases + thin delegators keep the App method
// surface that the HTTP handlers (internal/server) call unchanged. (Start/Stop
// live in services.go — they're service-control, a separate concern.)

type (
	Nfqws2File        = nfqws2.File
	Nfqws2VersionInfo = nfqws2.VersionInfo
)

func (a *App) ListNfqws2Files(kind string) ([]Nfqws2File, error) { return a.nfqws2.List(kind) }
func (a *App) ReadNfqws2File(kind, name string) (string, error)  { return a.nfqws2.Read(kind, name) }
func (a *App) SaveNfqws2File(kind, name, content string) error {
	return a.nfqws2.Save(kind, name, content)
}
func (a *App) CreateNfqws2File(kind, name string) error { return a.nfqws2.Create(kind, name) }
func (a *App) DeleteNfqws2File(kind, name string) error { return a.nfqws2.Delete(kind, name) }
func (a *App) SaveNfqws2Upload(kind, filename string, data []byte) error {
	return a.nfqws2.Upload(kind, filename, data)
}
func (a *App) Nfqws2FileBytes(kind, name string) ([]byte, string, error) {
	return a.nfqws2.Bytes(kind, name)
}
func (a *App) Nfqws2Version() Nfqws2VersionInfo     { return a.nfqws2.Version() }
func (a *App) Nfqws2CheckUpdate() Nfqws2VersionInfo { return a.nfqws2.CheckUpdate() }
func (a *App) Nfqws2Update() (string, error) {
	return a.withNfqws2PackageUpdate(func() (string, error) {
		out, err := a.nfqws2.Update()
		if err != nil {
			return out, err
		}
		changed, err := a.nfqws2.PrepareStandardStrategies()
		if err != nil {
			return out, err
		}
		if changed && !a.nfqws2ManuallyOff() {
			result := a.restartNfqws2Raw()
			if !result.OK {
				return out, fmt.Errorf("стандартные стратегии сохранены; перезапуск NFQWS2: %s", result.Detail)
			}
		}
		return out, nil
	})
}

func (a *App) Nfqws2StandardStrategies() (nfqws2.StandardStrategiesState, error) {
	return a.nfqws2.StandardStrategies()
}

func (a *App) SaveNfqws2StandardStrategies(enabled bool, revision string) (nfqws2.StandardStrategiesState, error) {
	return a.nfqws2.SaveStandardStrategies(enabled, revision)
}
func (a *App) Nfqws2Reload() error {
	resume, err := a.suspendNfqws2Acceleration()
	if err != nil {
		return err
	}
	defer resume()
	return a.nfqws2.Reload()
}
func (a *App) Nfqws2ApplyBypass() error {
	return a.withNfqws2FirewallApply(false, func() error { return a.nfqws2.ApplyBypass() })
}
func (a *App) RestoreNfqws2Bypass() error {
	return a.withNfqws2FirewallApply(true, func() error { return a.nfqws2.RestoreBypass() })
}
