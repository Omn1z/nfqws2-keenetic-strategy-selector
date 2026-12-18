package arpblock

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// All commands operate on the bridge filter table. Never touch INPUT, OUTPUT,
// the gateway's neighbor table or a chain whose ownership is ambiguous.
type bridgeFirewall interface {
	list(context.Context) (string, error)
	prepare(context.Context, string, string) error
	edit(context.Context, ...string) error
}

type systemFirewall struct{}

func runTool(ctx context.Context, tool string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, tool, args...).Output()
	if err != nil {
		return "", fmt.Errorf("не удалось выполнить %s: %w", tool, err)
	}
	return string(output), nil
}

func (systemFirewall) list(ctx context.Context) (string, error) {
	if _, err := exec.LookPath("ebtables"); err != nil {
		return "", errors.New("Для фильтра ARP нужен пакет ebtables.")
	}
	// A read must not auto-load kernel modules.
	if _, err := os.Stat("/sys/module/ebtable_filter"); os.IsNotExist(err) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	return runTool(ctx, "ebtables", "-t", "filter", "-L", "--Lx")
}

func (systemFirewall) prepare(ctx context.Context, br, cidr string) error {
	if _, err := os.Stat("/sys/class/net/" + br + "/bridge"); err != nil {
		return errors.New("не найден сетевой мост " + br)
	}
	nic, err := net.InterfaceByName(br)
	if err != nil {
		return err
	}
	addresses, err := nic.Addrs()
	if err != nil {
		return err
	}
	matches := false
	for _, a := range addresses {
		if a.String() == cidr {
			matches = true
		}
	}
	if !matches {
		return errors.New("IP-адрес моста не совпадает с адресом сегмента")
	}
	for _, mod := range []string{"ebtables", "ebtable_filter"} {
		path := "/sys/module/" + mod
		if _, err := os.Stat(path); err == nil {
			continue
		}
		version, err := os.ReadFile("/proc/sys/kernel/osrelease")
		if err != nil {
			return err
		}
		file := filepath.Join("/lib/modules", strings.TrimSpace(string(version)), mod+".ko")
		if _, err = runTool(ctx, "insmod", file); err != nil {
			if _, probe := os.Stat(path); probe != nil {
				return fmt.Errorf("недоступен модуль %s: %w", mod, err)
			}
		}
	}
	return nil
}

func (systemFirewall) edit(ctx context.Context, args ...string) error {
	_, err := runTool(ctx, "ebtables", append([]string{"-t", "filter"}, args...)...)
	return err
}

type filterRule struct{ br, chain string }

func ruleFor(id string) (filterRule, error) {
	if !nativeBridgePattern.MatchString(id) || len(id) > 12 {
		return filterRule{}, errors.New("неизвестный мост")
	}
	br := "br" + strings.TrimPrefix(id, "Bridge")
	return filterRule{br, "N2S_ARP_" + br}, nil
}

func (r filterRule) match() []string {
	return []string{"-p", "ARP", "--logical-in", r.br, "--logical-out", r.br, "-j", r.chain}
}

// Accept only an exact match, including one unshared jump and one DROP.
// Partial, duplicated or foreign chains are never flushed or adopted.
func (r filterRule) active(list string) (bool, error) {
	expected := map[string]bool{
		"-N " + r.chain: true,
		"-A FORWARD " + strings.Join(r.match(), " "): true,
		"-A " + r.chain + " -j DROP":                 true,
	}
	for _, line := range strings.Split(list, "\n") {
		fields := strings.Fields(line)
		for _, word := range fields {
			if word != r.chain {
				continue
			}
			rule := strings.TrimPrefix(strings.Join(fields, " "), "ebtables -t filter ")
			if !expected[rule] {
				return false, fmt.Errorf("цепочка %s изменена извне", r.chain)
			}
			delete(expected, rule)
			break
		}
	}
	if len(expected) == 3 {
		return false, nil
	}
	if len(expected) > 0 {
		return false, fmt.Errorf("цепочка %s неполна", r.chain)
	}
	return true, nil
}

func (r filterRule) check(ctx context.Context, fw bridgeFirewall, want bool) error {
	raw, err := fw.list(ctx)
	if err != nil {
		return err
	}
	active, err := r.active(raw)
	if err != nil {
		return err
	}
	if active != want {
		return errors.New("состояние фильтра ARP не подтверждено")
	}
	return nil
}

// Install the jump last and undo completed steps in reverse order, including
// on a verification or persistent storage failure.
func (r filterRule) change(ctx context.Context, fw bridgeFirewall, enable bool, commit func() error) error {
	add := [][]string{{"-N", r.chain}, {"-A", r.chain, "-j", "DROP"}, append([]string{"-I", "FORWARD", "1"}, r.match()...)}
	del := [][]string{append([]string{"-D", "FORWARD"}, r.match()...), {"-D", r.chain, "-j", "DROP"}, {"-X", r.chain}}
	if !enable {
		add, del = del, add
	}
	if err := r.check(ctx, fw, !enable); err != nil {
		return err
	}
	var err error
	done := 0
	for _, args := range add {
		if err = fw.edit(ctx, args...); err != nil {
			break
		}
		done++
	}
	if err == nil {
		err = r.check(ctx, fw, enable)
	}
	if err == nil && commit != nil {
		err = commit()
	}
	if err == nil {
		return nil
	}
	undo, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	for _, args := range del[len(del)-done:] {
		if undoErr := fw.edit(undo, args...); undoErr != nil {
			return fmt.Errorf("%w, ошибка отката: %v", err, undoErr)
		}
	}
	if verifyErr := r.check(undo, fw, !enable); verifyErr != nil {
		return fmt.Errorf("%w, возврат не подтверждён: %v", err, verifyErr)
	}
	return fmt.Errorf("%w, предыдущее состояние восстановлено", err)
}
