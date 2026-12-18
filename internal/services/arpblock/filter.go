package arpblock

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

const filterFile = "arp_filter.json"

// Bind each opt-in to a verified LAN gateway and prefix, never just a reused
// bridge number. Read legacy Wi-Fi isolation for display, not as filter intent.
type filterConfig map[string]string

func gateway(b NativeBridgeConfig) string {
	ones, _ := net.IPMask(net.ParseIP(b.Mask).To4()).Size()
	return fmt.Sprintf("%s/%d", b.Address, ones)
}

func (s *Service) loadFilters() (filterConfig, error) {
	saved := filterConfig{}
	err := s.store.Load(filterFile, &saved)
	if errors.Is(err, os.ErrNotExist) {
		return filterConfig{}, nil
	}
	if err != nil || saved == nil {
		return nil, errors.New("не удалось прочитать настройки фильтра ARP")
	}
	return saved, nil
}

func (s *Service) inspectFilters(ctx context.Context) (View, NativeConfig, filterConfig, error) {
	v, cfg, err := s.inspect(ctx, false)
	if err != nil || !v.Supported {
		return v, cfg, nil, err
	}
	saved, err := s.loadFilters()
	if err != nil {
		return v, cfg, nil, err
	}
	rules, err := s.firewall.list(ctx)
	if err != nil {
		v.Supported = false
		v.Reason = err.Error()
		v.Segments = []Segment{}
		return v, cfg, nil, nil
	}
	for i := range v.Segments {
		seg := &v.Segments[i]
		seg.PeerIsolation = seg.Enabled
		_, seg.Enabled = saved[seg.ID]
		r, e := ruleFor(seg.ID)
		if e == nil {
			seg.Active, e = r.active(rules)
		}
		if e != nil {
			seg.Eligible = false
			seg.Reason = e.Error()
			continue
		}
		if seg.Enabled && saved[seg.ID] != gateway(cfg.Bridges[i]) {
			seg.Reason = "Адрес сегмента изменился. Отключите старую настройку и проверьте сеть перед повторным включением."
		}
		// An existing exact rule or a stale preference may always be removed.
		if seg.Active || seg.Enabled {
			seg.Eligible = true
		}
	}
	state, err := json.Marshal([]any{"arp-filter", v.Revision, saved, v.Segments})
	if err != nil {
		return v, cfg, saved, err
	}
	v.Revision = fmt.Sprintf("%x", sha256.Sum256(state))
	return v, cfg, saved, nil
}

func (s *Service) FilterView(ctx context.Context) (View, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := s.acquire(ctx); err != nil {
		return View{}, err
	}
	defer func() { <-s.gate }()
	v, _, _, err := s.inspectFilters(ctx)
	return v, err
}

func (s *Service) SetFilter(ctx context.Context, c Change) (View, error) {
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	if err := s.acquire(ctx); err != nil {
		return View{}, err
	}
	defer func() { <-s.gate }()
	v, cfg, saved, err := s.inspectFilters(ctx)
	if err != nil {
		return v, err
	}
	if !v.Supported {
		return v, errors.New(v.Reason)
	}
	if c.Revision == "" || c.Revision != v.Revision {
		return v, ErrConflict
	}
	b, err := findBridge(cfg, c.Segment)
	if err != nil {
		return v, err
	}
	r, err := ruleFor(b.ID)
	if err != nil {
		return v, err
	}
	var seg Segment
	for _, item := range v.Segments {
		if item.ID == b.ID {
			seg = item
			break
		}
	}
	if !seg.Eligible {
		return v, errors.New(seg.Reason)
	}
	if c.Enabled {
		if seg.Enabled && saved[b.ID] != gateway(b) {
			return v, ErrConflict
		}
		if err = s.validateLiveBridge(ctx, b); err != nil {
			return v, err
		}
		if err = s.firewall.prepare(ctx, r.br, gateway(b)); err != nil {
			return v, err
		}
		saved[b.ID] = gateway(b)
	} else {
		delete(saved, b.ID)
	}
	if err = ctx.Err(); err != nil {
		return v, err
	}
	apply, cancelApply := context.WithTimeout(context.WithoutCancel(ctx), 25*time.Second)
	defer cancelApply()
	persist := func() error { return s.store.Save(filterFile, saved) }
	if seg.Active != c.Enabled {
		err = r.change(apply, s.firewall, c.Enabled, persist)
	} else if err = r.check(apply, s.firewall, c.Enabled); err == nil && seg.Enabled != c.Enabled {
		err = persist()
	}
	if err != nil {
		return v, err
	}
	v, _, _, err = s.inspectFilters(apply)
	return v, err
}

// Restore only explicit opt-ins. A normal installation never runs ebtables
// during startup. Stopping the panel does not change LAN forwarding.
func (s *Service) RestoreFilters() error {
	if s.run == nil || !s.store.Exists(filterFile) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-s.gate }()
	saved, err := s.loadFilters()
	if err != nil || len(saved) == 0 {
		return err
	}
	_, cfg, err := s.inspect(ctx, false)
	if err != nil {
		return err
	}
	var issues []error
	for id, cidr := range saved {
		if err = s.restoreOne(ctx, cfg, id, cidr); err != nil {
			issues = append(issues, err)
		}
	}
	return errors.Join(issues...)
}

func (s *Service) restoreOne(ctx context.Context, cfg NativeConfig, id, cidr string) error {
	r, err := ruleFor(id)
	if err != nil {
		return err
	}
	b, err := findBridge(cfg, id)
	if err != nil {
		return err
	}
	if gateway(b) != cidr {
		return fmt.Errorf("%s: адрес сегмента изменился", id)
	}
	if err = s.validateLiveBridge(ctx, b); err != nil {
		return err
	}
	if err = s.firewall.prepare(ctx, r.br, cidr); err != nil {
		return err
	}
	raw, err := s.firewall.list(ctx)
	if err != nil {
		return err
	}
	active, err := r.active(raw)
	if err != nil || active {
		return err
	}
	return r.change(ctx, s.firewall, true, nil)
}
