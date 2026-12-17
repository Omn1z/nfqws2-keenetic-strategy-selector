package awg

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
)

func TestStatusUsesOnlyPinnedBackupsOnDialFailure(t *testing.T) {
	pool := []string{"192.0.2.1:51820", "192.0.2.2:443", "192.0.2.2:51820", "192.0.2.3:51820"}
	for _, tc := range []struct {
		name, host, pin string
		authFailure     bool
		want            []string
	}{
		{"same pinned server", "192.0.2.1", "pinned", false, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}},
		{"first use", "192.0.2.1", "", false, []string{"192.0.2.1"}},
		{"separate SSH host", "192.0.2.10", "pinned", false, []string{"192.0.2.10"}},
		{"handshake rejected", "192.0.2.1", "pinned", true, []string{"192.0.2.1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			dial := func(_ context.Context, c Credentials) (runner, string, error) {
				if c.KnownKey != tc.pin || c.Port != 2222 {
					t.Fatal("management identity or port changed")
				}
				got = append(got, c.Host)
				if tc.authFailure {
					return nil, "", errors.New("host key mismatch")
				}
				if c.Host == "192.0.2.3" {
					return &fakeRunner{}, "", nil
				}
				return nil, "", &net.OpError{Op: "dial", Err: errors.New("timeout")}
			}
			_, err := dialStatus(context.Background(), dial, Credentials{Host: tc.host, KnownKey: tc.pin, Port: 2222}, pool)
			if (err == nil) != (len(tc.want) == 3) || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("status on %v: %v", got, err)
			}
		})
	}
}
