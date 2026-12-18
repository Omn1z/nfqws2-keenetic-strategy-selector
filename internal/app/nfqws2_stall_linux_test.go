//go:build linux

package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInspectNfqws2StallRequiresMainQueueAndBlockedRawsend(t *testing.T) {
	for _, tc := range []struct {
		name, argv, wchan, queue string
		want                     bool
	}{
		{"observed deadlock", "/usr/bin/nfqws2\x00--qnum=300\x00", "sock_alloc_send_pskb", "300 999 1433 2 65531 0 0 70 1", true},
		{"normal receive", "/usr/bin/nfqws2\x00--qnum=300\x00", "__skb_wait_for_more_packets", "300 999 1433 2 65531 0 0 70 1", false},
		{"brief send wait", "/usr/bin/nfqws2\x00--qnum=300\x00", "sock_alloc_send_pskb", "300 999 1 2 65531 0 0 70 1", false},
		{"other queue", "/usr/bin/nfqws2\x00--qnum=300\x00", "sock_alloc_send_pskb", "301 999 1433 2 65531 0 0 70 1", false},
		{"sandbox", "/usr/bin/nfqws2\x00--qnum=300\x00--writable=/tmp/nfqws2-strategy/w0\x00", "sock_alloc_send_pskb", "300 999 1433 2 65531 0 0 70 1", false},
		{"panel pid", "/usr/bin/nfqws2-strategy\x00--qnum=300\x00", "sock_alloc_send_pskb", "300 999 1433 2 65531 0 0 70 1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			conf := filepath.Join(root, "nfqws2.conf")
			proc := filepath.Join(root, "proc")
			fields := make([]string, 20)
			for i := range fields {
				fields[i] = "0"
			}
			fields[0] = "S"
			fields[11], fields[12] = "33", "7"
			fields[19] = "123456"
			files := map[string]string{
				nfqws2ServicePIDPath(conf):                                 "1234\n",
				filepath.Join(proc, "1234", "cmdline"):                     tc.argv,
				filepath.Join(proc, "1234", "wchan"):                       tc.wchan,
				filepath.Join(proc, "1234", "stat"):                        "1234 (nfqws2) " + strings.Join(fields, " "),
				filepath.Join(proc, "net", "netfilter", "nfnetlink_queue"): tc.queue,
			}
			for path, value := range files {
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			got := inspectNfqws2Stall(conf, proc, 300)
			if (got.pid != "") != tc.want {
				t.Fatalf("got %+v, want stalled=%v", got, tc.want)
			}
			if tc.want && (got.started != "123456" || got.userTicks != "33" || got.systemTicks != "7") {
				t.Fatalf("missing process identity or progress counters: %+v", got)
			}
		})
	}
}
