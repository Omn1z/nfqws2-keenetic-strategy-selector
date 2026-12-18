//go:build linux

package app

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func inspectNfqws2Stall(conf, procRoot string, queue int) nfqws2StallIdentity {
	pidFile := nfqws2ServicePIDPath(conf)
	if !nfqws2MainDaemonRunning(pidFile, procRoot, queue) {
		return nfqws2StallIdentity{}
	}
	pid, err := readNfqws2IdentityFile(pidFile, 64)
	if err != nil {
		return nfqws2StallIdentity{}
	}
	pidText := strings.TrimSpace(string(pid))
	root := filepath.Join(procRoot, pidText)
	argvWire, err := os.ReadFile(filepath.Join(root, "cmdline"))
	if err != nil {
		return nfqws2StallIdentity{}
	}
	argv := strings.Split(string(argvWire), "\x00")
	matchedQueue := false
	for i, arg := range argv {
		if arg == "--qnum="+strconv.Itoa(queue) || arg == "--qnum" && i+1 < len(argv) && argv[i+1] == strconv.Itoa(queue) {
			matchedQueue = true
		}
	}
	if !matchedQueue {
		return nfqws2StallIdentity{}
	}
	wchan, err := os.ReadFile(filepath.Join(root, "wchan"))
	if err != nil || strings.TrimSpace(string(wchan)) != "sock_alloc_send_pskb" {
		return nfqws2StallIdentity{}
	}
	queues, err := os.ReadFile(filepath.Join(procRoot, "net", "netfilter", "nfnetlink_queue"))
	if err != nil {
		return nfqws2StallIdentity{}
	}
	backlogged := false
	for _, line := range strings.Split(string(queues), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != strconv.Itoa(queue) {
			continue
		}
		n, err := strconv.Atoi(f[2])
		backlogged = err == nil && n >= 128
	}
	if !backlogged {
		return nfqws2StallIdentity{}
	}
	stat, err := os.ReadFile(filepath.Join(root, "stat"))
	if err != nil {
		return nfqws2StallIdentity{}
	}
	end := strings.LastIndexByte(string(stat), ')')
	if end < 0 {
		return nfqws2StallIdentity{}
	}
	fields := strings.Fields(string(stat[end+1:]))
	if len(fields) < 20 {
		return nfqws2StallIdentity{}
	}
	// fields starts at field 3 (state) in /proc/pid/stat.
	return nfqws2StallIdentity{pid: pidText, started: fields[19], userTicks: fields[11], systemTicks: fields[12]}
}
