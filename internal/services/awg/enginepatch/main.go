// Command enginepatch stages the Linux UDP reply fix for both server and router.
// It also runs standalone on the VPS, so use only the standard library.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const oldSplit = `			msgs[n].N = copied
			msgs[n].Addr = msg.Addr
			start = end`

const newSplit = `			msgs[n].N = copied
			msgs[n].Addr = msg.Addr
			// Preserve IP_PKTINFO/IPV6_PKTINFO across the GRO batch move.
			// The receive path uses it to send from the destination of the
			// request. Even one non-coalesced datagram is moved on this path.
			if n != i {
				msgs[n].OOB = append(msgs[n].OOB[:0], msg.OOB[:msg.NN]...)
				msgs[n].NN = msg.NN
			}
			start = end`

type overlay struct{ Replace map[string]string }

func prepare(source, output, base string) (string, error) {
	source, err := filepath.Abs(source)
	if err != nil {
		return "", err
	}
	output, err = filepath.Abs(output)
	if err != nil {
		return "", err
	}
	if rel, e := filepath.Rel(source, output); e == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("overlay must be outside engine checkout")
	}
	plan := overlay{Replace: map[string]string{}}
	if base != "" {
		data, e := os.ReadFile(base)
		if e != nil {
			return "", e
		}
		if e = json.Unmarshal(data, &plan); e != nil || plan.Replace == nil {
			return "", fmt.Errorf("invalid base overlay")
		}
	}
	original := filepath.Join(source, "conn", "bind_std.go")
	if _, ok := plan.Replace[original]; ok {
		return "", fmt.Errorf("base overlay already changes conn/bind_std.go")
	}
	data, err := os.ReadFile(original)
	if err != nil {
		return "", err
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.Count(text, oldSplit) != 1 || !strings.Contains(text, "func splitCoalescedMessages(") {
		return "", fmt.Errorf("unexpected UDP split implementation, review upstream before building")
	}
	if err = os.MkdirAll(output, 0755); err != nil {
		return "", err
	}
	patched := filepath.Join(output, "reply_bind_std.go")
	if err = os.WriteFile(patched, []byte(strings.Replace(text, oldSplit, newSplit, 1)), 0644); err != nil {
		return "", err
	}
	plan.Replace[original] = patched
	encoded, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return "", err
	}
	path := filepath.Join(output, "overlay.json")
	return path, os.WriteFile(path, append(encoded, '\n'), 0644)
}

func main() {
	source := flag.String("source", "", "pinned engine source")
	output := flag.String("output", "", "overlay directory")
	base := flag.String("base", "", "optional router memory overlay")
	flag.Parse()
	if *source == "" || *output == "" {
		flag.Usage()
		os.Exit(2)
	}
	path, err := prepare(*source, *output, *base)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(path)
}
