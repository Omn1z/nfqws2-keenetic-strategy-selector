package nfqws2

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOPKGHTTPSHelperMatchesInstallers(t *testing.T) {
	for _, name := range []string{"bootstrap", "install", "update"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "packaging", name+".sh"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), opkgHTTPSHelpers) {
			t.Fatalf("%s.sh does not use the embedded opkg HTTPS helper", name)
		}
	}
}

func TestOPKGHTTPSDownloaderSelection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("router shell and symlink behavior is tested on Linux")
	}
	for _, tc := range []struct {
		name, mode, fail, downloader, calls string
		wantError                           bool
	}{
		{"BusyBox first in PATH", "https", "", "gnu", "update\ninstall nfqws2-keenetic\n", false},
		{"native downloader without GNU", "nossl", "", "native", "update\ninstall nfqws2-keenetic\n", false},
		{"broken GNU loader", "loader", "", "native", "update\ninstall nfqws2-keenetic\n", false},
		{"feed failure stops installation", "https", "update", "", "update\n", true},
		{"package failure is returned", "https", "install", "gnu", "update\ninstall nfqws2-keenetic\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin, gnu := filepath.Join(dir, "native bin"), filepath.Join(dir, "gnu bin")
			for _, path := range []string{bin, gnu} {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			write := func(path, script string) {
				t.Helper()
				if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			// Use /bin/sh on Linux CI, and the same shell on Entware when the
			// test binary runs on a router without a firmware /bin/sh applet.
			sh, err := exec.LookPath("sh")
			if err != nil {
				t.Fatal(err)
			}
			write(filepath.Join(gnu, "wget"), `if [ "$1" = --version ]; then
  [ "$N2S_TEST_WGET_MODE" != loader ] || exit 127
  printf 'GNU Wget 1.24\n'
  if [ "$N2S_TEST_WGET_MODE" = https ]; then echo '+https'; else echo '-https'; fi
  exit 0
fi
printf 'gnu\n' >> "$N2S_TEST_DOWNLOADS"
`)
			write(filepath.Join(bin, "wget"), `if [ "$1" = --version ]; then echo 'BusyBox'; exit 1; fi
printf 'native\n' >> "$N2S_TEST_DOWNLOADS"
`)
			write(filepath.Join(bin, "opkg"), `printf '%s\n' "$*" >> "$N2S_TEST_CALLS"
[ "$1" != "$N2S_TEST_FAIL" ] || exit 73
wget -q -O /dev/null https://feed.invalid/Packages.gz
`)
			// Replace only the fixture shebangs; the helper itself is unmodified.
			for _, path := range []string{filepath.Join(gnu, "wget"), filepath.Join(bin, "wget"), filepath.Join(bin, "opkg")} {
				data, _ := os.ReadFile(path)
				data = []byte(strings.Replace(string(data), "#!/bin/sh", "#!"+sh, 1))
				if err := os.WriteFile(path, data, 0700); err != nil {
					t.Fatal(err)
				}
			}
			script, _ := nfqws2InstallCommand(filepath.Join(bin, "opkg"), "nfqws2-keenetic", false)
			cmd := exec.Command(sh, "-c", script)
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"),
				"TMPDIR="+dir, "N2S_ENTWARE_WGET="+filepath.Join(gnu, "wget"),
				"N2S_TEST_WGET_MODE="+tc.mode, "N2S_TEST_FAIL="+tc.fail,
				"N2S_TEST_CALLS="+filepath.Join(dir, "calls"), "N2S_TEST_DOWNLOADS="+filepath.Join(dir, "downloads"))
			output, err := cmd.CombinedOutput()
			if (err != nil) != tc.wantError {
				t.Fatalf("error = %v, output: %s", err, output)
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if string(calls) != tc.calls {
				t.Fatalf("package operations = %q, want %q", calls, tc.calls)
			}
			downloads, _ := os.ReadFile(filepath.Join(dir, "downloads"))
			if tc.downloader != "" && !strings.Contains(string(downloads), tc.downloader+"\n") {
				t.Fatalf("wrong downloader: %q, want %s", downloads, tc.downloader)
			}
			if other := strings.ReplaceAll(string(downloads), tc.downloader+"\n", ""); other != "" {
				t.Fatalf("unexpected downloader: %q", other)
			}
			if paths, _ := filepath.Glob(filepath.Join(dir, "n2s-opkg-https.*")); len(paths) != 0 {
				t.Fatalf("temporary downloader paths leaked: %v", paths)
			}
			if info, err := os.Lstat(filepath.Join(bin, "wget")); err != nil || !info.Mode().IsRegular() {
				t.Fatalf("native downloader was replaced: %v", err)
			}
		})
	}
}
