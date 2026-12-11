package nfqws2

import _ "embed"

// Select the installed HTTPS downloader in the package manager's child PATH.
// The same helper is included in the shell installer and bootstrap; no global
// BusyBox applet, repository, or certificate setting is changed.
//
//go:embed scripts/opkg-https.sh
var opkgHTTPSHelpers string
