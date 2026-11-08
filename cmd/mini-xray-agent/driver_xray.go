//go:build !core_custom

package main

import (
	"mini-xray-agent/core"
	"mini-xray-agent/core/xray"
)

// activeDriver selects the proxy core implementation for the shell.
// To replace Xray with sing-box or another core, provide another file with
// a core.Driver implementation and build with `-tags core_custom` (or swap this import).
var activeDriver core.Driver = xray.NewDriver()
