//go:build !core_custom && !with_mieru

package main

import (
	"mini-xray-agent/core"
	"mini-xray-agent/core/xray"
)

// activeDriver selects the proxy core implementation for the shell.
// Build with `-tags with_mieru` to switch to the embedded Mieru core driver,
// or `-tags core_custom` to plug in another core.Driver implementation.
var activeDriver core.Driver = xray.NewDriver()
