//go:build with_mieru && !core_custom

package main

import (
	"mini-xray-agent/core"
	"mini-xray-agent/core/mieru"
)

// activeDriver binds the shell to the lightweight embedded enfein/mieru/v3 core
// when built with `-tags with_mieru` (zero xray-core dependency).
var activeDriver core.Driver = mieru.NewDriver()
