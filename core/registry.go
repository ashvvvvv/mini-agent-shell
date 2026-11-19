package core

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

var (
	registryMu sync.RWMutex
	drivers    = map[string]Driver{}
	aliases    = map[string]string{}
)

// RegisterDriver registers an external-core sidecar adapter by its canonical name.
func RegisterDriver(d Driver, aliasNames ...string) {
	if d == nil {
		return
	}
	name := strings.ToLower(strings.TrimSpace(d.Name()))
	if name == "" {
		return
	}
	registryMu.Lock()
	drivers[name] = d
	for _, a := range aliasNames {
		if ak := strings.ToLower(strings.TrimSpace(a)); ak != "" && ak != name {
			aliases[ak] = name
		}
	}
	registryMu.Unlock()
}

// GetDriver looks up a registered external-core adapter by canonical name or alias.
func GetDriver(name string) (Driver, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	registryMu.RLock()
	if target, isAlias := aliases[key]; isAlias {
		key = target
	}
	d, ok := drivers[key]
	registryMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown core adapter %q (available: %s)", name, strings.Join(DriverNames(), ", "))
	}
	return d, nil
}

// DriverNames returns the sorted list of registered external-core adapter names.
func DriverNames() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	names := make([]string, 0, len(drivers))
	for k := range drivers {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
