//go:build !linux

package core

func ProcessIdentity(int) (int, uint64)                 { return 0, 0 }
func ExternalProcessIdentity(int, string) (int, uint64) { return 0, 0 }
