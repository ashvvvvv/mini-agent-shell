//go:build unix

package mita

import (
	"errors"
	"syscall"
)

func isReadOnlyFS(err error) bool {
	return errors.Is(err, syscall.EROFS)
}
