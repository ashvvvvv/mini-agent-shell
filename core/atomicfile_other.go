//go:build !unix

package core

import "os"

func preserveFileOwner(_ string, _ os.FileInfo) error {
	return nil
}
