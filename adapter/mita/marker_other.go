//go:build !unix

package mita

func isReadOnlyFS(error) bool {
	return false
}
