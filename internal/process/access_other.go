//go:build !unix

package process

// AccessHint has nothing to say where files have no numeric owners.
func AccessHint(error) string {
	return ""
}
