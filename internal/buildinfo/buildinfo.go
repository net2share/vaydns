// Package buildinfo finds the version of the running program.
package buildinfo

import (
	"cmp"
	"runtime/debug"
	"strings"
)

// Version returns linked, the version that the linker has put into the program. If there is none, it
// is that of the module, which go install and go build know, or "dev".
func Version(linked string) string {
	var module string
	if info, ok := debug.ReadBuildInfo(); ok {
		module = info.Main.Version
	}
	return choose(linked, module)
}

func choose(linked, module string) string {
	if linked == "" && module != "(devel)" {
		linked = strings.TrimPrefix(module, "v") // as in the programs of a release
	}
	return cmp.Or(linked, "dev")
}
