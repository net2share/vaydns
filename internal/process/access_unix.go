//go:build unix

package process

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// AccessHint returns what to do about err, to be added to its message, if it is
// that of a file that another user owns. The container image runs as an ordinary
// user, and key files that root has made are only for root. Without its
// capabilities, root cannot open the files of others either.
func AccessHint(err error) string {
	var pathErr *fs.PathError
	uid := os.Geteuid()
	if !errors.Is(err, fs.ErrPermission) || !errors.As(err, &pathErr) {
		return ""
	}
	// The file, or the directory if there is no file or it cannot be seen.
	for _, name := range []string{pathErr.Path, filepath.Dir(pathErr.Path)} {
		info, err := os.Stat(name)
		if err != nil {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(stat.Uid) == uid {
			return ""
		}
		return hint(uid, int(stat.Uid), name, info.IsDir())
	}
	return ""
}

// hint is the text of AccessHint for a file of another user.
func hint(uid, owner int, name string, dir bool) string {
	switch {
	case uid == 0:
		return fmt.Sprintf(" (this runs as root without the right to open files of others, and %s belongs to user %d: run as that user (docker: --user %d), or add the capability DAC_OVERRIDE)", name, owner, owner)
	case dir:
		// The directory may be one that nobody should give away, as "/".
		name, _ = filepath.Abs(name)
		return fmt.Sprintf(" (this runs as user %d, and the directory %s belongs to user %d: use a directory of user %[1]d, or run as that user (docker: --user %[3]d))", uid, name, owner)
	}
	return fmt.Sprintf(" (this runs as user %d, and %s belongs to user %d: run \"chown %[1]d %[2]s\" as root, or run as that user (docker: --user %[3]d))", uid, name, owner)
}
