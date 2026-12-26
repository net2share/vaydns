package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/net2share/vaydns/noise"
)

// keyFile is one of the two files that -gen-key writes: in place through f, or
// by a replacement.
type keyFile struct {
	name        string
	perm        os.FileMode // of a new file
	key         []byte
	f           *os.File
	replacement *replacement
	created     bool // by open
	changed     bool // a file that stays holds the new key
}

// mismatch adds to err that the two key files do not belong together, if only
// one of them holds its new key.
func mismatch(err error, pubFile, privFile *keyFile) error {
	if pubFile.name == "" || privFile.name == "" || pubFile.changed == privFile.changed {
		return err
	}
	changed, other := pubFile, privFile
	if privFile.changed {
		changed, other = privFile, pubFile
	}
	if other.created { // and deleted again
		return fmt.Errorf("%w; %s has a new key, but %s was not saved: run -gen-key -force again", err, changed.name, other.name)
	}
	return fmt.Errorf("%w; %s and %s no longer match: only %[4]s has its new key; run -gen-key -force again, or use the public key that the server logs when it starts", err, pubFile.name, privFile.name, changed.name)
}

// discard closes what is left open and removes what was not used.
func (k *keyFile) discard() {
	if k.f != nil {
		k.f.Close()
	}
	if k.replacement != nil {
		os.Remove(k.replacement.temp) // gone after commit
	}
}

// replacement is a new key file that is to take the place of target.
type replacement struct {
	temp, target string
	info         os.FileInfo // of the file that is there
	content      []byte
}

// keyLine returns the content of a key file.
func keyLine(key []byte) []byte {
	var line bytes.Buffer
	noise.WriteKey(&line, key) // a buffer takes it all
	return line.Bytes()
}

// replaceKeyFiles puts the new files in the places of the old ones, the public
// key first. If the private key then cannot be replaced, the old public key is
// put back.
func replaceKeyFiles(pubFile, privFile *keyFile) error {
	// The way back is written before anything changes, while there is room.
	var back *replacement
	if pubFile.replacement != nil && privFile.replacement != nil {
		var err error
		if back, err = pubFile.replacement.wayBack(pubFile.name); err != nil {
			return err
		}
	}
	if back != nil {
		defer os.Remove(back.temp) // gone after commit
	}
	if pubFile.replacement != nil {
		if err := pubFile.replacement.commit(); err != nil {
			return err
		}
		pubFile.changed = true
	}
	if privFile.replacement == nil {
		return nil
	}
	err := privFile.replacement.commit()
	if err != nil && back != nil && back.commit() == nil {
		pubFile.changed = false
	}
	return err
}

// prepareReplacement writes content to a new file beside the one that filename
// names, with the same owner and mode, so that the old key stays whole until the
// new one is. That also replaces a file that its owner cannot write to, as
// private keys are.
//
// It returns nil and no error if filename has to be written in place: it is no
// regular file or a standard stream, or such a new file is not allowed here.
//
// Who controls the directory can change what is in it at any time. So nothing
// that is done with the new file goes by its name but the rename and the removal,
// which work on the entry of the directory and follow no link.
func prepareReplacement(filename string, content []byte) (*replacement, error) {
	target := filename
	if link, err := os.Lstat(filename); err == nil && link.Mode()&os.ModeSymlink != 0 {
		if target, err = filepath.EvalSymlinks(filename); err != nil { // the link stays
			return nil, nil
		}
	}
	// Of the very file that is replaced, not of what a link leads to by now.
	info, err := os.Lstat(target)
	if err != nil || !info.Mode().IsRegular() || isStandardStream(info) {
		return nil, nil
	}
	return writeReplacement(filename, target, info, content)
}

// wayBack prepares to put the file that r replaces back. It returns nil if that
// file cannot be read.
func (r *replacement) wayBack(filename string) (*replacement, error) {
	// A link that has taken its place meanwhile could lead to a secret.
	f, err := os.OpenFile(r.target, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !os.SameFile(info, r.info) {
		return nil, nil
	}
	const limit = 1 << 20 // much more than any key file has
	old, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil || len(old) == limit {
		return nil, nil
	}
	return writeReplacement(filename, r.target, r.info, old)
}

// writeReplacement writes content to a new file beside target, with the owner and
// mode in info. It returns nil and no error where no such file can be made.
func writeReplacement(filename, target string, info os.FileInfo, content []byte) (*replacement, error) {
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	r := &replacement{filepath.Join(filepath.Dir(target), ".key-"+hex.EncodeToString(random[:])), target, info, content}
	// A new file would not have the ACL of the old one, and the mode alone can
	// let more users read it than the ACL did.
	if acl, err := hasACL(target); err != nil {
		return nil, fmt.Errorf("reading the ACL of %s: %w", filename, err)
	} else if acl {
		return nil, fmt.Errorf("%s has an ACL, which a new file would not keep: remove it with \"setfacl -b %[1]s\", and set it again afterwards", filename)
	}
	// Only for the owner until it has its group.
	f, err := os.OpenFile(r.temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm()&0700)
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EROFS) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if keepOwner(f, info) != nil { // the file of another user
		f.Close()
		os.Remove(r.temp)
		return nil, nil
	}
	// The directory may give new files an ACL of its own, which the mode
	// below would open for others.
	err = removeACL(f)
	if err == nil {
		err = f.Chmod(info.Mode().Perm())
	}
	if err == nil {
		_, err = f.Write(content)
	}
	if err == nil {
		err = f.Sync()
	}
	if err2 := f.Close(); err == nil {
		err = err2
	}
	if err != nil {
		os.Remove(r.temp)
		return nil, fmt.Errorf("writing the new %s: %w", filename, err)
	}
	return r, nil
}

// commit puts the new file in the place of the old one.
func (r *replacement) commit() error {
	err := replaceFile(r.temp, r.target)
	if errors.Is(err, syscall.EBUSY) {
		// The file is a mount of its own, as in a container.
		f, openErr := os.OpenFile(r.target, os.O_RDWR|noFollow, 0)
		if openErr != nil {
			return openErr
		}
		return writeKeyContent(f, r.content)
	}
	return err
}

// isStandardStream reports whether info is of the file that standard input,
// output or error goes to, which must stay the same file.
func isStandardStream(info os.FileInfo) bool {
	for _, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
		if stream, err := f.Stat(); err == nil && os.SameFile(info, stream) {
			return true
		}
	}
	return false
}
