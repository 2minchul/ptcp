package xfer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"
)

type FileMeta struct {
	Name  string // slash separated, relative to the destination directory
	Size  int64  `json:",omitempty"`
	MTime int64  `json:",omitempty"` // Unix ms: NTFS and APFS resolutions differ
	Mode  uint32 `json:",omitempty"` // 0 when the source has no Unix permissions
	Dir   bool   `json:",omitempty"`
}

// Source is a local file or directory queued for sending.
type Source struct {
	Meta FileMeta
	Path string
}

func chunks(size int64, chunk int) int {
	return int((size + int64(chunk) - 1) / int64(chunk))
}

// expand turns "~" and relative paths into absolute ones, relative to base.
func expand(p, base string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, p[1:]), nil
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p), nil
	}
	return filepath.Abs(filepath.Join(base, p))
}

// Scan lists everything under paths. A directory keeps its own name at the
// destination. Links and other special files are counted in skipped.
func Scan(paths []string, base string) (src []Source, skipped int, err error) {
	add := func(p, name string, fi fs.FileInfo) {
		m := FileMeta{Name: name, MTime: fi.ModTime().UnixMilli(), Dir: fi.IsDir()}
		if runtime.GOOS == "darwin" {
			// macOS may hand out decomposed names, which Windows shows as
			// separate Hangul letters.
			m.Name = norm.NFC.String(name)
		}
		if !m.Dir {
			m.Size = fi.Size()
		}
		if runtime.GOOS != "windows" {
			m.Mode = uint32(fi.Mode().Perm())
		}
		src = append(src, Source{m, p})
	}
	for _, arg := range paths {
		root, err := expand(arg, base)
		if err != nil {
			return nil, 0, err
		}
		fi, err := os.Stat(root)
		if err != nil {
			return nil, 0, err
		}
		name := filepath.Base(root)
		if !filepath.IsLocal(name) || name == "." {
			return nil, 0, fmt.Errorf("%s: name a file or folder, not a root", root)
		}
		if !fi.IsDir() {
			if !fi.Mode().IsRegular() {
				return nil, 0, fmt.Errorf("%s: not a regular file", root)
			}
			add(root, name, fi)
			continue
		}
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			if p != root && !d.IsDir() && !d.Type().IsRegular() ||
				strings.HasSuffix(p, partSuffix) || strings.HasSuffix(p, stateSuffix) {
				skipped++
				return nil
			}
			fi, err := os.Stat(p)
			if err != nil {
				return err
			}
			add(p, path.Join(name, filepath.ToSlash(rel)), fi)
			return nil
		})
		if err != nil {
			return nil, 0, err
		}
	}
	return src, skipped, nil
}

// localPath maps a name from the peer to a path under dir. Names come from
// the other machine, so nothing may escape dir.
func localPath(dir, name string) (string, error) {
	if runtime.GOOS == "windows" {
		name = windowsName(name)
	}
	p := filepath.FromSlash(name)
	if !filepath.IsLocal(p) || filepath.Clean(p) == "." {
		return "", fatal("refusing unsafe file name %q", name)
	}
	return filepath.Join(dir, p), nil
}

// windowsName replaces what Windows cannot store; macOS allows all of it.
func windowsName(name string) string {
	name = strings.Map(func(r rune) rune {
		if r < 32 || strings.ContainsRune(`<>:"\|?*`, r) {
			return '_'
		}
		return r
	}, name)
	parts := strings.Split(name, "/")
	for i, s := range parts {
		if s == "." || s == ".." {
			continue
		}
		if t := strings.TrimRight(s, ". "); t != s {
			s = t + strings.Repeat("_", len(s)-len(t))
		}
		if s != "" && !filepath.IsLocal(s) { // CON, NUL, COM1.txt, ...
			s = "_" + s
		}
		parts[i] = s
	}
	return strings.Join(parts, "/")
}

func fileDigest(p string, stop func() error) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 1<<20)
	for {
		if err := stop(); err != nil {
			return "", err
		}
		n, err := f.Read(buf)
		h.Write(buf[:n])
		if errors.Is(err, io.EOF) {
			return hex.EncodeToString(h.Sum(nil)), nil
		}
		if err != nil {
			return "", err
		}
	}
}

func applyMeta(p string, m FileMeta) error {
	if m.Mode != 0 && runtime.GOOS != "windows" {
		if err := os.Chmod(p, fs.FileMode(m.Mode).Perm()); err != nil {
			return err
		}
	}
	t := time.UnixMilli(m.MTime)
	return os.Chtimes(p, t, t)
}
