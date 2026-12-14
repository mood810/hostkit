package main

// Phase 2 (continued): chunked uploads, directory sizes and archives.
//
// The same confinement rules as files.go apply: every path is resolved and
// checked against FILE_ROOTS, credential files are refused, and nothing is
// written outside the resolved destination.

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	fileMaxUpload       = 256 << 20
	uploadStagingPrefix = ".edgicode-upload-"
	uploadStaleAfter    = 24 * time.Hour
	archiveMaxBytes     = 1 << 30 // uncompressed bytes read or written
	archiveMaxEntries   = 50000
	dirSizeMaxNodes     = 1_000_000
)

type fpUpload struct {
	Path          string `json:"path"`
	UploadID      string `json:"upload_id"`
	Offset        int64  `json:"offset"`
	ContentBase64 string `json:"content_base64"`
	Final         bool   `json:"final,omitempty"`
	TotalSize     int64  `json:"total_size,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	Overwrite     bool   `json:"overwrite,omitempty"`
	IfMatchSHA256 string `json:"if_match_sha256,omitempty"`
}

type fpArchive struct {
	Sources   []string `json:"sources"`
	Dest      string   `json:"dest"`
	Format    string   `json:"format"`
	Overwrite bool     `json:"overwrite,omitempty"`
}

type fpExtract struct {
	Path      string `json:"path"`
	Dest      string `json:"dest"`
	Overwrite bool   `json:"overwrite,omitempty"`
}

var uploadIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

// cleanStaleUploads removes abandoned staging files in dir.
func cleanStaleUploads(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), uploadStagingPrefix) {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() && time.Since(fi.ModTime()) > uploadStaleAfter {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func runFileUpload(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p fpUpload
	if err := decodeParams(params, &p); err != nil {
		return opResult{}, err
	}
	if !uploadIDPattern.MatchString(p.UploadID) {
		return opResult{}, errors.New("invalid upload_id")
	}
	data, err := base64.StdEncoding.DecodeString(p.ContentBase64)
	if err != nil {
		return opResult{}, errors.New("content_base64 is not valid base64")
	}
	if len(data) > fileMaxWrite {
		return opResult{}, fmt.Errorf("chunk exceeds %d bytes", fileMaxWrite)
	}
	if p.Offset < 0 || p.Offset+int64(len(data)) > fileMaxUpload {
		return opResult{}, fmt.Errorf("uploads are limited to %d bytes", fileMaxUpload)
	}
	c := newFSCtxW(cfg)
	r, err := c.resolveLeaf(p.Path)
	if err != nil {
		return opResult{}, err
	}
	dir := filepath.Dir(r.Local)
	staging := filepath.Join(dir, uploadStagingPrefix+p.UploadID)

	if p.Offset == 0 {
		cleanStaleUploads(dir)
		if fi, err := os.Lstat(staging); err == nil && !fi.Mode().IsRegular() {
			return opResult{}, errors.New("upload staging path is not a regular file")
		}
		f, err := os.OpenFile(staging, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return opResult{}, friendlyFSError(err)
		}
		_, werr := f.Write(data)
		cerr := f.Close()
		if werr != nil || cerr != nil {
			os.Remove(staging)
			return opResult{}, friendlyFSError(errors.Join(werr, cerr))
		}
	} else {
		fi, err := os.Lstat(staging)
		if err != nil {
			return opResult{}, errors.New("upload not found (it may have expired); restart the upload")
		}
		if !fi.Mode().IsRegular() {
			return opResult{}, errors.New("upload staging path is not a regular file")
		}
		switch fi.Size() {
		case p.Offset:
			f, err := os.OpenFile(staging, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				return opResult{}, friendlyFSError(err)
			}
			_, werr := f.Write(data)
			cerr := f.Close()
			if werr != nil || cerr != nil {
				return opResult{}, friendlyFSError(errors.Join(werr, cerr))
			}
		case p.Offset + int64(len(data)):
			// Duplicate delivery of a chunk already written; accept idempotently.
		default:
			return opResult{}, fmt.Errorf("chunk offset %d does not match the %d bytes received so far", p.Offset, fi.Size())
		}
	}
	if !p.Final {
		return opResult{Output: fmt.Sprintf("received %d bytes at offset %d for %s", len(data), p.Offset, r.Logical),
			Result: map[string]any{"path": r.Logical, "received": p.Offset + int64(len(data)), "final": false}}, nil
	}

	fail := func(err error) (opResult, error) { os.Remove(staging); return opResult{}, err }
	fi, err := os.Lstat(staging)
	if err != nil {
		return fail(friendlyFSError(err))
	}
	if fi.Size() != p.TotalSize {
		return fail(fmt.Errorf("upload incomplete: expected %d bytes, received %d", p.TotalSize, fi.Size()))
	}
	sum, err := hashFile(ctx, staging)
	if err != nil {
		return fail(err)
	}
	if p.SHA256 != "" && !strings.EqualFold(sum, p.SHA256) {
		return fail(errors.New("upload corrupted: SHA-256 does not match"))
	}
	mode := fs.FileMode(0o644)
	uid, gid, haveOwner := -1, -1, false
	existing, statErr := os.Lstat(r.Local)
	switch {
	case statErr == nil:
		if !existing.Mode().IsRegular() {
			return fail(errors.New("target is a directory, symlink or special file"))
		}
		if p.IfMatchSHA256 != "" {
			cur, err := hashFile(ctx, r.Local)
			if err != nil {
				return fail(err)
			}
			if !strings.EqualFold(cur, p.IfMatchSHA256) {
				return fail(errors.New("conflict: the file was modified on the server since you opened it"))
			}
		} else if !p.Overwrite {
			return fail(errors.New("a file with that name already exists"))
		}
		mode = existing.Mode().Perm() | toFileMode(specialBits(existing.Mode()))&^fs.ModePerm
		uid, gid, haveOwner = fileOwner(existing)
	case errors.Is(statErr, fs.ErrNotExist):
		if p.IfMatchSHA256 != "" {
			return fail(errors.New("the file no longer exists (it was deleted since you opened it)"))
		}
	default:
		return fail(friendlyFSError(statErr))
	}
	if f, err := os.OpenFile(staging, os.O_WRONLY, 0); err == nil {
		_ = f.Sync()
		f.Close()
	}
	if err := os.Chmod(staging, mode); err != nil {
		return fail(friendlyFSError(err))
	}
	if haveOwner && os.Geteuid() == 0 {
		_ = os.Lchown(staging, uid, gid)
	}
	if statErr != nil {
		// link(2) refuses to replace a file created concurrently.
		if err := os.Link(staging, r.Local); err != nil {
			return fail(friendlyFSError(err))
		}
		os.Remove(staging)
	} else if err := os.Rename(staging, r.Local); err != nil {
		return fail(friendlyFSError(err))
	}
	syncDir(dir)
	return opResult{Output: fmt.Sprintf("uploaded %d bytes to %s", p.TotalSize, r.Logical),
		Result: map[string]any{"path": r.Logical, "size": p.TotalSize, "sha256": sum, "final": true, "created": statErr != nil}}, nil
}

// ---------------------------------------------------------------------------

func runFileDirSize(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	var p fpPath
	if err := decodeParams(params, &p); err != nil {
		return opResult{}, err
	}
	c := newFSCtx(cfg)
	r, err := c.resolveFollow(p.Path)
	if err != nil {
		return opResult{}, err
	}
	var size, files, dirs, other, skipped int64
	nodes, truncated := 0, false
	err = filepath.WalkDir(r.Local, func(pth string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			skipped++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if pth != r.Local && sensitive(c.logical(pth)) {
			skipped++
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		nodes++
		if nodes > dirSizeMaxNodes {
			truncated = true
			return fs.SkipAll
		}
		if nodes%20000 == 0 {
			progress(50, fmt.Sprintf("scanned %d entries", nodes))
		}
		switch {
		case d.IsDir():
			if pth != r.Local {
				dirs++
			}
		case d.Type().IsRegular():
			files++
			if fi, err := d.Info(); err == nil {
				size += fi.Size()
			}
		default:
			other++
		}
		return nil
	})
	if err != nil {
		return opResult{}, err
	}
	res := map[string]any{"path": r.Logical, "size": size, "files": files, "dirs": dirs, "other": other, "skipped": skipped, "truncated": truncated}
	return opResult{Output: fmt.Sprintf("%s: %d bytes in %d files, %d folders", r.Logical, size, files, dirs), Result: res}, nil
}

// ---------------------------------------------------------------------------
// Archive creation

type archiveWriter interface {
	addDir(name string, fi fs.FileInfo) error
	addFile(name string, fi fs.FileInfo, r io.Reader) error
	addSymlink(name, target string, fi fs.FileInfo) error
	Close() error
}

type tarArchive struct {
	tw *tar.Writer
	gz *gzip.Writer
}

func (a *tarArchive) header(name string, fi fs.FileInfo, link string) (*tar.Header, error) {
	h, err := tar.FileInfoHeader(fi, link)
	if err != nil {
		return nil, err
	}
	h.Name = name
	h.Uname, h.Gname = "", ""
	return h, nil
}
func (a *tarArchive) addDir(name string, fi fs.FileInfo) error {
	h, err := a.header(name+"/", fi, "")
	if err != nil {
		return err
	}
	return a.tw.WriteHeader(h)
}
func (a *tarArchive) addFile(name string, fi fs.FileInfo, r io.Reader) error {
	h, err := a.header(name, fi, "")
	if err != nil {
		return err
	}
	if err := a.tw.WriteHeader(h); err != nil {
		return err
	}
	_, err = io.CopyN(a.tw, r, fi.Size())
	return err
}
func (a *tarArchive) addSymlink(name, target string, fi fs.FileInfo) error {
	h, err := a.header(name, fi, target)
	if err != nil {
		return err
	}
	return a.tw.WriteHeader(h)
}
func (a *tarArchive) Close() error {
	err := a.tw.Close()
	if a.gz != nil {
		err = errors.Join(err, a.gz.Close())
	}
	return err
}

type zipArchive struct{ zw *zip.Writer }

func (a *zipArchive) addDir(name string, fi fs.FileInfo) error {
	h, err := zip.FileInfoHeader(fi)
	if err != nil {
		return err
	}
	h.Name = name + "/"
	_, err = a.zw.CreateHeader(h)
	return err
}
func (a *zipArchive) addFile(name string, fi fs.FileInfo, r io.Reader) error {
	h, err := zip.FileInfoHeader(fi)
	if err != nil {
		return err
	}
	h.Name, h.Method = name, zip.Deflate
	w, err := a.zw.CreateHeader(h)
	if err != nil {
		return err
	}
	_, err = io.CopyN(w, r, fi.Size())
	return err
}
func (a *zipArchive) addSymlink(string, string, fs.FileInfo) error { return errSkip }
func (a *zipArchive) Close() error                                 { return a.zw.Close() }

var errSkip = errors.New("skipped")

func runFileArchive(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	var p fpArchive
	if err := decodeParams(params, &p); err != nil {
		return opResult{}, err
	}
	if len(p.Sources) == 0 || len(p.Sources) > 200 {
		return opResult{}, errors.New("sources must list 1 to 200 paths")
	}
	if p.Format != "zip" && p.Format != "tar" && p.Format != "tar.gz" {
		return opResult{}, errors.New("format must be zip, tar or tar.gz")
	}
	c := newFSCtxW(cfg)
	dest, err := c.resolveLeaf(p.Dest)
	if err != nil {
		return opResult{}, fmt.Errorf("dest: %v", err)
	}
	srcs := make([]resolved, 0, len(p.Sources))
	names := map[string]bool{}
	rc := newFSCtx(cfg) // sources are only read; read-only roots may be archived
	for _, s := range p.Sources {
		r, err := rc.resolveLeaf(s)
		if err != nil {
			return opResult{}, fmt.Errorf("%s: %v", s, err)
		}
		if within(dest.Local, r.Local) {
			return opResult{}, errors.New("the archive cannot be created inside one of its sources")
		}
		fi, err := os.Lstat(r.Local)
		if err != nil {
			return opResult{}, fmt.Errorf("%s: %v", s, friendlyFSError(err))
		}
		if fi.IsDir() {
			if err := c.checkTree(ctx, r.Local); err != nil {
				return opResult{}, fmt.Errorf("%s: %v", s, err)
			}
		}
		base := filepath.Base(r.Local)
		if names[base] {
			return opResult{}, fmt.Errorf("two sources are both named %q", base)
		}
		names[base] = true
		srcs = append(srcs, r)
	}
	if _, err := os.Lstat(dest.Local); err == nil && !p.Overwrite {
		return opResult{}, errors.New("destination already exists")
	}
	dir := filepath.Dir(dest.Local)
	tmp, err := os.CreateTemp(dir, ".edgicode-archive-*")
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	bw := bufio.NewWriterSize(tmp, 256<<10)
	var aw archiveWriter
	switch p.Format {
	case "zip":
		aw = &zipArchive{zw: zip.NewWriter(bw)}
	case "tar":
		aw = &tarArchive{tw: tar.NewWriter(bw)}
	default:
		gz := gzip.NewWriter(bw)
		aw = &tarArchive{tw: tar.NewWriter(gz), gz: gz}
	}
	var total, files, entries, skipped int64
	for _, src := range srcs {
		prefix := filepath.Dir(src.Local)
		err := filepath.WalkDir(src.Local, func(pth string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				return friendlyFSError(err)
			}
			if pth == tmpName {
				return nil
			}
			entries++
			if entries > archiveMaxEntries {
				return fmt.Errorf("more than %d entries", archiveMaxEntries)
			}
			rel, _ := filepath.Rel(prefix, pth)
			name := filepath.ToSlash(rel)
			fi, err := d.Info()
			if err != nil {
				return friendlyFSError(err)
			}
			switch {
			case d.IsDir():
				return aw.addDir(name, fi)
			case d.Type()&fs.ModeSymlink != 0:
				target, err := os.Readlink(pth)
				if err != nil {
					return friendlyFSError(err)
				}
				if err := aw.addSymlink(name, target, fi); errors.Is(err, errSkip) {
					skipped++
					return nil
				} else {
					return err
				}
			case d.Type().IsRegular():
				total += fi.Size()
				if total > archiveMaxBytes {
					return fmt.Errorf("sources exceed %d bytes", archiveMaxBytes)
				}
				f, err := os.Open(pth)
				if err != nil {
					return friendlyFSError(err)
				}
				defer f.Close()
				files++
				if files%200 == 0 {
					progress(int(min(90, 10+total*80/archiveMaxBytes)), fmt.Sprintf("added %d files", files))
				}
				return aw.addFile(name, fi, &ctxReader{ctx: ctx, r: f})
			default:
				skipped++
				return nil
			}
		})
		if err != nil {
			tmp.Close()
			return opResult{}, err
		}
	}
	if err := errors.Join(aw.Close(), bw.Flush(), tmp.Sync(), tmp.Close()); err != nil {
		return opResult{}, friendlyFSError(err)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return opResult{}, friendlyFSError(err)
	}
	if p.Overwrite {
		err = os.Rename(tmpName, dest.Local)
	} else {
		err = os.Link(tmpName, dest.Local)
	}
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	syncDir(dir)
	st, _ := os.Stat(dest.Local)
	var size int64
	if st != nil {
		size = st.Size()
	}
	return opResult{Output: fmt.Sprintf("created %s (%d files, %d bytes)", dest.Logical, files, size),
		Result: map[string]any{"path": dest.Logical, "format": p.Format, "files": files, "input_bytes": total, "size": size, "skipped": skipped}}, nil
}

// ---------------------------------------------------------------------------
// Archive extraction

type extractor struct {
	ctx       context.Context
	c         *fsCtx
	destLocal string // resolved destination directory
	overwrite bool
	written   int64
	files     int64
	dirs      int64
	skipped   int64
	entries   int64
}

// target validates an archive entry name and returns its local path.
func (x *extractor) target(name string) (string, error) {
	name = strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(name, "/") || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("refusing absolute entry %q", name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return "", fmt.Errorf("refusing entry %q that escapes the destination", name)
		}
	}
	clean := path.Clean("/" + name)
	if clean == "/" {
		return "", errSkip
	}
	local := filepath.Join(x.destLocal, filepath.FromSlash(clean))
	if !within(local, x.destLocal) {
		return "", fmt.Errorf("refusing entry %q that escapes the destination", name)
	}
	if sensitive(x.c.logical(local)) {
		return "", fmt.Errorf("refusing to write blocked path %q", name)
	}
	return local, nil
}

// ensureParent creates the parent directories of local and verifies that no
// existing symlink redirects them outside the destination.
func (x *extractor) ensureParent(local string) error {
	parent := filepath.Dir(local)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return friendlyFSError(err)
	}
	real, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return friendlyFSError(err)
	}
	if !within(real, x.destLocal) {
		return errors.New("an existing symlink inside the destination points outside it")
	}
	return nil
}

func (x *extractor) count() error {
	x.entries++
	if x.entries > archiveMaxEntries {
		return fmt.Errorf("archive has more than %d entries", archiveMaxEntries)
	}
	return x.ctx.Err()
}

func (x *extractor) dir(name string) error {
	local, err := x.target(name)
	if errors.Is(err, errSkip) {
		return nil
	} else if err != nil {
		return err
	}
	if err := x.ensureParent(local); err != nil {
		return err
	}
	if fi, err := os.Lstat(local); err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("%q exists and is not a folder", name)
		}
		return nil
	}
	if err := os.Mkdir(local, 0o755); err != nil {
		return friendlyFSError(err)
	}
	x.dirs++
	return nil
}

func (x *extractor) file(name string, mode fs.FileMode, r io.Reader) error {
	local, err := x.target(name)
	if errors.Is(err, errSkip) {
		return nil
	} else if err != nil {
		return err
	}
	if err := x.ensureParent(local); err != nil {
		return err
	}
	if fi, err := os.Lstat(local); err == nil {
		if !x.overwrite {
			return fmt.Errorf("%q already exists (enable overwrite)", name)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%q exists and is not a regular file", name)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(local), ".edgicode-extract-*")
	if err != nil {
		return friendlyFSError(err)
	}
	tmpName := tmp.Name()
	remaining := archiveMaxBytes - x.written
	n, err := io.Copy(tmp, io.LimitReader(&ctxReader{ctx: x.ctx, r: r}, remaining+1))
	x.written += n
	cerr := tmp.Close()
	if err == nil && x.written > archiveMaxBytes {
		err = fmt.Errorf("archive expands beyond %d bytes", archiveMaxBytes)
	}
	if err == nil {
		err = cerr
	}
	if err == nil {
		// Never extract setuid/setgid/sticky bits or world-writable files.
		err = os.Chmod(tmpName, (mode.Perm()|0o600)&^0o002)
	}
	if err == nil {
		err = os.Rename(tmpName, local)
	}
	if err != nil {
		os.Remove(tmpName)
		return err
	}
	x.files++
	return nil
}

func detectArchive(f *os.File) (string, error) {
	head := make([]byte, 512)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	switch {
	case len(head) >= 4 && string(head[:4]) == "PK\x03\x04", len(head) >= 4 && string(head[:4]) == "PK\x05\x06":
		return "zip", nil
	case len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		return "tar.gz", nil
	case len(head) >= 262 && string(head[257:262]) == "ustar":
		return "tar", nil
	}
	return "", errors.New("unsupported archive format (supported: zip, tar, tar.gz)")
}

func runFileExtract(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	var p fpExtract
	if err := decodeParams(params, &p); err != nil {
		return opResult{}, err
	}
	c := newFSCtxW(cfg)
	src, err := c.resolveFollow(p.Path)
	if err != nil {
		return opResult{}, err
	}
	f, err := os.Open(src.Local)
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	if !st.Mode().IsRegular() {
		return opResult{}, errors.New("not a regular file")
	}
	format, err := detectArchive(f)
	if err != nil {
		return opResult{}, err
	}
	d, err := c.resolveLeaf(p.Dest)
	if err != nil {
		return opResult{}, fmt.Errorf("dest: %v", err)
	}
	if fi, err := os.Lstat(d.Local); err == nil {
		if !fi.IsDir() {
			return opResult{}, errors.New("destination exists and is not a folder")
		}
	} else if err := os.Mkdir(d.Local, 0o755); err != nil {
		return opResult{}, friendlyFSError(err)
	}
	real, err := filepath.EvalSymlinks(d.Local)
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	if _, err := c.check(real); err != nil {
		return opResult{}, err
	}
	x := &extractor{ctx: ctx, c: c, destLocal: real, overwrite: p.Overwrite}
	progress(10, "extracting "+format)

	switch format {
	case "zip":
		zr, err := zip.NewReader(f, st.Size())
		if err != nil {
			return opResult{}, fmt.Errorf("invalid zip archive: %v", err)
		}
		for _, zf := range zr.File {
			if err := x.count(); err != nil {
				return x.partial(err)
			}
			m := zf.Mode()
			switch {
			case m.IsDir():
				err = x.dir(zf.Name)
			case m.IsRegular():
				var rc io.ReadCloser
				if rc, err = zf.Open(); err == nil {
					err = x.file(zf.Name, m, rc)
					rc.Close()
				}
			default:
				x.skipped++
			}
			if err != nil {
				return x.partial(err)
			}
		}
	default:
		var r io.Reader = bufio.NewReader(f)
		if format == "tar.gz" {
			gz, err := gzip.NewReader(r)
			if err != nil {
				return opResult{}, fmt.Errorf("invalid gzip data: %v", err)
			}
			defer gz.Close()
			r = gz
		}
		tr := tar.NewReader(r)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return x.partial(fmt.Errorf("invalid tar archive: %v", err))
			}
			if err := x.count(); err != nil {
				return x.partial(err)
			}
			switch h.Typeflag {
			case tar.TypeDir:
				err = x.dir(h.Name)
			case tar.TypeReg:
				err = x.file(h.Name, fs.FileMode(h.Mode).Perm(), tr)
			default:
				// Symlinks, hard links and device nodes are not extracted:
				// they could redirect later entries outside the destination.
				x.skipped++
			}
			if err != nil {
				return x.partial(err)
			}
		}
	}
	syncDir(real)
	lg := c.logical(real)
	return opResult{Output: fmt.Sprintf("extracted %d files into %s", x.files, lg),
		Result: map[string]any{"path": src.Logical, "dest": lg, "format": format, "files": x.files, "dirs": x.dirs, "bytes": x.written, "skipped": x.skipped}}, nil
}

// partial reports a failure after some entries may already be extracted.
func (x *extractor) partial(err error) (opResult, error) {
	if x.files > 0 || x.dirs > 0 {
		return opResult{}, fmt.Errorf("%v (stopped after extracting %d files and %d folders)", err, x.files, x.dirs)
	}
	return opResult{}, err
}

// Ensure crypto imports stay used if hashing helpers move.
var _ = sha256.New
var _ = hex.EncodeToString
