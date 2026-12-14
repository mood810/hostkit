package main

// Phase 2: file manager handlers.
//
// Security model:
//   - Every path is confined to FILE_ROOTS. Paths are resolved with
//     filepath.EvalSymlinks before the check, so a symlink inside a root
//     cannot be used to escape it.
//   - Mutating operations resolve only the parent directory and act on the
//     leaf itself (never following a final symlink), so deleting or
//     renaming a symlink never touches its target.
//   - A deny-list blocks credential material (shadow files, sudoers, SSH
//     private keys, the agent's own token file) even inside a root.
//   - Reads and writes are size-bounded; writes are atomic (temp file in the
//     same directory, fsync, rename) with optional SHA-256 preconditions.

import (
	"bufio"
	"bytes"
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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	fileMaxPath      = 4096
	fileMaxName      = 255
	fileMaxWrite     = 64 << 10
	fileMaxRead      = 64 << 10
	fileMaxList      = 250
	fileMaxCopyBytes = 1 << 30
	fileMaxTreeNodes = 50000
	fileMaxHashBytes = 256 << 20
)

// defaultFileRoots applies when FILE_ROOTS is unset.
var defaultFileRoots = []string{"/srv", "/var/www", "/opt", "/home", "/etc", "/var/log", "/tmp"}

// defaultReadOnlyRoots are browsable but never writable unless
// FILE_READONLY_ROOTS overrides them (set it to "none" to allow writes).
var defaultReadOnlyRoots = []string{"/etc", "/var/log"}

func init() {
	for k, h := range map[string]handler{
		"file.list": runFileList, "file.stat": runFileStat, "file.read": runFileRead, "file.write": runFileWrite,
		"file.mkdir": runFileMkdir, "file.rename": runFileRename, "file.delete": runFileDelete,
		"file.chmod": runFileChmod, "file.chown": runFileChown, "file.copy": runFileCopy,
		"file.upload": runFileUpload, "file.dirsize": runFileDirSize, "file.archive": runFileArchive, "file.extract": runFileExtract,
	} {
		handlers[k] = h
	}
}

// fileRoots parses FILE_ROOTS (comma or colon separated absolute paths).
func fileRoots() []string {
	return parseRootList("FILE_ROOTS", defaultFileRoots)
}

// readOnlyRoots parses FILE_READONLY_ROOTS. "none" disables the list.
func readOnlyRoots() []string {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("FILE_READONLY_ROOTS")), "none") {
		return nil
	}
	return parseRootList("FILE_READONLY_ROOTS", defaultReadOnlyRoots)
}

func parseRootList(env string, def []string) []string {
	v := strings.TrimSpace(os.Getenv(env))
	if v == "" {
		return def
	}
	out := []string{}
	for _, r := range strings.FieldsFunc(v, func(c rune) bool { return c == ',' || c == ':' }) {
		r = strings.TrimSpace(r)
		if strings.HasPrefix(r, "/") && !strings.Contains(r, "..") {
			out = append(out, path.Clean(r))
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Path resolution and confinement

var errNotAllowed = errors.New("path is outside the agent's allowed file roots")

// fsCtx maps logical (host) paths to local paths and back.
type fsCtx struct {
	hostRoot string   // "" when the agent sees the host filesystem directly
	roots    []string // resolved local root paths
	ro       []string // resolved local read-only roots
	write    bool     // context is used by a mutating operation
}

var errReadOnly = errors.New("this location is read-only (FILE_READONLY_ROOTS); writes are not permitted here")

// newFSCtxW returns a context for mutating operations: resolveLeaf refuses
// paths inside read-only roots.
func newFSCtxW(cfg Config) *fsCtx {
	c := newFSCtx(cfg)
	c.write = true
	return c
}

// readOnly reports whether a resolved local path is inside a read-only root.
func (c *fsCtx) readOnly(local string) bool {
	for _, r := range c.ro {
		if within(local, r) {
			return true
		}
	}
	return false
}

// ancestorOfRoot reports whether a resolved local directory is a strict
// ancestor of an allowed root (e.g. "/" or "/var" for "/var/www"). Such
// directories may be browsed read-only so the real tree is navigable.
func (c *fsCtx) ancestorOfRoot(local string) bool {
	for _, r := range c.roots {
		if local != r && (local == "/" || strings.HasPrefix(r, local+"/")) {
			return true
		}
	}
	return false
}

// access classifies a resolved local path: "allowed" inside a root,
// "browse" for ancestors of a root, "denied" otherwise.
func (c *fsCtx) access(local string) string {
	if sensitive(c.logical(local)) {
		return "denied"
	}
	if c.rootOf(local) != "" {
		return "allowed"
	}
	if c.ancestorOfRoot(local) {
		return "browse"
	}
	return "denied"
}

func newFSCtx(cfg Config) *fsCtx {
	c := &fsCtx{hostRoot: filepath.Clean(cfg.HostRoot)}
	if cfg.HostRoot == "" || c.hostRoot == "/" {
		c.hostRoot = ""
	}
	for _, r := range fileRoots() {
		local := c.local(r)
		if real, err := filepath.EvalSymlinks(local); err == nil {
			c.roots = append(c.roots, real)
		}
	}
	for _, r := range readOnlyRoots() {
		if real, err := filepath.EvalSymlinks(c.local(r)); err == nil {
			c.ro = append(c.ro, real)
		}
	}
	return c
}

func (c *fsCtx) local(logical string) string {
	if c.hostRoot == "" {
		return logical
	}
	return filepath.Join(c.hostRoot, logical)
}

func (c *fsCtx) logical(local string) string {
	if c.hostRoot == "" {
		return local
	}
	rel, err := filepath.Rel(c.hostRoot, local)
	if err != nil || strings.HasPrefix(rel, "..") {
		return local
	}
	return "/" + filepath.ToSlash(strings.TrimPrefix(rel, "."))
}

func within(p, root string) bool {
	return p == root || root == "/" || strings.HasPrefix(p, root+"/")
}

// rootOf returns the root containing p, or "".
func (c *fsCtx) rootOf(p string) string {
	best := ""
	for _, r := range c.roots {
		if within(p, r) && len(r) > len(best) {
			best = r
		}
	}
	return best
}

// cleanLogical re-validates a path (defence in depth: the API validates too).
func cleanLogical(p string) (string, error) {
	if p == "" || len(p) > fileMaxPath || !strings.HasPrefix(p, "/") {
		return "", errors.New("path must be absolute")
	}
	if !utf8.ValidString(p) {
		return "", errors.New("path must be valid UTF-8")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("path must not contain control characters")
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", errors.New("path must not contain '..'")
		}
		if len(seg) > fileMaxName {
			return "", errors.New("path component too long")
		}
	}
	return path.Clean(p), nil
}

// sensitive reports whether a logical path is credential material.
func sensitive(logical string) bool {
	switch logical {
	case "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/sudoers",
		"/etc/security/opasswd", "/etc/master.passwd":
		return true
	}
	for _, pre := range []string{"/etc/sudoers.d", "/etc/edgicode-agent", "/var/lib/edgicode-agent", "/var/lib/edge-dhibix", "/var/lib/server-admin", "/root/.ssh", "/proc", "/sys", "/dev"} {
		if logical == pre || strings.HasPrefix(logical, pre+"/") {
			return true
		}
	}
	base := path.Base(logical)
	if strings.HasPrefix(logical, "/etc/ssh/") && strings.HasPrefix(base, "ssh_host_") && !strings.HasSuffix(base, ".pub") {
		return true
	}
	if strings.Contains(logical, "/.ssh/") && strings.HasPrefix(base, "id_") && !strings.HasSuffix(base, ".pub") {
		return true
	}
	if base == "agent.env" || base == "identity.json" || base == "telemetry.spill" || strings.HasSuffix(base, ".key") {
		return true
	}
	return false
}

// resolved is a confined path.
type resolved struct {
	Logical string // the path as the user sees it (after symlink resolution)
	Local   string // the path the agent opens
	Root    string // resolved local root containing Local
}

func (c *fsCtx) check(local string) (resolved, error) {
	root := c.rootOf(local)
	if root == "" {
		return resolved{}, errNotAllowed
	}
	lg := c.logical(local)
	if sensitive(lg) {
		return resolved{}, errors.New("access to this path is blocked because it may contain credentials")
	}
	return resolved{Logical: lg, Local: local, Root: root}, nil
}

// resolveFollow resolves every component including the final one. The path
// must exist.
func (c *fsCtx) resolveFollow(p string) (resolved, error) {
	lp, err := cleanLogical(p)
	if err != nil {
		return resolved{}, err
	}
	// Check the literal path first so blocked names never leak existence.
	if sensitive(lp) {
		return resolved{}, errors.New("access to this path is blocked because it may contain credentials")
	}
	real, err := filepath.EvalSymlinks(c.local(lp))
	if err != nil {
		return resolved{}, friendlyFSError(err)
	}
	return c.check(real)
}

// resolveLeaf resolves the parent directory and keeps the final component
// literal. The leaf may or may not exist. The leaf must not be a root.
func (c *fsCtx) resolveLeaf(p string) (resolved, error) {
	lp, err := cleanLogical(p)
	if err != nil {
		return resolved{}, err
	}
	if lp == "/" {
		return resolved{}, errors.New("the filesystem root cannot be modified")
	}
	if sensitive(lp) {
		return resolved{}, errors.New("access to this path is blocked because it may contain credentials")
	}
	parent, base := path.Split(lp)
	realParent, err := filepath.EvalSymlinks(c.local(path.Clean(parent)))
	if err != nil {
		return resolved{}, friendlyFSError(err)
	}
	r, err := c.check(filepath.Join(realParent, base))
	if err != nil {
		return resolved{}, err
	}
	if r.Local == r.Root {
		return resolved{}, errors.New("an allowed file root itself cannot be modified")
	}
	if c.write && c.readOnly(r.Local) {
		return resolved{}, errReadOnly
	}
	return r, nil
}

func friendlyFSError(err error) error {
	var pe *fs.PathError
	msg := err
	if errors.As(err, &pe) {
		msg = pe.Err
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errors.New("no such file or directory")
	case errors.Is(err, fs.ErrPermission):
		return errors.New("permission denied")
	case errors.Is(err, fs.ErrExist):
		return errors.New("a file or directory with that name already exists")
	case isReadOnlyFSError(err):
		return errors.New("read-only file system (if this folder is in FILE_ROOTS, check ReadWritePaths and ProtectHome in edgicode-agent.service)")
	}
	return msg
}

// ---------------------------------------------------------------------------
// Users and groups (read from the host's /etc files; never executes binaries)

type idNames struct {
	once                    sync.Once
	users, groups           map[uint32]string
	userByName, groupByName map[string]uint32
}

var principals idNames

func parseIDFile(r io.Reader) (map[uint32]string, map[string]uint32) {
	byID, byName := map[uint32]string{}, map[string]uint32{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		if len(f) < 3 || strings.HasPrefix(f[0], "#") {
			continue
		}
		id, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			continue
		}
		if _, ok := byID[uint32(id)]; !ok {
			byID[uint32(id)] = f[0]
		}
		byName[f[0]] = uint32(id)
	}
	return byID, byName
}

func (c *fsCtx) loadPrincipals() *idNames {
	principals.once.Do(func() {
		principals.users, principals.userByName = map[uint32]string{}, map[string]uint32{}
		principals.groups, principals.groupByName = map[uint32]string{}, map[string]uint32{}
		if f, err := os.Open(c.local("/etc/passwd")); err == nil {
			principals.users, principals.userByName = parseIDFile(io.LimitReader(f, 4<<20))
			f.Close()
		}
		if f, err := os.Open(c.local("/etc/group")); err == nil {
			principals.groups, principals.groupByName = parseIDFile(io.LimitReader(f, 4<<20))
			f.Close()
		}
	})
	return &principals
}

func lookupID(s string, byName map[string]uint32) (int, error) {
	if s == "" {
		return -1, nil
	}
	if n, err := strconv.ParseUint(s, 10, 32); err == nil {
		return int(n), nil
	}
	if id, ok := byName[s]; ok {
		return int(id), nil
	}
	return 0, fmt.Errorf("unknown user or group %q", s)
}

// ---------------------------------------------------------------------------
// Entry metadata

type fileEntry struct {
	Name          string    `json:"name"`
	Path          string    `json:"path"`
	Type          string    `json:"type"` // file, dir, symlink, other
	Size          int64     `json:"size"`
	Mode          string    `json:"mode"`        // octal, e.g. "0644"
	Permissions   string    `json:"permissions"` // e.g. "-rw-r--r--"
	UID           int       `json:"uid"`
	GID           int       `json:"gid"`
	Owner         string    `json:"owner,omitempty"`
	Group         string    `json:"group,omitempty"`
	ModTime       time.Time `json:"mod_time"`
	SymlinkTarget string    `json:"symlink_target,omitempty"`
	TargetIsDir   bool      `json:"target_is_dir,omitempty"`
	// Access is "allowed", "browse" (read-only ancestor of a root) or "denied".
	Access string `json:"access,omitempty"`
}

func entryType(m fs.FileMode) string {
	switch {
	case m.IsDir():
		return "dir"
	case m&fs.ModeSymlink != 0:
		return "symlink"
	case m.IsRegular():
		return "file"
	}
	return "other"
}

func (c *fsCtx) entry(logical, local string, fi fs.FileInfo) fileEntry {
	e := fileEntry{
		Name: fi.Name(), Path: logical, Type: entryType(fi.Mode()), Size: fi.Size(),
		Mode: fmt.Sprintf("%04o", uint32(fi.Mode().Perm())|specialBits(fi.Mode())), Permissions: fi.Mode().String(),
		ModTime: fi.ModTime().UTC(), UID: -1, GID: -1,
	}
	if uid, gid, ok := fileOwner(fi); ok {
		e.UID, e.GID = uid, gid
		p := c.loadPrincipals()
		e.Owner, e.Group = p.users[uint32(uid)], p.groups[uint32(gid)]
	}
	if e.Type == "symlink" {
		if t, err := os.Readlink(local); err == nil {
			e.SymlinkTarget = t
		}
		if st, err := os.Stat(local); err == nil {
			e.TargetIsDir = st.IsDir()
		}
	}
	return e
}

func specialBits(m fs.FileMode) uint32 {
	var v uint32
	if m&fs.ModeSetuid != 0 {
		v |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		v |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		v |= 0o1000
	}
	return v
}

func toFileMode(v uint32) fs.FileMode {
	m := fs.FileMode(v & 0o777)
	if v&0o4000 != 0 {
		m |= fs.ModeSetuid
	}
	if v&0o2000 != 0 {
		m |= fs.ModeSetgid
	}
	if v&0o1000 != 0 {
		m |= fs.ModeSticky
	}
	return m
}

// ---------------------------------------------------------------------------
// Params (mirrors backend/internal/operations/files.go)

func decodeParams(params json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(params))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid parameters: %v", err)
	}
	return nil
}

type fpPath struct {
	Path string `json:"path"`
}
type fpList struct {
	Path       string `json:"path"`
	ShowHidden bool   `json:"show_hidden,omitempty"`
	Offset     int    `json:"offset,omitempty"`
}
type fpRead struct {
	Path   string `json:"path"`
	Offset int64  `json:"offset,omitempty"`
	Length int64  `json:"length,omitempty"`
}
type fpWrite struct {
	Path          string `json:"path"`
	ContentBase64 string `json:"content_base64"`
	IfMatchSHA256 string `json:"if_match_sha256,omitempty"`
	CreateOnly    bool   `json:"create_only,omitempty"`
}
type fpMkdir struct {
	Path    string `json:"path"`
	Parents bool   `json:"parents,omitempty"`
}
type fpMove struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Overwrite bool   `json:"overwrite,omitempty"`
}
type fpDelete struct {
	Path      string `json:"path"`
	Recursive bool   `json:"recursive,omitempty"`
}
type fpChmod struct {
	Path      string `json:"path"`
	Mode      string `json:"mode"`
	Recursive bool   `json:"recursive,omitempty"`
}
type fpChown struct {
	Path      string `json:"path"`
	Owner     string `json:"owner,omitempty"`
	Group     string `json:"group,omitempty"`
	Recursive bool   `json:"recursive,omitempty"`
}

// ---------------------------------------------------------------------------
// Handlers

func runFileList(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p fpList
	if err := decodeParams(params, &p); err != nil {
		return opResult{}, err
	}
	c := newFSCtx(cfg)
	r, err := c.resolveFollow(p.Path)
	browse := false
	if errors.Is(err, errNotAllowed) {
		// Not inside a root: allow read-only browsing of ancestors of roots
		// ("/", "/var", ...) so the real filesystem tree is navigable.
		lp, _ := cleanLogical(p.Path)
		real, rerr := filepath.EvalSymlinks(c.local(lp))
		if rerr != nil || !c.ancestorOfRoot(real) {
			return opResult{}, err
		}
		r, err, browse = resolved{Logical: c.logical(real), Local: real}, nil, true
	}
	if err != nil {
		return opResult{}, err
	}
	d, err := os.Open(r.Local)
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	defer d.Close()
	st, err := d.Stat()
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	if !st.IsDir() {
		return opResult{}, errors.New("not a directory")
	}
	names, err := d.Readdirnames(-1)
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	sort.Strings(names)
	if p.Offset < 0 {
		p.Offset = 0
	}
	entries := []fileEntry{}
	truncated, hidden, visible := false, 0, 0
	for _, n := range names {
		if ctx.Err() != nil {
			return opResult{}, ctx.Err()
		}
		if strings.HasPrefix(n, ".") && !p.ShowHidden {
			hidden++
			continue
		}
		lp := path.Join(r.Logical, n)
		if sensitive(lp) {
			continue
		}
		visible++
		if visible <= p.Offset {
			continue
		}
		if len(entries) >= fileMaxList {
			truncated = true
			continue // keep counting so the UI can show the total
		}
		local := filepath.Join(r.Local, n)
		fi, err := os.Lstat(local)
		if err != nil {
			continue
		}
		e := c.entry(lp, local, fi)
		if browse {
			if real, err := filepath.EvalSymlinks(local); err == nil {
				e.Access = c.access(real)
			} else {
				e.Access = "denied"
			}
		} else {
			e.Access = "allowed"
		}
		entries = append(entries, e)
	}
	self := c.entry(r.Logical, r.Local, st)
	parent := ""
	if r.Logical != "/" {
		parent = path.Dir(r.Logical)
	}
	writable := !browse && !c.readOnly(r.Local)
	res := map[string]any{"path": r.Logical, "parent": parent, "entries": entries, "truncated": truncated, "hidden_count": hidden, "self": self,
		"offset": p.Offset, "total": visible, "page_size": fileMaxList, "roots": c.logicalRoots(),
		"browse_only": browse, "writable": writable}
	return opResult{Output: fmt.Sprintf("%d entries in %s", len(entries), r.Logical), Result: res}, nil
}

func (c *fsCtx) logicalRoots() []string {
	out := make([]string, 0, len(c.roots))
	for _, r := range c.roots {
		out = append(out, c.logical(r))
	}
	return out
}

func runFileStat(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p fpPath
	if err := decodeParams(params, &p); err != nil {
		return opResult{}, err
	}
	c := newFSCtx(cfg)
	var r resolved
	var err error
	if lp, e := cleanLogical(p.Path); e == nil && lp != "/" {
		r, err = c.resolveLeaf(p.Path)
		if err != nil && !errors.Is(err, errNotAllowed) && !strings.Contains(err.Error(), "root itself") {
			return opResult{}, err
		}
	}
	if r.Local == "" || err != nil {
		if r, err = c.resolveFollow(p.Path); err != nil {
			return opResult{}, err
		}
	}
	fi, err := os.Lstat(r.Local)
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	e := c.entry(r.Logical, r.Local, fi)
	res := map[string]any{"entry": e}
	if fi.Mode().IsRegular() && fi.Size() <= fileMaxHashBytes {
		if sum, err := hashFile(ctx, r.Local); err == nil {
			res["sha256"] = sum
		}
	}
	return opResult{Output: fmt.Sprintf("%s %s %d bytes", e.Permissions, e.Path, e.Size), Result: res}, nil
}

func hashFile(ctx context.Context, local string) (string, error) {
	f, err := os.Open(local)
	if err != nil {
		return "", friendlyFSError(err)
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 256<<10)
	for {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		n, err := f.Read(buf)
		h.Write(buf[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", friendlyFSError(err)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// isText reports whether b looks like UTF-8 text.
func isText(b []byte, truncated bool) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	if utf8.Valid(b) {
		return true
	}
	// A multi-byte rune may be cut at the end of a partial read.
	if truncated {
		for i := 1; i <= 3 && i < len(b); i++ {
			if utf8.Valid(b[:len(b)-i]) {
				return true
			}
		}
	}
	return false
}

func runFileRead(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p fpRead
	if err := decodeParams(params, &p); err != nil {
		return opResult{}, err
	}
	if p.Length == 0 {
		p.Length = fileMaxRead
	}
	if p.Offset < 0 || p.Length < 0 || p.Length > fileMaxRead {
		return opResult{}, errors.New("invalid offset or length")
	}
	c := newFSCtx(cfg)
	r, err := c.resolveFollow(p.Path)
	if err != nil {
		return opResult{}, err
	}
	f, err := os.Open(r.Local)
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
	buf := make([]byte, p.Length)
	n, err := f.ReadAt(buf, p.Offset)
	if err != nil && err != io.EOF {
		return opResult{}, friendlyFSError(err)
	}
	buf = buf[:n]
	eof := p.Offset+int64(n) >= st.Size()
	res := map[string]any{
		"path": r.Logical, "size": st.Size(), "offset": p.Offset, "length": n, "eof": eof,
		"mode": fmt.Sprintf("%04o", uint32(st.Mode().Perm())|specialBits(st.Mode())), "mod_time": st.ModTime().UTC(),
	}
	if st.Size() <= fileMaxHashBytes {
		if sum, err := hashFile(ctx, r.Local); err == nil {
			res["sha256"] = sum
		}
	}
	if isText(buf, !eof) {
		res["encoding"], res["content"] = "utf-8", strings.ToValidUTF8(string(buf), "")
	} else {
		res["encoding"], res["content"] = "base64", base64.StdEncoding.EncodeToString(buf)
	}
	return opResult{Output: fmt.Sprintf("read %d of %d bytes from %s", n, st.Size(), r.Logical), Result: res}, nil
}

func runFileWrite(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p fpWrite
	if err := decodeParams(params, &p); err != nil {
		return opResult{}, err
	}
	data, err := base64.StdEncoding.DecodeString(p.ContentBase64)
	if err != nil {
		return opResult{}, errors.New("content_base64 is not valid base64")
	}
	if len(data) > fileMaxWrite {
		return opResult{}, fmt.Errorf("content exceeds %d bytes", fileMaxWrite)
	}
	c := newFSCtxW(cfg)
	r, err := c.resolveLeaf(p.Path)
	if err != nil {
		return opResult{}, err
	}
	mode := fs.FileMode(0o644)
	uid, gid, haveOwner := -1, -1, false
	existing, statErr := os.Lstat(r.Local)
	switch {
	case statErr == nil:
		if p.CreateOnly {
			return opResult{}, errors.New("a file or directory with that name already exists")
		}
		if !existing.Mode().IsRegular() {
			return opResult{}, errors.New("only regular files can be written (target is a directory, symlink or special file)")
		}
		mode = existing.Mode().Perm() | toFileMode(specialBits(existing.Mode()))&^fs.ModePerm
		uid, gid, haveOwner = fileOwner(existing)
	case errors.Is(statErr, fs.ErrNotExist):
		if p.IfMatchSHA256 != "" {
			return opResult{}, errors.New("the file no longer exists (it was deleted since you opened it)")
		}
	default:
		return opResult{}, friendlyFSError(statErr)
	}
	if p.IfMatchSHA256 != "" {
		sum, err := hashFile(ctx, r.Local)
		if err != nil {
			return opResult{}, err
		}
		if !strings.EqualFold(sum, p.IfMatchSHA256) {
			return opResult{}, errors.New("conflict: the file was modified on the server since you opened it")
		}
	}
	dir := filepath.Dir(r.Local)
	tmp, err := os.CreateTemp(dir, ".edgicode-write-*")
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	tmpName := tmp.Name()
	cleanup := func() { os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		cleanup()
		return opResult{}, friendlyFSError(err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return opResult{}, friendlyFSError(err)
	}
	tmp.Close()
	if err := os.Chmod(tmpName, mode); err != nil {
		cleanup()
		return opResult{}, friendlyFSError(err)
	}
	if haveOwner && os.Geteuid() == 0 {
		_ = os.Lchown(tmpName, uid, gid)
	}
	if p.CreateOnly {
		// link(2) fails if the target exists, closing the check/create race.
		if err := os.Link(tmpName, r.Local); err != nil {
			cleanup()
			return opResult{}, friendlyFSError(err)
		}
		cleanup()
	} else if err := os.Rename(tmpName, r.Local); err != nil {
		cleanup()
		return opResult{}, friendlyFSError(err)
	}
	syncDir(dir)
	sum := sha256.Sum256(data)
	res := map[string]any{"path": r.Logical, "size": len(data), "sha256": hex.EncodeToString(sum[:]), "created": statErr != nil}
	return opResult{Output: fmt.Sprintf("wrote %d bytes to %s", len(data), r.Logical), Result: res}, nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

func runFileMkdir(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p fpMkdir
	if err := decodeParams(params, &p); err != nil {
		return opResult{}, err
	}
	c := newFSCtxW(cfg)
	lp, err := cleanLogical(p.Path)
	if err != nil {
		return opResult{}, err
	}
	if p.Parents {
		// Create missing ancestors one at a time so each is confined.
		parts := strings.Split(strings.TrimPrefix(lp, "/"), "/")
		cur := ""
		for _, part := range parts {
			cur += "/" + part
			if _, err := os.Lstat(c.local(cur)); err == nil {
				continue
			}
			r, err := c.resolveLeaf(cur)
			if err != nil {
				return opResult{}, err
			}
			if err := os.Mkdir(r.Local, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
				return opResult{}, friendlyFSError(err)
			}
		}
		r, err := c.resolveFollow(lp)
		if err != nil {
			return opResult{}, err
		}
		return opResult{Output: "created " + r.Logical, Result: map[string]any{"path": r.Logical}}, nil
	}
	r, err := c.resolveLeaf(lp)
	if err != nil {
		return opResult{}, err
	}
	if err := os.Mkdir(r.Local, 0o755); err != nil {
		return opResult{}, friendlyFSError(err)
	}
	return opResult{Output: "created " + r.Logical, Result: map[string]any{"path": r.Logical}}, nil
}

func runFileRename(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p fpMove
	if err := decodeParams(params, &p); err != nil {
		return opResult{}, err
	}
	c := newFSCtxW(cfg)
	from, err := c.resolveLeaf(p.From)
	if err != nil {
		return opResult{}, fmt.Errorf("from: %v", err)
	}
	to, err := c.resolveLeaf(p.To)
	if err != nil {
		return opResult{}, fmt.Errorf("to: %v", err)
	}
	if _, err := os.Lstat(from.Local); err != nil {
		return opResult{}, friendlyFSError(err)
	}
	if within(to.Local, from.Local) {
		return opResult{}, errors.New("cannot move a directory into itself")
	}
	if dst, err := os.Lstat(to.Local); err == nil {
		if !p.Overwrite {
			return opResult{}, errors.New("destination already exists")
		}
		if dst.IsDir() {
			return opResult{}, errors.New("destination is a directory; delete it first")
		}
	}
	if err := os.Rename(from.Local, to.Local); err != nil {
		return opResult{}, friendlyFSError(err)
	}
	return opResult{Output: fmt.Sprintf("moved %s to %s", from.Logical, to.Logical), Result: map[string]any{"from": from.Logical, "to": to.Logical}}, nil
}

func runFileDelete(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	var p fpDelete
	if err := decodeParams(params, &p); err != nil {
		return opResult{}, err
	}
	c := newFSCtxW(cfg)
	r, err := c.resolveLeaf(p.Path)
	if err != nil {
		return opResult{}, err
	}
	fi, err := os.Lstat(r.Local)
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	if fi.IsDir() && p.Recursive {
		if err := c.checkTree(ctx, r.Local); err != nil {
			return opResult{}, err
		}
		progress(30, "deleting directory tree")
		if err := os.RemoveAll(r.Local); err != nil {
			return opResult{}, friendlyFSError(err)
		}
	} else if err := os.Remove(r.Local); err != nil {
		if fi.IsDir() {
			return opResult{}, errors.New("directory is not empty (enable recursive delete)")
		}
		return opResult{}, friendlyFSError(err)
	}
	return opResult{Output: "deleted " + r.Logical, Result: map[string]any{"path": r.Logical}}, nil
}

// checkTree refuses recursive operations that would touch blocked paths or
// that are unreasonably large. WalkDir never follows symlinks.
func (c *fsCtx) checkTree(ctx context.Context, local string) error {
	n := 0
	return filepath.WalkDir(local, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return friendlyFSError(err)
		}
		n++
		if n > fileMaxTreeNodes {
			return fmt.Errorf("directory tree has more than %d entries", fileMaxTreeNodes)
		}
		if sensitive(c.logical(p)) {
			return errors.New("the directory contains blocked credential files")
		}
		return nil
	})
}

func runFileChmod(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p fpChmod
	if err := decodeParams(params, &p); err != nil {
		return opResult{}, err
	}
	if p.Mode == "" || len(p.Mode) > 5 || strings.Trim(p.Mode, "01234567") != "" {
		return opResult{}, errors.New("mode must be octal")
	}
	v, err := strconv.ParseUint(p.Mode, 8, 32)
	if err != nil || v > 0o7777 {
		return opResult{}, errors.New("mode must be between 0000 and 7777")
	}
	mode := toFileMode(uint32(v))
	c := newFSCtxW(cfg)
	r, err := c.resolveLeaf(p.Path)
	if err != nil {
		return opResult{}, err
	}
	fi, err := os.Lstat(r.Local)
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return opResult{}, errors.New("cannot change permissions of a symlink")
	}
	count := 0
	apply := func(p string, d fs.DirEntry) error {
		if d != nil && d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		count++
		return os.Chmod(p, mode)
	}
	if p.Recursive && fi.IsDir() {
		if err := c.checkTree(ctx, r.Local); err != nil {
			return opResult{}, err
		}
		err = filepath.WalkDir(r.Local, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			return apply(p, d)
		})
	} else {
		err = apply(r.Local, nil)
	}
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	return opResult{Output: fmt.Sprintf("set mode %04o on %d path(s)", v, count), Result: map[string]any{"path": r.Logical, "mode": fmt.Sprintf("%04o", v), "changed": count}}, nil
}

func runFileChown(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p fpChown
	if err := decodeParams(params, &p); err != nil {
		return opResult{}, err
	}
	if p.Owner == "" && p.Group == "" {
		return opResult{}, errors.New("owner or group is required")
	}
	c := newFSCtxW(cfg)
	ids := c.loadPrincipals()
	uid, err := lookupID(p.Owner, ids.userByName)
	if err != nil {
		return opResult{}, err
	}
	gid, err := lookupID(p.Group, ids.groupByName)
	if err != nil {
		return opResult{}, err
	}
	r, err := c.resolveLeaf(p.Path)
	if err != nil {
		return opResult{}, err
	}
	fi, err := os.Lstat(r.Local)
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	count := 0
	if p.Recursive && fi.IsDir() {
		if err := c.checkTree(ctx, r.Local); err != nil {
			return opResult{}, err
		}
		err = filepath.WalkDir(r.Local, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			count++
			return os.Lchown(p, uid, gid)
		})
	} else {
		count = 1
		err = os.Lchown(r.Local, uid, gid)
	}
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	return opResult{Output: fmt.Sprintf("changed ownership of %d path(s)", count), Result: map[string]any{"path": r.Logical, "uid": uid, "gid": gid, "changed": count}}, nil
}

func runFileCopy(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	var p fpMove
	if err := decodeParams(params, &p); err != nil {
		return opResult{}, err
	}
	c := newFSCtxW(cfg)
	from, err := c.resolveFollow(p.From)
	if err != nil {
		return opResult{}, fmt.Errorf("from: %v", err)
	}
	to, err := c.resolveLeaf(p.To)
	if err != nil {
		return opResult{}, fmt.Errorf("to: %v", err)
	}
	if within(to.Local, from.Local) {
		return opResult{}, errors.New("cannot copy a directory into itself")
	}
	if _, err := os.Lstat(to.Local); err == nil && !p.Overwrite {
		return opResult{}, errors.New("destination already exists")
	}
	fi, err := os.Stat(from.Local)
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	if fi.IsDir() {
		if err := c.checkTree(ctx, from.Local); err != nil {
			return opResult{}, err
		}
		if _, err := os.Lstat(to.Local); err == nil {
			return opResult{}, errors.New("destination already exists")
		}
	}
	cp := &copier{ctx: ctx, progress: progress}
	if fi.IsDir() {
		err = cp.tree(from.Local, to.Local)
	} else {
		err = cp.file(from.Local, to.Local, fi)
	}
	if err != nil {
		return opResult{}, friendlyFSError(err)
	}
	return opResult{Output: fmt.Sprintf("copied %s to %s (%d files, %d bytes)", from.Logical, to.Logical, cp.files, cp.bytes),
		Result: map[string]any{"from": from.Logical, "to": to.Logical, "files": cp.files, "bytes": cp.bytes}}, nil
}

type copier struct {
	ctx          context.Context
	progress     progressFn
	files, bytes int64
}

func (cp *copier) tree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if cp.ctx.Err() != nil {
			return cp.ctx.Err()
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return os.Mkdir(target, info.Mode().Perm())
		case d.Type()&fs.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		case info.Mode().IsRegular():
			return cp.file(p, target, info)
		}
		return nil // skip devices, sockets, fifos
	})
}

func (cp *copier) file(src, dst string, fi fs.FileInfo) error {
	if cp.bytes+fi.Size() > fileMaxCopyBytes {
		return fmt.Errorf("copy exceeds %d bytes", fileMaxCopyBytes)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".edgicode-copy-*")
	if err != nil {
		return err
	}
	n, err := io.Copy(tmp, &ctxReader{ctx: cp.ctx, r: in})
	if err == nil {
		err = tmp.Sync()
	}
	tmp.Close()
	if err == nil {
		err = os.Chmod(tmp.Name(), fi.Mode().Perm())
	}
	if err == nil {
		err = os.Rename(tmp.Name(), dst)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	cp.files++
	cp.bytes += n
	if cp.files%50 == 0 {
		cp.progress(50, fmt.Sprintf("copied %d files", cp.files))
	}
	return nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
