package operations

// Phase 2: file manager operations.
//
// Every file operation addresses a single absolute path. The API rejects
// malformed paths here; the agent additionally confines every path to its
// configured FILE_ROOTS (after resolving symlinks) and refuses sensitive
// files, so a compromised dashboard cannot read /etc/shadow or SSH keys.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// File operation limits. Content travels inside operation params/results,
// so it is bounded by MaxParams (writes) and MaxResult (reads).
const (
	MaxPathLen      = 4096
	MaxNameLen      = 255
	MaxFileWrite    = 64 << 10 // decoded bytes per file.write / file.upload chunk
	MaxFileRead     = 64 << 10 // bytes per file.read
	MaxListEntries  = 250      // entries per file.list page (keeps results under MaxResult)
	MaxListOffset   = 1_000_000
	DefaultReadSize = 64 << 10
	MaxUploadSize   = 256 << 20 // total size of a chunked upload
	MaxArchiveItems = 200
)

// Archive formats accepted by file.archive (file.extract detects the format).
var ArchiveFormats = map[string]bool{"tar": true, "tar.gz": true, "zip": true}

// FilePathParams addresses one path.
type FilePathParams struct {
	Path string `json:"path"`
}

// FileListParams lists a directory.
type FileListParams struct {
	Path       string `json:"path"`
	ShowHidden bool   `json:"show_hidden,omitempty"`
	// Offset skips that many (visible) entries for pagination.
	Offset int `json:"offset,omitempty"`
}

// FileUploadParams sends one chunk of a chunked upload. Chunks are written
// to a hidden staging file next to the target; the final chunk verifies the
// total size (and optional SHA-256), then atomically renames it into place.
type FileUploadParams struct {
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

// FileArchiveParams creates an archive from one or more paths.
type FileArchiveParams struct {
	Sources   []string `json:"sources"`
	Dest      string   `json:"dest"`
	Format    string   `json:"format"`
	Overwrite bool     `json:"overwrite,omitempty"`
}

// FileExtractParams extracts an archive into a directory.
type FileExtractParams struct {
	Path      string `json:"path"`
	Dest      string `json:"dest"`
	Overwrite bool   `json:"overwrite,omitempty"`
}

// FileReadParams reads part of a file.
type FileReadParams struct {
	Path   string `json:"path"`
	Offset int64  `json:"offset,omitempty"`
	Length int64  `json:"length,omitempty"`
}

// FileWriteParams writes a whole file atomically.
type FileWriteParams struct {
	Path string `json:"path"`
	// ContentBase64 is the full new file content.
	ContentBase64 string `json:"content_base64"`
	// IfMatchSHA256 rejects the write when the current content differs
	// (optimistic concurrency for the editor). Empty means no check.
	IfMatchSHA256 string `json:"if_match_sha256,omitempty"`
	// CreateOnly fails if the file already exists.
	CreateOnly bool `json:"create_only,omitempty"`
}

// FileMkdirParams creates a directory.
type FileMkdirParams struct {
	Path    string `json:"path"`
	Parents bool   `json:"parents,omitempty"`
}

// FileRenameParams renames or moves a path within the allowed roots.
type FileRenameParams struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Overwrite bool   `json:"overwrite,omitempty"`
}

// FileChmodParams changes permission bits. Mode is octal ("0644", "755").
type FileChmodParams struct {
	Path      string `json:"path"`
	Mode      string `json:"mode"`
	Recursive bool   `json:"recursive,omitempty"`
}

// FileChownParams changes owner and/or group (numeric IDs or names).
type FileChownParams struct {
	Path      string `json:"path"`
	Owner     string `json:"owner,omitempty"`
	Group     string `json:"group,omitempty"`
	Recursive bool   `json:"recursive,omitempty"`
}

// FileCopyParams copies a file or directory tree.
type FileCopyParams struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Overwrite bool   `json:"overwrite,omitempty"`
}

// FileDeleteParams deletes a file or directory.
type FileDeleteParams struct {
	Path      string `json:"path"`
	Recursive bool   `json:"recursive,omitempty"`
}

func init() {
	for _, d := range []Definition{
		{Type: "file.upload", Title: "Upload file chunk", Description: "Writes one chunk of a chunked upload (up to 64 KiB); the final chunk verifies and atomically installs the file.",
			DefaultTimeout: 60 * time.Second, MaxTimeout: 5 * time.Minute, validate: validateFileUpload},
		{Type: "file.dirsize", Title: "Calculate size", Description: "Totals the size and entry count of a directory tree.", ReadOnly: true,
			DefaultTimeout: 2 * time.Minute, MaxTimeout: 10 * time.Minute, validate: validateFilePath},
		{Type: "file.archive", Title: "Create archive", Description: "Creates a ZIP, TAR or TAR.GZ archive from files and folders within the allowed roots.",
			DefaultTimeout: 5 * time.Minute, MaxTimeout: 30 * time.Minute, validate: validateFileArchive},
		{Type: "file.extract", Title: "Extract archive", Description: "Extracts a ZIP, TAR, TAR.GZ archive into a folder, refusing entries that escape it.",
			DefaultTimeout: 5 * time.Minute, MaxTimeout: 30 * time.Minute, validate: validateFileExtract},
		{Type: "file.list", ReadOnly: true, Title: "List directory", Description: "Lists entries of a directory inside the agent's allowed file roots.",
			DefaultTimeout: 30 * time.Second, MaxTimeout: 2 * time.Minute, validate: validateFileList},
		{Type: "file.stat", ReadOnly: true, Title: "Stat path", Description: "Returns type, size, mode, owner and modification time of a path.",
			DefaultTimeout: 30 * time.Second, MaxTimeout: 2 * time.Minute, validate: validateFilePath},
		{Type: "file.read", ReadOnly: true, Title: "Read file", Description: "Reads up to 64 KiB of a regular file (text or base64).",
			DefaultTimeout: 30 * time.Second, MaxTimeout: 2 * time.Minute, validate: validateFileRead},
		{Type: "file.write", Title: "Write file", Description: "Atomically writes a file (up to 64 KiB), optionally only if unchanged since it was read.",
			DefaultTimeout: 30 * time.Second, MaxTimeout: 2 * time.Minute, validate: validateFileWrite},
		{Type: "file.mkdir", Title: "Create directory", Description: "Creates a directory.",
			DefaultTimeout: 30 * time.Second, MaxTimeout: 2 * time.Minute, validate: validateFileMkdir},
		{Type: "file.rename", Title: "Rename or move", Description: "Renames or moves a path within the allowed file roots.",
			DefaultTimeout: 30 * time.Second, MaxTimeout: 2 * time.Minute, validate: validateFileRename},
		{Type: "file.delete", Title: "Delete path", Description: "Deletes a file, or a directory when recursive is set.",
			DefaultTimeout: 60 * time.Second, MaxTimeout: 5 * time.Minute, Destructive: true, validate: validateFileDelete},
		{Type: "file.chmod", Title: "Change permissions", Description: "Changes the permission bits (octal mode) of a path, optionally recursively.",
			DefaultTimeout: 60 * time.Second, MaxTimeout: 5 * time.Minute, validate: validateFileChmod},
		{Type: "file.chown", Title: "Change owner", Description: "Changes the owner and/or group of a path where the agent is permitted to.",
			DefaultTimeout: 60 * time.Second, MaxTimeout: 5 * time.Minute, validate: validateFileChown},
		{Type: "file.copy", Title: "Copy", Description: "Copies a file or directory within the allowed file roots.",
			DefaultTimeout: 2 * time.Minute, MaxTimeout: 10 * time.Minute, validate: validateFileCopy},
	} {
		registry[d.Type] = d
	}
}

// CleanFilePath validates and normalises an absolute path.
func CleanFilePath(p string) (string, error) {
	if p == "" {
		return "", errors.New("path is required")
	}
	if len(p) > MaxPathLen {
		return "", fmt.Errorf("path exceeds %d bytes", MaxPathLen)
	}
	if !utf8.ValidString(p) || strings.ContainsRune(p, 0) {
		return "", errors.New("path must be valid UTF-8 without NUL bytes")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("path must not contain control characters")
		}
	}
	if !strings.HasPrefix(p, "/") {
		return "", errors.New("path must be absolute")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", errors.New("path must not contain '..'")
		}
		if len(seg) > MaxNameLen {
			return "", fmt.Errorf("path component exceeds %d bytes", MaxNameLen)
		}
	}
	return path.Clean(p), nil
}

func cleanMutable(p string) (string, error) {
	c, err := CleanFilePath(p)
	if err == nil && c == "/" {
		err = errors.New("the filesystem root cannot be modified")
	}
	return c, err
}

func marshal(v any) (json.RawMessage, error) {
	b, err := json.Marshal(v)
	return b, err
}

func validateFilePath(p json.RawMessage) (json.RawMessage, error) {
	var in FilePathParams
	if err := decodeStrict(p, &in); err != nil {
		return nil, err
	}
	var err error
	if in.Path, err = CleanFilePath(in.Path); err != nil {
		return nil, err
	}
	return marshal(in)
}

func validateFileList(p json.RawMessage) (json.RawMessage, error) {
	var in FileListParams
	if err := decodeStrict(p, &in); err != nil {
		return nil, err
	}
	var err error
	if in.Path, err = CleanFilePath(in.Path); err != nil {
		return nil, err
	}
	if in.Offset < 0 || in.Offset > MaxListOffset {
		return nil, fmt.Errorf("offset must be between 0 and %d", MaxListOffset)
	}
	return marshal(in)
}

func validSHA(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}

var uploadIDRe = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

func validateFileUpload(p json.RawMessage) (json.RawMessage, error) {
	var in FileUploadParams
	if err := decodeStrict(p, &in); err != nil {
		return nil, err
	}
	var err error
	if in.Path, err = cleanMutable(in.Path); err != nil {
		return nil, err
	}
	if !uploadIDRe.MatchString(in.UploadID) {
		return nil, errors.New("upload_id must be 8-64 letters, digits or dashes")
	}
	data, err := base64.StdEncoding.DecodeString(in.ContentBase64)
	if err != nil {
		return nil, errors.New("content_base64 is not valid base64")
	}
	if len(data) > MaxFileWrite {
		return nil, fmt.Errorf("chunk exceeds %d bytes", MaxFileWrite)
	}
	if in.Offset < 0 || in.Offset+int64(len(data)) > MaxUploadSize {
		return nil, fmt.Errorf("uploads are limited to %d bytes", MaxUploadSize)
	}
	in.SHA256, in.IfMatchSHA256 = strings.ToLower(in.SHA256), strings.ToLower(in.IfMatchSHA256)
	if in.SHA256 != "" && !validSHA(in.SHA256) {
		return nil, errors.New("sha256 must be a hex SHA-256 digest")
	}
	if in.IfMatchSHA256 != "" && !validSHA(in.IfMatchSHA256) {
		return nil, errors.New("if_match_sha256 must be a hex SHA-256 digest")
	}
	if in.Final {
		if in.TotalSize != in.Offset+int64(len(data)) {
			return nil, errors.New("total_size must equal offset plus the final chunk length")
		}
	} else if in.TotalSize != 0 || in.SHA256 != "" || in.IfMatchSHA256 != "" || in.Overwrite {
		return nil, errors.New("total_size, sha256, if_match_sha256 and overwrite are only allowed on the final chunk")
	}
	return marshal(in)
}

func validateFileArchive(p json.RawMessage) (json.RawMessage, error) {
	var in FileArchiveParams
	if err := decodeStrict(p, &in); err != nil {
		return nil, err
	}
	if len(in.Sources) == 0 || len(in.Sources) > MaxArchiveItems {
		return nil, fmt.Errorf("sources must list 1 to %d paths", MaxArchiveItems)
	}
	seen := map[string]bool{}
	for i, s := range in.Sources {
		c, err := cleanMutable(s)
		if err != nil {
			return nil, fmt.Errorf("sources[%d]: %v", i, err)
		}
		if seen[c] {
			return nil, fmt.Errorf("sources[%d] is listed twice", i)
		}
		seen[c] = true
		in.Sources[i] = c
	}
	var err error
	if in.Dest, err = cleanMutable(in.Dest); err != nil {
		return nil, fmt.Errorf("dest: %v", err)
	}
	if !ArchiveFormats[in.Format] {
		return nil, errors.New("format must be zip, tar or tar.gz")
	}
	for _, s := range in.Sources {
		if in.Dest == s || strings.HasPrefix(in.Dest, s+"/") {
			return nil, errors.New("the archive cannot be created inside one of its sources")
		}
	}
	return marshal(in)
}

func validateFileExtract(p json.RawMessage) (json.RawMessage, error) {
	var in FileExtractParams
	if err := decodeStrict(p, &in); err != nil {
		return nil, err
	}
	var err error
	if in.Path, err = CleanFilePath(in.Path); err != nil {
		return nil, err
	}
	if in.Dest, err = cleanMutable(in.Dest); err != nil {
		return nil, fmt.Errorf("dest: %v", err)
	}
	return marshal(in)
}

func validateFileRead(p json.RawMessage) (json.RawMessage, error) {
	var in FileReadParams
	if err := decodeStrict(p, &in); err != nil {
		return nil, err
	}
	var err error
	if in.Path, err = CleanFilePath(in.Path); err != nil {
		return nil, err
	}
	if in.Offset < 0 {
		return nil, errors.New("offset must not be negative")
	}
	if in.Length == 0 {
		in.Length = DefaultReadSize
	}
	if in.Length < 0 || in.Length > MaxFileRead {
		return nil, fmt.Errorf("length must be between 1 and %d", MaxFileRead)
	}
	return marshal(in)
}

func validateFileWrite(p json.RawMessage) (json.RawMessage, error) {
	var in FileWriteParams
	if err := decodeStrict(p, &in); err != nil {
		return nil, err
	}
	var err error
	if in.Path, err = cleanMutable(in.Path); err != nil {
		return nil, err
	}
	data, err := base64.StdEncoding.DecodeString(in.ContentBase64)
	if err != nil {
		return nil, errors.New("content_base64 is not valid base64")
	}
	if len(data) > MaxFileWrite {
		return nil, fmt.Errorf("content exceeds %d bytes", MaxFileWrite)
	}
	if in.IfMatchSHA256 != "" {
		in.IfMatchSHA256 = strings.ToLower(in.IfMatchSHA256)
		if len(in.IfMatchSHA256) != 64 || strings.Trim(in.IfMatchSHA256, "0123456789abcdef") != "" {
			return nil, errors.New("if_match_sha256 must be a hex SHA-256 digest")
		}
		if in.CreateOnly {
			return nil, errors.New("if_match_sha256 and create_only are mutually exclusive")
		}
	}
	return marshal(in)
}

func validateFileMkdir(p json.RawMessage) (json.RawMessage, error) {
	var in FileMkdirParams
	if err := decodeStrict(p, &in); err != nil {
		return nil, err
	}
	var err error
	if in.Path, err = cleanMutable(in.Path); err != nil {
		return nil, err
	}
	return marshal(in)
}

func validateFileRename(p json.RawMessage) (json.RawMessage, error) {
	var in FileRenameParams
	if err := decodeStrict(p, &in); err != nil {
		return nil, err
	}
	var err error
	if in.From, err = cleanMutable(in.From); err != nil {
		return nil, fmt.Errorf("from: %v", err)
	}
	if in.To, err = cleanMutable(in.To); err != nil {
		return nil, fmt.Errorf("to: %v", err)
	}
	if in.From == in.To {
		return nil, errors.New("from and to are the same path")
	}
	if strings.HasPrefix(in.To, in.From+"/") {
		return nil, errors.New("cannot move a directory into itself")
	}
	return marshal(in)
}

func validateFileDelete(p json.RawMessage) (json.RawMessage, error) {
	var in FileDeleteParams
	if err := decodeStrict(p, &in); err != nil {
		return nil, err
	}
	var err error
	if in.Path, err = cleanMutable(in.Path); err != nil {
		return nil, err
	}
	return marshal(in)
}

// ParseFileMode parses an octal permission string (at most 0o7777).
func ParseFileMode(m string) (uint32, error) {
	if m == "" || len(m) > 5 || strings.Trim(m, "01234567") != "" {
		return 0, errors.New("mode must be an octal number such as 0644")
	}
	v, err := strconv.ParseUint(m, 8, 32)
	if err != nil || v > 0o7777 {
		return 0, errors.New("mode must be between 0000 and 7777")
	}
	return uint32(v), nil
}

var principalRe = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}\$?$|^[0-9]{1,10}$`)

func validPrincipal(s string) bool { return principalRe.MatchString(s) }

func validateFileChmod(p json.RawMessage) (json.RawMessage, error) {
	var in FileChmodParams
	if err := decodeStrict(p, &in); err != nil {
		return nil, err
	}
	var err error
	if in.Path, err = cleanMutable(in.Path); err != nil {
		return nil, err
	}
	v, err := ParseFileMode(in.Mode)
	if err != nil {
		return nil, err
	}
	in.Mode = fmt.Sprintf("%04o", v)
	return marshal(in)
}

func validateFileChown(p json.RawMessage) (json.RawMessage, error) {
	var in FileChownParams
	if err := decodeStrict(p, &in); err != nil {
		return nil, err
	}
	var err error
	if in.Path, err = cleanMutable(in.Path); err != nil {
		return nil, err
	}
	if in.Owner == "" && in.Group == "" {
		return nil, errors.New("owner or group is required")
	}
	if in.Owner != "" && !validPrincipal(in.Owner) {
		return nil, errors.New("owner must be a user name or numeric uid")
	}
	if in.Group != "" && !validPrincipal(in.Group) {
		return nil, errors.New("group must be a group name or numeric gid")
	}
	return marshal(in)
}

func validateFileCopy(p json.RawMessage) (json.RawMessage, error) {
	var in FileCopyParams
	if err := decodeStrict(p, &in); err != nil {
		return nil, err
	}
	var err error
	if in.From, err = CleanFilePath(in.From); err != nil {
		return nil, fmt.Errorf("from: %v", err)
	}
	if in.To, err = cleanMutable(in.To); err != nil {
		return nil, fmt.Errorf("to: %v", err)
	}
	if in.From == in.To {
		return nil, errors.New("from and to are the same path")
	}
	if in.From == "/" || strings.HasPrefix(in.To, in.From+"/") {
		return nil, errors.New("cannot copy a directory into itself")
	}
	return marshal(in)
}

// FileAuditFields extracts the paths a file operation touched, for the audit
// log. File content is never included.
func FileAuditFields(typ string, params json.RawMessage) map[string]any {
	if !strings.HasPrefix(typ, "file.") || len(params) == 0 {
		return nil
	}
	var in struct {
		Path    string   `json:"path"`
		From    string   `json:"from"`
		To      string   `json:"to"`
		Dest    string   `json:"dest"`
		Sources []string `json:"sources"`
		Mode    string   `json:"mode"`
		Owner   string   `json:"owner"`
		Group   string   `json:"group"`
		Final   *bool    `json:"final"`
	}
	if json.Unmarshal(params, &in) != nil {
		return nil
	}
	out := map[string]any{}
	add := func(k, v string) {
		if v != "" {
			out[k] = v
		}
	}
	add("path", in.Path)
	add("from", in.From)
	add("to", in.To)
	add("dest", in.Dest)
	add("mode", in.Mode)
	add("owner", in.Owner)
	add("group", in.Group)
	if n := len(in.Sources); n > 0 {
		if n > 20 {
			out["sources"] = in.Sources[:20]
			out["sources_total"] = n
		} else {
			out["sources"] = in.Sources
		}
	}
	if in.Final != nil {
		out["final_chunk"] = *in.Final
	}
	return out
}

// ScrubbedContentKey marks params whose file content was removed once the
// operation finished; such operations cannot be retried.
const ScrubbedContentKey = "content_scrubbed"
