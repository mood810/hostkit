package main

// Phase 5: local users and groups. Account databases are parsed directly;
// changes go through useradd/userdel/usermod/groupadd/gpasswd with fixed
// argument lists. root, system accounts (UID < 1000), the agent account and
// logged-in users are protected regardless of what the API sent.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func init() {
	handlers["user.list"] = runUserList
	handlers["group.list"] = runGroupList
	handlers["user.create"] = runUserCreate
	handlers["user.delete"] = runUserDelete
	handlers["user.lock"] = runUserLock
	handlers["user.unlock"] = runUserUnlock
	handlers["group.create"] = runGroupCreate
	handlers["group.modify_members"] = runGroupModify
}

var (
	agentUserPattern   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	agentSSHKeyPattern = regexp.MustCompile(`^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) [A-Za-z0-9+/=]{16,}( [ -~]{0,200})?$`)
	allowedShellsAgent = map[string]bool{"/bin/bash": true, "/bin/zsh": true, "/bin/sh": true, "/usr/sbin/nologin": true, "/sbin/nologin": true, "/usr/bin/zsh": true, "/usr/bin/bash": true, "/bin/false": true}
	privilegedGroups   = map[string]bool{"sudo": true, "wheel": true, "admin": true, "root": true}
	protectedGroups    = map[string]bool{"root": true, "sudo": true, "wheel": true, "adm": true, "shadow": true}
)

type sysUser struct {
	Username  string   `json:"username"`
	UID       int      `json:"uid"`
	GID       int      `json:"gid"`
	Comment   string   `json:"comment"`
	Home      string   `json:"home"`
	Shell     string   `json:"shell"`
	Groups    []string `json:"groups"`
	System    bool     `json:"system"`
	Sudo      bool     `json:"sudo"`
	Locked    bool     `json:"locked"`
	Password  string   `json:"password_state"` // set | locked | none | unknown
	LoggedIn  bool     `json:"logged_in"`
	Protected bool     `json:"protected"`
}

type sysGroup struct {
	Name    string   `json:"name"`
	GID     int      `json:"gid"`
	Members []string `json:"members"`
	System  bool     `json:"system"`
}

func etcPath(cfg Config, p string) string { return hostPath(cfg, p) }

func readGroups(cfg Config) ([]sysGroup, error) {
	b, err := os.ReadFile(etcPath(cfg, "/etc/group"))
	if err != nil {
		return nil, err
	}
	out := []sysGroup{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 4 || strings.HasPrefix(l, "#") {
			continue
		}
		gid, _ := strconv.Atoi(f[2])
		m := []string{}
		for _, x := range strings.Split(f[3], ",") {
			if x = strings.TrimSpace(x); x != "" {
				m = append(m, x)
			}
		}
		out = append(out, sysGroup{Name: f[0], GID: gid, Members: m, System: gid < 1000})
	}
	return out, nil
}

func loggedInUsers(ctx context.Context) map[string]bool {
	out := map[string]bool{}
	b, err := runFixed(ctx, "who")
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			out[f[0]] = true
		}
	}
	return out
}

func agentAccount() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

func readUsers(ctx context.Context, cfg Config) ([]sysUser, error) {
	b, err := os.ReadFile(etcPath(cfg, "/etc/passwd"))
	if err != nil {
		return nil, err
	}
	groups, _ := readGroups(cfg)
	gidName := map[int]string{}
	member := map[string][]string{}
	for _, g := range groups {
		gidName[g.GID] = g.Name
		for _, m := range g.Members {
			member[m] = append(member[m], g.Name)
		}
	}
	shadow := map[string]string{}
	if sb, err := os.ReadFile(etcPath(cfg, "/etc/shadow")); err == nil {
		for _, l := range strings.Split(string(sb), "\n") {
			if f := strings.SplitN(l, ":", 3); len(f) >= 2 {
				shadow[f[0]] = f[1]
			}
		}
	}
	logged := loggedInUsers(ctx)
	me := agentAccount()
	out := []sysUser{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 7 || strings.HasPrefix(l, "#") {
			continue
		}
		uid, _ := strconv.Atoi(f[2])
		gid, _ := strconv.Atoi(f[3])
		gs := append([]string{}, member[f[0]]...)
		if n, ok := gidName[gid]; ok {
			gs = append([]string{n}, gs...)
		}
		u := sysUser{Username: f[0], UID: uid, GID: gid, Comment: f[4], Home: f[5], Shell: f[6], Groups: gs,
			System: uid < 1000 || uid == 65534, LoggedIn: logged[f[0]]}
		for _, g := range gs {
			if privilegedGroups[g] {
				u.Sudo = true
			}
		}
		if uid == 0 {
			u.Sudo = true
		}
		switch h, ok := shadow[f[0]]; {
		case !ok:
			u.Password = "unknown"
		case strings.HasPrefix(h, "!") || strings.HasPrefix(h, "*"):
			u.Password, u.Locked = "locked", strings.HasPrefix(h, "!")
			if h == "*" || h == "!" || h == "!!" || h == "!*" {
				u.Password = "none"
			}
		case h == "":
			u.Password = "none"
		default:
			u.Password = "set"
		}
		u.Protected = uid == 0 || u.System || u.Username == me
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out, nil
}

func runUserList(ctx context.Context, cfg Config, _ json.RawMessage, _ progressFn) (opResult, error) {
	us, err := readUsers(ctx, cfg)
	if err != nil {
		return opResult{}, err
	}
	return opResult{Result: map[string]any{"users": us}}, nil
}

func runGroupList(ctx context.Context, cfg Config, _ json.RawMessage, _ progressFn) (opResult, error) {
	gs, err := readGroups(cfg)
	if err != nil {
		return opResult{}, err
	}
	return opResult{Result: map[string]any{"groups": gs}}, nil
}

// guardUser refuses to modify protected accounts.
func guardUser(ctx context.Context, cfg Config, name string, mustExist bool) (*sysUser, error) {
	if !agentUserPattern.MatchString(name) {
		return nil, fmt.Errorf("invalid username %q", name)
	}
	us, err := readUsers(ctx, cfg)
	if err != nil {
		return nil, err
	}
	for i := range us {
		if us[i].Username == name {
			u := &us[i]
			if u.UID == 0 {
				return nil, errors.New("root is protected")
			}
			if u.System {
				return nil, errors.New("system accounts (UID < 1000) are protected")
			}
			if u.Username == agentAccount() {
				return nil, errors.New("the agent's own account is protected")
			}
			return u, nil
		}
	}
	if mustExist {
		return nil, fmt.Errorf("user %q does not exist", name)
	}
	return nil, nil
}

func groupExists(cfg Config, name string) bool {
	gs, _ := readGroups(cfg)
	for _, g := range gs {
		if g.Name == name {
			return true
		}
	}
	return false
}

func runUserCreate(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	var p struct {
		Username     string   `json:"username"`
		Comment      string   `json:"comment"`
		Shell        string   `json:"shell"`
		CreateHome   bool     `json:"create_home"`
		PrimaryGroup string   `json:"primary_group"`
		Groups       []string `json:"groups"`
		SSHKey       string   `json:"ssh_key"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	if u, err := guardUser(ctx, cfg, p.Username, false); err != nil {
		return opResult{}, err
	} else if u != nil {
		return opResult{}, fmt.Errorf("user %q already exists", p.Username)
	}
	if !allowedShellsAgent[p.Shell] {
		return opResult{}, errors.New("shell is not allowed")
	}
	if strings.ContainsAny(p.Comment, ":\n\r") || len(p.Comment) > 100 {
		return opResult{}, errors.New("invalid comment")
	}
	if p.SSHKey != "" && !agentSSHKeyPattern.MatchString(p.SSHKey) {
		return opResult{}, errors.New("invalid SSH public key")
	}
	args := []string{"-s", p.Shell}
	if p.CreateHome || p.SSHKey != "" {
		args = append(args, "-m")
	} else {
		args = append(args, "-M")
	}
	if p.Comment != "" {
		args = append(args, "-c", p.Comment)
	}
	if p.PrimaryGroup != "" {
		if !agentUserPattern.MatchString(p.PrimaryGroup) || !groupExists(cfg, p.PrimaryGroup) {
			return opResult{}, fmt.Errorf("group %q does not exist", p.PrimaryGroup)
		}
		args = append(args, "-g", p.PrimaryGroup)
	}
	var gs []string
	for _, g := range p.Groups {
		if !agentUserPattern.MatchString(g) || !groupExists(cfg, g) {
			return opResult{}, fmt.Errorf("group %q does not exist", g)
		}
		gs = append(gs, g)
	}
	if len(gs) > 0 {
		args = append(args, "-G", strings.Join(gs, ","))
	}
	args = append(args, "--", p.Username)
	progress(30, "creating account")
	if _, err := runPriv(ctx, "useradd", args...); err != nil {
		return opResult{}, fmt.Errorf("useradd failed: %v", err)
	}
	if p.SSHKey != "" {
		progress(70, "installing SSH key")
		if err := installAuthorizedKey(ctx, cfg, p.Username, p.SSHKey); err != nil {
			return opResult{Output: "user created but the SSH key could not be installed"}, err
		}
	}
	return opResult{Output: "user " + p.Username + " created", Result: map[string]any{"username": p.Username, "created": true}}, nil
}

// installAuthorizedKey writes ~/.ssh/authorized_keys for a freshly created
// user. The commands run as that user (not root) through the privileged
// helper, so a symlink planted in the home directory can only ever point the
// write at files the user already owns.
func installAuthorizedKey(ctx context.Context, cfg Config, name, key string) error {
	us, err := readUsers(ctx, cfg)
	if err != nil {
		return err
	}
	for _, u := range us {
		if u.Username != name {
			continue
		}
		if !strings.HasPrefix(u.Home, "/") || strings.Contains(u.Home, "..") {
			return errors.New("unsafe home directory")
		}
		if u.UID <= 0 {
			return errors.New("refusing to install a key for a root account")
		}
		dir := filepath.Join(u.Home, ".ssh")
		if fi, err := os.Lstat(hostPath(cfg, dir)); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("~/.ssh is a symlink; refusing")
		}
		as := privOpts{AsUser: true, UID: u.UID, GID: u.GID}
		if _, err := privExec(ctx, as, "install", "-d", "-m", "0700", "--", dir); err != nil {
			return fmt.Errorf("could not create %s: %v", dir, err)
		}
		as.Stdin = []byte(key + "\n")
		if _, err := privExec(ctx, as, "dd", "of="+filepath.Join(dir, "authorized_keys"), "status=none", "conv=fsync"); err != nil {
			return fmt.Errorf("could not write authorized_keys: %v", err)
		}
		return nil
	}
	return errors.New("user not found after creation")
}

func runUserDelete(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p struct {
		Username   string `json:"username"`
		RemoveHome bool   `json:"remove_home"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	u, err := guardUser(ctx, cfg, p.Username, true)
	if err != nil {
		return opResult{}, err
	}
	if u.LoggedIn {
		return opResult{}, errors.New("user is currently logged in; log them out first")
	}
	args := []string{}
	if p.RemoveHome {
		args = append(args, "-r")
	}
	args = append(args, "--", p.Username)
	if _, err := runPriv(ctx, "userdel", args...); err != nil {
		return opResult{}, fmt.Errorf("userdel failed: %v", err)
	}
	return opResult{Output: "user " + p.Username + " deleted", Result: map[string]any{"deleted": true}}, nil
}

func lockUser(ctx context.Context, cfg Config, params json.RawMessage, lock bool) (opResult, error) {
	var p struct {
		Username string `json:"username"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	u, err := guardUser(ctx, cfg, p.Username, true)
	if err != nil {
		return opResult{}, err
	}
	if lock && u.LoggedIn {
		return opResult{}, errors.New("user is currently logged in; refusing to lock")
	}
	flag := "-U"
	if lock {
		flag = "-L"
	}
	if _, err := runPriv(ctx, "usermod", flag, "--", p.Username); err != nil {
		return opResult{}, fmt.Errorf("usermod failed: %v", err)
	}
	return opResult{Output: "updated " + p.Username, Result: map[string]any{"username": p.Username, "locked": lock}}, nil
}

func runUserLock(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	return lockUser(ctx, cfg, params, true)
}

func runUserUnlock(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	return lockUser(ctx, cfg, params, false)
}

func runGroupCreate(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p struct {
		Name string `json:"name"`
		GID  int    `json:"gid"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	if !agentUserPattern.MatchString(p.Name) {
		return opResult{}, errors.New("invalid group name")
	}
	if groupExists(cfg, p.Name) {
		return opResult{}, fmt.Errorf("group %q already exists", p.Name)
	}
	args := []string{}
	if p.GID != 0 {
		if p.GID < 1000 || p.GID > 60000 {
			return opResult{}, errors.New("gid must be between 1000 and 60000")
		}
		args = append(args, "-g", strconv.Itoa(p.GID))
	}
	args = append(args, "--", p.Name)
	if _, err := runPriv(ctx, "groupadd", args...); err != nil {
		return opResult{}, fmt.Errorf("groupadd failed: %v", err)
	}
	return opResult{Output: "group " + p.Name + " created", Result: map[string]any{"created": true}}, nil
}

func runGroupModify(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	var p struct {
		Group  string   `json:"group"`
		Add    []string `json:"add"`
		Remove []string `json:"remove"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	if !agentUserPattern.MatchString(p.Group) || !groupExists(cfg, p.Group) {
		return opResult{}, fmt.Errorf("group %q does not exist", p.Group)
	}
	if len(p.Add)+len(p.Remove) == 0 {
		return opResult{}, errors.New("nothing to change")
	}
	for _, u := range p.Remove {
		if u == "root" || u == agentAccount() {
			return opResult{}, fmt.Errorf("%s cannot be removed from groups", u)
		}
		if protectedGroups[p.Group] {
			if _, err := guardUser(ctx, cfg, u, true); err != nil {
				return opResult{}, err
			}
		}
	}
	done := 0
	total := len(p.Add) + len(p.Remove)
	for _, u := range p.Add {
		if _, err := guardUser(ctx, cfg, u, true); err != nil {
			return opResult{}, err
		}
		if _, err := runPriv(ctx, "gpasswd", "-a", u, p.Group); err != nil {
			return opResult{}, fmt.Errorf("adding %s failed: %v", u, err)
		}
		done++
		progress(done*100/total, "added "+u)
	}
	for _, u := range p.Remove {
		if _, err := runPriv(ctx, "gpasswd", "-d", u, p.Group); err != nil {
			return opResult{}, fmt.Errorf("removing %s failed: %v", u, err)
		}
		done++
		progress(done*100/total, "removed "+u)
	}
	return opResult{Output: "group " + p.Group + " updated", Result: map[string]any{"group": p.Group, "added": p.Add, "removed": p.Remove}}, nil
}
