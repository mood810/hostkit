package main

// Agent self-update: release listing for the dashboard, the agent.update
// request, and an agent-authenticated download proxy for release binaries.
//
// GitHub access stays on the API. AGENT_RELEASES_TOKEN (falling back to
// GITHUB_TOKEN) reads releases of AGENT_RELEASES_REPO (default
// mood810/hostkit); agents never see the token.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/mood810/hostkit/server/go/internal/operations"
)

const (
	releaseCacheTTL  = 2 * time.Minute
	maxReleaseBinary = 128 << 20
)

type ghAsset struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
	Size int64  `json:"size"`
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	HTMLURL     string    `json:"html_url"`
	Assets      []ghAsset `json:"assets"`
}

// AgentRelease is the dashboard view of a release.
type AgentRelease struct {
	Tag         string            `json:"tag"`
	Version     string            `json:"version"`
	Name        string            `json:"name"`
	Notes       string            `json:"notes"`
	Prerelease  bool              `json:"prerelease"`
	PublishedAt time.Time         `json:"published_at"`
	URL         string            `json:"url"`
	Checksums   map[string]string `json:"checksums"` // arch -> sha256
	assets      map[string]ghAsset
}

var releaseCache struct {
	sync.Mutex
	at   time.Time
	list []AgentRelease
}

func releasesRepo() string {
	if r := strings.TrimSpace(os.Getenv("AGENT_RELEASES_REPO")); r != "" {
		return r
	}
	return "mood810/hostkit"
}

func releasesToken() string {
	if t := os.Getenv("AGENT_RELEASES_TOKEN"); t != "" {
		return t
	}
	return os.Getenv("GITHUB_TOKEN")
}

var ghClient = &http.Client{Timeout: 5 * time.Minute}

func ghGet(ctx context.Context, url, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if t := releasesToken(); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	res, err := ghClient.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		res.Body.Close()
		return nil, fmt.Errorf("GitHub returned %d: %s", res.StatusCode, strings.TrimSpace(string(b)))
	}
	return res, nil
}

// parseChecksums reads sha256sum output ("<hex>  <name>").
func parseChecksums(r io.Reader) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 {
			out[strings.TrimPrefix(f[1], "*")] = strings.ToLower(f[0])
		}
	}
	return out
}

// agentReleases returns published agent releases, newest version first.
func agentReleases(ctx context.Context, force bool) ([]AgentRelease, error) {
	releaseCache.Lock()
	defer releaseCache.Unlock()
	if !force && releaseCache.list != nil && time.Since(releaseCache.at) < releaseCacheTTL {
		return releaseCache.list, nil
	}
	res, err := ghGet(ctx, "https://api.github.com/repos/"+releasesRepo()+"/releases?per_page=30", "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	var raw []ghRelease
	err = json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&raw)
	res.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("decoding releases: %w", err)
	}
	list := []AgentRelease{}
	for _, g := range raw {
		if g.Draft || !operations.ValidReleaseTag(g.TagName) {
			continue
		}
		rel := AgentRelease{Tag: g.TagName, Name: g.Name, Notes: g.Body, Prerelease: g.Prerelease, PublishedAt: g.PublishedAt,
			URL: g.HTMLURL, Checksums: map[string]string{}, assets: map[string]ghAsset{}}
		rel.Version = strings.TrimPrefix(strings.TrimPrefix(g.TagName, "agent-"), "v")
		var sums ghAsset
		for _, a := range g.Assets {
			rel.assets[a.Name] = a
			if a.Name == "checksums.txt" {
				sums = a
			}
		}
		if sums.URL != "" {
			if cr, err := ghGet(ctx, sums.URL, "application/octet-stream"); err == nil {
				byName := parseChecksums(cr.Body)
				cr.Body.Close()
				for arch, name := range operations.AgentReleaseAssets {
					if _, ok := rel.assets[name]; ok && byName[name] != "" {
						rel.Checksums[arch] = byName[name]
					}
				}
			}
		}
		if len(rel.Checksums) == 0 {
			continue // not an agent release, or unverifiable
		}
		list = append(list, rel)
	}
	sort.SliceStable(list, func(i, j int) bool { return operations.CompareVersions(list[i].Tag, list[j].Tag) > 0 })
	releaseCache.list, releaseCache.at = list, time.Now()
	return list, nil
}

// normalizeArch maps uname/GOARCH spellings to release architectures.
func normalizeArch(a string) string {
	switch strings.ToLower(strings.TrimSpace(a)) {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	}
	return ""
}

func (a *API) agentUpdateRoutes(r chi.Router) {
	r.Get("/servers/{id}/agent/releases", a.listAgentReleases)
	r.Post("/servers/{id}/agent/update", a.requestAgentUpdate)
}

func (a *API) loadServer(r *http.Request) (Server, error) {
	return a.scanServer(a.db.QueryRowContext(r.Context(), `SELECT `+serverCols+` FROM servers WHERE id=$1`, chi.URLParam(r, "id")))
}

func (a *API) listAgentReleases(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.serverParam(w, r); !ok {
		return
	}
	srv, err := a.loadServer(r)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	arch := normalizeArch(srv.Arch)
	resp := map[string]any{
		"current_version": srv.AgentVersion, "arch": arch, "repo": releasesRepo(),
		"releases": []AgentRelease{}, "update_available": false,
	}
	list, err := agentReleases(r.Context(), r.URL.Query().Get("refresh") == "1")
	if err != nil {
		resp["error"] = "could not load releases: " + err.Error()
		writeJSON(w, 200, resp)
		return
	}
	resp["releases"] = list
	for _, rel := range list {
		if rel.Prerelease || (arch != "" && rel.Checksums[arch] == "") {
			continue
		}
		resp["latest"] = rel
		resp["update_available"] = operations.CompareVersions(rel.Tag, srv.AgentVersion) > 0
		break
	}
	writeJSON(w, 200, resp)
}

func (a *API) requestAgentUpdate(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	var in struct {
		Version string `json:"version"`
		Confirm bool   `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		writeError(w, 400, "invalid JSON body")
		return
	}
	srv, err := a.loadServer(r)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	arch := normalizeArch(srv.Arch)
	if arch == "" {
		writeError(w, 422, "the agent has not reported a supported architecture (amd64 or arm64)")
		return
	}
	list, err := agentReleases(r.Context(), false)
	if err != nil {
		writeError(w, 502, "could not load releases: "+err.Error())
		return
	}
	var rel *AgentRelease
	for i := range list {
		if list[i].Tag == in.Version {
			rel = &list[i]
		}
	}
	if rel == nil {
		writeError(w, 404, "release not found")
		return
	}
	if operations.CompareVersions(rel.Tag, srv.AgentVersion) <= 0 {
		writeError(w, 409, fmt.Sprintf("the agent already runs %s, which is not older than %s", srv.AgentVersion, rel.Tag))
		return
	}
	sum := rel.Checksums[arch]
	if sum == "" {
		writeError(w, 422, "this release has no verified binary for "+arch)
		return
	}
	params, _ := json.Marshal(operations.AgentUpdateParams{Version: rel.Tag, Asset: operations.AgentReleaseAssets[arch], SHA256: sum})
	a.enqueue(w, r, id, createOperationInput{Type: "agent.update", Params: params, Confirm: in.Confirm}, "", 1)
}

// agentDownloadRelease streams a release binary to an authenticated agent.
func (a *API) agentDownloadRelease(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.agentAuth(w, r); !ok {
		return
	}
	tag, name := chi.URLParam(r, "tag"), chi.URLParam(r, "asset")
	allowed := false
	for _, n := range operations.AgentReleaseAssets {
		allowed = allowed || n == name
	}
	if !allowed || !operations.ValidReleaseTag(tag) {
		writeError(w, 404, "release asset not found")
		return
	}
	list, err := agentReleases(r.Context(), false)
	if err != nil {
		writeError(w, 502, "could not load releases")
		return
	}
	var asset ghAsset
	for _, rel := range list {
		if rel.Tag == tag {
			asset = rel.assets[name]
		}
	}
	if asset.URL == "" {
		writeError(w, 404, "release asset not found")
		return
	}
	res, err := ghGet(r.Context(), asset.URL, "application/octet-stream")
	if err != nil {
		writeError(w, 502, "download failed: "+err.Error())
		return
	}
	defer res.Body.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	if asset.Size > 0 {
		w.Header().Set("Content-Length", fmt.Sprint(asset.Size))
	}
	w.WriteHeader(200)
	if _, err := io.Copy(w, io.LimitReader(res.Body, maxReleaseBinary)); err != nil && !errors.Is(err, context.Canceled) {
		return
	}
}
