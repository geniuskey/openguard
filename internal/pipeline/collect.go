package pipeline

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/model"
)

// CollectRecord is stages/collect/record.json.
type CollectRecord struct {
	Repo          string            `json:"repo"`
	Tag           string            `json:"tag"`
	TagObject     string            `json:"tag_object,omitempty"`
	TagPeeled     string            `json:"tag_peeled_commit"`
	TagSigned     string            `json:"tag_signature"` // pgp | ssh | none | unknown
	Commit        string            `json:"commit"`
	CommitTime    int64             `json:"commit_time_unix"`
	Tree          string            `json:"tree"`
	SourceDigest  string            `json:"source_digest"`
	SourceFiles   int               `json:"source_files"`
	LicenseFiles  map[string]string `json:"license_files"`
	ReleaseAssets []model.Artifact  `json:"release_assets"`
	Collected     string            `json:"collected"`
}

// Collect pins the upstream inputs: exact commit, tag resolution and the
// release asset, each verified against the recipe.
func Collect(c *Ctx) error {
	r := c.Recipe
	var checks []model.Check
	rec := CollectRecord{Repo: r.Upstream.Repo, Tag: r.Upstream.Tag, Commit: r.Upstream.Commit,
		LicenseFiles: map[string]string{}, Collected: now()}

	// 1. Tag -> commit, as published by the remote right now.
	tagCheck := model.Check{ID: "provenance.tag", Area: "provenance", Subject: "source", Required: true,
		Title: "Upstream tag does not resolve to the pinned commit"}
	out, err := git(c.Context, "", "ls-remote", r.Upstream.Repo, "refs/tags/"+r.Upstream.Tag, "refs/tags/"+r.Upstream.Tag+"^{}")
	if err != nil {
		tagCheck.Result, tagCheck.Error = model.Failed, err.Error()
	} else {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) != 2 {
				continue
			}
			if strings.HasSuffix(f[1], "^{}") {
				rec.TagPeeled = f[0]
			} else {
				rec.TagObject = f[0]
				if rec.TagPeeled == "" {
					rec.TagPeeled = f[0]
				}
			}
		}
		switch {
		case rec.TagPeeled == "":
			tagCheck.Result, tagCheck.Error = model.Failed, "tag not found on remote"
		case rec.TagPeeled != r.Upstream.Commit:
			tagCheck.Result, tagCheck.Severity = model.Detected, model.SevHigh
			tagCheck.Findings = []model.Finding{{ID: "provenance.tag.moved", Severity: model.SevHigh, Basis: "static",
				Title:          fmt.Sprintf("Tag %s now points at %s, recipe pins %s", r.Upstream.Tag, rec.TagPeeled, r.Upstream.Commit),
				Recommendation: "Stop and re-review: a moved tag can mean a re-release or a compromise."}}
		default:
			tagCheck.Result = model.NotDetected
			tagCheck.Summary = fmt.Sprintf("%s -> %s", r.Upstream.Tag, rec.TagPeeled)
		}
	}
	checks = append(checks, tagCheck)

	// 2. Exact commit checkout (shallow fetch by id; hooks disabled).
	src := c.sourceDir()
	_ = os.RemoveAll(src)
	if err := os.MkdirAll(src, 0o755); err != nil {
		return err
	}
	c.logf("collect: fetching %s @ %s", r.Upstream.Repo, r.Upstream.Commit)
	steps := [][]string{
		{"init", "-q"},
		{"remote", "add", "origin", r.Upstream.Repo},
		{"fetch", "-q", "--depth", "1", "origin", r.Upstream.Commit},
		{"checkout", "-q", "--detach", "FETCH_HEAD"},
	}
	for _, s := range steps {
		if _, err := git(c.Context, src, s...); err != nil {
			return err
		}
	}
	head, err := git(c.Context, src, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	commitCheck := model.Check{ID: "provenance.commit", Area: "provenance", Subject: "source", Required: true,
		Title: "Checked-out commit differs from the pinned commit"}
	if head != r.Upstream.Commit {
		commitCheck.Result, commitCheck.Severity = model.Detected, model.SevCritical
		commitCheck.Findings = []model.Finding{{ID: "provenance.commit.mismatch", Severity: model.SevCritical, Basis: "static",
			Title: "HEAD is " + head}}
	} else {
		commitCheck.Result = model.NotDetected
		commitCheck.Summary = "HEAD = " + head
	}
	checks = append(checks, commitCheck)
	rec.Tree, _ = git(c.Context, src, "rev-parse", "HEAD^{tree}")
	ct, _ := git(c.Context, src, "log", "-1", "--format=%ct")
	fmt.Sscan(ct, &rec.CommitTime)

	// Tag signature: fetch the tag object itself and look for a signature.
	sigCheck := model.Check{ID: "provenance.tag_signature", Area: "provenance", Subject: "source",
		Title: "Upstream tag carries no signature"}
	if _, err := git(c.Context, src, "fetch", "-q", "--depth", "1", "origin", "refs/tags/"+r.Upstream.Tag+":refs/tags/"+r.Upstream.Tag); err == nil {
		body, err := git(c.Context, src, "cat-file", "-p", "refs/tags/"+r.Upstream.Tag)
		switch {
		case err != nil:
			rec.TagSigned = "unknown"
		case strings.Contains(body, "-----BEGIN PGP SIGNATURE-----"):
			rec.TagSigned = "pgp"
		case strings.Contains(body, "-----BEGIN SSH SIGNATURE-----"):
			rec.TagSigned = "ssh"
		case strings.HasPrefix(body, "tree "):
			rec.TagSigned = "none (lightweight tag)"
		default:
			rec.TagSigned = "none"
		}
	} else {
		rec.TagSigned = "unknown"
	}
	switch {
	case strings.HasPrefix(rec.TagSigned, "none"):
		sigCheck.Result, sigCheck.Severity = model.Detected, model.SevLow
		sigCheck.Findings = []model.Finding{{ID: "provenance.tag.unsigned", Severity: model.SevLow, Basis: "static",
			Title:          "Release tag " + r.Upstream.Tag + " is not signed",
			Recommendation: "Provenance rests on the pinned commit id and the asset digest recorded in the recipe, not on a signature.",
			ResidualRisk:   "A compromised upstream account could publish a different commit under a new tag; the commit pin protects this recipe but not future versions."}}
	case rec.TagSigned == "unknown":
		sigCheck.Result = model.NotVerified
	default:
		sigCheck.Result = model.NotDetected
		sigCheck.Summary = "tag signature present (" + rec.TagSigned + "); signer identity not verified"
		sigCheck.Limits = []string{"The signature was not cryptographically verified against a trusted key."}
	}
	checks = append(checks, sigCheck)

	// Remove .git so later stages see exactly the tree; keep its digest.
	if err := os.RemoveAll(filepath.Join(src, ".git")); err != nil {
		return fmt.Errorf("removing .git from the checkout: %w", err)
	}
	if fsutil.Exists(filepath.Join(src, ".git")) {
		return fmt.Errorf("removing .git from the checkout: still present (a background git process may be writing to it)")
	}
	rec.SourceDigest, rec.SourceFiles, err = fsutil.TreeDigest(src)
	if err != nil {
		return err
	}
	for _, lf := range r.License.Files {
		if sum, _, err := fsutil.SHA256File(filepath.Join(src, lf)); err == nil {
			rec.LicenseFiles[lf] = sum
		} else {
			rec.LicenseFiles[lf] = "MISSING"
		}
	}

	// 3. Release assets: download (cached by digest) and verify.
	for _, a := range r.Upstream.Release {
		if !a.Analyze {
			continue
		}
		ck := model.Check{ID: "provenance.release_asset", Area: "provenance", Subject: "original", Required: true,
			Title: "Release asset digest differs from the pinned SHA-256"}
		dst := c.Run.Path("inputs", "release", a.Name)
		if err := c.download(a.URL, a.SHA256, dst); err != nil {
			ck.Result, ck.Error = model.Failed, err.Error()
			checks = append(checks, ck)
			continue
		}
		sum, size, _ := fsutil.SHA256File(dst)
		rec.ReleaseAssets = append(rec.ReleaseAssets, model.Artifact{Name: a.Name, Path: c.Run.Rel(dst), SHA256: sum, Size: size, Role: "upstream_release"})
		if sum != a.SHA256 {
			ck.Result, ck.Severity = model.Detected, model.SevCritical
			ck.Findings = []model.Finding{{ID: "provenance.asset.mismatch", Severity: model.SevCritical, Basis: "static",
				Title: "downloaded " + sum}}
		} else {
			ck.Result = model.NotDetected
			ck.Summary = a.Name + " sha256 " + sum
		}
		checks = append(checks, ck)
		checks = append(checks, model.Check{ID: "provenance.asset_signature", Area: "provenance", Subject: "original",
			Title: "Detached signature / build attestation for the release asset", Result: model.NotVerified,
			Summary: "No signature material is checked by this engine version; the digest is verified against the recipe pin only.",
			Limits:  []string{"GitHub artifact attestations and Sigstore bundles are not yet supported (roadmap v0.3)."}})
	}

	c.Run.Manifest.Inputs["upstream.commit"] = r.Upstream.Commit
	c.Run.Manifest.Inputs["upstream.source_digest"] = rec.SourceDigest
	for _, a := range rec.ReleaseAssets {
		c.Run.Manifest.Inputs["upstream.asset."+a.Name] = a.SHA256
	}
	_ = c.Run.Save()
	if err := fsutil.WriteJSON(c.Run.Path("stages", "collect", "record.json"), rec); err != nil {
		return err
	}
	return c.writeChecks("collect", checks)
}

// download fetches url to dst through a digest-keyed cache and verifies it.
func (c *Ctx) download(url, sha, dst string) error {
	cache := filepath.Join(c.CacheDir, "downloads", sha)
	if !fsutil.Exists(cache) {
		c.logf("collect: downloading %s", url)
		client := &http.Client{Timeout: 10 * time.Minute}
		req, _ := http.NewRequestWithContext(c.Context, "GET", url, nil)
		req.Header.Set("User-Agent", "openguard/"+EngineVersion)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("GET %s: %s", url, resp.Status)
		}
		tmp := cache + ".part"
		_ = os.MkdirAll(filepath.Dir(cache), 0o755)
		f, err := os.Create(tmp)
		if err != nil {
			return err
		}
		if _, err := io.Copy(f, resp.Body); err != nil {
			f.Close()
			return err
		}
		f.Close()
		got, _, _ := fsutil.SHA256File(tmp)
		if got != sha {
			_ = os.Rename(tmp, cache+".mismatch-"+got)
			return fmt.Errorf("digest mismatch for %s: got %s want %s (kept as evidence next to the cache)", url, got, sha)
		}
		if err := os.Rename(tmp, cache); err != nil {
			return err
		}
	}
	// read-only, never executable on the host
	return fsutil.CopyFile(cache, dst, 0o444)
}
