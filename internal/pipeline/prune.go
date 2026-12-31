package pipeline

import (
	"regexp"
	"strings"

	"github.com/geniuskey/openguard/internal/sandbox"
)

// keepImages is how many images of one kind (same repository and platform)
// stay after a new one is built. The previous one is kept because recipe
// versions share a repository: switching between two must not rebuild.
const keepImages = 2

var engineTag = regexp.MustCompile(`^[0-9a-f]{12}-(.+)$`)

// staleTags picks the tags to remove from tags (newest first): those the
// engine made for the same platform as current, beyond the keep newest.
// current always stays; tags in any other format are never picked.
func staleTags(tags []string, current string, keep int) []string {
	cur := engineTag.FindStringSubmatch(current)
	if cur == nil {
		return nil
	}
	var stale []string
	kept := 1 // current
	for _, t := range tags {
		m := engineTag.FindStringSubmatch(t)
		if t == current || m == nil || m[1] != cur[1] {
			continue
		}
		if kept < keep {
			kept++
			continue
		}
		stale = append(stale, t)
	}
	return stale
}

// pruneImages removes images superseded by the one just built as image
// ("repository:tag"). It is housekeeping: a failure is logged and never
// fails the stage. Without --force, docker refuses to remove an image that a
// container still uses.
func (c *Ctx) pruneImages(stage, image string) {
	repo, current, ok := strings.Cut(image, ":")
	if !ok {
		return
	}
	// docker lists images newest first.
	out, err := sandbox.Docker(c.Context, "image", "ls", "--format", "{{.Tag}}", repo)
	if err != nil {
		c.logf("%s: could not list old images: %v", stage, err)
		return
	}
	for _, t := range staleTags(strings.Fields(out), current, keepImages) {
		if _, err := sandbox.Docker(c.Context, "image", "rm", repo+":"+t); err != nil {
			c.logf("%s: kept old image %s:%s: %v", stage, repo, t, err)
			continue
		}
		c.logf("%s: removed old image %s:%s", stage, repo, t)
	}
}
