#!/bin/bash
# For each recipe, compare the newest recipe version with the upstream
# project's latest stable GitHub release (pre-releases are ignored) and open
# an issue when upstream is ahead. Idempotent: an existing issue (open or
# closed) with the same title is not duplicated.
set -euo pipefail
gh label create upstream-release --color 0e8a16 --description "New upstream release to port" 2>/dev/null || true
for dir in recipes/*/; do
  id=$(basename "$dir")
  latest_dir=$(ls -d "$dir"*/ 2>/dev/null | xargs -n1 basename | sort -V | tail -1)
  [ -n "$latest_dir" ] || continue
  recipe="$dir$latest_dir/recipe.yaml"
  repo=$(awk '/^upstream:/{u=1} u && /^  repo:/{print $2; exit}' "$recipe")
  ours=$(awk '/^upstream:/{u=1} u && /^  version:/{gsub(/"/,"",$2); print $2; exit}' "$recipe")
  case "$repo" in https://github.com/*) ;; *) echo "$id: $repo is not on GitHub; skipped"; continue ;; esac
  slug=${repo#https://github.com/}; slug=${slug%.git}
  tag=$(gh api "repos/$slug/releases/latest" --jq .tag_name 2>/dev/null || true)
  [ -n "$tag" ] || { echo "$id: no stable release found"; continue; }
  theirs=${tag#v}
  newest=$(printf '%s\n%s\n' "$ours" "$theirs" | sort -V | tail -1)
  if [ "$theirs" = "$ours" ] || [ "$newest" = "$ours" ]; then echo "$id: $ours is current"; continue; fi
  title="Upstream release: $id $tag"
  if gh issue list --state all --search "\"$title\" in:title" --json title --jq '.[].title' | grep -qxF "$title"; then
    echo "$id: issue exists for $tag"; continue
  fi
  body=$(cat <<MD
$repo released **$tag** (the newest recipe is for $ours).

This is a notice, not a review. To start:

\`\`\`sh
go build -o bin/ ./cmd/...
./bin/openguard recipe port recipes/$id/$latest_dir $theirs --tag $tag
\`\`\`

Then follow \`recipes/$id/$theirs/PORT.md\`: rework patches that no longer apply, redo the upstream analysis, and run the Pipeline workflow on the new recipe. Release notes: $repo/releases/tag/$tag

If the release fixes a security problem, check whether published builds of $ours are affected and need to be revoked in the catalog.
MD
)
  gh issue create --title "$title" --label upstream-release --body "$body"
done
