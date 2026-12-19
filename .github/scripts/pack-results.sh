#!/bin/bash
# Copy what reviewers need from each run (reports, bundle, run.json, logs,
# raw observations) into $1, leaving out source trees and build directories.
set -u
dst=${1:?}
mkdir -p "$dst"
for run in work/runs/*/*; do
  [ -d "$run" ] || continue
  out="$dst/$(basename "$(dirname "$run")")/$(basename "$run")"
  mkdir -p "$out"
  cp "$run/run.json" "$out/" 2>/dev/null
  for d in stages/report bundle stages/observe stages/verify stages/analyze/raw stages/analyze/logs stages/collect stages/build/logs stages/fetch/logs; do
    [ -d "$run/$d" ] || continue
    mkdir -p "$out/$d"
    # leave out program copies and VM scratch (<subject>-bin, -vm, -shims, -home)
    # and stage source trees; the bundle keeps its source archive
    if [ "$d" = bundle ]; then
      rsync -a "$run/$d/" "$out/$d/"
    else
      rsync -a --exclude 'original-*/' --exclude 'hardened-*/' --exclude 'source/' "$run/$d/" "$out/$d/"
    fi
  done
  find "$run/stages" -maxdepth 2 -name 'checks.json' -o -maxdepth 2 -name 'record.json' -o -maxdepth 2 -name 'buildinfo.json' | while read -r f; do
    mkdir -p "$out/$(dirname "${f#$run/}")"; cp "$f" "$out/${f#$run/}"
  done
done
du -sh "$dst"
