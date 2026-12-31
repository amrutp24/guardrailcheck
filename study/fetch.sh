#!/usr/bin/env bash
# Fetch the corpus at the pinned commits: bash study/fetch.sh <corpus-dir>
# The files are other people's. They are read as data and never run, so keep
# <corpus-dir> outside this project.
set -euo pipefail
dest=${1:?give a folder outside this project}
mkdir -p "$dest"
grep -v '^#' "$(dirname "$0")/corpus.txt" | while read -r url commit _; do
  name=$(echo "${url#https://github.com/}" | tr / _)
  [ -d "$dest/$name" ] && continue
  git init -q "$dest/$name"
  git -C "$dest/$name" fetch -q --depth 1 "$url" "$commit"
  git -C "$dest/$name" checkout -q FETCH_HEAD
done
