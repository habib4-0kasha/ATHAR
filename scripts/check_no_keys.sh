#!/usr/bin/env bash
# Pre-push check: no Anthropic API key in the git history or the working tree, and .env not tracked.
# Prints counts only, never the matched text, then PASS or FAIL. Exits 1 if anything is found.
# git log -G reads the pattern as an extended regex, so {40,} means "40 or more" in the history check too.
# A real key is "sk-ant-" followed by 40 or more letters, digits, "_" or "-"; test placeholders are shorter
# and don't use that prefix. Run from anywhere:  bash scripts/check_no_keys.sh
set -u
cd "$(dirname "$0")/.." || exit 2
PATTERN='sk-ant-[A-Za-z0-9_-]{40,}'
fail=0

history_bytes=$(git log --all -p -G"$PATTERN" | wc -c | tr -d ' ')
echo "history: $history_bytes bytes of commits that add or remove a key-shaped string (must be 0)"
[ "$history_bytes" -eq 0 ] || fail=1

# Tracked and untracked files, but not ignored ones (so .env itself is never opened). -l lists file names only.
tree_files=$(git grep -IlE --untracked "$PATTERN" | wc -l | tr -d ' ')
echo "working tree: $tree_files files with a key-shaped string (must be 0)"
[ "$tree_files" -eq 0 ] || fail=1

env_tracked=$(git ls-files | grep -cE '(^|/)\.env$')
echo "tracked .env files: $env_tracked (must be 0)"
[ "$env_tracked" -eq 0 ] || fail=1

if [ "$fail" -eq 0 ]; then echo "PASS: no keys found, OK to push"; else echo "FAIL: key check failed, do not push"; fi
exit "$fail"
