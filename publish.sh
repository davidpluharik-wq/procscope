#!/usr/bin/env bash
# Publish procscope 0.1.0 to github.com/davidpluharik-wq/procscope.
#
# Safe to run twice: each step checks whether it already happened. It never
# force-pushes and never touches any other repository.

set -euo pipefail

cd "$(dirname "$0")"

REPO="davidpluharik-wq/procscope"
DESCRIPTION="Read-only Linux process-tree explorer with cgroup grouping, fd and socket attribution and deterministic text or JSON snapshots."
TOPICS='{"names":["linux","procfs","processes","system-monitoring","cli","cgroups","sockets","diagnostics"]}'
TAG="v0.1.0"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()  { printf '  ok  %s\n' "$*"; }
skip() { printf '  --  %s\n' "$*"; }

say "Checking local repository"
if [ "$(git branch --show-current)" != "main" ] || [ -n "$(git status --porcelain)" ]; then
  echo "  Publish requires main with all changes committed." >&2
  exit 1
fi
EXPECTED_REMOTE="https://github.com/$REPO.git"
if [ "$(git remote get-url --push origin)" != "$EXPECTED_REMOTE" ]; then
  echo "  Expected origin push URL: $EXPECTED_REMOTE" >&2
  exit 1
fi
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  if [ "$(git rev-parse "$TAG^{commit}")" != "$(git rev-parse HEAD)" ]; then
    echo "  $TAG points to a different commit; review the release version before publishing." >&2
    exit 1
  fi
fi

say "Checking authentication"
LOGIN=$(gh api user --jq .login)
if [ "$LOGIN" != "davidpluharik-wq" ]; then
  echo "  Logged in as $LOGIN, expected davidpluharik-wq." >&2
  echo "  Run: gh auth login -h github.com" >&2
  exit 1
fi
ok "authenticated as $LOGIN"

say "Checking the repository exists"
if gh repo view "$REPO" >/dev/null 2>&1; then
  ok "repository exists"
else
  gh repo create "$REPO" --public --description "$DESCRIPTION"
  ok "created public repository $REPO"
fi

say "Pushing main"
git push -u origin main
ok "main pushed"

say "Setting repository metadata"
DESCRIPTION_JSON=${DESCRIPTION//\\/\\\\}
gh api -X PATCH "repos/$REPO" -f description="$DESCRIPTION_JSON" >/dev/null
ok "description set"
gh api -X PUT "repos/$REPO/topics" --input - <<<"$TOPICS" >/dev/null
ok "8 topics set"

say "Tagging $TAG"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  skip "tag $TAG already exists locally"
else
  git tag -a "$TAG" -m "procscope 0.1.0"
  ok "tagged $TAG"
fi
git push origin "$TAG"
ok "tag pushed"

say "Creating the release"
if gh release view "$TAG" -R "$REPO" >/dev/null 2>&1; then
  skip "release $TAG already exists"
else
  gh release create "$TAG" --verify-tag -R "$REPO" --title "procscope 0.1.0" --notes-file - <<'NOTES'
First release. Read-only Linux process-tree explorer with cgroup grouping,
file descriptor listing, socket attribution and deterministic text or JSON
snapshots; zero runtime dependencies.

### What it does

- `procscope ps`, `tree [PID]`, `cgroups`, `sockets`, `fds PID`, `stats` and
  `snapshot` read a proc root (default `/proc`) without writing to it; `--root`
  and `--json` are accepted before or after the subcommand.
- Process data comes from `stat`, `status`, `comm`, `cmdline`, `cgroup`, `exe`
  and `cwd`; the forest orders roots and children by PID and `tree PID`
  restricts output to one subtree.
- `sockets` parses `tcp`, `tcp6`, `udp`, `udp6` and `unix` tables, decodes
  endpoints and states, and matches `socket:[inode]` links to owning processes;
  filter with `--protocol` and `--pid`.
- `snapshot` and `stats` aggregate processes, cgroups, sockets, attributed
  sockets, threads and RSS from one pass.

### Notes

- Python 3.9+, zero runtime dependencies, MIT licensed.
- Strictly read-only and offline: it never writes to procfs, signals processes
  or opens network connections. Unreadable process entries are skipped and
  inaccessible descriptor directories make `fds` exit 2.
- The checked-in synthetic proc tree under `examples/proc` reproduces the
  README output without accessing the host.
NOTES
  ok "release published"
fi

say "Done"
printf '  repo     https://github.com/%s\n' "$REPO"
printf '  release  https://github.com/%s/releases/tag/%s\n' "$REPO" "$TAG"
printf '  actions  https://github.com/%s/actions\n' "$REPO"
cat <<'NEXT'

Next: wait for CI to finish on Python 3.9, 3.11, 3.13 and 3.14. Once it is green,
add this line under the first heading in README.md and commit:

  [![CI](https://github.com/davidpluharik-wq/procscope/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/procscope/actions/workflows/ci.yml)

Only add the badge if the run passed; a red badge is worse than no badge.
NEXT
