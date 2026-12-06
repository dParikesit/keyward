#!/usr/bin/env bash
# Runs .github/scripts/publish-releases.sh against a stub gh, in a temporary
# Git repository: every commit published, a 403 on an older commit, a 403 on
# the head, releases that already exist, commits whose workflows differ from
# the default branch (refused: the first push; or accepted), another
# branch, a missing archive, and a head that was not built. Nothing reaches
# GitHub.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
script=$root/.github/scripts/publish-releases.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Commits of our own, unsigned, whatever the user's Git configuration.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
  GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid \
  GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
repo=$tmp/repo
git init -q -b main "$repo"
cd "$repo"
commit() { # message, the content of .github/workflows/release.yml
  mkdir -p .github/workflows
  printf '%s\n' "$2" >.github/workflows/release.yml
  echo "$1" >>log
  git add -A
  git commit -q -m "$1"
  git rev-parse HEAD
}
old=$(commit old 'on: push # an earlier workflow')
a=$(commit a 'on: push')
b=$(commit b 'on: push')
c=$(commit c 'on: push')
git update-ref refs/remotes/origin/main "$c"
git checkout -q -b topic
d=$(commit d 'on: push')
t=$(commit t 'on: [push, pull_request]')
git checkout -q main

export PACKAGES=$tmp/packages DEFAULT_BRANCH=main GH_REPO=owner/keyward GH_TOKEN=stub
tag() { echo "v0.3.0+g$1"; }
for sha in "$old" "$a" "$b" "$c" "$d" "$t"; do
  mkdir -p "$PACKAGES/$sha"
  for target in aarch64-apple-darwin x86_64-apple-darwin \
    aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu; do
    echo "$sha $target" >"$PACKAGES/$sha/keyward-$target.tar.gz"
  done
done

# The stub: a release is a file $STUB/releases/<tag> holding its state.
export STUB=$tmp/stub
mkdir -p "$tmp/bin"
cat >"$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "gh $*" >>"$STUB/calls"
case "$1 $2" in
"release view")
  if [[ -f $STUB/releases/$3 ]]; then
    cat "$STUB/releases/$3"
    exit 0
  fi
  echo "release not found" >&2
  exit 1
  ;;
"release create")
  for refused in ${STUB_REFUSE:-}; do
    if [[ $3 == "$refused" ]]; then
      echo "HTTP 403: Resource not accessible by integration" \
        "(https://api.github.com/repos/$GH_REPO/releases)" >&2
      exit 1
    fi
  done
  tag=$3
  shift 3
  while [[ $# -gt 0 && $1 != --* ]]; do
    [[ -f $1 ]] || { echo "stub gh: no file $1" >&2; exit 1; }
    shift
  done
  echo '{"isDraft":false,"isPrerelease":false}' >"$STUB/releases/$tag"
  echo "https://github.com/$GH_REPO/releases/tag/$tag"
  exit 0
  ;;
"release upload" | "release edit") exit 0 ;;
esac
echo "stub gh: unexpected call: $*" >&2
exit 2
EOF
chmod +x "$tmp/bin/gh"
export PATH=$tmp/bin:$PATH

builds() { # commits, oldest first
  local sha json=
  for sha in "$@"; do
    json+="${json:+,}{\"sha\":\"$sha\",\"tag\":\"$(tag "$sha")\"}"
  done
  echo "[$json]"
}
short() { sed -E 's/([0-9a-f]{7})[0-9a-f]{33}/\1/g'; }

failures=0 scenarios=0
# scenario NAME EXIT BRANCH HEAD COMMIT…: runs the script; then `has` and
# `lacks` check its output and the gh calls it made.
scenario() {
  local name=$1 expected=$2 branch=$3 head=$4
  shift 4
  rm -rf "$STUB"
  mkdir -p "$STUB/releases"
  : >"$STUB/calls"
  for seed in ${SEED:-}; do # tag=json
    printf '%s\n' "${seed#*=}" >"$STUB/releases/${seed%%=*}"
  done
  set +e
  BUILDS=$(builds "$@") HEAD_SHA=$head GITHUB_REF_NAME=$branch \
    bash "$script" >"$tmp/out" 2>&1
  status=$?
  set -e
  scenarios=$((scenarios + 1))
  echo
  echo "=== $name: exit $status (expected $expected)"
  short <"$tmp/out" | grep -v '^::\(end\)\?group::' | sed 's/^/    /'
  echo "  gh calls:"
  short <"$STUB/calls" | sed 's/^/    /'
  if [[ $status != "$expected" ]]; then
    echo "  FAILED: exit $status, expected $expected"
    failures=$((failures + 1))
  fi
}
has() { # text expected in the output or the gh calls
  if ! grep -qF -- "$1" "$tmp/out" "$STUB/calls"; then
    echo "  FAILED: missing: $(short <<<"$1")"
    failures=$((failures + 1))
  fi
}
lacks() {
  if grep -qF -- "$1" "$tmp/out" "$STUB/calls"; then
    echo "  FAILED: unexpected: $(short <<<"$1")"
    failures=$((failures + 1))
  fi
}

scenario "every commit published" 0 main "$c" "$a" "$b" "$c"
has "gh release create $(tag "$a") keyward-aarch64-apple-darwin.tar.gz"
has "--target $a --title keyward 0.3.0+g$a --notes Built from $a. --latest=false"
has "--target $b --title keyward 0.3.0+g$b --notes Built from $b. --latest=false"
has "--target $c --title keyward 0.3.0+g$c --notes Built from $c. --latest"
has "3 published, 0 skipped, 0 failed; the head commit: published"

STUB_REFUSE=$(tag "$a") scenario "a 403 on an older commit" 0 main "$c" "$a" "$b" "$c"
has "::warning title=Release failed::$(tag "$a") was refused by GitHub (HTTP 403)"
lacks "::notice" # its workflows are main's: a real failure, not a skip
has "gh release create $(tag "$b")"
has "gh release create $(tag "$c")"
has "2 published, 0 skipped, 1 failed; the head commit: published"

STUB_REFUSE=$(tag "$c") scenario "a 403 on the head" 1 main "$c" "$a" "$b" "$c"
has "gh release create $(tag "$a")"
has "gh release create $(tag "$b")"
has "::error title=Release failed::$(tag "$c"), the pushed head commit, was refused by GitHub (HTTP 403)."
has "2 published, 0 skipped, 1 failed; the head commit: failed"

SEED="$(tag "$a")={\"isDraft\":true,\"isPrerelease\":true} $(tag "$b")={\"isDraft\":false,\"isPrerelease\":true}" \
  scenario "releases that already exist" 0 main "$c" "$a" "$b" "$c"
has "gh release upload $(tag "$a") keyward-aarch64-apple-darwin.tar.gz"
has "gh release edit $(tag "$a") --draft=false --latest=false"
has "gh release edit $(tag "$b") --prerelease=false --latest=false"
has "gh release create $(tag "$c")"
lacks "gh release create $(tag "$a")"
lacks "gh release create $(tag "$b")"
has "3 published, 0 skipped, 0 failed; the head commit: published"

# The stub refuses only what STUB_REFUSE names, like GitHub refusing the
# token a commit whose workflows differ from main's.
STUB_REFUSE=$(tag "$old") \
  scenario "workflows that differ from main (the first push)" 0 main "$c" "$old" "$a" "$b" "$c"
has "::notice title=Release skipped::$(tag "$old") was refused by GitHub (HTTP 403): its .github/workflows differ from main's"
lacks "::warning"
has "gh release create $(tag "$a")"
has "gh release create $(tag "$c")"
has "3 published, 1 skipped, 0 failed; the head commit: published"

scenario "workflows that differ, yet GitHub accepts the commit" 0 main "$c" "$old" "$c"
has "gh release create $(tag "$old")"
lacks "::notice"
has "2 published, 0 skipped, 0 failed; the head commit: published"

STUB_REFUSE=$(tag "$t") scenario "another branch, its head changing workflows" 0 topic "$t" "$d" "$t"
has "--target $d --title keyward 0.3.0+g$d --notes Built from $d. --latest=false --prerelease"
has "::notice title=Release skipped::$(tag "$t"), the pushed head commit, was refused by GitHub (HTTP 403)"
lacks "::error"
has "1 published, 1 skipped, 0 failed; the head commit: skipped"

mv "$PACKAGES/$b/keyward-x86_64-apple-darwin.tar.gz" "$tmp/kept.tar.gz"
scenario "a missing archive on an older commit" 0 main "$c" "$a" "$b" "$c"
mv "$tmp/kept.tar.gz" "$PACKAGES/$b/keyward-x86_64-apple-darwin.tar.gz"
has "expected one archive for x86_64-apple-darwin"
has "::warning title=Release failed::$(tag "$b") could not be published"
lacks "gh release view $(tag "$b")"
has "2 published, 0 skipped, 1 failed; the head commit: published"

scenario "a head that was not built" 1 main "$c" "$a" "$b"
has "::error::the head commit $c is not among the builds"

echo
if ((failures > 0)); then
  echo "$failures check(s) failed in $scenarios scenarios"
  exit 1
fi
echo "All $scenarios scenarios passed"
