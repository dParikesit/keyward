#!/usr/bin/env bash
# Publishes a GitHub release for each commit the release workflow built.
#
# Each commit gets its own release, tagged v{version}+g{sha}, with one
# archive per target (<package>-<target>.tar.gz, keyward-… since the
# rename) and SHA256SUMS. Commits are published oldest first, and one
# commit's failure does not stop the others.
#
# GitHub refuses the workflow token (HTTP 403 "Resource not accessible by
# integration") a release on a commit whose .github/workflows differ from
# the default branch's. Every commit is tried; when GitHub refuses one whose
# workflows differ, it is skipped with a notice. The script fails only when
# the pushed head commit's release cannot be published (a head that GitHub
# refuses for its workflows, on another branch, is skipped like the others).
#
# Run it in a clone holding the built commits and origin/$DEFAULT_BRANCH.
# Environment:
#   BUILDS           JSON [{"sha": …, "tag": …}], oldest first
#   HEAD_SHA         the pushed head commit
#   PACKAGES         directory of the archives, PACKAGES/<sha>/*.tar.gz
#   DEFAULT_BRANCH   the repository's default branch
#   GITHUB_REF_NAME  the branch that was pushed
#   GH_REPO, GH_TOKEN for gh
set -uo pipefail

: "${BUILDS:?}" "${HEAD_SHA:?}" "${PACKAGES:?}" "${DEFAULT_BRANCH:?}" "${GITHUB_REF_NAME:?}"

targets=(aarch64-apple-darwin x86_64-apple-darwin
  aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu)

# The tree of .github/workflows in commit $1: "none" without one, "unknown"
# when this clone does not have the commit.
workflows() {
  local tree
  if ! git cat-file -e "$1^{commit}" 2>/dev/null; then
    echo unknown
  elif tree=$(git rev-parse --verify --quiet "$1:.github/workflows" 2>/dev/null); then
    echo "$tree"
  else
    echo none
  fi
}

default_tip=$(git rev-parse --verify --quiet "refs/remotes/origin/$DEFAULT_BRANCH^{commit}") ||
  default_tip=""
if [[ -n $default_tip ]]; then
  default_workflows=$(workflows "$default_tip")
else
  echo "::warning::origin/$DEFAULT_BRANCH is not in this clone: every commit is tried," \
    "and none is marked latest"
  default_workflows=unknown
fi

# Publishes the release of commit $1 as tag $2; prints what it did.
publish() (
  set -euo pipefail
  sha=$1 tag=$2
  cd "$PACKAGES/$sha"
  files=()
  for target in "${targets[@]}"; do
    found=(*-"$target".tar.gz)
    if [[ ${#found[@]} -ne 1 || ! -f ${found[0]} ]]; then
      echo "expected one archive for $target in $PACKAGES/$sha" >&2
      exit 1
    fi
    files+=("${found[0]}")
  done
  name=${files[0]%-"${targets[0]}".tar.gz}
  sha256sum "${files[@]}" >SHA256SUMS

  flags=(--latest=false)
  if [[ $GITHUB_REF_NAME != "$DEFAULT_BRANCH" ]]; then
    flags+=(--prerelease)
  elif [[ $sha == "$default_tip" ]]; then
    flags=(--latest)
  fi

  # A commit may also arrive via a merge or a workflow retry. Never
  # overwrite an already published build of that commit.
  if state=$(gh release view "$tag" --json isDraft,isPrerelease 2>view.err); then
    if [[ "$(jq -r .isDraft <<<"$state")" == true ]]; then
      gh release upload "$tag" "${files[@]}" SHA256SUMS --clobber
      gh release edit "$tag" --draft=false "${flags[@]}"
      echo "published the existing draft"
    elif [[ $GITHUB_REF_NAME == "$DEFAULT_BRANCH" ]]; then
      gh release edit "$tag" --prerelease=false "${flags[@]}"
      echo "already published; now a release of $DEFAULT_BRANCH"
    else
      echo "already published"
    fi
  elif grep -q 'release not found' view.err; then
    gh release create "$tag" "${files[@]}" SHA256SUMS --target "$sha" \
      --title "$name ${tag#v}" --notes "Built from $sha." "${flags[@]}" >/dev/null
    echo "created"
  else
    cat view.err >&2
    exit 1
  fi
)

published=0 skipped=0 failed=0 head=missing
while IFS=$'\t' read -r sha tag; do
  role="commit"
  [[ $sha == "$HEAD_SHA" ]] && role="head"
  echo "::group::$tag"
  # gh gets no stdin: it must not read the list of builds.
  output=$(publish "$sha" "$tag" 2>&1 </dev/null)
  status=$?
  printf '%s\n' "$output"
  echo "::endgroup::"
  if ((status == 0)); then
    echo "Published $tag (${output##*$'\n'})"
    published=$((published + 1))
    [[ $role == head ]] && head=published
    continue
  fi
  refused=false
  grep -q 'HTTP 403' <<<"$output" && refused=true
  own=$(workflows "$sha")
  if $refused && [[ $default_workflows != unknown && $own != unknown &&
    $own != "$default_workflows" ]]; then
    which=$tag
    [[ $role == head ]] && which="$tag, the pushed head commit,"
    echo "::notice title=Release skipped::$which was refused by GitHub (HTTP 403):" \
      "its .github/workflows differ from $DEFAULT_BRANCH's, and the workflow token" \
      "may not release such a commit. Publish it with a token that may change" \
      "workflows, if it is needed."
    skipped=$((skipped + 1))
    [[ $role == head ]] && head=skipped
    continue
  fi
  failed=$((failed + 1))
  why="could not be published"
  $refused && why="was refused by GitHub (HTTP 403)"
  if [[ $role == head ]]; then
    head=failed
    echo "::error title=Release failed::$tag, the pushed head commit, $why."
  else
    echo "::warning title=Release failed::$tag $why; the other commits go on."
  fi
done < <(jq -r '.[] | [.sha, .tag] | @tsv' <<<"$BUILDS")

summary="$published published, $skipped skipped, $failed failed; the head commit: $head"
echo "$summary"
[[ -n ${GITHUB_STEP_SUMMARY:-} ]] && echo "Releases: $summary" >>"$GITHUB_STEP_SUMMARY"
case $head in
  published | skipped) exit 0 ;;
  missing)
    echo "::error::the head commit $HEAD_SHA is not among the builds"
    exit 1
    ;;
  *) exit 1 ;;
esac
