#!/usr/bin/env bash
# GitHub Actions only. An existing public release is verified and never overwritten.
set -euo pipefail
version=${1:?version}
rev=${2:?commit}
dist=${3:?artifact directory}
export GH_REPO=${GITHUB_REPOSITORY:?repository}
[[ "$version" == v2.0.0-rc.14 && "$rev" =~ ^[a-f0-9]{40}$ ]]
(cd "$dist" && sha256sum --strict -c SHA256SUMS)
remote=$(gh api "repos/$GH_REPO/git/ref/tags/$version" --jq .object.sha)
[[ "$remote" == "$rev" ]] || { echo "Tag does not match validated commit." >&2; exit 1; }
if ! gh release view "$version" --json isDraft >/dev/null 2>&1; then
    gh release create "$version" --verify-tag --draft --prerelease --title "OT Safe Assessment Agent $version" --notes-file "$dist/RELEASE_NOTES.md"
fi
api_url=$(gh release view "$version" --json apiUrl --jq .apiUrl)
prefix="https://api.github.com/repos/$GH_REPO/releases/"
id=${api_url#"$prefix"}
[[ "$api_url" == "$prefix"* && "$id" =~ ^[0-9]+$ ]] || { echo "The release lookup did not return a valid ID." >&2; exit 1; }
metadata=$(gh api "repos/$GH_REPO/releases/$id")
[[ $(jq -r .tag_name <<< "$metadata") == "$version" && $(jq -r .prerelease <<< "$metadata") == true ]]
draft=$(jq -r .draft <<< "$metadata")
for filename in otsafe-2.0.0-rc.14-linux-offline.tar.gz ot_safe_assessment_agent-2.0.0rc14-py3-none-any.whl ot_safe_assessment_agent-2.0.0rc14.tar.gz INSTALL.md RELEASE_NOTES.md VALIDATION.md SHA256SUMS; do
    local_hash=$(sha256sum "$dist/$filename" | cut -d' ' -f1)
    recorded=$(jq -r --arg name "$filename" '.assets[]|select(.name==$name)|.digest' <<< "$metadata")
    if [[ -z "$recorded" && "$draft" == true ]]; then
        gh release upload "$version" "$dist/$filename"
        recorded=$(gh api "repos/$GH_REPO/releases/$id" --jq ".assets[]|select(.name==\"$filename\")|.digest")
    fi
    [[ "$recorded" == "sha256:$local_hash" ]] || { echo "Remote integrity mismatch: $filename" >&2; exit 1; }
done
if [[ "$draft" == true ]]; then
    gh api -X PATCH "repos/$GH_REPO/releases/$id" -F draft=false -F prerelease=true -f target_commitish="$rev" -f make_latest=false --jq .html_url
fi
