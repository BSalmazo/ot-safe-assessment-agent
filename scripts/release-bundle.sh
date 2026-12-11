#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
python=${OTSAFE_BUILD_PYTHON:-python3}
out=${1:?Usage: release-bundle.sh OUT_DIRECTORY}
mkdir -p -- "$out"
out=$(cd -- "$out" && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd -- "$root"

revision=$(git rev-parse HEAD)
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git show -s --format=%ct "$revision")}
mkdir "$tmp/tree"
git archive "$revision" | tar -x -C "$tmp/tree"
cd -- "$tmp/tree"
name=otsafe-2.0.0-rc.14-linux-offline
bundle="$tmp/$name"
mkdir -p "$bundle/wheels" "$bundle/examples"
"$python" -m build --outdir "$tmp/dist"
cp "$tmp/dist/"*.whl "$bundle/wheels/"
cp "$tmp/dist/"*.whl "$out/"
mkdir "$tmp/source"
tar -xzf "$tmp/dist/ot_safe_assessment_agent-2.0.0rc14.tar.gz" -C "$tmp/source"
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
    -C "$tmp/source" -cf - ot_safe_assessment_agent-2.0.0rc14 | gzip -n > "$out/ot_safe_assessment_agent-2.0.0rc14.tar.gz"
cp install.sh uninstall.sh rollback.sh release-constraints.txt INSTALL.md RELEASE_NOTES.md "$bundle/"
mkdir "$bundle/scripts"
cp scripts/lab-workbench.sh scripts/lab-workbench.Dockerfile scripts/validate-lab-discovery.py "$bundle/scripts/"
cp -r config "$bundle/examples/"
mkdir "$bundle/examples/data"
cp -r data/identification_fixtures data/siemens_fixtures data/target_fixtures data/industrial_fixtures data/inventory_fixtures "$bundle/examples/data/"
cp data/assets_example.json "$bundle/examples/data/"
for python_version in 311 312 313; do
    for platform in manylinux2014_x86_64 manylinux2014_aarch64; do
        "$python" -m pip --disable-pip-version-check download --only-binary=:all: --no-deps \
            --platform "$platform" --python-version "$python_version" --abi "cp$python_version" \
            --dest "$bundle/wheels" 'PyYAML==6.0.3'
    done
done
"$python" -m pip --disable-pip-version-check download --only-binary=:all: \
    -c release-constraints.txt --dest "$bundle/wheels" 'textual==1.0.0'
(cd "$bundle/wheels" && sha256sum -- *.whl > SHA256SUMS)
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
    -C "$tmp" -cf - "$name" | gzip -n > "$out/$name.tar.gz"
(cd "$out" && sha256sum -- ot_safe_assessment_agent-2.0.0rc14-*.whl \
    ot_safe_assessment_agent-2.0.0rc14.tar.gz "$name.tar.gz" > SHA256SUMS)
