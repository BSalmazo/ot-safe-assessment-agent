#!/usr/bin/env bash
# Launch the installed workbench with independent local fixtures on a disconnected network.
set -euo pipefail

bundle=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
if ! command -v docker >/dev/null; then
    echo "Install Docker and enable access to its daemon to use the isolated lab." >&2
    exit 1
fi
if [[ $# -gt 1 || ( $# -eq 1 && $1 != --validate ) ]]; then
    echo "Usage: bash scripts/lab-workbench.sh [--validate]" >&2
    exit 2
fi
if [[ ! -f "$bundle/wheels/SHA256SUMS" ]]; then
    echo "Run the lab launcher from the extracted, checksum-verified offline bundle." >&2
    exit 1
fi

# Stage a small build context containing only release inputs.
context=$(mktemp -d)
trap 'rm -rf -- "$context"' EXIT
mkdir "$context/scripts"
cp "$bundle/scripts/validate-lab-discovery.py" "$context/scripts/"
cp -r "$bundle/wheels" "$context/"
docker build --iidfile "$context/image-id" --file "$bundle/scripts/lab-workbench.Dockerfile" "$context"
image=$(cat "$context/image-id")
if [[ ${1:-} == --validate ]]; then
    # The independent test auditor is the only part that needs NET_RAW.
    docker run --rm --network none --cap-drop ALL --cap-add NET_RAW \
        --tmpfs /output --entrypoint /bin/sh "$image" -ec '
        printf "%s / Debian %s / %s\n" "$(uname -m)" "$(cat /etc/debian_version)" "$(python --version)"
        test "$(cat /etc/debian_version)" = 13.8
        test "$(python --version)" = "Python 3.13.5"
        python /opt/lab/validate-lab-discovery.py /opt/otsafe/bin/otsafe
    '
    if [[ -n ${OTSAFE_SCREENSHOT_DIR:-} ]]; then
        mkdir -p -- "$OTSAFE_SCREENSHOT_DIR"
        output=$(cd -- "$OTSAFE_SCREENSHOT_DIR" && pwd -P)
        docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
            --sysctl net.ipv4.ip_unprivileged_port_start=0 --user "$(id -u):$(id -g)" \
            --mount "type=bind,source=$output,target=/output" "$image" --screenshots /output
    fi
else
    output=$(mktemp -d -- "$PWD/otsafe-lab-output.XXXXXX")
    printf 'Lab reports will be saved under %s/otsafe/reports\n' "$output"
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges -it \
        --sysctl net.ipv4.ip_unprivileged_port_start=0 --user "$(id -u):$(id -g)" \
        --mount "type=bind,source=$output,target=/output" "$image"
fi
