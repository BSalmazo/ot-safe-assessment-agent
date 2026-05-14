#!/usr/bin/env bash
set -euo pipefail

python3 src/agent.py --assets data/assets_example.json --policy config/policy.yaml
