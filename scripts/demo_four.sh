#!/usr/bin/env bash
# One-command four-tool demo board on the Django shop testbed.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
exec python3 eval/demo_four.py --ensure-shop "$@"
