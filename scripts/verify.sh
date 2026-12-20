#!/usr/bin/env bash
# Run every verification step that is possible on a Linux development machine.
# Windows SCM/installer and ESP32-S3 hardware verification are separate manual
# checklists (see docs/submission-guide.md).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "==> Backend tests"
(cd backend && python3 -m pytest)

echo "==> Windows agent tests (Linux: Windows-only safety module ignored)"
(cd windows-agent && python3 -m pytest --ignore=tests/test_safety.py)

echo "==> Dashboard tests + production build"
(cd dashboard && npm test && npm run build)

echo "==> E2E smoke (real backend + real agent socket)"
python3 scripts/smoke_e2e.py

echo
echo "All Linux verification steps passed."
