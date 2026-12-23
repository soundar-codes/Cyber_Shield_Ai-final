#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
umask 077
exec python3 tests/privacy_report.py "$@"
