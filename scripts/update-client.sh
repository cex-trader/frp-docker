#!/bin/sh
set -eu
exec python3 "$(dirname "$0")/macos_client.py" update "$@"
