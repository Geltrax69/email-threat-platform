#!/bin/sh
# Run the Email Threat Platform dashboard.
# Usage: sh run.sh [PORT]   (default 8000)
set -e
cd "$(dirname "$0")"
PORT="${1:-8000}"
echo "Starting on http://localhost:$PORT ..."
PORT="$PORT" python3 backend/server.py
