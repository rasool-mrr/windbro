#!/bin/bash
# Double-click to start WindBro on macOS. The first run installs what it needs into .venv.
cd "$(dirname "$0")" || exit 1
PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"

if [ ! -f .venv/ready ] || [ requirements.txt -nt .venv/ready ]; then
  for p in python3 python3.14 python3.13 python3.12 python3.11 python3.10; do
    "$p" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null && PY="$p" && break
  done
  if [ -z "$PY" ]; then
    echo "WindBro needs Python 3.10 or newer: https://www.python.org/downloads/"
    exit 1
  fi
  echo "Installing (first run only)..."
  "$PY" -m venv .venv && .venv/bin/pip install -q -r requirements.txt && touch .venv/ready || exit 1
fi
exec .venv/bin/python main.py
