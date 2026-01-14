#!/usr/bin/env bash
# check-xkey.sh
# author David Egan <csknk@protonmail.com>
#
# Sets up a python venv if needed and runs the decode.py script
# Creates a venv if missing & performs dependency install (quiet)
# Activates venv
# Run the decode.py (pass through args)
# Usage (assumes xpub string is stored using pass): ./check-xkey.sh $(pass show bitcoin/xpub)
# --------------------------------------------------------------------------------------

set -euo pipefail
IFS=$'\n\t'

VENV=".venv"
PYTHON="${PYTHON:-python3}"
SCRIPT="decode.py"
REQUIREMENTS="requirements.txt"

if [ "$#" -ne 1 ]; then
	echo "Usage: $0 <parameter>"
	exit 1
fi

command -v "$PYTHON" >/dev/null 2>&1 || {
	echo "Error: $PYTHON not found" >&2
	exit 1
}

if [ ! -d "$VENV" ]; then
	"$PYTHON" -m venv "$VENV"

	if [ -f "$REQS" ]; then
		"$VENV/bin/pip" install -r "$REQS" >/dev/null 2>&1
	fi
fi

if [ ! -x "$VENV/bin/python" ]; then
	echo "Error: .venv exists but python executable is missing or not executable" >&2
	exit 1
fi

# shellcheck disable=SC1091
source "$VENV/bin/activate"

python "$SCRIPT" "$@"
