#!/usr/bin/env bash
# Native Security Analysis Platform Scanner Launcher
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="${SCRIPT_DIR}/backend"
VENV_PYTHON="${BACKEND_DIR}/.venv/bin/python"

if [ ! -f "${VENV_PYTHON}" ]; then
  echo "Error: Python virtual environment not found at ${VENV_PYTHON}"
  exit 1
fi

export PYTHONPATH="${BACKEND_DIR}:${PYTHONPATH}"

# If the first argument is already "scan" or "differential", forward directly
if [ "$1" = "scan" ] || [ "$1" = "differential" ] || [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
  exec "${VENV_PYTHON}" "${BACKEND_DIR}/app/cli_scanner.py" "$@"
else
  # Default to 'scan' command for convenience (e.g. ./scan.sh https://github.com/...)
  exec "${VENV_PYTHON}" "${BACKEND_DIR}/app/cli_scanner.py" scan "$@"
fi
