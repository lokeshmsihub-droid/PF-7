#!/usr/bin/env bash
# ==============================================================================
# Native Security Analysis Platform - Universal CLI Wrapper
# ==============================================================================
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${DIR}/backend/.venv/bin/python3"

if [ ! -f "$PYTHON" ]; then
    PYTHON="python3"
fi

if [ "$1" == "engines" ] || [ "$1" == "all-engines" ]; then
    echo "Running Master Engine Validation Suite across all phases..."
    "$PYTHON" "${DIR}/backend/scripts/run_all_engines.py"
    exit $?
elif [ "$1" == "help" ] || [ "$1" == "--help" ] || [ "$#" -eq 0 ]; then
    echo "=================================================================="
    echo "  NATIVE ENTERPRISE SECURITY PLATFORM: COMMAND LINE INTERFACE"
    echo "=================================================================="
    echo "Usage:"
    echo "  ./scan.sh all-engines             Validate all native security engines (Phase 1-7)"
    echo "  ./scan.sh <path-or-url> [flags]   Run full multi-capability security scan"
    echo ""
    echo "Examples:"
    echo "  ./scan.sh .                       Scan current project (SAST, SCA, Secrets, IaC, SBOM)"
    echo "  ./scan.sh /path/to/app            Scan local target codebase"
    echo "  ./scan.sh https://github.com/...  Scan remote Git repository"
    echo ""
    echo "Common Flags:"
    echo "  --branch <branch>                 Git branch to checkout"
    echo "  --output <file.md>                Export full audit markdown report"
    echo "  --engine <sast|sca|secrets|iac>   Target a specific capability exclusively"
    echo "  --json                            Output raw JSON report"
    echo "=================================================================="
    exit 0
else
    # Default to cli_scanner scan command
    TARGET="$1"
    shift
    "$PYTHON" -m app.cli_scanner scan "$TARGET" "$@"
fi
