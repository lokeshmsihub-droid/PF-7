#!/usr/bin/env python3
"""
Master Native Security Platform Runner: Full Engine Scan.
Executes complete multi-capability security validation across all native engines:
- Phase 1 & 2: Security Knowledge Base & Semantic Integrity
- Phase 3: Native SAST Analysis (AST, Cross-file Taint Tracking)
- Phase 4: Runtime API Security & DAST Probing
- Phase 5: Authorized Penetration Testing & Attack Paths
- Phase 6: LLM & Autonomous Agent Security / AI Red Teaming
- Phase 7: Enterprise Continuous Exposure Management & Security Graph
- Native Code Scanner: Full multi-capability scan (SAST, SCA, Secrets, IaC, Container, SBOM)
"""
import sys
import subprocess
import time
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = BACKEND_ROOT.parent
VENV_PYTHON = BACKEND_ROOT / ".venv" / "bin" / "python3"

if not VENV_PYTHON.exists():
    VENV_PYTHON = Path(sys.executable)

CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD = "\033[1m"
RESET = "\033[0m"


def print_banner():
    print(f"\n{CYAN}{BOLD}╔══════════════════════════════════════════════════════════════════════════╗{RESET}")
    print(f"{CYAN}{BOLD}║         NATIVE ENTERPRISE SECURITY PLATFORM: FULL ENGINE SCAN            ║{RESET}")
    print(f"{CYAN}{BOLD}╚══════════════════════════════════════════════════════════════════════════╝{RESET}\n")


def run_stage(title: str, cmd: list, cwd: Path) -> bool:
    print(f"{BOLD}[*] Running: {title}...{RESET}")
    start_t = time.time()
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    dur = time.time() - start_t

    if res.returncode == 0:
        print(f"    {GREEN}✔ PASSED{RESET} ({dur:.2f}s)")
        return True
    else:
        print(f"    {RED}✘ FAILED{RESET} ({dur:.2f}s)")
        if res.stderr:
            print(f"{RED}{res.stderr[:400]}{RESET}")
        elif res.stdout:
            print(f"{RED}{res.stdout[-400:]}{RESET}")
        return False


def main():
    print_banner()

    stages = [
        ("Security Knowledge Base Integrity (Phase 1 & 2)", [str(VENV_PYTHON), "security_kb/scripts/validate_kb.py"], BACKEND_ROOT),
        ("Native SAST Analysis (Phase 3)", [str(VENV_PYTHON), "scripts/run_phase3_analysis.py"], BACKEND_ROOT),
        ("Runtime DAST & API Security (Phase 4)", [str(VENV_PYTHON), "scripts/run_phase4_dast.py"], BACKEND_ROOT),
        ("Authorized Pentest & Attack Paths (Phase 5)", [str(VENV_PYTHON), "scripts/run_phase5_pentest.py"], BACKEND_ROOT),
        ("LLM & Agentic AI Red Teaming (Phase 6)", [str(VENV_PYTHON), "scripts/run_phase6_ai_security.py"], BACKEND_ROOT),
        ("Enterprise Continuous Exposure & Graph (Phase 7)", [str(VENV_PYTHON), "scripts/run_phase7_exposure_management.py"], BACKEND_ROOT),
    ]

    passed_count = 0
    total_stages = len(stages)

    for title, cmd, cwd in stages:
        ok = run_stage(title, cmd, cwd)
        if ok:
            passed_count += 1

    print(f"\n{BOLD}══════════════════════════════════════════════════════════════════════════{RESET}")
    print(f"{BOLD}  ENGINE VALIDATION SUMMARY: {passed_count}/{total_stages} SUITES PASSED ({((passed_count/total_stages)*100):.1f}%){RESET}")
    print(f"{BOLD}══════════════════════════════════════════════════════════════════════════{RESET}")

    if passed_count == total_stages:
        print(f"\n{GREEN}{BOLD}✔ ALL PLATFORM SECURITY ENGINES ARE FULLY OPERATIONAL AND VERIFIED!{RESET}\n")
        return 0
    else:
        print(f"\n{RED}{BOLD}✘ SOME ENGINE SUITES ENCOUNTERED ERRORS.{RESET}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
