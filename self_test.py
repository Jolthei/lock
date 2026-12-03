import subprocess
import sys
from pathlib import Path


LOCK_DIR = Path(__file__).resolve().parent
TESTS_DIR = LOCK_DIR / "tests"


def run_tests():
    print("[0/5] Executando autotestes...")

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            str(TESTS_DIR),
            "-q"
        ],
        cwd=LOCK_DIR,
        capture_output=True,
        text=True
    )

    if result.returncode == 0:
        print("[OK] Todos os testes passaram.")
        return True

    print("[ERRO] Os autotestes falharam.")
    print(result.stdout)
    print(result.stderr)

    return False
