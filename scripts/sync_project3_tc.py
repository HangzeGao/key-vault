"""Compare or copy the flight module into the existing Project3_3883 checkout."""

import argparse
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "embedded/tc_security"
BOARD = ROOT / "project/Project3_3883/usr/src/tc_module/tc_security"

# The board and the host have different build systems and test entry points.
PATTERNS = (
    "include/*.h", "src/*.c", "src/*.h", "src/*.S",
    "examples/*.c", "examples/*.h", "integration/next_disabled.c",
    "tests/tc_security_*.c", "tests/tc_security_*.h", "tests/run_sparc_smoke.py",
    "tc_security.mk",
)


def board_files(source):
    files = {Path("README.md"): source / "PROJECT3_3883.md"}
    for pattern in PATTERNS:
        matches = sorted(source.glob(pattern))
        if not matches:
            raise SystemExit(f"Missing source: {pattern}")
        for path in matches:
            files[path.relative_to(source)] = path
    return files


def synchronize(source, board, write):
    if not (board / "tc_security.mk").is_file():
        raise SystemExit(f"Expected an existing Project3_3883 module: {board}")
    files = board_files(source)
    # Never remove board-only code or silently certify a stale source layout.
    extras = {p.relative_to(board) for d in ("include", "src", "examples", "integration", "tests")
              for p in (board / d).rglob("*") if p.suffix in (".c", ".h", ".S", ".py")} - files.keys()
    if extras:
        raise SystemExit("Review board-only files: " + ", ".join(map(str, sorted(extras))))

    changes = []
    for rel, src in files.items():
        dst = board / rel
        if src.resolve() != src or dst.resolve() != dst:
            raise SystemExit(f"Refusing redirected path: {rel}")
        if not dst.is_file() or src.read_bytes() != dst.read_bytes():
            changes.append(rel)
            print(f"{'different' if dst.exists() else 'missing'}: {rel}")
    if changes and not write:
        raise SystemExit(1)
    for rel in changes:
        dst = board / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(files[rel].read_bytes())
    for rel, src in files.items():
        if (board / rel).read_bytes() != src.read_bytes():
            raise SystemExit(f"Verification failed: {rel}")
    print(f"Project3_3883 TC: {len(files)} files identical, {len(changes)} updated")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="report differences without writing")
    mode.add_argument("--sync", action="store_true", help="overwrite listed board files from key-vault")
    synchronize(SOURCE, BOARD, parser.parse_args().sync)
