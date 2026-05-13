"""Verbose pytest runner for the Secure Communication Suite."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest


def main() -> int:
    project_root = Path(__file__).resolve().parent
    return pytest.main(["-vv", str(project_root / "tests")])


if __name__ == "__main__":
    raise SystemExit(main())
