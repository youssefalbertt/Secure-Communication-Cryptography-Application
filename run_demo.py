"""Launch the server and client demo from a single entry point."""

from __future__ import annotations

import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SERVER_SCRIPT = ROOT / "server.py"
CLIENT_SCRIPT = ROOT / "client.py"
SERVER_START_DELAY_SECONDS = 1.5


def start_process(script_path: Path) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [sys.executable, str(script_path)],
        cwd=ROOT,
    )


def main() -> int:
    server_process = start_process(SERVER_SCRIPT)
    client_process: subprocess.Popen[bytes] | None = None

    try:
        time.sleep(SERVER_START_DELAY_SECONDS)
        client_process = start_process(CLIENT_SCRIPT)

        while True:
            server_code = server_process.poll()
            client_code = client_process.poll()
            if server_code is not None or client_code is not None:
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        for process in (client_process, server_process):
            if process is None or process.poll() is not None:
                continue
            process.send_signal(signal.SIGTERM)

        for process in (client_process, server_process):
            if process is None:
                continue
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
