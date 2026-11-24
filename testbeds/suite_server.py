"""Launch all micro-testbeds (one uvicorn worker each)."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path
from urllib.request import urlopen

from testbeds.registry import TESTBEDS

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    procs: list[subprocess.Popen] = []
    py = str((ROOT / "testbeds" / ".venv" / "bin" / "python"))
    if not Path(py).exists():
        py = sys.executable
    try:
        for tb in TESTBEDS:
            cmd = [
                py,
                "-m",
                "uvicorn",
                tb["module"],
                "--host",
                "127.0.0.1",
                "--port",
                str(tb["port"]),
                "--log-level",
                "warning",
            ]
            print("Starting", tb["id"], "on", tb["port"])
            procs.append(subprocess.Popen(cmd, cwd=str(ROOT)))
        # readiness
        for tb in TESTBEDS:
            url = f"http://127.0.0.1:{tb['port']}/openapi.json"
            for _ in range(50):
                try:
                    with urlopen(url, timeout=0.5) as r:
                        if r.status == 200:
                            print("Ready", tb["id"])
                            break
                except Exception:
                    time.sleep(0.1)
            else:
                print("FAILED to start", tb["id"])
        print("All testbeds up. Ctrl+C to stop.")
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Stopping...")
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(timeout=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
