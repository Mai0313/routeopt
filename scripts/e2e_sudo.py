"""Live check that routeopt started without root gets it through sudo and stays on its terminal.

Unix only, and only where sudo asks for no password, such as a CI runner. Starts routeopt as the
current user on a pseudo-terminal, once told not to ask and once left to ask, and passes when
the first run comes up without root rights, the second with them, and a key typed on the
terminal closes each cleanly.

Usage: python3 scripts/e2e_sudo.py <routeopt binary>
"""

import fcntl
import os
import pty
import select
import signal
import struct
import sys
import tempfile
import termios
import time

MARKERS = (b"ADMIN", b"OBSERVE ONLY")


def read_some(terminal: int) -> bytes:
    if not select.select([terminal], [], [], 0.5)[0]:
        return b""
    try:
        return os.read(terminal, 65536)
    except OSError:
        # Linux reports a closed terminal as an error rather than an empty read.
        return b""


def run(binary: str, extra_args: list[str]) -> tuple[bytes | None, int | None]:
    """Runs routeopt on a terminal of its own; returns the rights it shows and its exit code."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as config_dir:
        pid, terminal = pty.fork()
        if pid == 0:
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
            os.environ["TERM"] = "xterm-256color"
            os.execv(binary, [binary, "--config-dir", config_dir, *extra_args])

        seen = b""
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and not any(marker in seen for marker in MARKERS):
            seen += read_some(terminal)
        shown = next((marker for marker in MARKERS if marker in seen), None)

        os.write(terminal, b"q")
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            # The terminal has to keep draining, or the interface blocks on its last writes.
            read_some(terminal)
            finished, status = os.waitpid(pid, os.WNOHANG)
            if finished:
                return shown, os.waitstatus_to_exitcode(status)
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        return shown, None


def main() -> int:
    binary = os.path.abspath(sys.argv[1])
    if os.geteuid() == 0:
        print("FAIL: run this as a user other than root")
        return 1

    for extra_args, expected in (["--no-elevate"], b"OBSERVE ONLY"), ([], b"ADMIN"):
        shown, exit_code = run(binary, extra_args)
        label = " ".join(extra_args) or "no flags"
        print(f"{label}: shows {shown.decode() if shown else 'nothing'}, exit code {exit_code}")
        if shown != expected:
            print(f"FAIL: expected {expected.decode()}")
            return 1
        if exit_code != 0:
            print("FAIL: did not close cleanly on a key typed on its terminal")
            return 1
    print("PASS: routeopt got root through sudo and kept its terminal")
    return 0


if __name__ == "__main__":
    sys.exit(main())
