"""Live end-to-end check of routeopt's firewall blocking.

Holds a TCP connection open with curl, runs routeopt against it with a latency threshold no node can meet, and checks that the OS firewall then refuses new connections to that node and lets them through again once routeopt exits.

This changes real firewall state, so it needs root or Administrator and belongs on a throwaway CI runner. With `--dry-run` it only exercises detection and needs no privileges.
"""

import argparse
import os
import queue
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

HOST = "speed.cloudflare.com"
HOLD_URL = f"https://{HOST}/__down?bytes=50000000"
CHECK_URL = f"https://{HOST}/__down?bytes=1"
IS_WINDOWS = sys.platform == "win32"


def fail(message: str) -> None:
    print(f"FAIL: {message}", flush=True)
    sys.exit(1)


def curl_reaches(curl: str, ip: str) -> bool:
    """Returns whether curl can fetch from `ip` over a new connection."""
    result = subprocess.run(
        [
            curl,
            "-4",
            "-sS",
            "--fail",
            "--connect-timeout",
            "8",
            "--max-time",
            "20",
            "-o",
            os.devnull,
            "--resolve",
            f"{HOST}:443:{ip}",
            CHECK_URL,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    print(f"  curl -> exit {result.returncode} {result.stderr.strip()}", flush=True)
    return result.returncode == 0


def socket_reaches(ip: str) -> bool:
    """Returns whether this Python process can open a TCP connection to `ip`."""
    try:
        with socket.create_connection((ip, 443), timeout=8):
            return True
    except OSError as err:
        print(f"  socket -> {err}", flush=True)
        return False


def connection_is_open(ip: str) -> bool:
    """Returns whether the OS still holds an established TCP connection to `ip`."""
    if sys.platform.startswith("linux"):
        command = ["ss", "-Htn", "state", "established", "dst", ip]
        listing = subprocess.run(command, capture_output=True, text=True, check=True).stdout
        return bool(listing.strip())
    listing = subprocess.run(["netstat", "-an"], capture_output=True, text=True, check=True).stdout
    endpoint = f"{ip}:443" if IS_WINDOWS else f"{ip}.443"
    return any(endpoint in line and "ESTABLISHED" in line for line in listing.splitlines())


def pump(stream, lines: "queue.Queue[str]") -> None:
    for line in stream:
        print(f"  routeopt | {line.rstrip()}", flush=True)
        lines.put(line)


def wait_for(lines: "queue.Queue[str]", pattern: str, timeout: float) -> "re.Match[str]":
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            fail(f"routeopt printed nothing matching {pattern!r} within {timeout:.0f}s")
        try:
            line = lines.get(timeout=remaining)
        except queue.Empty:
            continue
        match = re.search(pattern, line)
        if match:
            return match


def stop(routeopt: subprocess.Popen) -> None:
    """Asks routeopt to exit the way a user closing it would."""
    routeopt.send_signal(signal.CTRL_BREAK_EVENT if IS_WINDOWS else signal.SIGTERM)
    try:
        routeopt.wait(timeout=20)
    except subprocess.TimeoutExpired:
        routeopt.kill()
        fail("routeopt did not exit within 20s of being asked to stop")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", help="path to the routeopt binary under test")
    parser.add_argument("--dry-run", action="store_true", help="check detection only")
    args = parser.parse_args()

    curl = shutil.which("curl")
    if curl is None:
        fail("curl is not on PATH")

    holder = subprocess.Popen(
        [curl, "-4", "-sS", "--fail", "--limit-rate", "2k", "--max-time", "300", "-o", os.devnull, HOLD_URL]
    )
    time.sleep(2)
    if holder.poll() is not None:
        fail(f"the held curl download exited early with {holder.returncode}")

    command = [
        os.path.abspath(args.binary),
        "--headless",
        "--target",
        "curl",
        "--max-latency",
        "0.01",
        "--config-dir",
        tempfile.mkdtemp(prefix="routeopt-e2e-"),
    ]
    if args.dry_run:
        command.append("--dry-run")
    routeopt = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if IS_WINDOWS else 0,
    )
    lines: "queue.Queue[str]" = queue.Queue()
    threading.Thread(target=pump, args=(routeopt.stdout, lines), daemon=True).start()

    try:
        if args.dry_run:
            match = wait_for(lines, r"Marked node (\S+):443 bad \[dry-run\]", 60)
            print(f"PASS: detected {match.group(1)} without touching the firewall", flush=True)
            return

        ip = wait_for(lines, r"Blocked node (\S+):443", 60).group(1)

        print(f"new connection from the blocked app to {ip}:", flush=True)
        if curl_reaches(curl, ip):
            fail(f"curl still reaches {ip} after routeopt reported it blocked")

        # Windows scopes the rule to the target executable; pf and nftables block every process.
        print(f"new connection from another process to {ip}:", flush=True)
        if socket_reaches(ip) != IS_WINDOWS:
            fail("the block's scope does not match the backend (per-app on Windows only)")

        # The process can outlive its connection while it drains what the kernel buffered, so ask the OS.
        deadline = time.monotonic() + 20
        while connection_is_open(ip):
            if time.monotonic() > deadline:
                fail(f"the connection to {ip} opened before the block is still established")
            time.sleep(1)
        print("connection opened before the block: closed", flush=True)

        stop(routeopt)

        print(f"new connection to {ip} after routeopt exited:", flush=True)
        if not curl_reaches(curl, ip):
            fail(f"{ip} is still blocked after routeopt exited")
        with socket.create_connection((ip, 443), timeout=8):
            if not connection_is_open(ip):
                fail("an open connection was not listed, so the earlier check proved nothing")
        print("PASS: blocked while running, released on exit", flush=True)
    finally:
        for process in (routeopt, holder):
            if process.poll() is None:
                process.kill()


if __name__ == "__main__":
    main()
