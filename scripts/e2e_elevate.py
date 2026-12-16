"""Live check that a copy restarted with more rights runs on the console it was started from.

Windows only. A process one integrity level below this script owns a console, the way a shell
does when it starts routeopt without Administrator rights. routeopt is then started on a console
of its own, the way the UAC prompt starts it, and told to move onto the owner's. The check passes
when the interface shows on the owner's console and exits cleanly, once on a key typed there and
once on the owner exiting.

Usage: python scripts/e2e_elevate.py <routeopt binary>
"""

import ctypes
import json
import subprocess
import sys
import tempfile
import time
from ctypes import wintypes

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

TOKEN_INTEGRITY_LEVEL = 25
HIGH, MEDIUM, LOW = 0x3000, 0x2000, 0x1000


class COORD(ctypes.Structure):
    _fields_ = [("X", wintypes.SHORT), ("Y", wintypes.SHORT)]


class SMALL_RECT(ctypes.Structure):
    _fields_ = [(name, wintypes.SHORT) for name in ("Left", "Top", "Right", "Bottom")]


class SCREEN_INFO(ctypes.Structure):
    _fields_ = [
        ("dwSize", COORD),
        ("dwCursorPosition", COORD),
        ("wAttributes", wintypes.WORD),
        ("srWindow", SMALL_RECT),
        ("dwMaximumWindowSize", COORD),
    ]


class KEY_EVENT(ctypes.Structure):
    _fields_ = [
        ("bKeyDown", wintypes.BOOL),
        ("wRepeatCount", wintypes.WORD),
        ("wVirtualKeyCode", wintypes.WORD),
        ("wVirtualScanCode", wintypes.WORD),
        ("uChar", wintypes.WCHAR),
        ("dwControlKeyState", wintypes.DWORD),
    ]


class EVENT(ctypes.Union):
    _fields_ = [("Key", KEY_EVENT), ("pad", ctypes.c_byte * 16)]


class INPUT_RECORD(ctypes.Structure):
    _fields_ = [("EventType", wintypes.WORD), ("Event", EVENT)]


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


kernel32.GetCurrentProcess.restype = wintypes.HANDLE
kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.ReadConsoleOutputCharacterW.argtypes = [
    wintypes.HANDLE,
    wintypes.LPWSTR,
    wintypes.DWORD,
    COORD,
    ctypes.POINTER(wintypes.DWORD),
]
advapi32.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
advapi32.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)


def check(succeeded: int) -> None:
    if not succeeded:
        raise ctypes.WinError(ctypes.get_last_error())


def own_token() -> wintypes.HANDLE:
    token = wintypes.HANDLE()
    # TOKEN_DUPLICATE | TOKEN_QUERY
    process = wintypes.HANDLE(kernel32.GetCurrentProcess())
    check(advapi32.OpenProcessToken(process, 0x000A, ctypes.byref(token)))
    return token


def integrity_level(token: wintypes.HANDLE) -> int:
    size = wintypes.DWORD()
    advapi32.GetTokenInformation(token, TOKEN_INTEGRITY_LEVEL, None, 0, ctypes.byref(size))
    label = ctypes.create_string_buffer(size.value)
    check(advapi32.GetTokenInformation(token, TOKEN_INTEGRITY_LEVEL, label, size, ctypes.byref(size)))
    sid = ctypes.c_void_p(ctypes.cast(label, ctypes.POINTER(ctypes.c_void_p))[0])
    last = advapi32.GetSidSubAuthorityCount(sid)[0] - 1
    return advapi32.GetSidSubAuthority(sid, last)[0]


def start_console_owner(token: wintypes.HANDLE, level: int) -> PROCESS_INFORMATION:
    """Starts an idle process at `level` on a hidden console of its own."""
    lowered = wintypes.HANDLE()
    # MAXIMUM_ALLOWED, SecurityImpersonation, TokenPrimary
    check(advapi32.DuplicateTokenEx(token, 0x02000000, None, 2, 1, ctypes.byref(lowered)))
    sid = ctypes.c_void_p()
    check(advapi32.ConvertStringSidToSidW(f"S-1-16-{level}", ctypes.byref(sid)))
    label = SID_AND_ATTRIBUTES(sid, 0x20)  # SE_GROUP_INTEGRITY
    size = ctypes.sizeof(label) + advapi32.GetLengthSid(sid)
    check(advapi32.SetTokenInformation(lowered, TOKEN_INTEGRITY_LEVEL, ctypes.byref(label), size))

    startup = STARTUPINFOW(cb=ctypes.sizeof(STARTUPINFOW), dwFlags=subprocess.STARTF_USESHOWWINDOW)
    process = PROCESS_INFORMATION()
    command = ctypes.create_unicode_buffer(
        subprocess.list2cmdline([sys.executable, "-c", "import time; time.sleep(300)"])
    )
    check(
        advapi32.CreateProcessAsUserW(
            lowered,
            None,
            command,
            None,
            None,
            False,
            subprocess.CREATE_NEW_CONSOLE,
            None,
            None,
            ctypes.byref(startup),
            ctypes.byref(process),
        )
    )
    return process


def open_console(device: str) -> wintypes.HANDLE:
    # GENERIC_READ | GENERIC_WRITE, shared, OPEN_EXISTING
    return wintypes.HANDLE(kernel32.CreateFileW(device, 0xC0000000, 3, None, 3, 0, None))


def screen_text() -> list[str]:
    handle = open_console("CONOUT$")
    info = SCREEN_INFO()
    kernel32.GetConsoleScreenBufferInfo(handle, ctypes.byref(info))
    rows = []
    for row in range(info.srWindow.Top, info.srWindow.Bottom + 1):
        text = ctypes.create_unicode_buffer(info.dwSize.X + 1)
        read = wintypes.DWORD()
        kernel32.ReadConsoleOutputCharacterW(
            handle, text, info.dwSize.X, COORD(0, row), ctypes.byref(read)
        )
        rows.append(text.value[: read.value].rstrip())
    kernel32.CloseHandle(handle)
    return [row for row in rows if row]


def press(char: str) -> None:
    handle = open_console("CONIN$")
    for down in (1, 0):
        record = INPUT_RECORD(EventType=1)  # KEY_EVENT
        record.Event.Key = KEY_EVENT(down, 1, ord(char.upper()), 0, char, 0)
        written = wintypes.DWORD()
        kernel32.WriteConsoleInputW(handle, ctypes.byref(record), 1, ctypes.byref(written))
    kernel32.CloseHandle(handle)


def wait_for_screen(shown: bool, seconds: float) -> list[str]:
    deadline = time.monotonic() + seconds
    while True:
        rows = screen_text()
        if any("routeopt" in row for row in rows) == shown or time.monotonic() > deadline:
            return rows
        time.sleep(0.2)


def inspect(owner_pid: int, ending: str) -> None:
    """Watches the owner's console from outside, since the owner itself only idles."""
    kernel32.FreeConsole()
    check(kernel32.AttachConsole(owner_pid))
    drawn = wait_for_screen(True, 30)
    if ending == "key":
        press("q")
    json.dump(drawn, sys.stdout)


def session(binary: str, token: wintypes.HANDLE, owner_level: int, ending: str) -> str | None:
    """Runs routeopt on a new owner's console until `ending`; returns what went wrong, if anything."""
    hidden = subprocess.STARTUPINFO()
    hidden.dwFlags = subprocess.STARTF_USESHOWWINDOW
    owner = start_console_owner(token, owner_level)
    routeopt = None
    try:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as config_dir:
            routeopt = subprocess.Popen(
                [binary, "--dry-run", "--config-dir", config_dir]
                + ["--attach-console", str(owner.dwProcessId)],
                creationflags=subprocess.CREATE_NEW_CONSOLE,
                startupinfo=hidden,
            )
            inspector = subprocess.run(
                [sys.executable, __file__, "--inspect", str(owner.dwProcessId), ending],
                creationflags=subprocess.CREATE_NEW_CONSOLE,
                startupinfo=hidden,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=90,
            )
            if inspector.returncode != 0:
                return f"could not watch the owner's console: {inspector.stderr.strip()}"
            drawn = json.loads(inspector.stdout)
            for row in drawn[:2]:
                print(f"  console | {row}")
            if not any("routeopt" in row for row in drawn):
                return "the interface never showed on the owner's console"
            if ending == "owner":
                kernel32.TerminateProcess(wintypes.HANDLE(owner.hProcess), 0)
            try:
                exit_code = routeopt.wait(timeout=20)
            except subprocess.TimeoutExpired:
                return "routeopt kept running"
            return None if exit_code == 0 else f"routeopt exit code {exit_code}"
    finally:
        if routeopt and routeopt.poll() is None:
            routeopt.kill()
        kernel32.TerminateProcess(wintypes.HANDLE(owner.hProcess), 0)


def main() -> int:
    # The interface draws box characters a runner's code page cannot print.
    sys.stdout.reconfigure(errors="replace")
    binary = sys.argv[1]
    token = own_token()
    level = integrity_level(token)
    owner_level = MEDIUM if level >= HIGH else LOW
    if level <= owner_level:
        print(f"FAIL: integrity level {level:#x} leaves no lower level to start the owner at")
        return 1
    print(f"this script: integrity {level:#x}; console owner: integrity {owner_level:#x}")

    endings = {"key": "a key typed on the owner's console", "owner": "the owner exiting"}
    for ending, description in endings.items():
        print(f"ending with {description}:")
        problem = session(binary, token, owner_level, ending)
        if problem:
            print(f"FAIL: {problem}")
            return 1
    print("PASS: routeopt ran on the lower-integrity console it was pointed at, and ended with it")
    return 0


if __name__ == "__main__":
    if sys.argv[1] == "--inspect":
        inspect(int(sys.argv[2]), sys.argv[3])
    else:
        sys.exit(main())
