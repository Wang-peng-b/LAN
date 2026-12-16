"""Run the portable Windows service without a console."""

import contextlib
import errno
from ipaddress import IPv4Address
import msvcrt
import os
import sys
import time
import traceback
import winreg
from pathlib import Path


ROOT = Path(__file__).resolve().parent
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_NAME = "LAN Transfer Portable"


def open_page(host: str, port: int) -> None:
    try:
        os.startfile(f"http://{host}:{port}")
    except OSError as error:
        with (ROOT / "logs" / "startup-error.log").open("a", encoding="utf-8") as output:
            print(f"无法打开默认浏览器（Windows 错误 {error.winerror}）", file=output)


def open_running_page(lock) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        lock.seek(1)
        try:
            lock.read(1)
        except OSError as error:
            if error.errno != errno.EACCES:
                raise
            # Only the running service locks byte one, after writing its address.
            lock.seek(2)
            address = lock.read(22)
            if address.endswith(b"\n"):
                try:
                    host, port_text = address[:-1].decode("ascii").split(":")
                    host = str(IPv4Address(host))
                    port = int(port_text)
                except ValueError:
                    pass
                else:
                    if 1 <= port <= 65535:
                        open_page(host, port)
                        return
        time.sleep(0.1)


def main() -> int:
    flags = set(sys.argv[1:])
    show_browser = not flags.intersection({"--autostart", "--no-browser"})
    logs = ROOT / "logs"
    logs.mkdir(exist_ok=True)

    if not flags.intersection({"--autostart", "--no-autostart"}):
        try:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
                executable = ROOT / "LAN Transfer.exe"
                if executable.is_file():
                    command = f'"{executable}" --autostart'
                else:
                    cmd = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
                    command = f'"{cmd}" /d /c ""{ROOT / "run.bat"}" --autostart"'
                winreg.SetValueEx(key, RUN_NAME, 0, winreg.REG_SZ, command)
        except OSError as error:
            with (logs / "startup-error.log").open("a", encoding="utf-8") as output:
                print(f"无法设置登录启动（Windows 错误 {error.winerror}）", file=output)

    # Byte zero prevents duplicate services. Byte one signals that the address
    # following it belongs to a live service, even after an unclean shutdown.
    lock_fd = os.open(logs / "server.lock", os.O_RDWR | os.O_CREAT | os.O_BINARY)
    with os.fdopen(lock_fd, "r+b", buffering=0) as lock:
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            if show_browser:
                open_running_page(lock)
            return 0

        lock.truncate(1)

        def on_ready(host: str, port: int) -> None:
            lock.seek(1)
            lock.write(f"\0{host}:{port}\n".encode("ascii"))
            lock.seek(1)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            if show_browser:
                open_page(host, port)

        log_path = logs / "server.log"
        if log_path.exists() and log_path.stat().st_size > 5 * 1024 * 1024:
            log_path.replace(logs / "server.log.1")
        with log_path.open("a", encoding="utf-8", buffering=1) as output:
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                try:
                    # The isolated embedded runtime excludes the script's directory.
                    sys.path.insert(0, str(ROOT))
                    import server

                    sys.argv = ["server.py", "--no-prompt"]
                    return server.main(on_ready=on_ready)
                except Exception:
                    traceback.print_exc()
                    return 1


if __name__ == "__main__":
    raise SystemExit(main())
