"""Verify the installed no-argument command opens the assessment form in a real PTY."""
import errno
import fcntl
import os
import pty
from select import select
import struct
import subprocess
import sys
import termios
from time import monotonic


def rendered(master, token, *, timeout=10):
    output = bytearray()
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        if select([master], [], [], 0.1)[0]:
            try:
                output.extend(os.read(master, 8192))
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
        if token in output:
            return bytes(output)
    raise RuntimeError(f"The installed terminal did not show {token.decode()!r}.")


def check(command, *, size=(120, 35), navigation=False):
    master, terminal = pty.openpty()
    try:
        cols, rows = size
        fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        process = subprocess.Popen(
            [command], stdin=terminal, stdout=terminal, stderr=terminal,
            env=os.environ | {"TERM": "xterm-256color"},
        )
    finally:
        os.close(terminal)
    try:
        output = rendered(master, b"Review scope")
        if not all(token in output for token in (b"Target IP address", b"Full Assessment")):
            raise RuntimeError("The installed command did not render the assessment form.")
        if navigation:
            # Escape returns to the sidebar. Enter selects while arrows remain in the menu.
            os.write(master, b"\x1b")
            rendered(master, b"Assessment")
            os.write(master, b"\x1b[B\r")
            rendered(master, b"Start an assessment to see results.")
            os.write(master, b"\x1b[A\r")
            rendered(master, b"Target IP address")
            os.write(master, b"\x1b[C")
            rendered(master, b"arget IP address")
            os.write(master, b"\x1bOP")
            rendered(master, b"Keyboard help")
            # Escape restores the target field. Enter reviews the typed IP.
            os.write(master, b"\x1b")
            rendered(master, b"Target IP address")
            os.write(master, b"192.0.2.61\r")
            rendered(master, b"No current acquisition source")
    finally:
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=5)
        os.close(master)


if __name__ == "__main__":
    if "--navigation" in sys.argv[2:]:
        for size in ((80, 24), (100, 30), (120, 40)):
            check(sys.argv[1], size=size, navigation=True)
            print(f"Installed keyboard navigation passed at {size[0]}×{size[1]}.")
    else:
        check(sys.argv[1])
