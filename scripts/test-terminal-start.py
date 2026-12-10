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


def check(command):
    master, terminal = pty.openpty()
    try:
        fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 35, 120, 0, 0))
        process = subprocess.Popen(
            [command], stdin=terminal, stdout=terminal, stderr=terminal,
            env=os.environ | {"TERM": "xterm-256color"},
        )
    finally:
        os.close(terminal)
    try:
        output = bytearray()
        deadline = monotonic() + 10
        while monotonic() < deadline:
            if select([master], [], [], 0.1)[0]:
                try:
                    output.extend(os.read(master, 8192))
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    break
            if b"Target IP address" in output and b"Full Assessment" in output and b"Review scope" in output:
                return
        raise RuntimeError("The installed command did not render the assessment form.")
    finally:
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=5)
        os.close(master)


if __name__ == "__main__":
    check(sys.argv[1])
