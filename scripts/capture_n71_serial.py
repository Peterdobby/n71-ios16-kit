#!/usr/bin/env python3
"""Capture DCSD serial to stdout at 115200 baud until interrupted."""
import argparse
from pathlib import Path
import time
import os
import sys
import termios
import tty

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('port', help='The USB serial tty, e.g. /dev/cu.usbserial-EXAMPLE')
parser.add_argument('--ready-file', type=Path, help='write readiness marker after UART setup')
parser.add_argument('--seconds', type=float, default=0, help='capture duration, 0 means until interrupted')
args = parser.parse_args()
with open(args.port, 'rb', buffering=0, opener=lambda name, flags: os.open(
        name, flags | os.O_NOCTTY | os.O_NONBLOCK)) as port:
    import select
    fd = port.fileno()
    previous = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        settings = termios.tcgetattr(fd)
        settings[4] = settings[5] = termios.B115200
        settings[2] |= termios.CLOCAL | termios.CREAD
        termios.tcsetattr(fd, termios.TCSANOW, settings)
        if args.ready_file:
            args.ready_file.write_text('115200 ready\n')
        deadline = time.monotonic() + args.seconds if args.seconds > 0 else None
        while True:
            remaining = max(0, deadline - time.monotonic()) if deadline else None
            if remaining == 0 or not select.select([fd], [], [], remaining)[0]:
                break
            data = port.read(4096)
            if data == b'':
                break
            if data:
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
    except KeyboardInterrupt:
        pass
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, previous)
