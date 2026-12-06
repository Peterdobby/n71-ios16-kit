"""Owned DCSD capture for the entire DFU-to-system boot attempt."""
from contextlib import contextmanager
from pathlib import Path
import signal
import subprocess
import sys
import time


def select_serial_port(requested=None, *, enabled=None):
    if enabled is False:
        if requested:
            raise ValueError('--serial-port cannot be combined with --no-serial')
        return None
    if requested:
        if not Path(requested).exists():
            raise ValueError('DCSD serial port does not exist: ' + requested)
        return requested
    ports = sorted(Path('/dev').glob('cu.usbserial-*'))
    if len(ports) == 1:
        return str(ports[0])
    if enabled:
        raise ValueError('Cannot select a unique DCSD port; specify --serial-port /dev/cu.usbserial-...')
    return None


@contextmanager
def capture_serial(folder, port):
    if port is None:
        yield None
        return
    folder.mkdir(parents=True, exist_ok=True)
    ready = folder / 'serial.ready'
    raw = folder / 'serial.raw.log'
    errors = folder / 'serial-capture.stderr.log'
    process = None
    with raw.open('wb') as output, errors.open('wb') as stderr:
        try:
            script = Path(__file__).with_name('capture_n71_serial.py')
            process = subprocess.Popen([sys.executable, '-u', str(script), port, '--ready-file', str(ready)],
                                       stdout=output, stderr=stderr, start_new_session=True)
            deadline = time.monotonic() + 5
            while not ready.exists():
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError('DCSD capture is not ready; no boot components were sent. See ' + str(errors))
                time.sleep(0.05)
            print('DCSD capture ready (115200): ' + str(raw), flush=True)
            yield {'port': port, 'baud': 115200, 'path': str(raw), 'stderr': str(errors), 'capture_started_before_boot': True}
        finally:
            if process is not None and process.poll() is None:
                process.send_signal(signal.SIGINT)
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
