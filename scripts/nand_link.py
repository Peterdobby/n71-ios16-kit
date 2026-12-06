"""Owned USB SSH connection for the native-15 installer, never a network phone."""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import re
import fcntl
from contextlib import contextmanager

from observe_boot import PROBE, check_probe
from firmware_audit import ROOT


@contextmanager
def operation_lock():
    (ROOT / "device").mkdir(exist_ok=True)
    with (ROOT / "device/nand-operation.lock").open("a") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Another NAND installation or boot operation is running.")
        yield


class Native15Link:
    def __init__(self, folder, identity, require_ecid=False, *, expected_kernel=None, expected_label="15.6"):
        self.folder, self.identity = folder, identity
        self.require_ecid = require_ecid
        self.expected_kernel, self.expected_label = expected_kernel, expected_label
        self.call_index = 0
        self.proxy = None
        self.temp = tempfile.TemporaryDirectory(prefix="6s-nand-ssh-")
        askpass = Path(self.temp.name) / "askpass"
        askpass.write_text("#!/bin/sh\nprintf '%s\\n' alpine\n"); askpass.chmod(0o700)
        self.env = dict(os.environ, SSH_ASKPASS=str(askpass), SSH_ASKPASS_REQUIRE="force", DISPLAY="diagnostic")
        for name in ["ssh", "iproxy", "idevice_id"]:
            if not shutil.which(name):
                self.close(); raise RuntimeError("Missing host tool: " + name)
        self.log = (folder / "usb-proxy.log").open("w")

    def ssh_args(self, command):
        return [shutil.which("ssh"), "-T", "-p", str(self.port), "-o", "ConnectTimeout=4",
                "-o", "ConnectionAttempts=1", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "LogLevel=ERROR", "-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "PreferredAuthentications=password",
                "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1",
                "root@127.0.0.1", "export PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin; " + command]

    def call(self, command, check=True, timeout=40, *, redact_output=False):
        log_path = self.folder / ("remote-" + str(self.call_index).zfill(3) + ".log")
        self.call_index += 1
        cp = subprocess.run(self.ssh_args(command), stdin=subprocess.DEVNULL,
                            capture_output=True, env=self.env, timeout=timeout)
        log_path.write_bytes((command + "\nreturncode=" + str(cp.returncode) + "\n").encode()
                             + (b'<private output omitted>' if redact_output else cp.stdout)
                             + b"\nSTDERR:\n" + cp.stderr)
        if check and cp.returncode:
            raise RuntimeError("Device command failed (exit " + str(cp.returncode) + "); log: " + str(log_path)
                               + "\n" + cp.stderr.decode(errors="replace")[-1800:])
        return cp

    def connect(self, seconds=180):
        deadline, notice, serial = time.monotonic() + seconds, 0, None
        while time.monotonic() < deadline:
            if time.monotonic() >= notice:
                print("Waiting for native iOS 15 diagnostic USB SSH...", flush=True); notice = time.monotonic() + 20
            cp = subprocess.run([shutil.which("idevice_id"), "-l"], capture_output=True, text=True, timeout=5)
            devices = [line.strip() for line in cp.stdout.splitlines() if line.strip()] if cp.returncode == 0 else []
            if len(devices) > 1:
                raise RuntimeError("Multiple USB devices are connected; no NAND writes were performed.")
            if len(devices) != 1:
                time.sleep(2); continue
            if serial != devices[0] or self.proxy is None or self.proxy.poll() is not None:
                if self.proxy is not None:
                    self.proxy.terminate(); self.proxy.wait(timeout=3)
                with socket.socket() as reserve:
                    reserve.bind(("127.0.0.1", 0)); self.port = reserve.getsockname()[1]
                serial = devices[0]
                self.proxy = subprocess.Popen([shutil.which("iproxy"), "-l", "-s", "127.0.0.1", "-u", serial,
                                               str(self.port) + ":22"], stdout=self.log, stderr=subprocess.STDOUT)
                time.sleep(0.5)
            try:
                cp = self.call(PROBE, check=False, timeout=8)
                if cp.returncode == 0:
                    check = check_probe(cp.stdout.decode(errors="replace"), self.identity["product"], "15")
                    (self.folder / "native15-identity.txt").write_bytes(cp.stdout)
                    if not check["confirmed"] or check["fields"].get("release") != "21.6.0":
                        raise RuntimeError("The current environment is not the expected devices " + self.expected_label + " RAM diagnostic; no NAND writes were performed.")
                    if self.expected_kernel is not None:
                        build = self.call('/usr/sbin/sysctl -n kern.version', timeout=8)
                        if self.expected_kernel not in build.stdout.decode():
                            raise RuntimeError('Diagnostic kernel build differs from ' + self.expected_kernel + '; no NAND writes were performed.')
                    chosen = self.call("/usr/sbin/ioreg -p IODeviceTree -r -n chosen -l", check=False, timeout=12)
                    (self.folder / "native15-chosen.txt").write_bytes(chosen.stdout)
                    plain = re.sub(r"\x1b\[[0-9;]*m", "", chosen.stdout.decode(errors="replace"))
                    found = re.search(r'"unique-chip-id"\s*=\s*<([0-9a-fA-F]{16})>', plain)
                    if found and int.from_bytes(bytes.fromhex(found.group(1)), "little") != self.identity["ecid"]:
                        raise RuntimeError("Diagnostic ECID differs from the DFU device; no NAND writes were performed.")
                    if self.require_ecid and not found:
                        raise RuntimeError("Resume could not read the device ECID; no NAND writes were performed.")
                    print("Confirmed native " + self.expected_label + " diagnostic from this DFU chain; reading the disk layout.", flush=True)
                    return self
            except subprocess.TimeoutExpired:
                pass
            time.sleep(2)
        raise RuntimeError("Native iOS 15 diagnostic SSH did not connect; no NAND writes were performed.")

    def close(self):
        if self.proxy is not None:
            if self.proxy.poll() is None:
                self.proxy.terminate()
                try: self.proxy.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proxy.kill(); self.proxy.wait(timeout=3)
            self.proxy = None
        if hasattr(self, "log"): self.log.close()
        self.temp.cleanup()

    def __enter__(self):
        try:
            return self.connect()
        except BaseException:
            self.close()
            raise

    def __exit__(self, *_):
        self.close()
