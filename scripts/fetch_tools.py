#!/usr/bin/env python3
"""Re-fetch the exact upstream Git blobs recorded in sources/downloads.json."""
import base64
import hashlib
import json
import urllib.request
from firmware_audit import ROOT


def main():
    for record in json.loads((ROOT / "sources/downloads.json").read_text()):
        path = ROOT / record["path"]
        if path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == record["sha256"]:
            print(record["path"], "verified")
            continue
        url = "https://api.github.com/repos/" + record["repo"] + "/git/blobs/" + record["git_blob_sha"]
        req = urllib.request.Request(url, headers={"User-Agent": "6s-ios16-local-research", "Accept": "application/vnd.github.raw+json"})
        data = urllib.request.urlopen(req, timeout=45).read()
        if hashlib.sha256(data).hexdigest() != record["sha256"]:
            decoded = json.loads(data)
            data = base64.b64decode(decoded["content"])
        if hashlib.sha256(data).hexdigest() != record["sha256"]:
            raise ValueError("download checksum mismatch: " + record["path"])
        git_hash = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        if git_hash != record["git_blob_sha"]:
            raise ValueError("Git blob identity mismatch")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        if record["path"].startswith("tools/"):
            path.chmod(0o755)
        print(record["path"], "downloaded and verified")


if __name__ == "__main__":
    main()
