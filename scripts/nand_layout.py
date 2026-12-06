"""Read APFS metadata through the verified diagnostic link."""
import re
import shlex
DEVICE=re.compile(r"/dev/(?:disk1s|disk0s1s)[1-9][0-9]*\Z")
VOLUME_SCAN='for device in /dev/disk0s1s* /dev/disk1s*; do if test -b "$device"; then printf \'%s\\n\' "$device"; fi; done'

def volume_list(link):
    cp = shell(link, VOLUME_SCAN)
    return {d for d in cp.stdout.decode().split() if DEVICE.fullmatch(d)}


def volume_metadata(link):
    cp = link.call("/usr/sbin/ioreg -r -c AppleAPFSVolume -l -w 0")
    text = re.sub(r"\x1b\[[0-9;]*m", "", cp.stdout.decode(errors="replace"))
    result = {}
    for match in re.finditer(r"(?m)^\+-o (.+?)\s+<class AppleAPFSVolume,", text):
        end = text.find("\n+-o ", match.end())
        block = text[match.end():] if end == -1 else text[match.end():end]
        name = re.search(r'"BSD Name"\s*=\s*"([^"]+)"', block)
        role = re.search(r'"RoleValue"\s*=\s*(\d+)', block)
        if not name or not role:
            continue
        device = "/dev/" + name.group(1)
        if DEVICE.fullmatch(device):
            result[device] = {"name": match.group(1).rsplit("@",1)[0], "role": int(role.group(1)),
                              "encrypted": bool(re.search(r'"Encrypted"\s*=\s*Yes', block))}
    return result


def shell(link, text, **kwargs):
    return link.call("/bin/bash -c " + shlex.quote("set -e\n" + text), **kwargs)
