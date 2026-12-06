"""Validate the identity of a RAM diagnostic environment."""
PROBE="export PATH=/usr/bin:/bin:/usr/sbin:/sbin\nprintf '__DIAG_SYSNAME__\\n'; uname -s\nprintf '__DIAG_RELEASE__\\n'; uname -r\nprintf '__DIAG_MACHINE__\\n'; sysctl -n hw.machine\nprintf '__DIAG_BOOTARGS__\\n'; sysctl -n kern.bootargs\nprintf '__DIAG_UNAME__\\n'; uname -a\n"

def check_probe(output, product, system):
    lines = output.splitlines()
    fields = {}
    for i, line in enumerate(lines[:-1]):
        if line.startswith("__DIAG_") and line.endswith("__"):
            fields[line[7:-2].lower()] = lines[i + 1].strip()
    expected_major = {"15": "21", "16": "22"}[system]
    confirmed = (fields.get("sysname") == "Darwin"
                 and fields.get("release", "").split(".")[0] == expected_major
                 and fields.get("machine") == product
                 and "rd=md0" in fields.get("bootargs", "").split())
    return {"confirmed": confirmed, "fields": fields}
