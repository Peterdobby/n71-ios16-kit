"""Strict parsing of version-2 trust caches."""
import struct

def parse_trust(data):
    if len(data) < 24:
        raise ValueError('truncated trustcache')
    version, uuid, count = struct.unpack_from('<I16sI', data)
    if version != 2 or len(data) != 24 + 24 * count:
        raise ValueError('unexpected trustcache version or length')
    entries = [data[i:i + 24] for i in range(24, len(data), 24)]
    if len(entries) != len(set(entries)):
        raise ValueError('duplicate trustcache entries')
    return entries
