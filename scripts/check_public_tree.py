"""Audit the Git file list before publishing this source-only milestone."""
from pathlib import Path
import re
import subprocess

ROOT=Path(__file__).resolve().parents[1]
BLOCKED_PREFIXES=('device/','work/','firmware/','output/','tools/')
BLOCKED_SUFFIXES=('.ipsw','.dmg','.n71fw','.im4m','.im4p','.img4','.shsh','.shsh2',
                  '.pem','.key','.mbn','.der','.log')


def audit():
    result=subprocess.run(['git','ls-files','-z'],cwd=ROOT,capture_output=True,check=True)
    files=[name for name in result.stdout.decode().split('\0') if name]
    if not files:raise ValueError('The public Git file list is empty')
    failures=[]
    for name in files:
        path=ROOT/name
        if name.startswith(BLOCKED_PREFIXES) or name.endswith(BLOCKED_SUFFIXES):
            failures.append(name+': private/generated artifact path')
            continue
        if path.is_symlink() or path.stat().st_size>2*1024**2:
            failures.append(name+': link or unexpected large file')
            continue
        raw=path.read_bytes()
        try:text=raw.decode('utf-8')
        except UnicodeDecodeError:
            failures.append(name+': non-text file');continue
        if re.search('[\u3400-\u9fff]',text):failures.append(name+': non-English CJK text')
        if re.search('-----BEGIN [^-]*PRIVATE'+' KEY-----',text):
            failures.append(name+': private key material')
        for prefix in ('/'+'Users/','/'+'Volumes/'):
            if prefix in text:failures.append(name+': machine-specific absolute path')
    if failures:raise ValueError('\n'.join(failures))
    print(f'Public source audit passed: {len(files)} tracked text files.')
    return len(files)


if __name__=='__main__':audit()
