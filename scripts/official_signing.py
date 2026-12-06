"""CodeDirectory collection and fresh trust-cache construction for stock builds."""
import hashlib
from pathlib import Path
import struct
import subprocess
import zipfile

from n71_launchd_fix import code_directories
from n71_restore_package import im4p,relative
from official_inputs import CATALOG,identity


def directory_entries(blob):
    result=[]
    for cd in code_directories(blob):
        kind=cd[37]
        algorithm={1:hashlib.sha1,2:hashlib.sha256,3:hashlib.sha256,4:hashlib.sha384}.get(kind)
        if algorithm:result.append(algorithm(cd).digest()[:20]+bytes((kind,0,0,0)))
    return result


def file_entries(path):
    path=Path(path)
    with path.open('rb') as stream:
        first=stream.read(8)
        if first[:4] in (b'\xca\xfe\xba\xbe',b'\xca\xfe\xba\xbf'):
            count=struct.unpack('>I',first[4:8])[0]
            if count>32:raise ValueError('Too many executable slices')
            width=32 if first[:4]==b'\xca\xfe\xba\xbf' else 20
            table=stream.read(count*width);result=[]
            for i in range(count):
                offset=i*width;cpu=struct.unpack_from('>I',table,offset)[0]
                start,size=struct.unpack_from('>QQ' if width==32 else '>II',table,offset+8)
                if cpu!=0x100000C:continue
                if start+size>path.stat().st_size:raise ValueError('Invalid executable slice bounds')
                stream.seek(start);header=stream.read(32)
                if header[:4]!=b'\xcf\xfa\xed\xfe':raise ValueError('Invalid arm64 executable slice')
                commands,command_size=struct.unpack_from('<II',header,16)
                data=stream.read(command_size);position=0
                for _ in range(commands):
                    command,length=struct.unpack_from('<II',data,position)
                    if length<8 or position+length>len(data):raise ValueError('Invalid slice load commands')
                    if command==0x1d:
                        at,n=struct.unpack_from('<II',data,position+8)
                        if n>4*1024**2 or at+n>size:raise ValueError('Invalid slice signature bounds')
                        stream.seek(start+at);result.extend(directory_entries(stream.read(n)))
                    position+=length
            return result
        stream.seek(0)
        header=stream.read(32)
        if header[:7]==b'dyld_v1':
            stream.seek(0x28);offset,size=struct.unpack('<QQ',stream.read(16))
            if not size:return []
            if size>4*1024**2 or offset+size>path.stat().st_size:
                raise ValueError('Invalid shared-cache signature bounds')
            stream.seek(offset);return directory_entries(stream.read(size))
        if header[:4]!=b'\xcf\xfa\xed\xfe':return []
        count,size=struct.unpack_from('<II',header,16)
        if count>256 or size>1024**2:raise ValueError('Invalid executable load commands')
        data=stream.read(size);position=0
        for _ in range(count):
            command,length=struct.unpack_from('<II',data,position)
            if length<8 or position+length>len(data):raise ValueError('Invalid executable command length')
            if command==0x1d:
                offset,size=struct.unpack_from('<II',data,position+8)
                if size>4*1024**2 or offset+size>path.stat().st_size:raise ValueError('Invalid executable signature bounds')
                stream.seek(offset);return directory_entries(stream.read(size))
            position+=length
    return []


def sign_binary(path,identifier,entitlements=None):
    args=['codesign','--force','--sign','-','--timestamp=none','--identifier',identifier]
    if entitlements:args+=['--entitlements',str(entitlements),'--generate-entitlement-der']
    subprocess.run(args+[str(path)],check=True,capture_output=True)
    subprocess.run(['codesign','--verify','--strict',str(path)],check=True,capture_output=True)
    result=file_entries(path)
    if not result:raise ValueError('Signed executable has no supported CodeDirectory')
    return result


def parse_trust(data):
    if len(data)<24:raise ValueError('Truncated official trust cache')
    version,uuid,count=struct.unpack_from('<I16sI',data)
    width={0:20,1:22,2:24}.get(version)
    if width is None or len(data)!=24+count*width:raise ValueError('Invalid official trust-cache layout')
    result=set()
    for offset in range(24,len(data),width):
        entry=data[offset:offset+width]
        if version==0:
            result.add(entry+bytes((1,0,0,0)));result.add(entry+bytes((2,0,0,0)))
        else:result.add(entry[:22]+bytes(2))
    return result


def official_entries(inputs):
    result=set()
    for role in ('ipad162','phone162','native156'):
        with zipfile.ZipFile(inputs[role]['path']) as archive:
            row=identity(archive.read('BuildManifest.plist'),CATALOG[role])
            for name,component in row['Manifest'].items():
                if 'TrustCache' not in name or name=='RestoreTrustCache':continue
                data=archive.read(relative(component['Info']['Path']))
                try:_,fields=im4p(data);data=fields[3][1]
                except ValueError:pass
                result.update(parse_trust(data))
    return result


def trust_payload(entries):
    body=b''.join(sorted(set(entries)))
    return struct.pack('<I16sI',2,hashlib.sha256(body).digest()[:16],len(body)//24)+body
