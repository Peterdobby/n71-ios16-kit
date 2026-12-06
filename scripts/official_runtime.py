"""Build generic runtime tools; device SSH credentials are provisioned at install."""
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import tarfile
import zipfile

from firmware_audit import ROOT
from official_inputs import CATALOG,component_info
from official_signing import sign_binary

TOOLS={'mkdir':'bin/mkdir','cat':'bin/cat','cp':'bin/cp','chmod':'bin/chmod',
       'chown':'usr/sbin/chown','sleep':'bin/sleep','grep':'usr/bin/grep','ps':'bin/ps',
       'tail':'usr/bin/tail','launchctl':'bin/launchctl','ioreg':'usr/sbin/ioreg',
       'uname':'usr/bin/uname','mv':'bin/mv','rm':'bin/rm','ls':'bin/ls'}
RUNTIME='usr/local/libexec/n71-runtime'
TOOL_DIR='usr/local/libexec/n71-tools'
START=b'''#!/bin/sh
PATH=/usr/local/libexec/n71-tools:/usr/bin:/bin:/usr/sbin:/sbin
export PATH
/usr/local/libexec/n71-runtime/n71-clock
key=/usr/local/etc/n71-access/client.pub
host=/usr/local/etc/n71-access/hostkey
if test ! -r "$key" || test ! -r "$host"; then
    echo "N71 runtime access was not provisioned during installation." >&2
    exit 1
fi
mkdir -p /private/var/root/.ssh || exit 1
chown 0:0 /private/var/root/.ssh
chmod 700 /private/var/root/.ssh
IFS= read -r public < "$key"
case "$public" in 'ssh-rsa '*) ;; *) exit 2 ;; esac
authorized=/private/var/root/.ssh/authorized_keys
if ! test -f "$authorized" || ! grep -qxF "$public" "$authorized"; then
    printf '%s\\n' "$public" >> "$authorized" || exit 1
fi
chown 0:0 "$authorized"
chmod 600 "$authorized"
exec /usr/local/libexec/n71-runtime/dropbear -F -E -s -j -k -p 127.0.0.1:22 -r "$host" --shell /bin/sh
'''


def thin(path):
    info=subprocess.run(['lipo','-info',str(path)],capture_output=True,text=True,check=True).stdout
    if 'Non-fat file' not in info:
        output=path.with_name(path.name+'.arm64')
        subprocess.run(['lipo',str(path),'-thin','arm64','-output',str(output)],check=True,capture_output=True)
        output.replace(path)
    data=path.read_bytes()[:8]
    if data[:4]!=b'\xcf\xfa\xed\xfe' or struct.unpack_from('<I',data,4)[0]!=0x100000C:
        raise ValueError('Runtime helper is not arm64: '+path.name)


def clock(output,work,entitlements):
    sdk=work/'sdk/usr/lib';sdk.mkdir(parents=True,exist_ok=True)
    (sdk/'libSystem.tbd').write_text('''--- !tapi-tbd-v3
archs: [ arm64 ]
platform: ios
install-name: /usr/lib/libSystem.B.dylib
current-version: 1311.0.0
compatibility-version: 1.0.0
exports:
  - archs: [ arm64 ]
    symbols: [ _sysctlbyname, _settimeofday, _strstr, _strtoll, _printf, _memset, _bzero, dyld_stub_binder ]
...\n''')
    subprocess.run(['clang','-target','arm64-apple-ios15.0','-isysroot',str(work/'sdk'),
        '-nostdlib','-fno-stack-protector','-Os','-Wl,-e,_main','-Wl,-not_for_dyld_shared_cache',
        '-L'+str(sdk),str(ROOT/'sources/n71-clock.c'),'-lSystem','-o',str(output)],check=True,capture_output=True)
    return sign_binary(output,'org.n71.clock',entitlements)


def build_runtime(inputs,mounts,work):
    work=Path(work);work.mkdir(parents=True,exist_ok=True)
    payload=work/'payload';payload.mkdir();entries=set();files={}
    entitlements=work/'entitlements.plist'
    entitlements.write_bytes(plistlib.dumps({'platform-application':True,'get-task-allow':True}))
    with tarfile.open(ROOT/'sources/ssh.tar.gz') as archive:
        names={item.name.removeprefix('./'):item for item in archive if item.isfile()}
        for member,target in [('bin/sh','bin/sh'),('usr/local/bin/dropbear',RUNTIME+'/dropbear')]:
            if member not in names:raise ValueError('Pinned SSH archive is missing '+member)
            path=payload/target;path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(archive.extractfile(names[member]).read());thin(path)
            entries.update(sign_binary(path,'org.n71.runtime.'+path.name,entitlements));files[target]={'path':path,'mode':0o755}
        native_image=None
        for name,member in TOOLS.items():
            path=payload/TOOL_DIR/name;path.parent.mkdir(parents=True,exist_ok=True)
            if member in names:path.write_bytes(archive.extractfile(names[member]).read())
            else:
                if native_image is None:
                    source=work/'native-ramdisk.im4p';native_image=work/'native-ramdisk.dmg'
                    with zipfile.ZipFile(inputs['native1588']['path']) as z:
                        row=component_info(z,CATALOG['native1588'],'RestoreRamDisk');source.write_bytes(z.read(row['member']))
                    subprocess.run([str(ROOT/'tools/img4'),'-i',str(source),'-o',str(native_image)],check=True,capture_output=True)
                subprocess.run([str(ROOT/'tools/hfsplus'),str(native_image),'extract',member,str(path)],capture_output=True)
                if not path.exists() or not path.stat().st_size:
                    for mount in mounts.values():
                        candidates=[mount/member,*(mount/prefix/name for prefix in ('bin','usr/bin','usr/sbin','sbin'))]
                        source=next((p for p in candidates if p.is_file() and not p.is_symlink()),None)
                        if source:shutil.copyfile(source,path);break
            if not path.exists() or not path.stat().st_size:raise ValueError('No official source for runtime utility '+name)
            thin(path);entries.update(sign_binary(path,'org.n71.tools.'+name,entitlements));files[TOOL_DIR+'/'+name]={'path':path,'mode':0o755}
    path=payload/RUNTIME/'n71-clock';entries.update(clock(path,work,entitlements));files[RUNTIME+'/n71-clock']={'path':path,'mode':0o755}
    path=payload/RUNTIME/'start.sh';path.write_bytes(START);files[RUNTIME+'/start.sh']={'path':path,'mode':0o755}
    job={'Label':'org.n71.runtime','ProgramArguments':['/bin/sh','/'+RUNTIME+'/start.sh'],
         'RunAtLoad':True,'KeepAlive':{'SuccessfulExit':False},'ThrottleInterval':15,
         'UserName':'root','POSIXSpawnType':'Interactive','LimitLoadToSessionType':'System'}
    return files,entries,job
