"""Pinned, unmodified Apple IPSW inputs for the complete N71 build."""
import hashlib
import json
from pathlib import Path
import plistlib
import subprocess
from urllib.parse import urlparse
import zipfile

from firmware_audit import ROOT
from n71_restore_package import relative

CATALOG=json.loads((ROOT/'sources/official-firmware.json').read_text())['firmwares']


def identity(data,spec):
    manifest=plistlib.loads(data)
    if (manifest.get('ProductVersion'),manifest.get('ProductBuildVersion'))!=(spec['version'],spec['build']):
        raise ValueError('Official firmware version/build mismatch')
    if spec['product'] not in manifest.get('SupportedProductTypes',[]):
        raise ValueError('Official firmware product mismatch')
    rows=[row for row in manifest.get('BuildIdentities',[]) if
          row.get('Info',{}).get('DeviceClass')==spec['board'] and
          row['Info'].get('RestoreBehavior')=='Erase']
    if len(rows)!=1:raise ValueError('Expected one official erase identity for '+spec['board'])
    return rows[0]


def verify(path,spec):
    path=Path(path)
    if path.stat().st_size!=spec['size']:
        raise ValueError('Official IPSW size mismatch: '+path.name)
    sha1,sha256=hashlib.sha1(),hashlib.sha256()
    with path.open('rb') as stream:
        while chunk:=stream.read(8*1024**2):sha1.update(chunk);sha256.update(chunk)
    if sha1.hexdigest()!=spec['sha1'] or sha256.hexdigest()!=spec['sha256']:
        raise ValueError('Official IPSW checksum mismatch: '+path.name)
    with zipfile.ZipFile(path) as archive:identity(archive.read('BuildManifest.plist'),spec)
    return {'path':str(path.resolve()),'size':spec['size'],'sha1':spec['sha1'],
            'sha256':spec['sha256'],'version':spec['version'],'build':spec['build']}


def verify_all(directory):
    directory=Path(directory);result={}
    for role,spec in CATALOG.items():
        print('Verifying official IPSW: '+spec['filename'],flush=True)
        result[role]=verify(directory/spec['filename'],spec)
    return result


def fetch_all(directory):
    directory=Path(directory);directory.mkdir(parents=True,exist_ok=True);result={}
    for role,spec in CATALOG.items():
        url=urlparse(spec['url'])
        if url.scheme!='https' or not url.hostname.endswith('.cdn-apple.com'):
            raise ValueError('Firmware download is not an Apple HTTPS CDN URL')
        output=directory/spec['filename']
        if output.exists():result[role]=verify(output,spec);continue
        partial=output.with_name(output.name+'.part')
        print('Downloading official IPSW: '+output.name,flush=True)
        if not partial.exists() or partial.stat().st_size!=spec['size']:
            subprocess.run(['curl','--fail','--location','--retry','3','--continue-at','-',
                            '--output',str(partial),spec['url']],check=True)
        result[role]=verify(partial,spec);partial.replace(output)
        result[role]['path']=str(output.resolve())
    return result


def component_info(archive,spec,component):
    row=identity(archive.read('BuildManifest.plist'),spec)
    name=relative(row['Manifest'][component]['Info']['Path'])
    item=archive.getinfo(name)
    return {'member':name,'size':item.file_size,'crc32':item.CRC}
