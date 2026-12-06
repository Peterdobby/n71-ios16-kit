"""Build and import local N71 firmware bundles; never access a USB device.

A .n71fw file is a checksummed Kit payload archive, not a Finder restore IPSW.
Apple firmware and device-bound payloads remain local build inputs.
"""
import hashlib
import json
import os
from pathlib import Path
import tarfile
import tempfile

from n71_restore_package import TARGET, digest, relative
from n71_launchd_fix import validate_package

SCHEMA = 'n71.firmware/v1'
MANIFEST = 'n71-firmware.json'
MAX_BYTES = 32 * 1024 ** 3


def binding(candidate):
    contract = json.loads((Path(candidate)/'install-contract.json').read_text())
    return contract.get('runtime_overlay', {}).get('hostkey_bound_to_historical_ecid')


def require_device(candidate, ecid):
    expected = binding(candidate)
    if expected is not None and expected != ecid:
        raise ValueError('This local payload is bound to a different device ECID')


def build_bundle(candidate, output):
    candidate, output = Path(candidate).resolve(), Path(output)
    print('Validating the stable source payload...', flush=True)
    result = validate_package(candidate)
    if 'radio_candidate' in result['manifest']:
        raise ValueError('Experimental radio payloads are excluded from this milestone')
    files = {}
    for path in sorted(candidate.rglob('*')):
        if path.is_symlink():
            raise ValueError('Candidate contains a symbolic link: '+str(path))
        if not path.is_file():
            continue
        name = relative(path.relative_to(candidate).as_posix())
        files[name] = digest(path)
    manifest = {'schema':SCHEMA, 'target':TARGET,
                'base_system':{'version':'15.8.8','build':'19H422'},
                'profile':'stable-display-wifi', 'bound_ecid':binding(candidate),
                'files':files, 'total_bytes':sum(r['size'] for r in files.values()),
                'device_modified':False}
    if manifest['total_bytes'] > MAX_BYTES:
        raise ValueError('Payload exceeds the firmware bundle size limit')
    output.parent.mkdir(parents=True, exist_ok=True)
    partial = output.with_name(output.name+'.part')
    if output.exists() or partial.exists():
        raise FileExistsError('Choose a new firmware output path')
    try:
        with tarfile.open(partial, 'w', format=tarfile.PAX_FORMAT) as archive:
            import io
            data = (json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
            item = tarfile.TarInfo(MANIFEST);item.size=len(data);item.mode=0o600
            archive.addfile(item,io.BytesIO(data))
            for name,row in files.items():
                item=tarfile.TarInfo('payload/'+name)
                item.size=row['size'];item.mode=0o600
                with (candidate/name).open('rb') as stream:
                    archive.addfile(item,stream)
        os.replace(partial,output)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    report={'format':SCHEMA,'file':str(output.resolve()),**digest(output),
            'payload_files':len(files),'device_modified':False}
    output.with_name(output.name+'.json').write_text(json.dumps(report,indent=2)+'\n')
    print('Firmware bundle built and checksummed.',flush=True)
    return report


def import_bundle(bundle, destination):
    bundle, destination=Path(bundle),Path(destination)
    if destination.exists():
        raise FileExistsError('Import destination already exists; choose a new directory')
    destination.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='n71-import-',dir=destination.parent) as temp:
        staging=Path(temp)/'payload';staging.mkdir()
        with tarfile.open(bundle,'r:*') as archive:
            first=archive.next()
            if first is None or first.name!=MANIFEST or not first.isfile() or first.size>4*1024**2:
                raise ValueError('Missing or oversized N71 firmware manifest')
            manifest=json.loads(archive.extractfile(first).read())
            if manifest.get('schema')!=SCHEMA or manifest.get('target')!=TARGET:
                raise ValueError('Firmware bundle identity or schema mismatch')
            if manifest.get('base_system')!={'version':'15.8.8','build':'19H422'}:
                raise ValueError('Firmware bundle requires the wrong base system')
            declared=manifest.get('files',{})
            if not declared or len(declared)>10000:
                raise ValueError('Invalid firmware file table')
            total=0
            for name,row in declared.items():
                if relative(name)!=name or not isinstance(row.get('size'),int) or row['size']<0:
                    raise ValueError('Invalid firmware member declaration')
                if len(row.get('sha256',''))!=64:
                    raise ValueError('Invalid firmware member digest')
                total+=row['size']
            if total>MAX_BYTES or total!=manifest.get('total_bytes'):
                raise ValueError('Firmware bundle size declaration mismatch')
            seen=set()
            while item := archive.next():
                if not item.isfile() or not item.name.startswith('payload/'):
                    raise ValueError('Unexpected firmware member type or location')
                name=relative(item.name[len('payload/'):])
                if name in seen or name not in declared or item.name!='payload/'+name:
                    raise ValueError('Unexpected or duplicate firmware member')
                seen.add(name);row=declared[name]
                if item.size!=row['size']:
                    raise ValueError('Firmware member size mismatch: '+name)
                path=staging/name;path.parent.mkdir(parents=True,exist_ok=True)
                sha=hashlib.sha256()
                with archive.extractfile(item) as source,path.open('xb') as output:
                    while data:=source.read(4*1024**2):
                        sha.update(data);output.write(data)
                path.chmod(0o600)
                if sha.hexdigest()!=row['sha256']:
                    raise ValueError('Firmware member digest mismatch: '+name)
            if seen!=set(declared):
                raise ValueError('Firmware bundle is incomplete')
        validate_package(staging)
        if binding(staging)!=manifest.get('bound_ecid'):
            raise ValueError('Firmware device binding differs from the payload contract')
        os.replace(staging,destination)
    return {'candidate':str(destination.resolve()),'files_verified':len(seen),
            'target':TARGET,'device_modified':False}
