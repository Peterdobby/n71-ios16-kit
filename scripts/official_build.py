"""Complete, host-only N71 firmware candidate construction from official IPSWs."""
from contextlib import ExitStack,contextmanager
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import zipfile

from firmware_audit import ROOT
from official_inputs import CATALOG,verify_all,component_info
from official_core import build_core
from official_root import build_layers
from stock_tree import IMAGES,plan
from n71_restore_package import TARGET,digest
from n71_launchd_fix import validate_package,MANIFEST,OVERLAY
from build_n71_ipsw import validate_layers
from n71_assets import check_tools


@contextmanager
def mounted_images(inputs,work):
    work=Path(work);work.mkdir(parents=True,exist_ok=True);mounts={};attached=[]
    def attach(path,mount,owners):
        result=subprocess.run(['hdiutil','attach','-readonly','-nobrowse','-owners',owners,
            '-mountpoint',str(mount),'-plist',str(path)],capture_output=True)
        if result.returncode:raise ValueError('Official image mount failed: '+mount.name+' '+result.stderr.decode(errors='replace')[-800:])
        attached.append(mount)
    try:
        for role,(firmware,component) in IMAGES.items():
            name=role+'.dmg';path=work/name;mount=work/(role+'-mount');mount.mkdir(exist_ok=True)
            with zipfile.ZipFile(inputs[firmware]['path']) as archive:
                row=component_info(archive,CATALOG[firmware],component)
                if path.exists():
                    if path.stat().st_size!=row['size']:raise ValueError('Cached official image size differs')
                    # A resumed workspace must not substitute a modified image.
                    a=hashlib.sha256();b=hashlib.sha256()
                    with archive.open(row['member']) as source,path.open('rb') as cached:
                        while data:=source.read(8*1024**2):a.update(data)
                        while data:=cached.read(8*1024**2):b.update(data)
                    if a.digest()!=b.digest():raise ValueError('Cached official image digest differs')
                else:
                    print('Extracting official system image: '+role,flush=True)
                    with archive.open(row['member']) as source,path.open('xb') as output:
                        shutil.copyfileobj(source,output,8*1024**2)
            attach(path,mount,'on');mounts[role]=mount
        # Read original UID/GID before disabling ownership. macOS then permits
        # non-root reads of 0600 official files; archive ownership stays original.
        print('Recording original system file ownership...',flush=True)
        ownership={}
        for name,row in plan(mounts).items():
            info=(mounts[row['image']]/row['path']).lstat()
            ownership[name]=(info.st_uid,info.st_gid)
        (work/'ownership.json').write_text(json.dumps(ownership)+'\n')
        for mount in list(reversed(attached)):
            subprocess.run(['hdiutil','detach',str(mount)],check=True,capture_output=True)
            attached.remove(mount)
        for role,mount in mounts.items():attach(work/(role+'.dmg'),mount,'off')
        print('Official images ready for unprivileged, read-only assembly.',flush=True)
        yield mounts,ownership
    finally:
        errors=[]
        for mount in reversed(attached):
            result=subprocess.run(['hdiutil','detach',str(mount)],capture_output=True)
            if result.returncode:errors.append(str(mount))
        if errors:raise RuntimeError('Could not detach official image mounts: '+', '.join(errors))


def finish_candidate(output,inputs,core,layers):
    files={role:dict(digest(output/'boot'/ (role+'.im4p')),file='boot/'+role+'.im4p',
                     device_specific=False) for role in ('kernel','devicetree','sep','trustcache')}
    dependencies={'schema':'surrealra1n.n71.stage18u-dependencies/v1',
        'scope':'official-input reconstruction; no historical device files',
        'boot_files':files,'trust_contents':{'trustcache':{
            'entries':layers['trust_entries'],'required_cdhashes':layers['required_cdhashes']}},
        'launchd_signature_repair':MANIFEST,'official_inputs_only':True}
    contract={'schema':'surrealra1n.n71.install-contract/v1','profile':'18u',
        'system_payload_sequence':['rootfs.tar.gz','runtime-overlay.tar.gz',OVERLAY],
        'runtime_overlay':{'provisioning':'per-install-ssh-keys','device_bound':False},
        'launchd_signature_repair':MANIFEST,'install_ready':False,'device_modified':False}
    (output/'dependencies.json').write_text(json.dumps(dependencies,indent=2)+'\n')
    (output/'install-contract.json').write_text(json.dumps(contract,indent=2)+'\n')
    public_inputs={role:{k:row[k] for k in ('size','sha1','sha256','version','build')}
                   for role,row in inputs.items()}
    report={'schema':'n71.official-build-report/v1','target':TARGET,
        'official_inputs_only':True,'inputs':public_inputs,'core':core,
        'root_entries':layers['entries'],'dyld_pages_verified':layers['dyld_pages'],
        'trust_entries':layers['trust_entries'],'runtime_device_keys_included':False,
        'fresh_device_install_verified':False,'device_modified':False}
    archive_info=validate_layers([output/name for name in contract['system_payload_sequence']])
    report['validated_archive_layers']=archive_info
    (output/'official-build.json').write_text(json.dumps(report,indent=2)+'\n')
    names=['dependencies.json','install-contract.json','rootfs.tar.gz',
           'runtime-overlay.tar.gz',OVERLAY,MANIFEST,'official-build.json']
    receipt={'schema':'surrealra1n.n71.stage18u-userspace/v1','target':TARGET,'profile':'18u',
        'status':'official_inputs_host_build_complete','official_inputs_only':True,
        'files':{name:digest(output/name) for name in names},
        'install_ready':False,'live_boot_verified':False,'device_modified':False}
    (output/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    validate_package(output)
    return report


def build_official(firmware_dir,output,work=None):
    output=Path(output).resolve();work=Path(work).resolve() if work else output.with_name(output.name+'-work')
    if output.exists():raise FileExistsError('Official build output already exists')
    if output==work or output.is_relative_to(work) or work.is_relative_to(output):
        raise ValueError('Official output and scratch directories must be separate')
    for tool in ('hdiutil','codesign','clang','lipo'):
        if not shutil.which(tool):raise ValueError('Required macOS build tool is missing: '+tool)
    check_tools()
    inputs=verify_all(firmware_dir)
    missing=0
    for role,(firmware,component) in IMAGES.items():
        if not (work/'images'/ (role+'.dmg')).exists():
            with zipfile.ZipFile(inputs[firmware]['path']) as archive:
                missing+=component_info(archive,CATALOG[firmware],component)['size']
    if shutil.disk_usage(output.parent if output.parent.exists() else ROOT).free<14*1024**3+missing:
        raise OSError('Insufficient working space for official images and the generated firmware')
    output.mkdir(parents=True);work.mkdir(parents=True,exist_ok=True)
    (work/'progress.json').write_text(json.dumps({'phase':'building','official_inputs_verified':True})+'\n')
    try:
        core=build_core(inputs,output/'boot',work/'components')
        with mounted_images(inputs,work/'images') as (mounts,ownership):
            layers=build_layers(inputs,mounts,output,work/'root',ownership)
        report=finish_candidate(output,inputs,core,layers)
    except Exception as error:
        (work/'progress.json').write_text(json.dumps({'phase':'failed','error':str(error),
            'official_inputs_verified':True,'device_modified':False})+'\n')
        raise
    (work/'validation.json').write_text(json.dumps(report,indent=2)+'\n')
    (work/'progress.json').write_text(json.dumps({'phase':'complete','official_inputs_only':True})+'\n')
    print('Official-input N71 firmware candidate built and validated.',flush=True)
    return report
