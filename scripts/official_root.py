"""Construct the N71 system layers from official mounted images and patch recipes."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import plistlib
import subprocess
import tarfile

from firmware_audit import ROOT
from n71_restore_package import digest,relative
from n71_launchd_fix import verify_detached,CACHE,SIGNATURE,MANIFEST,OVERLAY
from official_delta import apply_recipe
from official_signing import directory_entries,file_entries,official_entries,trust_payload
from official_core import payload
from official_runtime import build_runtime
from stock_tree import plan,adapt_policy,NATIVE_POLICY,DONOR_POLICY,CACHE_DIR
from verify_dyld_20c65 import verify_cache_set


def source_file(mounts,row):
    root=mounts[row['image']];path=root/relative(row['path'])
    if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError('Unsafe official image source: '+row['path'])
    if 'sha256' in row and digest(path)!={k:row[k] for k in ('size','sha256')}:
        raise ValueError('Official image file differs from recipe: '+row['path'])
    return path


def prepare_overrides(mounts,work):
    recipe=json.loads((ROOT/'patches/n71-20c65/root-overrides.json').read_text())
    if recipe.get('unresolved'):raise ValueError('Official root recipe contains unresolved source files')
    output={}
    for name,row in recipe['files'].items():
        relative(name)
        if row['operation']=='copy':path=source_file(mounts,row['source'])
        elif row['operation']=='patch':
            patch=json.loads((ROOT/relative(row['recipe'])).read_text())
            data=apply_recipe([source_file(mounts,record).read_bytes() for record in patch['sources']],patch)
            path=work/'patched'/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
        else:raise ValueError('Unknown official file operation')
        if digest(path)!={k:row[k] for k in ('size','sha256')}:
            raise ValueError('Official override output differs: '+name)
        output[name]=dict(row,path=path)
    return output


def clean_cache(data,runtime_job):
    result=plistlib.loads(data)
    for group in ('LaunchDaemons','LaunchAgents','LaunchAngels'):
        jobs=result.get(group,{})
        for name in list(jobs):
            job=jobs[name];label=job.get('Label','')
            if label.startswith(('com.surreal','com.n71.','org.n71.')):
                del jobs[name];continue
            for key in ('StandardOutPath','StandardErrorPath'):
                value=job.get(key,'')
                if value.startswith(('/private/var/log/surreal162','/private/var/mobile/Library/Logs/surreal162')):
                    del job[key]
    result['LaunchDaemons']['/System/Library/LaunchDaemons/org.n71.runtime.plist']=runtime_job
    for job in result['LaunchDaemons'].values():
        if job.get('Label') in ('com.apple.CommCenter','com.apple.backboardd','com.apple.SpringBoard'):
            job.pop('StandardOutPath',None);job.pop('StandardErrorPath',None)
    return result


def generated_files(mounts,overrides,runtime_job,output,work):
    before=overrides[CACHE]['path'].read_bytes()
    config=clean_cache(before,runtime_job)
    data=plistlib.dumps(config,fmt=plistlib.FMT_BINARY,sort_keys=False)
    fixed=output/'launchd-fix';fixed.mkdir()
    cache=fixed/'launchd.plist';cache.write_bytes(data);sig=fixed/'launchd.plist.sig'
    subprocess.run(['codesign','--force','--sign','-','--timestamp=none','--pagesize','4096',
        '--identifier','com.apple.xpc.launchd.cache','--detached',str(sig),str(cache)],check=True,capture_output=True)
    proof=verify_detached(data,sig.read_bytes())
    files={CACHE:{'path':cache,'mode':0o644,'uid':0,'gid':0},
           SIGNATURE:{'path':sig,'mode':0o644,'uid':0,'gid':0}}
    for group in ('LaunchDaemons','LaunchAgents','LaunchAngels'):
        for name,job in config.get(group,{}).items():
            if not name.startswith(('/System/Library/','/Library/LaunchDaemons/')):
                raise ValueError('Unexpected official launch job path')
            name=relative(name.lstrip('/'))
            if name==NATIVE_POLICY:continue
            path=work/'generated'/name;path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(plistlib.dumps(job,fmt=plistlib.FMT_BINARY,sort_keys=False))
            files[name]={'path':path,'mode':0o644,'uid':0,'gid':0}
    policy=adapt_policy(plistlib.loads((mounts['donor']/DONOR_POLICY).read_bytes()),
                        plistlib.loads((mounts['native']/NATIVE_POLICY).read_bytes()))
    path=work/'generated'/NATIVE_POLICY;path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(plistlib.dumps(policy,fmt=plistlib.FMT_BINARY,sort_keys=False))
    files[NATIVE_POLICY]={'path':path,'mode':0o644,'uid':0,'gid':0}
    return files,proof


class HashingReader:
    def __init__(self,stream):self.stream=stream;self.sha=hashlib.sha256()
    def read(self,size=-1):
        data=self.stream.read(size);self.sha.update(data);return data


def directory(archive,name,seen):
    if name in ('','.'):return
    for parent in reversed(Path(name).parents):
        value=parent.as_posix()
        if value not in ('.','') and value not in seen:directory(archive,value,seen)
    if name not in seen:
        item=tarfile.TarInfo(name);item.type=tarfile.DIRTYPE;item.mode=0o755
        archive.addfile(item);seen.add(name)


def write_system(path,mounts,overrides,generated,work,ownership):
    selected=plan(mounts);replacements={**overrides,**generated};seen=set();catalog={};last_role=None
    if set(selected)!=set(ownership):raise ValueError('Official image tree changed after ownership capture')
    with path.open('xb') as raw,gzip.GzipFile(filename='',mode='wb',fileobj=raw,compresslevel=1,mtime=0) as compressed:
        with tarfile.open(fileobj=compressed,mode='w',format=tarfile.PAX_FORMAT) as archive:
            def add(name,item,file=None):
                if name in seen:raise ValueError('Duplicate official root entry: '+name)
                row={'type':item.type.decode(),'uid':item.uid,'gid':item.gid,'mode':item.mode & 0o7777,'size':item.size}
                if item.isfile():
                    with file.open('rb') as stream:
                        source=HashingReader(stream);archive.addfile(item,source);row['sha256']=source.sha.hexdigest()
                else:
                    archive.addfile(item)
                    if item.issym():row['link']=item.linkname
                    elif item.islnk():row.update(link=item.linkname,sha256=catalog[item.linkname]['sha256'])
                seen.add(name);catalog[name]=row
            for name,source in selected.items():
                role=source['image']
                if role!=last_role:archive.inodes.clear();last_role=role
                file=mounts[role]/source['path'];info=archive.gettarinfo(str(file),arcname=name)
                info.uname=info.gname=''
                info.uid,info.gid=ownership[name]
                if name in replacements:
                    row=replacements[name];prior=file.lstat();archive.inodes.pop((prior.st_ino,prior.st_dev),None)
                    file=row['path'];info.type=tarfile.REGTYPE;info.linkname=''
                    info.mode=row['mode'];info.uid=row.get('uid',0);info.gid=row.get('gid',0);info.size=file.stat().st_size
                if info.isfile() and not file.resolve().is_file():raise ValueError('Missing official root file')
                add(name,info,file)
                if len(seen)%50000==0:print(f'Assembled official root entries: {len(seen)}',flush=True)
            for name,row in sorted(replacements.items()):
                if name in seen:continue
                for parent in reversed(Path(name).parents):
                    if parent.as_posix() not in ('.','') and parent.as_posix() not in seen:
                        info=tarfile.TarInfo(parent.as_posix());info.type=tarfile.DIRTYPE;info.mode=0o755;add(parent.as_posix(),info)
                info=tarfile.TarInfo(name);info.mode=row['mode'];info.uid=row.get('uid',0);info.gid=row.get('gid',0);info.size=row['path'].stat().st_size
                add(name,info,row['path'])
            if 'private/var' not in seen:
                info=tarfile.TarInfo('private/var');info.type=tarfile.DIRTYPE;info.mode=0o755;add('private/var',info)
    (work/'root-catalog.json').write_text(json.dumps(catalog,indent=2)+'\n')
    return catalog


def write_files_archive(path,files):
    seen=set()
    with path.open('xb') as raw,gzip.GzipFile(filename='',mode='wb',fileobj=raw,mtime=0) as compressed:
        with tarfile.open(fileobj=compressed,mode='w',format=tarfile.USTAR_FORMAT) as archive:
            for name,row in sorted(files.items()):
                directory(archive,str(Path(name).parent),seen)
                item=tarfile.TarInfo(name);item.mode=row['mode'];item.size=row['path'].stat().st_size
                with row['path'].open('rb') as stream:archive.addfile(item,stream)
                seen.add(name)


def build_layers(inputs,mounts,output,work,ownership):
    output,work=Path(output),Path(work);work.mkdir(parents=True,exist_ok=True)
    print('Reconstructing official system overrides...',flush=True)
    overrides=prepare_overrides(mounts,work)
    runtime,entries,runtime_job=build_runtime(inputs,mounts,work/'runtime')
    generated,signature=generated_files(mounts,overrides,runtime_job,output,work)
    extras=set(entries)
    for row in overrides.values():extras.update(file_entries(row['path']))
    for row in generated.values():extras.update(file_entries(row['path']))
    extras.update(directory_entries(generated[SIGNATURE]['path'].read_bytes()))
    cache=work/'cache-set';cache.mkdir()
    for original in (mounts['os']/CACHE_DIR).glob('dyld_shared_cache_arm64*'):
        name=CACHE_DIR+'/'+original.name
        source=overrides.get(name,{}).get('path',original)
        (cache/original.name).symlink_to(source.resolve())
    proof=verify_cache_set(cache)
    if (proof['files_checked'],proof['pages_checked'],proof['invalid_pages'])!=(42,192462,0):
        raise ValueError('Official rebuilt shared cache validation failed')
    (work/'full-cache-verification.json').write_text(json.dumps(proof,indent=2)+'\n')
    trusted=official_entries(inputs)|extras
    (output/'boot/trustcache.im4p').write_bytes(payload(b'trst',trust_payload(trusted)))
    print('Writing complete official-input system archive...',flush=True)
    catalog=write_system(output/'rootfs.tar.gz',mounts,overrides,generated,work,ownership)
    write_files_archive(output/'runtime-overlay.tar.gz',runtime)
    pair={name:generated[name] for name in (CACHE,SIGNATURE)}
    write_files_archive(output/OVERLAY,pair)
    after={name:{**digest(row['path']),'file':str(row['path'].relative_to(output)),'mode':row['mode']}
           for name,row in pair.items()}
    manifest={'schema':'n71.launchd-detached-fix/v1','cache':CACHE,'signature':SIGNATURE,
        'before_files':{},'after_files':after,'after_signature':signature,
        'extra_trust':[{'cdhash':entry[:20].hex(),'hash_type':entry[20]} for entry in sorted(extras)],
        'overlay':dict(digest(output/OVERLAY),file=OVERLAY),'official_inputs_only':True,
        'device_modified':False}
    (output/MANIFEST).write_text(json.dumps(manifest,indent=2)+'\n')
    return {'entries':len(catalog),'trust_entries':len(trusted),
            'required_cdhashes':sorted({entry[:20].hex() for entry in extras}),
            'root_catalog':str(work/'root-catalog.json'),'dyld_pages':192462,
            'runtime_files':len(runtime),'device_keys_included':False}
