"""Rebuild the N71 kernel and DeviceTree using verified official IPSW sources."""
import hashlib
import json
from pathlib import Path
import subprocess
import zipfile

from firmware_audit import ROOT
from official_inputs import CATALOG,component_info
from official_delta import apply_recipe
from n71_restore_package import der,normalize


def raw_component(inputs,record,work):
    role,component=record['firmware'],record['component']
    if role not in CATALOG or CATALOG[role]['board']!=record['board']:
        raise ValueError('Official component identity differs from the patch recipe')
    work=Path(work);work.mkdir(parents=True,exist_ok=True)
    raw=work/(role+'-'+component+'.raw')
    if raw.exists():
        data=raw.read_bytes()
        if len(data)==record['size'] and hashlib.sha256(data).hexdigest()==record['sha256']:
            return data
        raise ValueError('Cached official raw component differs; choose a clean workspace')
    with zipfile.ZipFile(inputs[role]['path']) as archive:
        row=component_info(archive,CATALOG[role],component)
        if row['member']!=record['member']:
            raise ValueError('Official component member differs from the patch recipe')
        source=work/(role+'-'+component+'.im4p')
        with source.open('xb') as output:output.write(archive.read(row['member']))
    result=subprocess.run([str(ROOT/'tools/img4'),'-i',str(source),'-o',str(raw)],capture_output=True)
    if result.returncode:raise ValueError('Official component decoding failed: '+component)
    data=raw.read_bytes()
    if len(data)!=record['size'] or hashlib.sha256(data).hexdigest()!=record['sha256']:
        raise ValueError('Decoded official component digest mismatch')
    return data


def payload(kind,data):
    return der(0x30,der(0x16,b'IM4P')+der(0x16,kind)+
               der(0x16,b'N71 official-input build')+der(4,data))


def build_core(inputs,output,work):
    output,work=Path(output),Path(work);output.mkdir(parents=True,exist_ok=True)
    report={'official_inputs_only':True,'components':{}}
    for name,kind in [('kernel',b'krnl'),('devicetree',b'dtre')]:
        recipe=json.loads((ROOT/'patches/n71-20c65'/ (name+'.json')).read_text())
        sources=[raw_component(inputs,row,work) for row in recipe['sources']]
        print('Rebuilding N71 '+name+' from official components...',flush=True)
        data=apply_recipe(sources,recipe)
        raw=work/(name+'-rebuilt.raw');raw.write_bytes(data)
        path=output/(name+'.im4p');path.write_bytes(payload(kind,data))
        check=work/(name+'-roundtrip.raw')
        result=subprocess.run([str(ROOT/'tools/img4'),'-i',str(path),'-o',str(check)],capture_output=True)
        if result.returncode or check.read_bytes()!=data:
            raise ValueError('Official core IM4P round-trip failed: '+name)
        report['components'][name]={'raw_size':len(data),'raw_sha256':hashlib.sha256(data).hexdigest(),
                                    'file':path.name,'personalized':False,'roundtrip_verified':True}
    with zipfile.ZipFile(inputs['native1588']['path']) as archive:
        row=component_info(archive,CATALOG['native1588'],'SEP')
        data,_=normalize(archive.read(row['member']),b'sepi')
    (output/'sep.im4p').write_bytes(data)
    report['components']['sep']={'file':'sep.im4p','firmware':'native1588','personalized':False}
    (work/'official-core-report.json').write_text(json.dumps(report,indent=2)+'\n')
    return report
