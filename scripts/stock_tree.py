"""The official-image selection and path layout used by the N71 system build."""
import copy
from pathlib import Path

NATIVE_FIRMWARE=('usr/share/firmware/multitouch','usr/share/firmware/wifi')
CACHE_DIR='System/Library/Caches/com.apple.dyld'
NATIVE_POLICY='System/Library/LaunchDaemons/com.apple.jetsamproperties.N71.plist'
DONOR_POLICY='System/Library/LaunchDaemons/com.apple.jetsamproperties.J71t.plist'
GROUPS={'donor':('base','apps'),'os':('os','dyld'),'app':('app',),'native':('native',)}
IMAGES={'donor':('ipad162','OS'),'os':('ipad162','Cryptex1,SystemOS'),
        'app':('ipad162','Cryptex1,AppOS'),'native':('native156','OS'),
        'phone':('phone162','OS')}


def tree(root,start='',exclude=()):
    import os
    root=Path(root);top=root/start
    if not top.is_dir() or top.is_symlink():raise ValueError('Missing official image directory: '+start)
    if start:yield start
    def error(exc):raise exc
    for directory,dirs,files in os.walk(top,followlinks=False,onerror=error):
        parent=Path(directory)
        def include(name):
            relative=(parent/name).relative_to(root).as_posix()
            return not relative.startswith('.') and relative not in exclude
        dirs[:]=sorted(name for name in dirs if include(name))
        for name in sorted((*dirs,*(name for name in files if include(name)))):
            yield (parent/name).relative_to(root).as_posix()


def select(root,group):
    root=Path(root)
    if group=='base':
        return ['.',*tree(root,exclude=('private/var','System/Cryptexes/OS',
            'System/Cryptexes/App',CACHE_DIR,*NATIVE_FIRMWARE))]
    if group in ('os','app'):
        return ['.',*tree(root,exclude=(CACHE_DIR,) if group=='os' else ())]
    if group in ('dyld','apps'):
        prefix=CACHE_DIR if group=='dyld' else 'private/var/staged_system_apps'
        return list(tree(root,prefix))
    if group=='native':
        selected={name for prefix in NATIVE_FIRMWARE for name in tree(root,prefix)}
        for name in tree(root,exclude=('private/var',)):
            path=root/name
            if 'n71' in path.name.lower() and not path.is_dir() and not path.name.startswith('com.apple.jetsamproperties.'):
                selected.add(name)
        return sorted(selected)
    raise ValueError('Unknown official image group')


def arcname(group,name):
    if group in ('base','native','dyld'):return name
    if group in ('os','app'):return 'System/Cryptexes/'+('OS' if group=='os' else 'App')+('' if name=='.' else '/'+name)
    if group=='apps':return 'Applications'+name[len('private/var/staged_system_apps'):]
    raise ValueError(group)


def plan(mounts):
    result={}
    for role,groups in GROUPS.items():
        for group in groups:
            for name in select(mounts[role],group):
                target=arcname(group,name)
                if target not in result:result[target]={'image':role,'path':name,'group':group}
    return result


def adapt_policy(target,native):
    if not all(isinstance(value.get('Version4'),dict) for value in (target,native)):
        raise ValueError('Official jetsam policy is missing Version4')
    output=copy.deepcopy(target);rules=target['Version4']
    for category,sections in native['Version4'].items():
        if category=='PListDevice':output['Version4'][category]=copy.deepcopy(sections);continue
        if category not in rules:continue
        existing={name for rows in rules[category].values() for name in rows}
        for section,rows in sections.items():
            for name,properties in rows.items():
                if name=='Global' or name in existing:continue
                properties={k:copy.deepcopy(v) for k,v in properties.items() if k!='ExecuteAllowed'}
                if properties:output['Version4'][category].setdefault(section,{})[name]=properties
    return output
