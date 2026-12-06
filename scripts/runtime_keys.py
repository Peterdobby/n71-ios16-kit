"""Per-install SSH credentials; no test-device key is bundled in firmware."""
import base64
import hashlib
import json
from pathlib import Path
import struct
import subprocess


def _item(data,offset=0):
    if offset+2>len(data):raise ValueError('Truncated RSA DER')
    tag,n=data[offset:offset+2];offset+=2
    if n&128:
        count=n&127
        if not 0<count<=4 or offset+count>len(data):raise ValueError('Invalid RSA DER length')
        n=int.from_bytes(data[offset:offset+count],'big');offset+=count
    if offset+n>len(data):raise ValueError('RSA DER value exceeds input')
    return tag,data[offset:offset+n],offset+n


def _fields(data):
    offset=0;result=[]
    while offset<len(data):
        tag,value,offset=_item(data,offset);result.append((tag,value))
    return result


def rsa_numbers(pem):
    lines=[line for line in pem.splitlines() if not line.startswith(b'-----')]
    der=base64.b64decode(b''.join(lines),validate=True);tag,data,end=_item(der)
    if tag!=0x30 or end!=len(der):raise ValueError('Expected one RSA key sequence')
    rows=_fields(data)
    if len(rows)>=3 and rows[1][0]==0x30 and rows[2][0]==4:
        wrapped=rows[2][1];tag,data,end=_item(wrapped)
        if tag!=0x30 or end!=len(wrapped):raise ValueError('Invalid PKCS#8 RSA payload')
        rows=_fields(data)
    if len(rows)!=9 or any(tag!=2 for tag,_ in rows):raise ValueError('Unsupported RSA private key structure')
    values=[int.from_bytes(value,'big') for _,value in rows]
    if values[0]!=0:raise ValueError('Multi-prime RSA is not supported')
    _,n,e,d,p,q,dp,dq,iq=values
    if n!=p*q or n.bit_length()<2048:raise ValueError('Invalid or short RSA key')
    return n,e,d,p,q


def _string(value):return struct.pack('>I',len(value))+value


def _mpint(value):
    data=value.to_bytes((value.bit_length()+7)//8,'big')
    if data and data[0]&128:data=b'\0'+data
    return _string(data)


def dropbear_key(numbers):
    n,e,d,p,q=numbers
    public=_string(b'ssh-rsa')+_mpint(e)+_mpint(n)
    private=public+_mpint(d)+_mpint(p)+_mpint(q)
    return private,'ssh-rsa '+base64.b64encode(public).decode()


def generate(folder):
    folder=Path(folder)
    if folder.exists():raise FileExistsError('Runtime credential directory already exists')
    folder.mkdir(parents=True,mode=0o700)
    client=folder/'client-key';pem=folder/'host-rsa.pem'
    subprocess.run(['ssh-keygen','-q','-t','rsa','-b','3072','-N','','-C','n71-kit',
                    '-f',str(client)],check=True,capture_output=True)
    subprocess.run(['openssl','genrsa','-out',str(pem),'3072'],check=True,capture_output=True)
    pem.chmod(0o600);private,public=dropbear_key(rsa_numbers(pem.read_bytes()))
    host=folder/'hostkey';host.write_bytes(private);host.chmod(0o600)
    (folder/'hostkey.pub').write_text(public+' n71-kit\n');pem.unlink()
    return {'client_key':str(client.resolve()),'client_public_key':str(client.with_name(client.name+'.pub').resolve()),
            'host_key':str(host.resolve()),'host_public_key':public,
            'client_key_sha256':hashlib.sha256(client.read_bytes()).hexdigest()}


def provision(link,mount,folder,state):
    files=generate(Path(folder)/'runtime-access')
    remote=mount+'/usr/local/etc/n71-access'
    from n71_backend import shell,stream
    shell(link,'/bin/mkdir -p '+remote+'; /bin/chmod 700 '+remote)
    for name,source,mode in [('hostkey',files['host_key'],'600'),
                             ('client.pub',files['client_public_key'],'644')]:
        path=Path(source)
        stream(link,'/bin/cat > '+remote+'/'+name,path,folder,'provision-'+name)
        shell(link,'/bin/chmod '+mode+' '+remote+'/'+name+'; /usr/sbin/chown 0:0 '+remote+'/'+name)
        result=link.call('/bin/cat '+remote+'/'+name,redact_output=name=='hostkey')
        if result.stdout!=path.read_bytes():raise ValueError('Runtime credential readback mismatch')
    state['runtime_access']={**files,'ecid':state['ecid'],'provisioned':True}
