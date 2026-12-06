"""Write the sparse byte patch format consumed by img4's -P option."""
from pathlib import Path


def write_kernel_delta(original, patched, destination):
    original,patched,destination=map(Path,(original,patched,destination))
    if original.stat().st_size!=patched.stat().st_size:
        raise ValueError('Kernel delta inputs must have equal sizes')
    partial=destination.with_name(destination.name+'.part')
    if destination.exists() or partial.exists():
        raise FileExistsError('Kernel delta output already exists')
    count=offset=0
    try:
        with original.open('rb') as before,patched.open('rb') as after,partial.open('w') as output:
            output.write('#AMFI\n\n')
            while data:=before.read(1024*1024):
                other=after.read(len(data))
                if len(other)!=len(data):raise ValueError('Kernel input changed while reading')
                if data!=other:
                    for index,(old,new) in enumerate(zip(data,other)):
                        if old!=new:
                            output.write(f'0x{offset+index:x} 0x{old:02x} 0x{new:02x}\n')
                            count+=1
                offset+=len(data)
            if after.read(1):raise ValueError('Kernel input changed while reading')
        partial.replace(destination)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    return {'changed_bytes':count,'input_size':offset}
