"""Apply bounded, checksummed patch recipes to official binary components."""
import base64
import bz2
import hashlib

MAX_OUTPUT=128*1024**2


def _number(data):
    if len(data)!=8:raise ValueError('Truncated BSDIFF integer')
    value=int.from_bytes(data,'little')&((1<<63)-1)
    return -value if data[7]&128 else value


def _inflate(data,limit):
    decoder=bz2.BZ2Decompressor();output=bytearray()
    try:
        block=data
        while True:
            output.extend(decoder.decompress(block,max_length=limit+1-len(output)))
            if len(output)>limit:raise ValueError('BSDIFF stream exceeds its size limit')
            if decoder.eof:
                if decoder.unused_data:raise ValueError('Trailing BSDIFF compressed data')
                return bytes(output)
            if decoder.needs_input:raise ValueError('Truncated BSDIFF compressed stream')
            block=b''
    except (OSError,EOFError) as error:raise ValueError('Invalid BSDIFF compressed stream') from error


def apply_bsdiff(source,patch,max_output=MAX_OUTPUT):
    if len(patch)<32 or patch[:8]!=b'BSDIFF40':raise ValueError('Invalid BSDIFF40 header')
    control_size,diff_size,size=(_number(patch[i:i+8]) for i in (8,16,24))
    if min(control_size,diff_size,size)<0 or size>max_output or 32+control_size+diff_size>len(patch):
        raise ValueError('Invalid BSDIFF stream geometry')
    control=_inflate(patch[32:32+control_size],min(24*size+24,24*1024**2))
    diff=_inflate(patch[32+control_size:32+control_size+diff_size],size)
    extra=_inflate(patch[32+control_size+diff_size:],size)
    result=bytearray(size);old=new=ci=di=ei=0
    while new<size:
        if ci+24>len(control):raise ValueError('Incomplete BSDIFF control stream')
        count,added,seek=(_number(control[ci+i:ci+i+8]) for i in (0,8,16));ci+=24
        if min(count,added)<0 or count+added==0 or new+count+added>size:
            raise ValueError('Invalid BSDIFF control tuple')
        if di+count>len(diff) or ei+added>len(extra):raise ValueError('Truncated BSDIFF payload')
        chunk=diff[di:di+count];result[new:new+count]=chunk
        begin=max(0,-old);end=min(count,len(source)-old)
        if begin<end:
            for i in range(begin,end):result[new+i]=(result[new+i]+source[old+i])&255
        old+=count;new+=count;di+=count
        result[new:new+added]=extra[ei:ei+added];ei+=added;new+=added;old+=seek
    if ci!=len(control) or di!=len(diff) or ei!=len(extra):
        raise ValueError('Unused BSDIFF control or payload data')
    return bytes(result)


def apply_recipe(sources,recipe):
    if recipe.get('schema')!='n71.official-binary-delta/v1':raise ValueError('Unknown official patch recipe')
    if len(sources)!=len(recipe['sources']):raise ValueError('Official patch source count mismatch')
    for data,row in zip(sources,recipe['sources']):
        if len(data)!=row['size'] or hashlib.sha256(data).hexdigest()!=row['sha256']:
            raise ValueError('Official patch source digest mismatch')
    source=b''.join(sources)
    if hashlib.sha256(source).hexdigest()!=recipe['source_concat_sha256']:
        raise ValueError('Official combined source digest mismatch')
    if recipe['format']=='BSDIFF40':
        patch=base64.b85decode(recipe['patch_base85'])
        if hashlib.sha256(patch).hexdigest()!=recipe['patch_sha256']:
            raise ValueError('Official patch data digest mismatch')
        output=apply_bsdiff(source,patch)
    elif recipe['format']=='BYTE_HUNKS':
        output=bytearray(source);end=0
        for row in recipe['hunks']:
            start=row['offset'];old=bytes.fromhex(row['before']);new=bytes.fromhex(row['after'])
            if not isinstance(start,int) or start<end or len(old)!=len(new) or start+len(old)>len(output):
                raise ValueError('Invalid or overlapping official patch hunk')
            if output[start:start+len(old)]!=old:
                raise ValueError('Official patch instruction fingerprint mismatch')
            output[start:start+len(old)]=new;end=start+len(old)
        output=bytes(output)
    else:raise ValueError('Unsupported official patch format')
    expected=recipe['output']
    if len(output)!=expected['size'] or hashlib.sha256(output).hexdigest()!=expected['sha256']:
        raise ValueError('Rebuilt official component digest mismatch')
    return output
