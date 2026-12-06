import base64
import bz2
import hashlib
import unittest
from official_delta import apply_bsdiff,apply_recipe


def number(value):
    return (abs(value)|((1<<63) if value<0 else 0)).to_bytes(8,'little')


def patch(control,diff,extra,size):
    c=bz2.compress(b''.join(number(v) for row in control for v in row))
    d=bz2.compress(diff);e=bz2.compress(extra)
    return b'BSDIFF40'+number(len(c))+number(len(d))+number(size)+c+d+e


class OfficialDeltaTests(unittest.TestCase):
    def test_copies_official_source_and_appends_patch_bytes(self):
        source=b'official kernel';data=patch([(8,7,0)],bytes(8),b'patched',15)
        self.assertEqual(apply_bsdiff(source,data),b'officialpatched')

    def test_negative_source_seek(self):
        data=patch([(5,0,-3),(3,0,0)],bytes(8),b'',8)
        self.assertEqual(apply_bsdiff(b'1234567890',data),b'12345345')

    def test_invalid_header_and_size_are_rejected(self):
        for data in (b'wrong',b'BSDIFF40'+number(0)*2+number(1024)):
            with self.assertRaises(ValueError):apply_bsdiff(b'',data,max_output=8)

    def test_truncated_stream_is_rejected(self):
        data=patch([(3,0,0)],bytes(3),b'',3)
        with self.assertRaises(ValueError):apply_bsdiff(b'abc',data[:-1])

    def test_wrong_official_source_digest_is_rejected(self):
        data=patch([(3,0,0)],bytes(3),b'',3)
        recipe={'schema':'n71.official-binary-delta/v1',
            'sources':[{'size':3,'sha256':hashlib.sha256(b'abc').hexdigest()}],
            'source_concat_sha256':hashlib.sha256(b'abc').hexdigest(),
            'format':'BSDIFF40','patch_sha256':hashlib.sha256(data).hexdigest(),
            'patch_base85':base64.b85encode(data).decode(),
            'output':{'size':3,'sha256':hashlib.sha256(b'abc').hexdigest()}}
        self.assertEqual(apply_recipe([b'abc'],recipe),b'abc')
        with self.assertRaises(ValueError):apply_recipe([b'abd'],recipe)
