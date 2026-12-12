import unittest, tempfile, secrets, copy
from pathlib import Path
import crypto as c

class CryptoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.rsa=c.rsa_new(2048); cls.data=b'HelpDesk ticket 14: test document'
    def test_aes_all_sizes_modes(self):
        for bits in (128,192,256):
            for mode in ('GCM','CBC'):
                with self.subTest(bits=bits,mode=mode):
                    key=secrets.token_bytes(bits//8); obj=c.symmetric_encrypt(self.data,key,mode,'demo');self.assertEqual(c.symmetric_decrypt(obj,key),self.data)
    def test_aes_tamper(self):
        for mode in ('GCM','CBC'):
            key=secrets.token_bytes(32); obj=c.symmetric_encrypt(self.data,key,mode,'demo'); data=bytearray(c.dec(obj['ciphertext']));data[0]^=1;obj['ciphertext']=c.enc(data)
            with self.assertRaises(Exception): c.symmetric_decrypt(obj,key)
    def test_header_tamper(self):
        key=secrets.token_bytes(32); obj=c.symmetric_encrypt(self.data,key,'GCM','demo');obj['header']['key_id']='modified'
        with self.assertRaises(Exception): c.symmetric_decrypt(obj,key)
    def test_wrong_aes_key(self):
        obj=c.symmetric_encrypt(self.data,secrets.token_bytes(32),'CBC','demo')
        with self.assertRaises(Exception): c.symmetric_decrypt(obj,secrets.token_bytes(32))
    def test_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            pw=b'test-password'; old=c.new_aes(d,pw,128);key=c.load_aes(d,old,pw);obj=c.symmetric_encrypt(self.data,key,'GCM',old);new=c.new_aes(d,pw,256)
            self.assertNotEqual(old,new);self.assertEqual((Path(d)/'active').read_text(),new);self.assertEqual(c.symmetric_decrypt(obj,c.load_aes(d,old,pw)),self.data)
            with self.assertRaises(Exception): c.load_aes(d,new,b'bad')
    def test_rsa_oaep(self): self.assertEqual(self.rsa.decrypt(self.rsa.public_key().encrypt(self.data,c.oaep()),c.oaep()),self.data)
    def test_rsa_oversize(self):
        with self.assertRaises(ValueError): self.rsa.public_key().encrypt(b'x'*191,c.oaep())
    def test_pem(self):
        with tempfile.TemporaryDirectory() as d:
            priv=Path(d)/'private.pem';pub=Path(d)/'public.pem';c.export_pair(self.rsa,priv,pub,b'test-pass');self.assertIn(b'ENCRYPTED PRIVATE KEY',priv.read_bytes());self.assertEqual(c.private_key(priv,b'test-pass').public_key().public_numbers(),c.public_key(pub).public_numbers())
            with self.assertRaises(Exception): c.private_key(priv,b'bad')
            pub.write_text('not a PEM')
            with self.assertRaises(ValueError): c.public_key(pub)
    def test_signature(self):
        sig=self.rsa.sign(self.data,c.pss(),c.hashes.SHA256());self.rsa.public_key().verify(sig,self.data,c.pss(),c.hashes.SHA256())
        with self.assertRaises(Exception): self.rsa.public_key().verify(sig,self.data+b'x',c.pss(),c.hashes.SHA256())
    def test_hybrid(self):
        data=secrets.token_bytes(65536); obj=c.hybrid_encrypt(data,self.rsa.public_key()); self.assertEqual(c.hybrid_decrypt(obj,self.rsa),data)
        obj['header']['nonce']=c.enc(secrets.token_bytes(12))
        with self.assertRaises(Exception): c.hybrid_decrypt(obj,self.rsa)
    def test_invalid_size(self):
        with self.assertRaises(ValueError): c.rsa_new(1024)
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError): c.new_aes(d,b'x',64)
if __name__=='__main__': unittest.main()
