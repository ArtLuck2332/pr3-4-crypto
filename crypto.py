"""Educational document encryption, using cryptography primitives."""
import base64, json, os, secrets, uuid, hmac, hashlib
from pathlib import Path
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding as ap
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def enc(b): return base64.b64encode(b).decode('ascii')
def dec(s): return base64.b64decode(s, validate=True)
def canonical(obj): return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()
def write_private(path, data):
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f: f.write(data)

def kek(password, salt):
    if not password: raise ValueError('Empty password')
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password)

def new_aes(directory, password, bits):
    if bits not in (128, 192, 256): raise ValueError('Invalid AES size')
    directory = Path(directory); directory.mkdir(parents=True, exist_ok=True)
    key_id = uuid.uuid4().hex
    salt, nonce, key = secrets.token_bytes(16), secrets.token_bytes(12), secrets.token_bytes(bits//8)
    header = {'version':1,'id':key_id,'bits':bits,'salt':enc(salt),'nonce':enc(nonce),'kdf':'scrypt-32768-8-1'}
    ct = AESGCM(kek(password,salt)).encrypt(nonce,key,canonical(header))
    write_private(directory / (key_id+'.json'), canonical({'header':header,'wrapped':enc(ct)}))
    # Atomic active pointer replacement; old keys retained for decryption.
    temp = directory / (key_id+'.active.tmp'); write_private(temp,key_id.encode()); os.replace(temp,directory/'active')
    return key_id

def load_aes(directory, key_id, password):
    if uuid.UUID(hex=key_id).hex != key_id: raise ValueError('Invalid key id')
    obj=json.loads((Path(directory)/(key_id+'.json')).read_text()); h=obj['header']
    if h['id']!=key_id or h['version']!=1 or h['kdf']!='scrypt-32768-8-1' or h['bits'] not in (128,192,256): raise ValueError('Invalid key metadata')
    key=AESGCM(kek(password,dec(h['salt']))).decrypt(dec(h['nonce']),dec(obj['wrapped']),canonical(h))
    if len(key)*8!=h['bits']: raise ValueError('Invalid key length')
    return key

def derive(key,salt,length): return HKDF(algorithm=hashes.SHA256(),length=length,salt=salt,info=b'helpdesk-archive-v1').derive(key)

def symmetric_encrypt(data,key,mode,key_id):
    if mode not in ('GCM','CBC') or len(key) not in (16,24,32): raise ValueError('Invalid AES parameters')
    salt=secrets.token_bytes(16); iv=secrets.token_bytes(12 if mode=='GCM' else 16)
    h={'version':1,'mode':mode,'key_id':key_id,'bits':len(key)*8,'salt':enc(salt),'iv':enc(iv)}; aad=canonical(h)
    if mode=='GCM':
        ct=AESGCM(derive(key,salt,len(key))).encrypt(iv,data,aad); return {'header':h,'ciphertext':enc(ct)}
    sub=derive(key,salt,len(key)+32); pad=padding.PKCS7(128).padder(); padded=pad.update(data)+pad.finalize()
    e=Cipher(algorithms.AES(sub[:len(key)]),modes.CBC(iv)).encryptor(); ct=e.update(padded)+e.finalize()
    return {'header':h,'ciphertext':enc(ct),'tag':enc(hmac.digest(sub[len(key):],aad+ct,'sha256'))}

def symmetric_decrypt(obj,key):
    h=obj['header']; mode=h['mode']; salt=dec(h['salt']); iv=dec(h['iv']); ct=dec(obj['ciphertext']); aad=canonical(h)
    if h['version']!=1 or h['bits']!=len(key)*8 or mode not in ('GCM','CBC'): raise ValueError('Invalid container')
    if mode=='GCM': return AESGCM(derive(key,salt,len(key))).decrypt(iv,ct,aad)
    sub=derive(key,salt,len(key)+32)
    if not hmac.compare_digest(hmac.digest(sub[len(key):],aad+ct,'sha256'),dec(obj['tag'])): raise ValueError('Authentication failed')
    d=Cipher(algorithms.AES(sub[:len(key)]),modes.CBC(iv)).decryptor(); p=d.update(ct)+d.finalize(); u=padding.PKCS7(128).unpadder(); return u.update(p)+u.finalize()

def oaep(): return ap.OAEP(mgf=ap.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None)
def pss(): return ap.PSS(mgf=ap.MGF1(hashes.SHA256()),salt_length=32)
def rsa_new(bits):
    if bits not in (2048,3072,4096): raise ValueError('Invalid RSA size')
    return rsa.generate_private_key(public_exponent=65537,key_size=bits)
def export_pair(key,private,public,password):
    write_private(private,key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.BestAvailableEncryption(password)))
    Path(public).write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
def private_key(path,password):
    k=serialization.load_pem_private_key(Path(path).read_bytes(),password)
    if not isinstance(k,rsa.RSAPrivateKey) or k.key_size not in (2048,3072,4096): raise ValueError('Unsupported RSA key')
    return k
def public_key(path):
    k=serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(k,rsa.RSAPublicKey) or k.key_size not in (2048,3072,4096): raise ValueError('Unsupported RSA key')
    return k

def hybrid_encrypt(data,pub):
    key=secrets.token_bytes(32); wrapped=pub.encrypt(key,oaep()); nonce=secrets.token_bytes(12)
    h={'version':1,'algorithm':'RSA-OAEP-SHA256+AES-256-GCM','wrapped':enc(wrapped),'nonce':enc(nonce)}
    return {'header':h,'ciphertext':enc(AESGCM(key).encrypt(nonce,data,canonical(h)))}
def hybrid_decrypt(obj,priv):
    h=obj['header']
    if h['version']!=1 or h['algorithm']!='RSA-OAEP-SHA256+AES-256-GCM': raise ValueError('Invalid hybrid header')
    key=priv.decrypt(dec(h['wrapped']),oaep())
    return AESGCM(key).decrypt(dec(h['nonce']),dec(obj['ciphertext']),canonical(h))
