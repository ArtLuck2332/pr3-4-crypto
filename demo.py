"""Run only on synthetic data; publish sanitized results, never keys or passwords."""
import json, secrets, tempfile, time
from pathlib import Path
import crypto as c
from cli import log


def main():
    Path('reports').mkdir(exist_ok=True); results=[]
    def check(name,fn,expected_error=False,algorithm=None,bits=None):
        start=time.perf_counter()
        try:
            valid=fn(); ok=bool(valid) and not expected_error; error=None
        except Exception as e: ok=expected_error;error=type(e).__name__
        log(name,'rejected' if expected_error and ok else 'ok' if ok else 'error',start,algorithm,bits,error)
        results.append({'scenario':name,'pass':ok,'expected_rejection':expected_error,'error_type':error})
        if not ok: raise RuntimeError(name)
    with tempfile.TemporaryDirectory() as d:
        path=Path(d);pw=secrets.token_urlsafe(32).encode();data=b'HelpDesk ticket 14: laboratory document';kid=c.new_aes(path,pw,256);key=c.load_aes(path,kid,pw)
        for mode in ('GCM','CBC'):
            obj=c.symmetric_encrypt(data,key,mode,kid)
            check('aes-'+mode+'-roundtrip',lambda:c.symmetric_decrypt(obj,key)==data,algorithm='AES-'+mode,bits=256)
            broken=json.loads(json.dumps(obj));v=bytearray(c.dec(broken['ciphertext']));v[0]^=1;broken['ciphertext']=c.enc(v)
            check('aes-'+mode+'-tamper',lambda:c.symmetric_decrypt(broken,key),True,'AES-'+mode,256)
        old=obj;new=c.new_aes(path,pw,192)
        check('rotation-old-key-retained',lambda:new!=kid and c.symmetric_decrypt(old,c.load_aes(path,kid,pw))==data,algorithm='AES',bits=192)
        check('wrong-password',lambda:c.load_aes(path,new,b'wrong'),True,'AES',192)
        priv=c.rsa_new(3072);c.export_pair(priv,path/'private.pem',path/'public.pem',pw);pub=c.public_key(path/'public.pem');priv=c.private_key(path/'private.pem',pw)
        check('rsa-oaep-roundtrip',lambda:priv.decrypt(pub.encrypt(data,c.oaep()),c.oaep())==data,algorithm='RSA-OAEP',bits=3072)
        sig=priv.sign(data,c.pss(),c.hashes.SHA256())
        def verify():pub.verify(sig,data,c.pss(),c.hashes.SHA256());return True
        check('rsa-pss-verify',verify,algorithm='RSA-PSS',bits=3072)
        check('signature-tamper',lambda:pub.verify(sig,data+b'x',c.pss(),c.hashes.SHA256()),True,'RSA-PSS',3072)
        bulk=secrets.token_bytes(65536);hy=c.hybrid_encrypt(bulk,pub)
        check('hybrid-64KiB',lambda:c.hybrid_decrypt(hy,priv)==bulk,algorithm='RSA-OAEP+AES-256-GCM',bits=3072)
        check('hybrid-wrong-recipient',lambda:c.hybrid_decrypt(hy,c.rsa_new(2048)),True,'RSA-OAEP+AES-256-GCM',3072)
        (path/'bad.pem').write_text('not a PEM');check('invalid-pem',lambda:c.public_key(path/'bad.pem'),True,'RSA')
    Path('reports/demo.json').write_text(json.dumps(results,indent=2)+'\n')
    print('Demo passed:',sum(r['pass'] for r in results),'/',len(results))
if __name__=='__main__':main()
