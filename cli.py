import argparse, getpass, json, time
from datetime import datetime, timezone
from pathlib import Path
import crypto as c


def log(op, result, start, algorithm=None,bits=None,error=None):
    entry={'utc':datetime.now(timezone.utc).isoformat(),'operation':op,'result':result,'algorithm':algorithm,'bits':bits,'ms':round((time.perf_counter()-start)*1000,4),'error_type':error}
    Path('local').mkdir(exist_ok=True)
    with open('local/events.jsonl','a') as f: f.write(json.dumps(entry)+'\n')
    print(json.dumps(entry))

def main():
    p=argparse.ArgumentParser(description='HelpDesk archive cryptography'); p.add_argument('operation',choices=['aes-new','aes-rotate','aes-encrypt','aes-decrypt','rsa-new','rsa-encrypt','rsa-decrypt','sign','verify','hybrid-encrypt','hybrid-decrypt']);p.add_argument('--bits',type=int);p.add_argument('--mode',choices=['GCM','CBC'],default='GCM');p.add_argument('--store',default='local/keys');p.add_argument('--private',default='local/private.pem');p.add_argument('--public',default='local/public.pem');p.add_argument('--input');p.add_argument('--text');p.add_argument('--output');p.add_argument('--signature');a=p.parse_args();start=time.perf_counter();alg=None;bits=None
    try:
        op=a.operation; pw=getpass.getpass('Key password: ').encode() if op in ('aes-new','aes-rotate','aes-encrypt','aes-decrypt','rsa-new','rsa-decrypt','sign','hybrid-decrypt') else None
        if op in ('aes-new','aes-rotate'):
            bits=a.bits or 256;alg='AES';print('key_id:',c.new_aes(a.store,pw,bits))
        elif op=='rsa-new':
            bits=a.bits or 3072;alg='RSA';c.export_pair(c.rsa_new(bits),a.private,a.public,pw)
        else:
            if (a.input is None)==(a.text is None): raise ValueError('Specify exactly one of --input or --text')
            data=Path(a.input).read_bytes() if a.input is not None else a.text.encode()
            if op=='aes-encrypt':
                kid=(Path(a.store)/'active').read_text();key=c.load_aes(a.store,kid,pw);bits=len(key)*8;alg='AES-'+a.mode;out=c.canonical(c.symmetric_encrypt(data,key,a.mode,kid))
            elif op=='aes-decrypt':
                obj=json.loads(data);key=c.load_aes(a.store,obj['header']['key_id'],pw);bits=len(key)*8;alg='AES-'+obj['header']['mode'];out=c.symmetric_decrypt(obj,key)
            elif op in ('rsa-encrypt','hybrid-encrypt','verify'):
                key=c.public_key(a.public);bits=key.key_size;alg='RSA-PSS' if op=='verify' else 'RSA-OAEP' if op=='rsa-encrypt' else 'RSA-OAEP+AES-256-GCM'
                if op=='verify': key.verify(Path(a.signature).read_bytes(),data,c.pss(),c.hashes.SHA256());out=None
                elif op=='rsa-encrypt': out=key.encrypt(data,c.oaep())
                else: out=c.canonical(c.hybrid_encrypt(data,key))
            else:
                key=c.private_key(a.private,pw);bits=key.key_size;alg='RSA-PSS' if op=='sign' else 'RSA-OAEP' if op=='rsa-decrypt' else 'RSA-OAEP+AES-256-GCM'
                if op=='sign': out=key.sign(data,c.pss(),c.hashes.SHA256())
                elif op=='rsa-decrypt': out=key.decrypt(data,c.oaep())
                else: out=c.hybrid_decrypt(json.loads(data),key)
            if out is not None:
                if not a.output: raise ValueError('--output required')
                c.write_private(a.output,out)
        log(a.operation,'ok',start,alg,bits)
    except Exception as e:
        log(a.operation,'error',start,alg,bits,type(e).__name__);raise SystemExit(1)
if __name__=='__main__': main()
