"""Benchmark complete in-memory containers (including KDF and base64), not raw AES."""
import csv, json, platform, secrets, statistics, time
from pathlib import Path
import cryptography
import crypto as c


def measured(fn):
    start=time.perf_counter_ns(); result=fn(); return result,(time.perf_counter_ns()-start)/1e6


def run(repeats=5):
    rows=[]
    def add(alg,bits,size,op,values):
        med=statistics.median(values); rows.append(dict(algorithm=alg,bits=bits,bytes=size,operation=op,median_ms=round(med,6),mib_per_s=round(size/(2**20)/(med/1000),3) if alg.startswith('AES') and med else None,samples_ms=values))
    for bits in (128,192,256):
        for size in (1024,65536,1048576):
            data=secrets.token_bytes(size);key=secrets.token_bytes(bits//8)
            for mode in ('GCM','CBC'):
                es=[];ds=[]
                for _ in range(repeats):
                    obj,t=measured(lambda:c.symmetric_encrypt(data,key,mode,'bench'));es.append(t)
                    plain,t=measured(lambda:c.symmetric_decrypt(obj,key));ds.append(t)
                    if plain!=data: raise RuntimeError('AES verification failed')
                for op,vals in [('encrypt',es),('decrypt',ds)]:add('AES-'+mode,bits,size,op,vals)
    data=b'HelpDesk document checksum benchmark'
    for bits in (2048,3072,4096):
        times={op:[] for op in ('keygen','encrypt','decrypt','sign','verify')}
        for _ in range(repeats):
            priv,t=measured(lambda:c.rsa_new(bits));times['keygen'].append(t);pub=priv.public_key()
            ct,t=measured(lambda:pub.encrypt(data,c.oaep()));times['encrypt'].append(t)
            plain,t=measured(lambda:priv.decrypt(ct,c.oaep()));times['decrypt'].append(t)
            if plain!=data: raise RuntimeError('RSA verification failed')
            sig,t=measured(lambda:priv.sign(data,c.pss(),c.hashes.SHA256()));times['sign'].append(t)
            _,t=measured(lambda:pub.verify(sig,data,c.pss(),c.hashes.SHA256()));times['verify'].append(t)
        for op,vals in times.items():add('RSA',bits,0 if op=='keygen' else len(data),op,vals)
    folder=Path('reports');folder.mkdir(exist_ok=True)
    meta={'python':platform.python_version(),'platform':platform.platform(),'cryptography':cryptography.__version__,'repeats':repeats,'note':'AES includes HKDF, encoding and authentication, excludes disk and encrypted keystore; RSA in-memory. All decryptions and signatures verified.'}
    (folder/'benchmark.json').write_text(json.dumps({'environment':meta,'rows':rows},indent=2)+'\n')
    fields=['algorithm','bits','bytes','operation','median_ms','mib_per_s']
    with (folder/'benchmark.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader();w.writerows(rows)
    lines=['# Результати вимірювань','',f"Python {meta['python']}; cryptography {meta['cryptography']}; {repeats} повторів.",'','| Алгоритм | Біти | Байти | Операція | Медіана, мс | МіБ/с |','|---|---:|---:|---|---:|---:|']
    for r in rows:lines.append('| '+' | '.join(str(r[k]) if r[k] is not None else '—' for k in fields)+' |')
    (folder/'benchmark.md').write_text('\n'.join(lines)+'\n')
    print(json.dumps(meta));print('Groups:',len(rows),'Measurements:',len(rows)*repeats)
    print('AES 256, 1 MiB:')
    for r in rows:
        if (r['algorithm'].startswith('AES') and r['bits']==256 and r['bytes']==1048576) or r['algorithm']=='RSA':print(r['algorithm'],r['bits'],r['operation'],r['median_ms'],'ms')
if __name__=='__main__':run()
