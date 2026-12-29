"""Envelope encryption: the data key is locked by a master key, so the master can be rotated without touching the data.
usage: keywrap.py wrap MASTER DATAKEY OUT | rotate OLDMASTER NEWMASTER WRAPPED | unwrap MASTER WRAPPED OUT"""
import sys
from cryptography.hazmat.primitives.keywrap import aes_key_wrap as w, aes_key_unwrap as u, InvalidUnwrap
a = sys.argv[1:]; rd = lambda p: open(p,"rb").read()
def wr(p,b): open(p,"wb").write(b)
if a[0]=="wrap": wr(a[3], w(rd(a[1]), rd(a[2]))); print("Data key locked under", a[1])
if a[0]=="rotate": wr(a[3], w(rd(a[2]), u(rd(a[1]), rd(a[3])))); print("Data key re-locked under", a[2])
if a[0]=="unwrap":
    try: wr(a[3], u(rd(a[1]), rd(a[2]))); print("Data key released by", a[1])
    except InvalidUnwrap: print("REJECTED:", a[1], "can no longer release the data key"); sys.exit(1)
