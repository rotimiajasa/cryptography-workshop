"""AES-256-GCM file encryption.  usage: aesgcm.py newkey KEY | enc KEY IN OUT | dec KEY IN OUT | flip FILE OFFSET | hex KEY | unhex OUT (reads stdin) | blocks FILE"""
import os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
a = sys.argv[1:]
rd = lambda p: open(p, "rb").read()
def wr(p, b): open(p, "wb").write(b)
if a[0] == "newkey": wr(a[1], AESGCM.generate_key(256)); print("256-bit key written to", a[1])
elif a[0] == "enc":
    n = os.urandom(12); wr(a[3], n + AESGCM(rd(a[1])).encrypt(n, rd(a[2]), None)); print("Encrypted:", a[2], "->", a[3])
elif a[0] == "dec":
    b = rd(a[2])
    try: wr(a[3], AESGCM(rd(a[1])).decrypt(b[:12], b[12:], None)); print("Decrypted and verified:", a[2], "->", a[3])
    except InvalidTag: print("REJECTED: authentication tag does not match. Nothing was released."); sys.exit(1)
elif a[0] == "flip":
    b = bytearray(rd(a[1])); b[int(a[2])] ^= 1; wr(a[1], bytes(b)); print("Flipped one bit at byte", a[2], "of", a[1])
elif a[0] == "hex": print(rd(a[1]).hex())
elif a[0] == "unhex": wr(a[1], bytes.fromhex(sys.stdin.read().strip())); print("Key recovered from the configuration file")
elif a[0] == "blocks":
    from collections import Counter
    b = rd(a[1])
    for k, n in Counter(b[i:i+16].hex() for i in range(0, len(b), 16)).most_common(): print(f"{n:>4} times  {k}")
