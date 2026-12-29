"""Runs a hybrid key exchange (X25519 + ML-KEM-768) and sorts the scanned estate by quantum exposure.  usage: quantum.py SCAN_JSON OUT_JSON"""
import json, sys
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization as s
try: from cryptography.hazmat.primitives.asymmetric import mlkem
except ImportError: print("This copy of the cryptography library has no ML-KEM. Upgrade it to run this stage."); sys.exit(0)
gp_x, gp_m = x25519.X25519PrivateKey.generate(), mlkem.MLKEM768PrivateKey.generate()
raw = lambda k: k.public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
tr_x = x25519.X25519PrivateKey.generate(); ss_m, ct = gp_m.public_key().encapsulate()
kdf = lambda b: HKDF(hashes.SHA256(), 32, None, b"discharge").derive(b)
hosp = kdf(ss_m + tr_x.exchange(gp_x.public_key())); surg = kdf(gp_m.decapsulate(ct) + gp_x.exchange(tr_x.public_key()))
r = dict(x_pub=len(raw(gp_x.public_key())), m_pub=len(raw(gp_m.public_key())), m_ct=len(ct), match=hosp==surg)
print(f"X25519 public key            {r['x_pub']:>6} bytes   (breakable by a large quantum computer)")
print(f"ML-KEM-768 public key        {r['m_pub']:>6} bytes   (designed to resist one)")
print(f"ML-KEM-768 sealed secret     {r['m_ct']:>6} bytes")
print(f"Hospital session key  {hosp.hex()[:32]}...\nSurgery session key   {surg.hex()[:32]}...\nKeys match: {r['match']}\n\nEstate discovery from the scan:")
for h in json.load(open(sys.argv[1])):
    print(f"  {h['host']:<36}{h['key']:<28} quantum-vulnerable identity; {'can move to hybrid key exchange (TLS 1.3)' if h['versions']['1.3'] else 'no TLS 1.3, cannot adopt PQC until upgraded'}")
json.dump(r, open(sys.argv[2],"w"))
