"""The auditor's scan: tries each TLS version against each endpoint and checks the certificate it presents.
usage: tlsscan.py PKI_DIR OUT_JSON"""
import json, re, subprocess, sys
pki, out = sys.argv[1:3]
EP = [("epr-portal",18441),("gp-gateway",18442),("pathology",18443),("imaging",18444),("supplier-api",18445)]
V = [("1.0","-tls1"),("1.1","-tls1_1"),("1.2","-tls1_2"),("1.3","-tls1_3")]
def client(port, *a):
    return subprocess.run(["openssl","s_client","-connect",f"127.0.0.1:{port}",*a],input=b"",capture_output=True,timeout=15).stdout.decode(errors="replace")
res = []
for n, p in EP:
    host = n+".harrowdale.example"; vers = {}
    for v, f in V:
        o = client(p, f, "-cipher", "ALL:@SECLEVEL=0")
        m = re.search(r"New, (TLSv[\d.]+), Cipher is (\S+)", o); vers[v] = m.group(2) if m and m.group(2) != "(NONE)" else None
    o = client(p, "-servername", host, "-CAfile", pki+"/root-ca.crt", "-verify_hostname", host, "-cipher", "ALL:@SECLEVEL=0")
    vr = re.search(r"Verif(?:y return code: |ication error: ).*", o); vr = re.search(r"Verify return code: (.*)", o).group(1)
    pem = re.search(r"-----BEGIN CERT.*?END CERTIFICATE-----", o, re.S).group(0)
    x = subprocess.run(["openssl","x509","-noout","-subject","-issuer","-dates","-ext","subjectAltName","-text"],input=pem.encode(),capture_output=True).stdout.decode()
    g = lambda r: (re.search(r, x) or [None,"?"])[1].strip()
    res.append(dict(host=host, versions=vers, verify=vr, names=g(r"DNS:(\S+)"), issuer=g(r"issuer=.*CN = (.*)"), start=g(r"notBefore=(.*)"),
      end=g(r"notAfter=(.*)"), key=g(r"Public Key Algorithm: (\S+)")+" "+g(r"Public-Key: \((.*?)\)"), sig=g(r"Signature Algorithm: (\S+)")))
json.dump(res, open(out,"w"), indent=1)
for r in res:
    on = [f"TLS {v}" for v, c in r["versions"].items() if c]
    print(f"{r['host']}\n  accepts        {', '.join(on)}\n  best cipher    {[c for c in r['versions'].values() if c][-1]}\n  issued to      {r['names']}\n  issued by      {r['issuer']}"
          f"\n  valid          {r['start']}  to  {r['end']}\n  key, signature {r['key']}, {r['sig']}\n  trust check    {r['verify']}\n")
