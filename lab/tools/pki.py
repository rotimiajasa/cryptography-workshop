"""Builds the trust's certificate authority and five endpoint certificates, four of them flawed on purpose."""
import datetime as dt, pathlib, subprocess, sys
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization as s
from cryptography.hazmat.primitives.asymmetric import ec, rsa
d = pathlib.Path(sys.argv[1]); d.mkdir(exist_ok=True)
now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
name = lambda cn: x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Harrowdale Teaching Hospitals (fictional)"), x509.NameAttribute(NameOID.COMMON_NAME, cn)])
def save(n, key, cert):
    (d/f"{n}.key").write_bytes(key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))
    (d/f"{n}.crt").write_bytes(cert.public_bytes(s.Encoding.PEM))
cak = ec.generate_private_key(ec.SECP256R1())
def issue(cn, pub, start, days, ca=False):
    b = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name("Harrowdale Training Root CA")).public_key(pub)
         .serial_number(x509.random_serial_number()).not_valid_before(now+dt.timedelta(days=start)).not_valid_after(now+dt.timedelta(days=start+days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cak.public_key()), False))
    if not ca: b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), False)
    return b.sign(cak, hashes.SHA256())
save("root-ca", cak, issue("Harrowdale Training Root CA", cak.public_key(), -400, 3650, True))
D = ".harrowdale.example"
def leaf(f, cn, start, days, r=False):
    k = rsa.generate_private_key(65537, 2048) if r else ec.generate_private_key(ec.SECP256R1())
    save(f, k, issue(cn+D, k.public_key(), start, days))
leaf("epr-portal", "epr-portal", -20, 90)
leaf("gp-gateway", "gp-gateway", -109, 90)          # expired 19 days ago
leaf("pathology", "pathology", -30, 180, True)       # sound certificate, obsolete protocol
leaf("imaging", "imaging-old", -30, 180, True)       # certificate names a different server
subprocess.run(["openssl","req","-x509","-newkey","rsa:1024","-sha1","-nodes","-days","3650","-subj","/CN=supplier-api"+D,
  "-addext","subjectAltName=DNS:supplier-api"+D,"-keyout",d/"supplier-api.key","-out",d/"supplier-api.crt"],check=True,capture_output=True)
print("Issued: training root CA, epr-portal, gp-gateway, pathology, imaging, supplier-api")
