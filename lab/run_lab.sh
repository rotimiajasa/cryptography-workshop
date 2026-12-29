#!/usr/bin/env bash
# Cryptography for auditors: one fictional discharge summary, worked end to end.
# Every stage runs in four phases:  EXPLAIN what it is, ATTACK it, FIX it, PROVE the fix holds.
# Everything is fictional and runs only on this machine (loopback, 127.0.0.1).
#   ./run_lab.sh          run straight through (about 15 seconds)
#   ./run_lab.sh --step   pause before each command, for live presenting
set -u; cd "$(dirname "$0")"; T=../tools; STEP=${1:-}
for c in openssl curl python3; do command -v $c >/dev/null || { echo "Please install $c first (see ../README.md)"; exit 1; }; done
python3 -c "import cryptography" 2>/dev/null || { echo "Please run: pip install --upgrade cryptography"; exit 1; }
rm -rf run; mkdir run; cd run
PIDS=(); trap 'kill "${PIDS[@]}" 2>/dev/null' EXIT
B=$'\e[1m'; C=$'\e[36m'; Y=$'\e[33m'; G=$'\e[32m'; R=$'\e[35m'; N=$'\e[0m'; [ -t 1 ] || { B=; C=; Y=; G=; R=; N=; }
stage(){ printf '\n\n%s================  %s  ================%s\n' "$B" "$1" "$N"; }
explain(){ printf '\n%sWHAT IT IS.%s %s\n' "$B" "$N" "$1"; }
attack(){ printf '\n%sATTACK.%s %s\n' "$R" "$N" "$1"; }
fix(){ printf '\n%sFIX.%s %s\n' "$Y" "$N" "$1"; }
proof(){ printf '\n%sPROOF.%s %s\n' "$G" "$N" "$1"; }
x(){ [ "$STEP" = --step ] && read -rsp "" _ </dev/tty; printf '%s$ %s%s\n' "$C" "${1//..\/tools\//}" "$N"; eval "$1" 2>&1; }
bg(){ "$@" >/dev/null 2>&1 & PIDS+=($!); sleep 0.6; }
stopbg(){ kill "${PIDS[@]}" 2>/dev/null; wait "${PIDS[@]}" 2>/dev/null; PIDS=(); }

cat > discharge.txt <<'R'
DISCHARGE SUMMARY (fictional training record)
From: Harrowdale Teaching Hospitals, Ward 7
To: Fellside Surgery
Patient: Margaret Ellery   Born: 14/03/1951
NHS number: 999 471 8029
Allergies: Penicillin
Diagnosis: Atrial fibrillation
Medication: Warfarin 3 mg once daily
Follow-up: INR check in 7 days
R

stage "STAGE 0  What cryptography is"
explain "Cryptography is maths that gives three things an auditor keeps asking about:
  confidentiality (only the right people can read it),
  integrity (you can tell if it was changed),
  authenticity (you can tell who it came from).
Everything later is built from three primitives. Here is the smallest honest demonstration of each."
proof "Confidentiality: the same record, locked with a key. Readable, then not."
x "head -c 60 discharge.txt; echo; echo '  --- locked with AES-256 ---'; python3 $T/aesgcm.py newkey k0; python3 $T/aesgcm.py enc k0 discharge.txt d0.enc; head -c 48 d0.enc | od -An -tx1 | head -2"
proof "Integrity: a SHA-256 fingerprint. Change one character and it changes completely."
x "python3 -c \"import hashlib;a=open('discharge.txt','rb').read();print('original ',hashlib.sha256(a).hexdigest());print('dose 8 mg',hashlib.sha256(a.replace(b'3 mg',b'8 mg')).hexdigest())\""
proof "Authenticity: only the holder of the private key can produce a signature the public key accepts."
x "openssl ecparam -name prime256v1 -genkey -noout -out id.key; openssl ec -in id.key -pubout -out id.pub 2>/dev/null; openssl dgst -sha256 -sign id.key -out d0.sig discharge.txt; openssl dgst -sha256 -verify id.pub -signature d0.sig discharge.txt"
printf '\n%sThe rest of the lab is these three ideas under pressure: each stage attacks one, then fixes it.%s\n' "$B" "$N"

stage "STAGE 1  Confidentiality in transit"
explain "The hospital sends the summary to the GP across a network. Anyone on the path (a switch, a router, public Wi-Fi) can see what crosses it."
bg python3 $T/receiver.py 18080 gp.txt; bg python3 $T/relay.py 18081 18080 wire_http.bin
attack "Sent with no protection (plain HTTP). A listener on the route copies every byte."
x "curl -s --noproxy 127.0.0.1 --data-binary @discharge.txt http://127.0.0.1:18081/discharge"
x "grep -a -E 'Patient|NHS|Medication' wire_http.bin"
attack "Worse: the listener can change the dose in flight, and nothing complains."
stopbg; bg python3 $T/receiver.py 18080 gp.txt; bg python3 $T/relay.py 18081 18080 wire_t.bin --swap "3 mg" "8 mg"
x "curl -s --noproxy 127.0.0.1 --data-binary @discharge.txt http://127.0.0.1:18081/discharge; grep Medication discharge.txt gp.txt"
stopbg
fix "Lock the record with AES-256-GCM before it travels. (Stage 5 adds the standard way to do this, TLS.)"
x "python3 $T/aesgcm.py newkey data.key; python3 $T/aesgcm.py enc data.key discharge.txt discharge.enc"
bg python3 $T/receiver.py 18080 gp2.bin; bg python3 $T/relay.py 18081 18080 wire_enc.bin
x "curl -s --noproxy 127.0.0.1 --data-binary @discharge.enc http://127.0.0.1:18081/discharge"
proof "Same listener, same route. The captured bytes now contain none of the patient data."
x "grep -a -c -E 'Ellery|Warfarin|999 471' wire_enc.bin"
stopbg

stage "STAGE 2  Integrity, and encryption done badly"
explain "Good encryption also proves the message was not altered. AES-256-GCM adds an authentication tag for this. But the mode matters as much as the key size."
fix "Lock, then unlock with the right key: identical to the original."
x "python3 $T/aesgcm.py dec data.key discharge.enc opened.txt && cmp discharge.txt opened.txt && echo 'Byte-for-byte identical'"
attack "Tamper with one byte of the locked file, then try to open it."
x "cp discharge.enc tampered.enc; python3 $T/aesgcm.py flip tampered.enc 200; python3 $T/aesgcm.py dec data.key tampered.enc out.txt"
attack "Try the wrong key."
x "python3 $T/aesgcm.py newkey wrong.key; python3 $T/aesgcm.py dec wrong.key discharge.enc out.txt"
attack "AES-256 in the wrong mode (ECB) leaks patterns. 60 lab results, only two distinct encrypted blocks."
python3 -c "
import random; random.seed(7)
open('results.txt','w').write(''.join('RESULT: POSITIVE' if random.random()<.2 else 'RESULT: NEGATIVE' for _ in range(60)))"
x "openssl enc -aes-256-ecb -nosalt -nopad -K \$(python3 $T/aesgcm.py hex data.key) -in results.txt -out results.ecb; python3 $T/aesgcm.py blocks results.ecb"
proof "The point: 'AES-256' is not an answer on its own. GCM hides the pattern and detects tampering; ECB does neither."

stage "STAGE 3  Agreeing a key without meeting"
explain "AES needs both sides to share one secret key. The key cannot travel the same open route as the data. ECDH lets two parties derive the same secret while only public halves cross the wire."
fix "Each side keeps a private key, publishes a public one, and combines the two. Both reach the same secret."
x "openssl ecparam -name prime256v1 -genkey -noout -out hosp.key; openssl ec -in hosp.key -pubout -out hosp.pub 2>/dev/null"
x "openssl ecparam -name prime256v1 -genkey -noout -out surg.key; openssl ec -in surg.key -pubout -out surg.pub 2>/dev/null"
x "openssl pkeyutl -derive -inkey hosp.key -peerkey surg.pub | sha256sum"
x "openssl pkeyutl -derive -inkey surg.key -peerkey hosp.pub | sha256sum"
attack "If a listener swaps in their own public key, the hospital agrees a key with the listener instead (a machine in the middle)."
x "openssl ecparam -name prime256v1 -genkey -noout -out mal.key; openssl ec -in mal.key -pubout -out mal.pub 2>/dev/null"
x "openssl pkeyutl -derive -inkey hosp.key -peerkey mal.pub | sha256sum"
x "openssl pkeyutl -derive -inkey mal.key -peerkey hosp.pub | sha256sum"
proof "The maths worked perfectly and protected nothing, because nothing proved whose key it was. That gap is closed in stage 5."

stage "STAGE 4  Proving who sent it"
explain "A hash detects accidental change. It does not prove authorship: anyone can compute one. A digital signature needs the sender's private key, so it proves both integrity and origin."
attack "A checksum stored next to the file is no defence: whoever changes the file rewrites the checksum too."
x "sed 's/3 mg/8 mg/' discharge.txt > forged.txt; mkdir -p inbox; cp forged.txt inbox/discharge.txt; (cd inbox; sha256sum discharge.txt > discharge.sha256; sha256sum -c discharge.sha256)"
fix "Sign the record with the hospital's private key (from stage 0)."
x "openssl dgst -sha256 -sign id.key -out discharge.sig discharge.txt; openssl dgst -sha256 -verify id.pub -signature discharge.sig discharge.txt"
proof "The forged record fails the signature check. The attacker can change the file but cannot sign it."
x "openssl dgst -sha256 -verify id.pub -signature discharge.sig forged.txt"

stage "STAGE 5  Proving whose key it is: certificates and TLS"
explain "A certificate binds a public key to a name, vouched for by an authority both sides trust. TLS uses it so the key-agreement in stage 3 cannot be hijacked. We issue a training authority and five endpoint certificates, four flawed on purpose."
x "python3 $T/pki.py pki"
s(){ bg openssl s_server -accept $2 -cert pki/$1.crt -key pki/$1.key -quiet -www "${@:3}"; }
s epr-portal 18441 -min_protocol TLSv1.2; s gp-gateway 18442 -min_protocol TLSv1.2
s pathology 18443 -min_protocol TLSv1 -max_protocol TLSv1.1 -cipher 'ALL:@SECLEVEL=0'
s imaging 18444 -tls1_2; s supplier-api 18445 -cipher 'ALL:@SECLEVEL=0' -min_protocol TLSv1
attack "The auditor's scan: try every TLS version against each endpoint and check the certificate it presents."
x "python3 $T/tlsscan.py pki scan.json | tee scan.txt"
stopbg
fix "Use the one sound endpoint (epr-portal) and send the record over TLS, past the same listener as stage 1."
bg python3 $T/receiver.py 18480 gp_tls.txt pki/epr-portal.crt pki/epr-portal.key; bg python3 $T/relay.py 18481 18480 wire_tls.bin
x "curl -s --noproxy '*' --cacert pki/root-ca.crt --resolve epr-portal.harrowdale.example:18481:127.0.0.1 --data-binary @discharge.txt https://epr-portal.harrowdale.example:18481/"
proof "The listener captured only TLS handshake and ciphertext: no patient data. The GP received it unchanged."
x "grep -a -c -E 'Warfarin|Ellery|999 471' wire_tls.bin; cmp discharge.txt gp_tls.txt && echo 'Received byte-for-byte'"
stopbg
attack "An expired certificate (gp-gateway) is refused by default..."
bg python3 $T/receiver.py 18480 g.txt pki/gp-gateway.crt pki/gp-gateway.key
x "curl -sS --noproxy '*' --cacert pki/root-ca.crt --resolve gp-gateway.harrowdale.example:18480:127.0.0.1 --data-binary @discharge.txt https://gp-gateway.harrowdale.example:18480/ 2>&1 | head -1"
attack "...until someone switches checking off. This one setting is what an auditor looks for."
x "curl -sS --insecure --noproxy '*' --resolve gp-gateway.harrowdale.example:18480:127.0.0.1 --data-binary @discharge.txt https://gp-gateway.harrowdale.example:18480/"
stopbg

stage "STAGE 6  Confidentiality at rest: passwords"
explain "Nothing is travelling now. A staff password table has been copied. How it was stored decides what the thief can do with it."
attack "Old system: MD5, no salt. Run a list of common guesses against the fictional hashes."
fix "New system: PBKDF2-HMAC-SHA256, 600,000 rounds, a random salt per person. Run the same list again."
x "python3 $T/passwords.py ."
proof "Eight of ten weak passwords fell in milliseconds against MD5; the salted, slow hash turns the same list into hours, and identical passwords no longer share a hash."

stage "STAGE 7  Guarding the key"
explain "Encryption converts a data problem into a key problem. 'The backup is encrypted' is only as strong as where the key lives."
x "mkdir -p nas/backups nas/config; python3 $T/aesgcm.py enc data.key discharge.txt nas/backups/epr-2026-12-28.enc"
printf 'job: epr-nightly\ntarget: /nas/backups\nencryption: AES-256-GCM\nkey_hex: %s\n' "$(python3 $T/aesgcm.py hex data.key)" > nas/config/backup-job.yml
attack "A thief copies the whole share. The backup is encrypted, so they look next door."
x "grep -r key_hex nas/config | cut -c1-40"
x "grep key_hex nas/config/backup-job.yml | cut -d' ' -f2 | python3 $T/aesgcm.py unhex found.key; python3 $T/aesgcm.py dec found.key nas/backups/epr-2026-12-28.enc stolen.txt; grep Patient stolen.txt"
fix "Hold a master key elsewhere (a vault or HSM) that wraps the data key. Rotate the master without re-encrypting the data."
x "python3 $T/aesgcm.py newkey master-2026.key; python3 $T/keywrap.py wrap master-2026.key data.key data.key.wrapped"
x "python3 $T/aesgcm.py newkey master-2027.key; python3 $T/keywrap.py rotate master-2026.key master-2027.key data.key.wrapped; sha256sum nas/backups/epr-2026-12-28.enc"
proof "The retired master can no longer release the data key; the new one can. The backup file itself never changed."
x "python3 $T/keywrap.py unwrap master-2026.key data.key.wrapped out.key; python3 $T/keywrap.py unwrap master-2027.key data.key.wrapped out.key"

stage "STAGE 8  Preparing for quantum"
explain "A future quantum computer would break the key agreement and signatures in stages 3 to 5. AES-256 and SHA-256 are expected to hold. Data copied today can be stored and opened later, so long-lived records are the ones to move first."
fix "A hybrid key exchange (X25519 + ML-KEM-768) runs today and resists both classical and quantum attack."
x "python3 $T/quantum.py scan.json quantum.json"
proof "Both sides derived the same key. The scan also shows which endpoints cannot adopt this yet, because they lack TLS 1.3: that is the discovery work the 2028 milestone asks for."

printf '\n\n%sLab complete.%s Artefacts are in %s\n' "$B" "$N" "$(pwd)"
printf 'This is a teaching lab with fictional data. Do not point the scan at any real system without written permission.\n'
