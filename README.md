# Cryptography workshop for auditors

A hands-on session that follows **one fictional patient discharge summary** from a
hospital to a GP surgery, and shows — with real cryptography, not slides — what
protects it, how each protection fails, and how to fix it.

Built for an internal audit team to strengthen cyber security audit work. Everything
here is fictional and runs only on the machine you run it on.

## The shape of it

It starts from what cryptography *means* — confidentiality, integrity, authenticity —
and then every stage runs in four phases:

1. **What it is** — the idea in one or two plain sentences.
2. **Attack** — the control missing or misused, and what an attacker gets.
3. **Fix** — the control applied correctly.
4. **Proof** — the same attack run again, now defeated.

| Stage | Question it answers |
| --- | --- |
| 0 Foundations | What are confidentiality, integrity and authenticity? |
| 1 In the clear | What can someone on the network see and change? |
| 2 Lock it | What does AES-256-GCM hide, and why does the *mode* matter? |
| 3 Share the key | How do two parties agree a key without meeting? |
| 4 Prove it | Hash vs signature: accident vs forgery. |
| 5 Check identity | Certificates and TLS: a live scan of five endpoints. |
| 6 Passwords | Why MD5 falls and a salted slow hash holds. |
| 7 Guard the key | Where the key lives decides what "encrypted" is worth. |
| 8 Quantum | Which of today's protections need replacing, and by when. |
| Attacker network | A simulated ward network: an unknown laptop tries to read and change the record while you switch three defences on and off. |

## Three ways to run it

### 1. In GitHub (no setup)
- **Actions tab -> "Run the cryptography lab" -> Run workflow.** It runs all eight
  stages on a fresh runner and prints the full transcript in the log. The transcript
  is also saved under the run's **Artifacts**. It runs automatically on every push too.
- **Codespaces** (Code -> Codespaces -> Create): a full terminal in the browser. Then
  run the command-line steps below.

### 2. The interactive demo
Live at **https://rotimiajasa.github.io/cryptography-workshop/** (attacker network: add `#attack-network`). It republishes itself whenever `docs/` changes.
Offline, open `docs/index.html` in Edge, Chrome or Firefox; no install needed.
Ten tabs plus an audit exercise; the cryptography runs in the browser. The attacker network is a simulation: no real traffic is sent, and it contains no attack tooling.

### 3. The command-line lab
Needs Linux or WSL with OpenSSL 3, curl and Python 3.9+.

```bash
pip install --upgrade "cryptography>=46"
cd lab
./run_lab.sh --step     # press Enter before each command, for presenting
./run_lab.sh            # run straight through, ~15 seconds
```

Everything stays on `127.0.0.1` (ports 18080–18481). The lab writes to `lab/run/`,
which it rebuilds each time. Keys, certificates and timings differ on every run; the
verdicts do not.

## What is in the repository

| Path | What it is |
| --- | --- |
| `lab/run_lab.sh` | The eight-stage lab, four phases each. |
| `lab/tools/` | Small single-purpose scripts: AES-GCM, PKI, TLS scan, passwords, key-wrap, quantum. |
| `docs/index.html` | The interactive browser demo. |
| `docs/transcript.txt` | A captured run, as a fallback if a live command fails. |
| `exercise/` | Eight evidence documents for the audit exercise, for printing. No answers. |
| `.github/workflows/` | Runs the lab, and optionally publishes the demo. |

The facilitator guide (run of show, talk track, answer key, model findings and a
B3.b/B3.c test programme) is kept separately in the Claude doc that accompanies this.

## Ground rules

- No real patient data, passwords, keys or client evidence anywhere in here.
- `tools/tlsscan.py` must never be pointed at a system you do not have **written
  permission** to test. Scanning a client's endpoints without it is out of bounds.
- `supplier-api`, `pathology` and the old rota system are weak **on purpose**. Do not
  copy their settings.
