"""Stores ten fictional staff passwords two ways, then runs the same guess list at both.  usage: passwords.py OUT_DIR"""
import hashlib, itertools, json, os, sys, time
staff = {"a.whitlock":"Summer2026!","b.osei":"Harrowdale1","c.lindqvist":"vT9#kq2LmPz7wR","d.marsh":"Password123","e.fenwick":"Welcome2026",
         "f.adeyemi":"Winter2025!","g.thorne":"Summer2026!","h.kaur":"plum-otter-gravel-tuesday","i.bellamy":"Leeds123","j.novak":"Nurse2026"}
base = "Password Welcome Summer Winter Spring Autumn Harrowdale Hospital Nurse Doctor Ward Leeds York Bradford Monday Friday January December Football Letmein Qwerty Changeme Admin Sunshine Dragon".split()
guess = [w+t+e for w,t,e in itertools.product([x for b in base for x in (b,b.lower())], ["","1","12","123","1234","7","99"]+[str(y) for y in range(2015,2028)], ["","!","?"])]
md5 = {u: hashlib.md5(p.encode()).hexdigest() for u,p in staff.items()}
t = time.perf_counter(); table = {hashlib.md5(g.encode()).hexdigest(): g for g in guess}
found = {u: table[h] for u,h in md5.items() if h in table}; fast = time.perf_counter()-t
print(f"Guess list: {len(guess):,} common patterns\n\nOLD ROTA SYSTEM: MD5, no salt")
for u,h in md5.items(): print(f"  {u:<13}{h}  {'cracked: '+found[u] if u in found else 'not in guess list'}")
print(f"  {len(found)} of {len(staff)} recovered in {fast*1000:.1f} ms\n")
print("NEW SYSTEM: PBKDF2-HMAC-SHA256, 600,000 rounds, random salt per person")
rows = {}
for u,p in staff.items():
    s = os.urandom(16); rows[u] = (s, hashlib.pbkdf2_hmac("sha256", p.encode(), s, 600000))
for u in ("a.whitlock","g.thorne"): print(f"  {u:<13}{rows[u][1].hex()[:32]}...   (same password as the other, different hash)")
t = time.perf_counter(); n = 5
for g in guess[:n]: hashlib.pbkdf2_hmac("sha256", g.encode(), rows["a.whitlock"][0], 600000)
each = (time.perf_counter()-t)/n; total = each*len(guess)*len(staff)
print(f"  one guess takes {each*1000:.0f} ms; the same list against all ten accounts would take {total/3600:.1f} hours on this machine")
print(f"  slower by a factor of about {total/fast:,.0f}")
json.dump(dict(guesses=len(guess), found=len(found), fast_ms=fast*1000, each_ms=each*1000, hours=total/3600, md5=md5), open(sys.argv[1]+"/passwords.json","w"), indent=1)
