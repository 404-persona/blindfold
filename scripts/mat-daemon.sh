#!/usr/bin/env bash
# Mäter en körande blindfold-daemon med frågor över UDP.
#
#   scripts/mat-daemon.sh --lista TRANCO.csv [--adress 127.0.0.1:5354]
#       [--antal 1000] [--vag 30] [--pahittade 0.10] [--till 1000000]
#       [--fro FRÖ] [--stats STATS.json] [--ut RÅDATA.csv]
#       [--lager1 FIL]... [--lager2 FIL]... [--extra FIL]...
#
# Skriptet ställer ANTAL A-frågor (standard 1 000) mot ADRESS. Namnen dras ur
# Tranco-listan (rader "plats,domän") med en Zipf-fördelning över platserna
# 1 till TILL (sannolikheten för plats k är proportionell mot 1/k), och en
# andel (standard 10 %) är påhittade namn: 12 slumpade bokstäver under .com,
# .net, .org, .se eller .de. Frågorna går i vågor om VAG samtidiga (standard
# 30): nästa våg skickas när alla svar i vågen kommit eller tiden (15 s) gått.
# Frågorna har EDNS med 1232 byte. Ett trunkerat svar räknas som det är.
#
# Varje fråga klassas efter var svaret bör komma ifrån:
#   cache     samma namn har redan fått ett svar i körningen och svarets TTL
#             (30 s för ett svar utan poster) har inte gått ut;
#   lager 1   namnet står i någon av --lager1-filerna (första kolumnen);
#   lager 2   annars, om namnet står i någon av --lager2-filerna;
#   lager 3   annars (även de påhittade namnen).
# Daemonen själv säger aldrig per fråga vilket lager som svarade. Med --stats
# läses daemonens stats.json före och efter körningen (daemonen ska då skriva
# den ofta, till exempel med den dolda flaggan --flush-every 1), och
# skillnaden per lager skrivs ut bredvid klassningen som kontroll.
#
# Med --extra redovisas hur många svar ur lager 1 och lager 2 som kom från ett
# namn utanför lagrets Tranco-intervall (plats över 50 000 för lager 1 och
# över 500 000 för lager 2) och som står i en av --extra-filerna, alltså
# tack vare de extra värdnamnen. Intervallraderna gäller bara när --lista är
# Tranco-listan.
#
# Skriptet skickar bara till ADRESS, som ska vara en loopbackadress. Det som
# daemonen sedan gör (lager 2 till sin server, lager 3 till ombuden) är
# daemonens trafik. Namnen skrivs bara till RÅDATA.csv, aldrig till stdout.
set -euo pipefail
export TMPDIR="${TMPDIR:-/tmp}"

read -r -d '' PROGRAM <<'EOF' || true
import argparse, bisect, csv, ipaddress, itertools, json, os, random, socket
import statistics, struct, sys, threading, time

ap = argparse.ArgumentParser(prog="mat-daemon.sh")
ap.add_argument("--lista", required=True)
ap.add_argument("--adress", default="127.0.0.1:5354")
ap.add_argument("--antal", type=int, default=1000)
ap.add_argument("--vag", type=int, default=30)
ap.add_argument("--pahittade", type=float, default=0.10)
ap.add_argument("--till", type=int, default=1_000_000)
ap.add_argument("--fro", type=int, default=None)
ap.add_argument("--stats")
ap.add_argument("--ut")
ap.add_argument("--lager1", action="append", default=[])
ap.add_argument("--lager2", action="append", default=[])
ap.add_argument("--extra", action="append", default=[])
a = ap.parse_args()

host, _, port = a.adress.rpartition(":")
host = host.strip("[]")
if not ipaddress.ip_address(host).is_loopback:
    sys.exit("fel: --adress ska vara en loopbackadress")
port = int(port)
TIMEOUT = 15.0
L1_TRANCO_TILL, L2_TRANCO_TILL = 50_000, 500_000

def read_names(paths):
    s = set()
    for p in paths:
        with open(p, newline="") as f:
            for row in csv.reader(f):
                if row and row[0] and not row[0].startswith("#"):
                    s.add(row[0].strip().lower().rstrip("."))
    return s

# Tranco: plats -> domän, bara platserna 1..TILL.
ranks = {}
with open(a.lista, newline="") as f:
    for row in csv.reader(f):
        if len(row) >= 2 and row[0].isdigit():
            k = int(row[0])
            if 1 <= k <= a.till:
                ranks[k] = row[1].strip().lower()
top = max(ranks)
cum = list(itertools.accumulate(1.0 / k for k in range(1, top + 1)))
fro = a.fro if a.fro is not None else random.SystemRandom().randrange(1 << 32)
rng = random.Random(fro)

def zipf_rank():
    return bisect.bisect_left(cum, rng.random() * cum[-1]) + 1

def made_up():
    lab = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(12))
    return f"{lab}.{rng.choice(['com', 'net', 'org', 'se', 'de'])}"

queries = []
for _ in range(a.antal):
    if rng.random() < a.pahittade:
        queries.append((None, made_up()))
    else:
        k = zipf_rank()
        while k not in ranks:
            k = zipf_rank()
        queries.append((k, ranks[k]))

l1 = read_names(a.lager1)
l2 = read_names(a.lager2)
extra = read_names(a.extra)
rank_of = {}
for k, n in ranks.items():
    rank_of.setdefault(n, k)

def query_bytes(name, qid):
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 1)
    for lab in name.split("."):
        b = lab.encode("idna")
        q += bytes([len(b)]) + b
    q += b"\x00" + struct.pack(">HH", 1, 1)
    return q + b"\x00" + struct.pack(">HHIH", 41, 1232, 0, 0)

def skip_name(r, i):
    while True:
        n = r[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:
            return i + 2
        i += 1 + n

def parse(r):
    """rcode, tc, antal svar, minsta TTL bland svaren (None utan svar)."""
    _id, flags, qd, an = struct.unpack(">HHHH", r[:8])
    i = 12
    for _ in range(qd):
        i = skip_name(r, i) + 4
    ttl = None
    for _ in range(an):
        i = skip_name(r, i)
        _t, _c, t, ln = struct.unpack(">HHIH", r[i:i + 10])
        i += 10 + ln
        ttl = t if ttl is None else min(ttl, t)
    return flags & 0x000F, bool(flags & 0x0200), an, ttl

RCODE = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}

def ask(name):
    """(skickad, mottagen eller None, svar eller None)."""
    return ask_raw(query_bytes(name, random.SystemRandom().randrange(1 << 16)), TIMEOUT)

def ask_raw(q, timeout):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.connect((host, port))
        t0 = time.monotonic()
        s.send(q)
        end = t0 + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return t0, None, None
            s.settimeout(left)
            try:
                r = s.recv(65535)
            except socket.timeout:
                return t0, None, None
            if len(r) >= 12 and r[:2] == q[:2] and r[2] & 0x80:
                return t0, time.monotonic(), r

def load_stats():
    if not a.stats:
        return None
    with open(a.stats) as f:
        return json.load(f)

# Först: svarar Blindfold på ADRESS? Ett slumpat namn under
# blindfold-prov.invalid ska ge NXDOMAIN med frågan exakt som den ställdes
# (stora och små bokstäver kvar). Port 5353 hålls till exempel ofta av en
# mDNS-tjänst, som aldrig svarar så.
lab = "".join(random.SystemRandom().choice("abcdefghijABCDEFGHIJ") for _ in range(16))
pq = query_bytes(f"{lab}.BlindFold-Prov.invalid", 4711)
_t0, _t1, pr = ask_raw(pq, 3.0)
if pr is None or pr[3] & 0x0F != 3 or pr[12:len(pq) - 11] != pq[12:len(pq) - 11]:
    sys.exit(f"fel: det är inte Blindfold som svarar på {a.adress}")

stats_fore = load_stats()
t_start = time.monotonic()
# name -> (mottagen, giltig till) för cacheklassningen.
answered = {}
rows = []
for w in range(0, len(queries), a.vag):
    wave = queries[w:w + a.vag]
    res = [None] * len(wave)
    def run(j, name):
        res[j] = ask(name)
    th = [threading.Thread(target=run, args=(j, n)) for j, (_k, n) in enumerate(wave)]
    for t in th:
        t.start()
    for t in th:
        t.join()
    for j, ((k, name), (t0, t1, r)) in enumerate(zip(wave, res)):
        prev = answered.get(name)
        if name in l1:
            lager = "lager 1"
        elif name in l2:
            lager = "lager 2"
        else:
            lager = "lager 3"
        klass = "cache" if prev and prev[0] <= t0 < prev[1] else lager
        if r is None:
            rc, tc, an, ttl, ms = "tidsgräns", False, 0, None, None
        else:
            code, tc, an, ttl = parse(r)
            rc = RCODE.get(code, f"rcode {code}")
            ms = (t1 - t0) * 1000.0
            if code in (0, 3):
                life = ttl if ttl is not None else 30
                old = answered.get(name)
                if not old or t1 >= old[1]:
                    answered[name] = (t1, t1 + life)
        rows.append({"nr": w + j + 1, "vag": w // a.vag + 1, "plats": k or "", "namn": name,
                     "pahittat": int(k is None), "klass": klass, "lager": lager, "svar": rc, "tc": int(tc),
                     "antal_svar": an, "ttl": "" if ttl is None else ttl,
                     "ms": "" if ms is None else f"{ms:.3f}", "t0": f"{t0 - t_start:.3f}"})
t_total = time.monotonic() - t_start
if a.stats:
    time.sleep(2.5)  # daemonen skriver stats.json med jämna mellanrum
stats_efter = load_stats()

if a.ut:
    with open(a.ut, "w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=list(rows[0]))
        wr.writeheader()
        wr.writerows(rows)

def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, max(0, int(round(p / 100 * len(xs) + 0.5)) - 1))]

def fmt(v):
    return f"{v:.1f}" if v >= 10 else f"{v:.2f}"

n = len(rows)
print(f"frågor:        {n} i {(n + a.vag - 1) // a.vag} vågor om {a.vag}, {t_total:.1f} s")
print(f"fördelning:    Zipf över platserna 1 till {top}, påhittade {sum(r['pahittat'] for r in rows)}, frö {fro}")
print(f"tidsgräns:     {sum(1 for r in rows if r['svar'] == 'tidsgräns')} (efter {TIMEOUT:.0f} s)")
print()
print(f"{'klass':<10}{'antal':>7}{'andel':>8}{'median ms':>11}{'p95 ms':>9}{'max ms':>9}  svar")
for klass in ["lager 1", "lager 2", "lager 3", "cache"]:
    rs = [r for r in rows if r["klass"] == klass]
    if not rs:
        print(f"{klass:<10}{0:>7}")
        continue
    ms = [float(r["ms"]) for r in rs if r["ms"]]
    kod = {}
    for r in rs:
        kod[r["svar"]] = kod.get(r["svar"], 0) + 1
    koder = ", ".join(f"{k} {v}" for k, v in sorted(kod.items(), key=lambda x: -x[1]))
    if ms:
        print(f"{klass:<10}{len(rs):>7}{100 * len(rs) / n:>7.1f}%{fmt(statistics.median(ms)):>11}{fmt(pct(ms, 95)):>9}{fmt(max(ms)):>9}  {koder}")
    else:
        print(f"{klass:<10}{len(rs):>7}{100 * len(rs) / n:>7.1f}%{'':>29}  {koder}")
cr = [r for r in rows if r["klass"] == "cache"]
if cr:
    print("  cache efter namnets lager: " + ", ".join(
        f"{lg} {sum(1 for r in cr if r['lager'] == lg)}" for lg in ("lager 1", "lager 2", "lager 3")))
l3 = [r for r in rows if r["klass"] == "lager 3"]
for namn, urval in (("lager 3, ur listan", [r for r in l3 if not r["pahittat"]]),
                    ("lager 3, påhittade", [r for r in l3 if r["pahittat"]])):
    ms = [float(r["ms"]) for r in urval if r["ms"]]
    if ms:
        print(f"  {namn}: {len(urval)}, median {fmt(statistics.median(ms))} ms, p95 {fmt(pct(ms, 95))} ms")
# Lager 3 över tiden: första och andra halvan av körningen.
half = n // 2
for namn, urval in (("första halvan", [r for r in l3 if r["nr"] <= half]),
                    ("andra halvan", [r for r in l3 if r["nr"] > half])):
    ms = [float(r["ms"]) for r in urval if r["ms"]]
    if ms:
        print(f"  lager 3, {namn}: {len(ms)}, median {fmt(statistics.median(ms))} ms, p95 {fmt(pct(ms, 95))} ms")
print()

if extra:
    for klass, grans in (("lager 1", L1_TRANCO_TILL), ("lager 2", L2_TRANCO_TILL)):
        rs = [r for r in rows if r["klass"] == klass and r["plats"] and r["plats"] > grans]
        ex = [r for r in rs if r["namn"] in extra]
        unika = len({r["namn"] for r in ex})
        print(f"{klass} utanför Tranco-intervallet (plats över {grans}): {len(rs)} frågor, "
              f"varav {len(ex)} ({unika} namn) står i en extra lista")
    rs = [r for r in rows if r["klass"] in ("lager 1", "lager 2") and r["namn"] in extra]
    print(f"svar ur lager 1 och 2 för ett namn i en extra lista: {len(rs)} av {n} frågor (utan cache)")
    print()

if stats_fore and stats_efter:
    print("daemonens stats.json, skillnad under körningen (lookups, varav via_cache):")
    for k in ["lager1", "lager2", "lager3", "cache", "lokalt", "fel", "vanlig-dns"]:
        f0 = stats_fore["per_layer"].get(k, {})
        f1 = stats_efter["per_layer"].get(k, {})
        d = f1.get("lookups", 0) - f0.get("lookups", 0)
        c = f1.get("via_cache", 0) - f0.get("via_cache", 0)
        print(f"  {k:<11}{d:>6}{'' if k == 'cache' else f'  (via cache {c})'}")
    print(f"  skyddade    {stats_efter['protected'] - stats_fore['protected']:>6}")
    print(f"  oskyddade   {stats_efter['unprotected'] - stats_fore['unprotected']:>6}")
EOF

exec python3 -I -c "$PROGRAM" "$@"
