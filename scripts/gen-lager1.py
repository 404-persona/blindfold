#!/usr/bin/env python3
"""Generates synthetic layer 1 name lists for the measurements in docs/etapp2-RESULTAT.md.

Run it isolated and deterministic:

    python3 -I scripts/gen-lager1.py --kind random --n 100000 --seed 1 --out "$TMPDIR/lager1"

It writes namn1.csv (version 1) and namn2.csv (version 2: 0.5 % of the names removed and
1 % given new addresses). Format: name,ttl,a1;a2,aaaa1;aaaa2. Addresses are documentation
addresses only.

--kind running      s{i}.synthetic.test, 32 random bits per IPv6 address
--kind random       6 to 13 random characters under .example, .test or .invalid, 32 random bits
                    per IPv6 address (the main case in the results)
--kind random-full  as random, but 96 random bits per IPv6 address (pessimistic size bound)
"""
import argparse
import os
import random
import string

V4_NETS = ["192.0.2", "198.51.100", "203.0.113"]
TLDS = ["example", "test", "invalid"]
ALPHABET = string.ascii_lowercase + string.digits


def addrs(rng, bits):
    a = ";".join(
        "%s.%d" % (rng.choice(V4_NETS), rng.randint(1, 254)) for _ in range(rng.randint(1, 2))
    )
    out = []
    for _ in range(rng.randint(1, 2)):
        tail = rng.getrandbits(bits)
        groups = []
        for _ in range(bits // 16):
            groups.append("%x" % (tail & 0xFFFF))
            tail >>= 16
        # 96 bits fill all six remaining groups, so no "::" there
        prefix = "2001:db8:" if bits == 96 else "2001:db8::"
        out.append(prefix + ":".join(reversed(groups)))
    return a, ";".join(out)


def make_names(rng, kind, n):
    if kind == "running":
        return ["s%d.synthetic.test" % i for i in range(n)]
    names = set()
    while len(names) < n:
        label = "".join(rng.choice(ALPHABET) for _ in range(rng.randint(6, 13)))
        names.add("%s.%s" % (label, rng.choice(TLDS)))
    return sorted(names)


def write(path, rows):
    with open(path, "w") as f:
        for name, ttl, a, aaaa in rows:
            f.write("%s,%d,%s,%s\n" % (name, ttl, a, aaaa))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--kind", choices=["running", "random", "random-full"], default="random")
    p.add_argument("--n", type=int, default=100000)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--out", required=True)
    o = p.parse_args()
    rng = random.Random(o.seed)
    bits = 96 if o.kind == "random-full" else 32
    names = make_names(rng, o.kind, o.n)
    rows = [(n, 300, *addrs(rng, bits)) for n in names]
    os.makedirs(o.out, exist_ok=True)
    write(os.path.join(o.out, "namn1.csv"), rows)
    v2 = list(rows)
    rng.shuffle(v2)
    v2 = v2[: len(v2) - len(v2) // 200]  # 0.5 % removed
    for i in rng.sample(range(len(v2)), len(v2) // 100):  # 1 % new addresses
        v2[i] = (v2[i][0], 300, *addrs(rng, bits))
    v2.sort()
    write(os.path.join(o.out, "namn2.csv"), v2)
    print("skrev %d namn till %s/namn1.csv och %d till namn2.csv" % (len(rows), o.out, len(v2)))


if __name__ == "__main__":
    main()
