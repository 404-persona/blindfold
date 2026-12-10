#!/usr/bin/env python3
"""Skriver TREDJEPART.txt: licenserna för allt som byggs in i klientens program.

Programmen blindfold-daemon och blindfold innehåller Rust-bibliotek från
crates.io, Rusts eget standardbibliotek och C++-biblioteken som Bazel bygger
i native/ (HintlessPIR och dess beroenden). Licenserna för dem kräver att
licenstexten följer med när programmen sprids. Skriptet samlar texterna:

- Rust-biblioteken: alla paket som blindfold-daemon och blindfold-cli
  beror på för målet (bara vanliga beroenden, inte bygg- och testberoenden),
  enligt `cargo metadata`. Licensfilerna läses ur paketens källkataloger.
- Rusts standardbibliotek: licensfilerna i verktygskedjans sysroot.
- C++-biblioteken: licensfilerna i Bazels externa kataloger, för listan
  NATIVE nedan. Med --kontrollera-bazel jämförs listan med vad
  //capi:bf_pir_client_static faktiskt beror på, och skriptet stannar om ett
  bibliotek saknas i listan.
- --extra NAMN=FIL lägger till fler texter, till exempel zigs libc++ i
  Windows-bygget.

Skriptet stannar om något paket saknar licensfil, så att paketet aldrig
byggs med en ofullständig fil.

Användning:
  python3 -I scripts/tredjepart.py --ut TREDJEPART.txt [--target TRIPPEL]
      [--bazel-bas KATALOG] [--kontrollera-bazel] [--extra NAMN=FIL ...]
"""

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys

ROT = pathlib.Path(__file__).resolve().parent.parent
RÖTTER = ("blindfold-daemon", "blindfold-cli")
# Bazel-modulerna som länkas in i libbf_pir_client_static.a, enligt
# `bazel query 'kind("cc_library", deps(//capi:bf_pir_client_static))'`
# (namnet som syns i frågan -> katalogen under output_base/external).
NATIVE = {
    "hintless_pir": "hintless_pir+",
    "com_github_google_shell-encryption": "shell-encryption+",
    "com_google_absl": "abseil-cpp+",
    "boringssl": "boringssl+",
    "com_github_gflags_gflags": "gflags+",
    "com_github_google_glog": "glog+",
    "com_github_google_highway": "highway+",
    "com_github_tink_crypto_tink_cc": "tink_cc+",
    "eigen": "eigen+",
    "protobuf": "protobuf+",
}
# Bazels egna regler, som inte ger någon kod i biblioteket.
NATIVE_UTAN_KOD = {"bazel_tools", "rules_cc", "platforms", ""}
# Licenserna i standardbiblioteket enligt COPYRIGHT-library.html.
RUST_LICENSER = ("MIT.txt", "Apache-2.0.txt", "LLVM-exception.txt", "BSD-2-Clause.txt", "Unicode-3.0.txt")
LICENSMÖNSTER = re.compile(r"^(licen[cs]e|copying|notice|unlicense|copyright)", re.I)


def fel(text):
    print(f"tredjepart: {text}", file=sys.stderr)
    sys.exit(1)


def licensfiler(katalog):
    k = pathlib.Path(katalog)
    if not k.is_dir():
        return []
    return sorted(p for p in k.iterdir() if p.is_file() and LICENSMÖNSTER.match(p.name))


def läs(p):
    return p.read_text(encoding="utf-8", errors="replace").rstrip() + "\n"


def bazel():
    return os.environ.get("BLINDFOLD_BAZEL") or str(pathlib.Path.home() / ".local/bin/bazelisk")


def rust_paket(target):
    cmd = ["cargo", "metadata", "--format-version", "1", "--locked"]
    if target:
        cmd += ["--filter-platform", target]
    d = json.loads(subprocess.run(cmd, cwd=ROT, check=True, capture_output=True, text=True).stdout)
    paket = {p["id"]: p for p in d["packages"]}
    noder = {n["id"]: n for n in d["resolve"]["nodes"]}
    kö = [p["id"] for p in d["packages"] if p["name"] in RÖTTER and p["source"] is None]
    if len(kö) != len(RÖTTER):
        fel("hittade inte blindfold-daemon och blindfold-cli i cargo metadata")
    sett = set()
    while kö:
        i = kö.pop()
        if i in sett:
            continue
        sett.add(i)
        for dep in noder[i]["deps"]:
            if any(k["kind"] is None for k in dep["dep_kinds"]):
                kö.append(dep["pkg"])
    ut = [paket[i] for i in sett if paket[i]["source"] is not None]
    return sorted(ut, key=lambda p: (p["name"], p["version"]))


def kontrollera_bazel():
    r = subprocess.run(
        [bazel(), "query", "--noshow_progress", 'kind("cc_library", deps(//capi:bf_pir_client_static))'],
        cwd=ROT / "native", check=True, capture_output=True, text=True,
    )
    repon = {re.sub(r"^@+", "", rad.split("//")[0]).rstrip("+") for rad in r.stdout.splitlines() if rad.strip()}
    okända = sorted(repon - set(NATIVE) - NATIVE_UTAN_KOD)
    if okända:
        fel("biblioteket beror på moduler som saknas i NATIVE: " + ", ".join(okända))


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--ut", required=True)
    a.add_argument("--target")
    a.add_argument("--bazel-bas", help="Bazels output_base för native/ (standard: bazel info output_base)")
    a.add_argument("--kontrollera-bazel", action="store_true")
    a.add_argument("--extra", action="append", default=[], metavar="NAMN=FIL")
    arg = a.parse_args()

    delar = [
        "Licenser för programvara från andra som ingår i Blindfolds program\n"
        "Third-party licenses for software included in the Blindfold programs\n"
        "\nBlindfold själv har licensen AGPL-3.0, se LICENSE.\n"
    ]

    for p in rust_paket(arg.target):
        filer = licensfiler(pathlib.Path(p["manifest_path"]).parent)
        if not filer:
            fel(f"{p['name']} {p['version']} saknar licensfil ({p.get('license')})")
        delar.append(f"\n{'=' * 78}\nRust: {p['name']} {p['version']} ({p.get('license') or 'okänd'})\n{p.get('repository') or ''}\n")
        for f in filer:
            delar.append(f"\n--- {f.name} ---\n{läs(f)}")

    rustc = os.environ.get("RUSTC") or "rustc"
    sysroot = subprocess.run([rustc, "--print", "sysroot"], cwd=ROT, check=True, capture_output=True, text=True).stdout.strip()
    rustdoc = pathlib.Path(sysroot) / "share/doc/rust"
    # Äldre verktygskedjor har LICENSE-MIT och LICENSE-APACHE, nyare en
    # katalog licenses/ med en fil per licens som standardbiblioteket använder.
    rustfiler = [f for f in licensfiler(rustdoc) if f.name.upper().startswith("LICENSE")]
    rustfiler += [rustdoc / "licenses" / n for n in RUST_LICENSER if (rustdoc / "licenses" / n).is_file()]
    if not rustfiler:
        fel(f"hittade inte Rusts licensfiler i {rustdoc}")
    delar.append(f"\n{'=' * 78}\nRust: standardbiblioteket (MIT OR Apache-2.0, med delar under BSD-2-Clause, Unicode-3.0 och Apache-2.0 WITH LLVM-exception)\n")
    for f in rustfiler:
        delar.append(f"\n--- {f.name} ---\n{läs(f)}")

    if arg.kontrollera_bazel:
        kontrollera_bazel()
    bas = arg.bazel_bas or subprocess.run(
        [bazel(), "info", "output_base"], cwd=ROT / "native", check=True, capture_output=True, text=True
    ).stdout.strip()
    for namn, katalog in sorted(NATIVE.items(), key=lambda x: x[1]):
        filer = licensfiler(pathlib.Path(bas) / "external" / katalog)
        if not filer:
            fel(f"{katalog} saknar licensfil i {bas}/external (bygg native/ först)")
        delar.append(f"\n{'=' * 78}\nC++: {katalog.rstrip('+')}\n")
        for f in filer:
            delar.append(f"\n--- {f.name} ---\n{läs(f)}")

    for e in arg.extra:
        namn, _, fil = e.partition("=")
        if not fil or not pathlib.Path(fil).is_file():
            fel(f"--extra {e}: filen finns inte")
        delar.append(f"\n{'=' * 78}\n{namn}\n\n{läs(pathlib.Path(fil))}")

    pathlib.Path(arg.ut).write_text("".join(delar), encoding="utf-8")
    print(f"tredjepart: skrev {arg.ut}")


if __name__ == "__main__":
    main()
