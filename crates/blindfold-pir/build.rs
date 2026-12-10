//! Builds (or locates) the static C++ PIR client and links it.
//!
//! - `BLINDFOLD_PIR_LIB_DIR`: directory holding `libbf_pir_client_static.a`;
//!   skips Bazel (CI and cross builds supply a prebuilt library).
//! - `BLINDFOLD_BAZEL`: path to bazelisk (default `~/.local/bin/bazelisk`).
//!
//! For `wasm32-unknown-emscripten` (the browser test page) Bazel builds the
//! same library with `--config=wasm` (Emscripten, see `native/.bazelrc`), and
//! nothing else is linked here: em++ adds libc++ in the final link
//! (`scripts/bygg-wasm.sh`).
//!
//! För `x86_64-pc-windows-gnu` (etapp 6) bygger Bazel samma bibliotek med
//! `--config=windows`, alltså zig som C- och C++-kompilator för
//! `x86_64-windows-gnu`. Den slutliga länkningen görs med `cargo zigbuild`,
//! så zig lägger till sin libc++ (se `docs/etapp6-verktyg.md`).
//!
//! - `BLINDFOLD_PIR_PORTABEL=1`: Linux utan `--copt=-march=native` och med
//!   libstdc++ inbyggd statiskt, för släppbyggen som ska gå på andra datorer
//!   (Highway väljer SIMD-nivå medan programmet kör, som på Windows). Utan variabeln byggs Linux som förut,
//!   för den egna processorn.
//!
//! För macOS (`*-apple-darwin`) bygger Bazel på en Mac med samma arkitektur
//! som målet, med datorns egen clang (Xcode eller Command Line Tools). Aldrig
//! `-march=native`: filerna ska gå på andra Mac-datorer och slås ihop till en
//! universell fil med `lipo`. `MACOSX_DEPLOYMENT_TARGET` (standard 11.0, som
//! Rust har för `aarch64-apple-darwin`) blir `-mmacosx-version-min`, så att
//! C++-delen och Rust-delen gäller samma lägsta macOS. C++-biblioteket heter
//! libc++ på macOS (libstdc++ finns inte där sedan Xcode 10), och libm,
//! libpthread och libdl ingår i libSystem, som alltid länkas.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=BLINDFOLD_PIR_LIB_DIR");
    println!("cargo:rerun-if-env-changed=BLINDFOLD_BAZEL");
    println!("cargo:rerun-if-env-changed=BLINDFOLD_PIR_PORTABEL");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");

    let lib_dir = match std::env::var("BLINDFOLD_PIR_LIB_DIR") {
        Ok(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => build_with_bazel(),
    };
    println!(
        "cargo:rerun-if-changed={}",
        lib_dir.join("libbf_pir_client_static.a").display()
    );
    if !lib_dir.join("libbf_pir_client_static.a").exists() {
        panic!(
            "libbf_pir_client_static.a not found in {}",
            lib_dir.display()
        );
    }

    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=bf_pir_client_static");
    if is_emscripten() {
        return;
    }
    if is_windows() {
        // zig länkar libc++ (med libc++abi och libunwind) när den ser -lc++.
        // Resten är Windows egna bibliotek som beroendena anropar.
        for lib in ["c++", "advapi32", "bcrypt", "dbghelp", "ws2_32"] {
            println!("cargo:rustc-link-lib=dylib={lib}");
        }
        return;
    }
    if is_macos() {
        println!("cargo:rustc-link-lib=dylib=c++");
        return;
    }
    if portable() {
        // Släppbygget: libstdc++ byggs in statiskt, så att programmen inte
        // kräver en nyare libstdc++ än den som finns på användarens dator
        // (byggmaskinen kan ha en nyare än distributionen). Det är samma
        // libstdc++.a som clang++ använde när Bazel byggde biblioteket.
        let a = static_libstdcxx();
        println!("cargo:rustc-link-search=native={}", a.parent().unwrap().display());
        println!("cargo:rustc-link-lib=static=stdc++");
        for lib in ["m", "pthread", "dl"] {
            println!("cargo:rustc-link-lib=dylib={lib}");
        }
        return;
    }
    for lib in ["stdc++", "m", "pthread", "dl"] {
        println!("cargo:rustc-link-lib=dylib={lib}");
    }
}

/// `libstdc++.a` as `clang++ -print-file-name` finds it.
fn static_libstdcxx() -> PathBuf {
    let out = Command::new("clang++")
        .arg("-print-file-name=libstdc++.a")
        .output()
        .expect("blindfold-pir: clang++ -print-file-name gick inte att köra");
    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    if !p.is_absolute() || !p.is_file() {
        panic!(
            "blindfold-pir: BLINDFOLD_PIR_PORTABEL=1 kräver libstdc++.a (paketet libstdc++-dev \
             eller g++), clang++ hittade {}",
            p.display()
        );
    }
    p
}

fn is_emscripten() -> bool {
    std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "emscripten")
}

fn is_windows() -> bool {
    std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "windows")
}

fn is_macos() -> bool {
    std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "macos")
}

/// `BLINDFOLD_PIR_PORTABEL=1`: no `-march=native` on Linux.
fn portable() -> bool {
    std::env::var("BLINDFOLD_PIR_PORTABEL").is_ok_and(|v| v == "1")
}

/// The lowest macOS the C++ part is built for: `MACOSX_DEPLOYMENT_TARGET`,
/// else 11.0. Only digits and dots, since it goes into a compiler flag.
fn macos_min() -> String {
    let v = std::env::var("MACOSX_DEPLOYMENT_TARGET").unwrap_or_default();
    if v.is_empty() {
        return "11.0".into();
    }
    if !v.starts_with(|c: char| c.is_ascii_digit()) || !v.chars().all(|c| c.is_ascii_digit() || c == '.') {
        panic!("MACOSX_DEPLOYMENT_TARGET ska vara ett versionsnummer som 11.0, inte {v:?}");
    }
    v
}

fn build_with_bazel() -> PathBuf {
    let target = std::env::var("TARGET").unwrap_or_default();
    let host = std::env::var("HOST").unwrap_or_default();
    if target != host && !is_emscripten() && target != "x86_64-pc-windows-gnu" {
        if is_macos() {
            // Bazel's own C++ toolchain on a Mac builds for the Mac's own
            // architecture only, and dependencies such as BoringSSL pick
            // their assembly by the target platform's CPU.
            panic!(
                "blindfold-pir: {target} byggs på en Mac med samma arkitektur ({host} här). \
                 Bygg x86_64-apple-darwin och aarch64-apple-darwin var för sig på var sin Mac \
                 och slå ihop programmen med lipo, eller sätt BLINDFOLD_PIR_LIB_DIR till en \
                 katalog med ett färdigt libbf_pir_client_static.a för {target}"
            );
        }
        panic!(
            "blindfold-pir: building for {target} on {host} is not supported yet; \
             set BLINDFOLD_PIR_LIB_DIR to a directory with a prebuilt \
             libbf_pir_client_static.a for that target"
        );
    }

    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let native = manifest.join("../../native");
    for dir in ["capi", "params", "wire", "patches"] {
        println!("cargo:rerun-if-changed={}", native.join(dir).display());
    }
    for file in ["BUILD", "MODULE.bazel", ".bazelrc"] {
        println!("cargo:rerun-if-changed={}", native.join(file).display());
    }

    let bazel = std::env::var("BLINDFOLD_BAZEL").unwrap_or_else(|_| {
        let home = std::env::var("HOME").expect("HOME is not set");
        format!("{home}/.local/bin/bazelisk")
    });
    let macos_flag = if is_macos() { format!("--copt=-mmacosx-version-min={}", macos_min()) } else { String::new() };
    let flags: &[&str] = if is_emscripten() {
        &[
            "-c",
            "opt",
            "--config=wasm",
            "--copt=-Wno-c2y-extensions",
            "--copt=-Wno-deprecated-pragma",
        ]
    } else if is_windows() {
        // Ingen -march=native: filen ska gå på andra datorer. Highway väljer
        // SIMD-nivå medan programmet kör.
        &["-c", "opt", "--config=windows", "--copt=-Wno-c2y-extensions"]
    } else if is_macos() {
        // Ingen -march=native (en universell fil för alla Mac-datorer) och
        // ingen --config=static: den är bara --force_pic, som .bazelrc redan
        // sätter för alla byggen, och på macOS är all kod PIC ändå. Apples
        // clang kan sakna -Wc2y-extensions, därav -Wno-unknown-warning-option.
        &[
            "-c",
            "opt",
            "--copt=-Wno-unknown-warning-option",
            "--copt=-Wno-c2y-extensions",
            macos_flag.as_str(),
        ]
    } else if portable() {
        &["-c", "opt", "--copt=-Wno-c2y-extensions", "--config=static"]
    } else {
        &[
            "-c",
            "opt",
            "--copt=-march=native",
            "--copt=-Wno-c2y-extensions",
            "--config=static",
        ]
    };
    let status = Command::new(&bazel)
        .current_dir(&native)
        .env("CC", "clang")
        .env("CXX", "clang++")
        .args(["build", "--jobs=8"])
        .args(flags)
        .arg("//capi:bf_pir_client_static")
        .status()
        .unwrap_or_else(|e| panic!("could not run Bazel at {bazel} (set BLINDFOLD_BAZEL): {e}"));
    if !status.success() {
        panic!("Bazel build of //capi:bf_pir_client_static failed");
    }
    if is_emscripten() || is_windows() {
        // The convenience symlink follows the last build; ask Bazel where this
        // configuration put the archive (`bazel info` cannot resolve the
        // platform label of --config=wasm).
        let out = Command::new(&bazel)
            .current_dir(&native)
            .args(["cquery", "--output=files"])
            .args(flags)
            .arg("//capi:bf_pir_client_static")
            .stderr(std::process::Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("could not run Bazel at {bazel}: {e}"));
        assert!(
            out.status.success(),
            "bazel cquery of the wasm archive failed"
        );
        let files = String::from_utf8(out.stdout).expect("cquery output is not UTF-8");
        let archive = files
            .lines()
            .find(|l| l.ends_with("libbf_pir_client_static.a") || l.ends_with("bf_pir_client_static.lib"))
            .expect("cquery did not list the static archive");
        // The cquery path is relative to the execution root of the output
        // base this Bazel uses. Do not go through native/bazel-out: a build
        // with its own --output_base and --symlink_prefix=/ (bygg-wasm.sh
        // --rent) leaves that link pointing at the ordinary base.
        let out = Command::new(&bazel)
            .current_dir(&native)
            .args(["info", "execution_root"])
            .stderr(std::process::Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("could not run Bazel at {bazel}: {e}"));
        assert!(out.status.success(), "bazel info execution_root failed");
        let root = String::from_utf8(out.stdout).expect("bazel info output is not UTF-8");
        let root = PathBuf::from(root.trim());
        assert!(
            root.is_absolute(),
            "bazel info execution_root is not absolute"
        );
        let archive = root.join(archive);
        if archive.extension().is_some_and(|e| e == "lib") {
            // zig-verktygskedjan döper arkivet som MSVC (`.lib`), men rustc
            // letar efter `lib*.a` för windows-gnu: en kopia i OUT_DIR.
            println!("cargo:rerun-if-changed={}", archive.display());
            // Kopian görs bara om när arkivet är nyare, annars körs skriptet
            // om vid varje bygge. Bazels utfiler är skrivskyddade och copy tar
            // med rättigheterna, så en gammal kopia tas bort först.
            let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
            let copy = out.join("libbf_pir_client_static.a");
            let mtime = |p: &PathBuf| std::fs::metadata(p).and_then(|m| m.modified()).ok();
            if mtime(&copy).is_none() || mtime(&copy) < mtime(&archive) {
                let _ = std::fs::remove_file(&copy);
                std::fs::copy(&archive, &copy)
                    .unwrap_or_else(|e| panic!("could not copy {}: {e}", archive.display()));
            }
            return out;
        }
        return archive.parent().unwrap().to_path_buf();
    }
    native.join("bazel-bin/capi")
}
