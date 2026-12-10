//! In-process timing of layer 1: `LocalStore::from_verified` and `lookup_local`.
//!
//! ```text
//! cargo run --release -p blindfold-core --example time_local -- \
//!     <snapshot.bfs> <pubkey hex> <names.csv>
//! ```
//!
//! `names.csv` supplies the names to look up (first column of each line, `#` lines skipped).
//! Prints the median of 11 loads and the median of 11 rounds of 100 000 lookups, per lookup.
use blindfold_core::{lookup_local, LocalStore};
use std::time::Instant;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    v[v.len() / 2]
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() != 3 {
        eprintln!("användning: time_local <snapshot.bfs> <publik nyckel hex> <namn.csv>");
        std::process::exit(1);
    }
    let bytes = std::fs::read(&a[0]).expect("läsa ögonblicksbilden");
    let pk: [u8; 32] = hex::decode(a[1].trim()).expect("hex").try_into().expect("32 byte");
    let names: Vec<String> = std::fs::read_to_string(&a[2])
        .expect("läsa namnfilen")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| l.split(',').next().map(str::to_string))
        .collect();
    assert!(!names.is_empty(), "inga namn");

    let mut loads = Vec::new();
    let mut store = None;
    for _ in 0..11 {
        let t = Instant::now();
        let s = LocalStore::from_verified(&bytes, &pk, None).expect("ögonblicksbilden klarade inte kontrollen");
        loads.push(t.elapsed().as_secs_f64() * 1000.0);
        store = Some(s);
    }
    let store = store.unwrap();
    println!("poster:                 {}", store.len());
    println!("inläsning och kontroll: {:.1} ms (median av 11)", median(loads));

    let mut rounds = Vec::new();
    let mut hits = 0usize;
    for _ in 0..11 {
        let t = Instant::now();
        hits = 0;
        for i in 0..100_000 {
            if lookup_local(&store, &names[i % names.len()]).is_some() {
                hits += 1;
            }
        }
        rounds.push(t.elapsed().as_secs_f64() * 1e6 / 100_000.0);
    }
    println!("träffar i sista omgången: {hits} av 100000");
    println!("ett uppslag:            {:.2} µs (median av 11 omgångar om 100 000)", median(rounds));
}
