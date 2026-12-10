//! Prints DNS stamps and a lager3.json for the local test environment.
//!
//!   bf-stamp relay ADDR
//!   bf-stamp list --relay STAMP --resolver STAMP [--odoh-config BASE64]

use blindfold_testenv::{dnscrypt_relay_stamp, lager3_json_pinned, need, opt};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("relay") => println!("{}", dnscrypt_relay_stamp(args.get(1).expect("ADDR"))),
        Some("list") => println!(
            "{}",
            lager3_json_pinned(&need(&args, "--relay"), &need(&args, "--resolver"), opt(&args, "--odoh-config").as_deref())
        ),
        _ => {
            eprintln!("användning: bf-stamp relay ADDR | bf-stamp list --relay STAMP --resolver STAMP");
            std::process::exit(2);
        }
    }
}
