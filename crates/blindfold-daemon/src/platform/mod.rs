//! Det som skiljer mellan operativsystemen i tjänsten (etapp 6): stopp och
//! statistikens nyckel.
//!
//! Stoppet har en enda väg oavsett vad som begär det:
//!
//! 1. [`prepare_stop`] anropas först i `main`, innan någon tråd finns. På
//!    Unix blockeras SIGTERM och SIGINT i alla trådar. På Windows fångas
//!    Ctrl-C och Ctrl-Break när tjänsten kör i ett konsolfönster.
//! 2. [`wait_for_stop`] väntar tills ett stopp begärs och ger orsaken, till
//!    exempel `"SIGTERM"`. På Unix startar den tråden som tar signalerna med
//!    `sigwait`.
//! 3. [`request_stop`] begär stoppet. Signaltråden och konsolens hanterare
//!    anropar den, och på Windows anropar tjänstens kontrollhanterare den
//!    högst en gång ([`service::ServiceStop`]). Den första begäran lämnas
//!    till [`wait_for_stop`]; nästa avslutar processen direkt med slutkod 0.
//! 4. `run` stoppar tjänsten och jobben med [`stop_within`] och returnerar
//!    efter högst [`STOP_LIMIT`], också när ett uppslag fortfarande hänger.
//!    Processen avslutas aldrig mitt i `run`, så att tjänstens omslag på
//!    Windows hinner rapportera att tjänsten har stoppat.
//!
//! [`open_stats`] öppnar statistiken på det sätt som systemet tillåter: på
//! Linux med nyckeln i runtime-katalogen (tmpfs, `0600`), på Windows och
//! macOS (som saknar tmpfs) med nyckeln bara i minnet.
//!
//! På macOS binder launchd port 53 åt daemonen (`--launchd`, se
//! `launchd_sockets`), och `pair_sockets` (Unix) gör om de överlämnade
//! uttagen till par av UDP och TCP på samma loopbackadress.

use crate::log;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

pub mod service;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

#[cfg(not(unix))]
mod windows;
#[cfg(not(unix))]
pub use windows::*;

#[cfg(target_os = "macos")]
mod launchd;
#[cfg(target_os = "macos")]
pub use launchd::launchd_sockets;

#[cfg(windows)]
pub mod scm;
#[cfg(windows)]
pub use scm::{run_as_service, SERVICE_NAME};

/// Den längsta tid tjänsten och jobben får för att stoppa efter den första
/// stoppbegäran. Ett uppslag i lager 2 kan vänta mycket längre på sin
/// server; efter gränsen returnerar `run` ändå.
pub const STOP_LIMIT: Duration = Duration::from_secs(15);

/// En stoppbegäran som kan komma från vilken tråd som helst och som bara
/// räknas första gången.
pub struct StopGate {
    cause: Mutex<Option<&'static str>>,
    requested: Condvar,
}

impl Default for StopGate {
    fn default() -> Self {
        Self::new()
    }
}

impl StopGate {
    pub const fn new() -> Self {
        StopGate { cause: Mutex::new(None), requested: Condvar::new() }
    }

    /// Begär stoppet med orsaken `cause`. Ger `true` för den första
    /// begäran, som väcker [`StopGate::wait`], och `false` när stoppet
    /// redan var begärt (då händer inget mer).
    pub fn request(&self, cause: &'static str) -> bool {
        let mut c = self.cause.lock().unwrap_or_else(|e| e.into_inner());
        if c.is_some() {
            return false;
        }
        *c = Some(cause);
        self.requested.notify_all();
        true
    }

    /// Väntar på den första begäran och ger dess orsak.
    pub fn wait(&self) -> &'static str {
        let mut c = self.cause.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(cause) = *c {
                return cause;
            }
            c = self.requested.wait(c).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Processens stoppbegäran.
static STOP: StopGate = StopGate::new();

/// Begär att tjänsten stoppar. `cause` står i journalen som
/// "`cause` mottagen, stoppar" och får inte innehålla något namn. Den första
/// begäran väcker [`wait_for_stop`] och returnerar direkt. Varje senare
/// begäran avslutar processen direkt med slutkod 0, som en andra signal på
/// Unix. Kan anropas från vilken tråd som helst, även före
/// [`wait_for_stop`]. Windows tjänsthanterare går via
/// [`service::ServiceStop`], som anropar den här högst en gång.
pub fn request_stop(cause: &'static str) {
    if !STOP.request(cause) {
        log(&format!("{cause} mottagen igen, avslutar direkt"));
        std::process::exit(0);
    }
}

/// Väntar på den första begäran från [`request_stop`] och ger dess orsak.
fn wait_for_request() -> &'static str {
    STOP.wait()
}

/// Kör `stop` i en egen tråd och väntar högst `limit`. Ger `Ok(true)` när
/// stoppet blev klart i tid och `Ok(false)` när tiden tog slut; tråden
/// lämnas då kvar och processen avslutas när `main` returnerar.
pub fn stop_within(limit: Duration, stop: impl FnOnce() + Send + 'static) -> Result<bool, String> {
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("bf-stop".into())
        .spawn(move || {
            stop();
            let _ = done_tx.send(());
        })
        .map_err(|e| format!("kunde inte starta en tråd: {e}"))?;
    Ok(done_rx.recv_timeout(limit).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// En begäran före väntan går inte förlorad. Stoppet är globalt för
    /// processen, så bara ett test här; en andra begäran avslutar processen
    /// och prövas genom tjänsten (tests/jobs.rs på Linux).
    #[test]
    fn the_first_request_reaches_the_waiter_from_any_thread() {
        std::thread::spawn(|| request_stop("provstopp")).join().unwrap();
        assert_eq!(wait_for_request(), "provstopp");
        // Väntan efter stoppet svarar direkt med samma orsak.
        assert_eq!(wait_for_request(), "provstopp");
    }

    /// Bara den första begäran räknas och väcker väntan; nästa säger att
    /// stoppet redan är begärt, utan att avsluta processen.
    #[test]
    fn a_gate_takes_only_the_first_request() {
        static GATE: StopGate = StopGate::new();
        let waiter = std::thread::spawn(|| GATE.wait());
        std::thread::sleep(Duration::from_millis(50));
        assert!(GATE.request("först"));
        assert!(!GATE.request("sedan"));
        assert_eq!(waiter.join().unwrap(), "först");
        assert_eq!(GATE.wait(), "först");
    }

    /// Ett stopp som hänger ger `false` när tiden är slut, och funktionen
    /// returnerar då i stället för att avsluta processen.
    #[test]
    fn stop_within_returns_after_the_limit() {
        let t = Instant::now();
        let done = stop_within(Duration::from_millis(200), || std::thread::sleep(Duration::from_secs(5))).unwrap();
        assert!(!done);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        let done = stop_within(Duration::from_secs(5), || ()).unwrap();
        assert!(done);
    }

    #[test]
    fn the_limit_is_15_s() {
        assert_eq!(STOP_LIMIT, Duration::from_secs(15));
    }
}
