//! Tjänsthanterarens stoppbegäran, oberoende av Windows så att den går
//! att pröva på Linux.
//!
//! Windows tjänsthanterare kan skicka både `Stop` och `Shutdown` (och samma
//! begäran flera gånger). [`ServiceStop`] gör om dem till högst en
//! stoppbegäran: först rapporteras `StopPending`, sedan anropas
//! [`super::request_stop`]. En andra begäran skulle annars avsluta
//! processen direkt, och det ser ut som en krasch för tjänsthanteraren.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Väntetiden som rapporteras med `StopPending`. Längre än
/// [`super::STOP_LIMIT`], så att tjänsthanteraren väntar tills `run` har
/// returnerat även när stoppet tar hela tiden.
pub const STOP_WAIT_HINT: Duration = Duration::from_secs(25);

/// När vakten efter en stoppbegäran avslutar processen om `run` inte har
/// returnerat. Efter [`super::STOP_LIMIT`] (som `run` själv håller när
/// tjänsten redan lyssnar) och minst 5 s före [`STOP_WAIT_HINT`]. Vakten
/// behövs för ett stopp under starten: där verkställs begäran först när
/// tjänsten lyssnar, och hämtningen av versionshuvudet kan ta minuter.
pub const STOP_GUARD: Duration = Duration::from_secs(18);

/// Orsaken i journalen när tjänsthanteraren ber tjänsten stoppa.
pub const CAUSE_STOP: &str = "stoppbegäran från tjänsthanteraren";
/// Orsaken i journalen när datorn stängs av.
pub const CAUSE_SHUTDOWN: &str = "avstängning av datorn";

/// En kontrollhändelse från tjänsthanteraren, de som tjänsten bryr sig om.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    Stop,
    Shutdown,
    Interrogate,
    Other,
}

/// Svaret till tjänsthanteraren.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Handled,
    NotImplemented,
}

/// Håller reda på om stoppet redan är begärt.
pub struct ServiceStop {
    sent: AtomicBool,
}

impl Default for ServiceStop {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceStop {
    pub const fn new() -> Self {
        ServiceStop { sent: AtomicBool::new(false) }
    }

    /// Om stoppet har begärts.
    pub fn requested(&self) -> bool {
        self.sent.load(Ordering::SeqCst)
    }

    /// Hanterar en händelse. Vid den första `Stop` eller `Shutdown` anropas
    /// `stop_pending` (rapporten `StopPending`) och därefter `request` med
    /// orsaken. Senare `Stop` och `Shutdown` besvaras som hanterade utan att
    /// något mer händer.
    pub fn on_control(&self, c: Control, stop_pending: impl FnOnce(), request: impl FnOnce(&'static str)) -> Reply {
        match c {
            Control::Stop | Control::Shutdown => {
                if !self.sent.swap(true, Ordering::SeqCst) {
                    stop_pending();
                    request(if c == Control::Stop { CAUSE_STOP } else { CAUSE_SHUTDOWN });
                }
                Reply::Handled
            }
            Control::Interrogate => Reply::Handled,
            Control::Other => Reply::NotImplemented,
        }
    }
}

/// Om tjänsten ska rapportera att den stoppade utan fel (slutkod 0) när
/// `run` har returnerat. Ett fel efter en begärd stopp räknas inte som fel:
/// annars startar tjänsthanteraren om en tjänst som skulle stoppa.
pub fn stopped_cleanly(run_ok: bool, stop_requested: bool) -> bool {
    run_ok || stop_requested
}

/// Vem som rapporterar `Stopped`: `service_main` när `run` har returnerat,
/// eller vakten efter [`STOP_GUARD`]. Bara den som tar rapporten först.
pub struct Finish {
    done: AtomicBool,
}

impl Default for Finish {
    fn default() -> Self {
        Self::new()
    }
}

impl Finish {
    pub const fn new() -> Self {
        Finish { done: AtomicBool::new(false) }
    }

    /// `true` för den första som anropar.
    pub fn claim(&self) -> bool {
        !self.done.swap(true, Ordering::SeqCst)
    }
}

/// Startar vakten: efter `after` anropas `on_timeout` om ingen annan har
/// tagit `finish` dessförinnan.
pub fn spawn_guard(after: Duration, finish: &'static Finish, on_timeout: impl FnOnce() + Send + 'static) -> Result<(), String> {
    std::thread::Builder::new()
        .name("bf-stop-guard".into())
        .spawn(move || {
            std::thread::sleep(after);
            if finish.claim() {
                on_timeout();
            }
        })
        .map(|_| ())
        .map_err(|e| format!("kunde inte starta en tråd: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn send(s: &ServiceStop, c: Control, log: &RefCell<Vec<String>>) -> Reply {
        s.on_control(c, || log.borrow_mut().push("StopPending".into()), |cause| log.borrow_mut().push(cause.into()))
    }

    #[test]
    fn stop_and_shutdown_give_one_request_after_stop_pending() {
        let s = ServiceStop::new();
        let log = RefCell::new(Vec::new());
        assert_eq!(send(&s, Control::Stop, &log), Reply::Handled);
        assert_eq!(send(&s, Control::Shutdown, &log), Reply::Handled);
        assert_eq!(send(&s, Control::Stop, &log), Reply::Handled);
        assert_eq!(*log.borrow(), vec!["StopPending".to_string(), CAUSE_STOP.to_string()]);
    }

    #[test]
    fn shutdown_first_names_the_shutdown() {
        let s = ServiceStop::new();
        let log = RefCell::new(Vec::new());
        send(&s, Control::Shutdown, &log);
        send(&s, Control::Stop, &log);
        assert_eq!(*log.borrow(), vec!["StopPending".to_string(), CAUSE_SHUTDOWN.to_string()]);
    }

    #[test]
    fn other_controls_request_nothing() {
        let s = ServiceStop::new();
        let log = RefCell::new(Vec::new());
        assert_eq!(send(&s, Control::Interrogate, &log), Reply::Handled);
        assert_eq!(send(&s, Control::Other, &log), Reply::NotImplemented);
        assert!(log.borrow().is_empty());
        // Stoppet går fortfarande att begära efteråt.
        send(&s, Control::Stop, &log);
        assert_eq!(log.borrow().len(), 2);
    }

    #[test]
    fn requested_is_set_by_the_first_stop_only() {
        let s = ServiceStop::new();
        let log = RefCell::new(Vec::new());
        assert!(!s.requested());
        send(&s, Control::Interrogate, &log);
        assert!(!s.requested());
        send(&s, Control::Shutdown, &log);
        assert!(s.requested());
    }

    /// Ett fel i `run` räknas inte som fel när stoppet var begärt, så att
    /// tjänsthanteraren inte startar om en tjänst som skulle stoppa.
    #[test]
    fn an_error_after_a_requested_stop_is_a_clean_stop() {
        assert!(stopped_cleanly(true, false));
        assert!(stopped_cleanly(true, true));
        assert!(stopped_cleanly(false, true));
        assert!(!stopped_cleanly(false, false));
    }

    /// Vakten avslutar bara när `run` inte har hunnit bli klar, och bara en
    /// av vakten och `service_main` får rapportera `Stopped`.
    #[test]
    fn the_guard_fires_only_when_run_is_not_done() {
        static LATE: Finish = Finish::new();
        let (tx, rx) = std::sync::mpsc::channel();
        spawn_guard(Duration::from_millis(50), &LATE, move || tx.send(()).unwrap()).unwrap();
        assert!(rx.recv_timeout(Duration::from_secs(2)).is_ok());
        assert!(!LATE.claim(), "vakten tog redan rapporten");

        static IN_TIME: Finish = Finish::new();
        let (tx, rx) = std::sync::mpsc::channel();
        spawn_guard(Duration::from_millis(100), &IN_TIME, move || tx.send(()).unwrap()).unwrap();
        assert!(IN_TIME.claim(), "run blev klar först");
        assert!(rx.recv_timeout(Duration::from_millis(400)).is_err());
    }

    #[test]
    fn the_guard_fires_after_the_stop_limit_and_before_the_wait_hint() {
        assert!(STOP_GUARD > super::super::STOP_LIMIT + Duration::from_secs(2));
        assert!(STOP_GUARD + Duration::from_secs(5) <= STOP_WAIT_HINT);
    }

    #[test]
    fn the_wait_hint_is_longer_than_the_stop_limit() {
        assert!(STOP_WAIT_HINT > super::super::STOP_LIMIT + Duration::from_secs(5));
    }
}
