//! Windows: tjänsten `blindfold` under Windows tjänsthanterare.
//!
//! Tjänsten startas med `blindfold-daemon.exe --service FLAGGOR` (det är
//! tjänstens `binPath`). `main` ser `--service` först och anropar
//! [`run_as_service`] med resten av flaggorna. Utan `--service` körs
//! programmet som vanligt i ett konsolfönster.
//!
//! Ordningen:
//!
//! 1. [`run_as_service`] lämnar huvudtråden till tjänsthanteraren
//!    (`StartServiceCtrlDispatcherW`).
//! 2. Tjänsthanteraren anropar `service_main` i en egen tråd. Den slår på
//!    händelseloggen, registrerar kontrollhanteraren, rapporterar `Running` (Stop och Shutdown tas emot)
//!    och kör `run` med flaggorna.
//! 3. Vid Stop eller Shutdown rapporteras `StopPending` med väntetiden
//!    [`STOP_WAIT_HINT`] och sedan begärs stoppet med
//!    [`super::request_stop`], högst en gång ([`ServiceStop`]).
//! 4. När `run` returnerar rapporteras `Stopped`: slutkod 0 när `run` gick
//!    bra (också när stoppet tog längre än 15 s) eller när stoppet var
//!    begärt, annars ett eget felnummer (1). Med tjänstens `failureflag` satt räknar tjänsthanteraren det
//!    senare som ett fel och startar om tjänsten. En krasch (panik, avbruten
//!    process) startas också om, enligt tjänstens återställningsregler.
//! 5. Vid stoppbegäran startar också en vakt. Har `run` inte returnerat
//!    efter [`STOP_GUARD`] (18 s) rapporterar vakten `Stopped` med slutkod 0
//!    och avslutar processen. Det gäller ett stopp under starten, innan
//!    tjänsten lyssnar och kan ta emot begäran.

use super::service::{
    spawn_guard, stopped_cleanly, Control, Finish, Reply, ServiceStop, STOP_GUARD, STOP_WAIT_HINT,
};
use crate::log;
use std::ffi::OsString;
use std::sync::OnceLock;
use std::time::Duration;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::{define_windows_service, service_dispatcher};

/// Tjänstens namn hos tjänsthanteraren (`sc.exe ... blindfold`). Samma namn
/// är källan i händelseloggen.
pub const SERVICE_NAME: &str = "blindfold";

/// Tjänstens arbete: `run` i `main.rs` med flaggorna efter `--service`.
pub type RunFn = fn(&[String]) -> Result<(), String>;

static ENTRY: OnceLock<(Vec<String>, RunFn)> = OnceLock::new();
static STATUS: OnceLock<ServiceStatusHandle> = OnceLock::new();
static CONTROL: ServiceStop = ServiceStop::new();
static FINISH: Finish = Finish::new();

define_windows_service!(ffi_service_main, service_main);

/// Kör `run(argv)` som tjänsten [`SERVICE_NAME`]. Returnerar när tjänsten
/// har stoppat. Ett fel betyder att programmet inte startades av
/// tjänsthanteraren.
pub fn run_as_service(argv: Vec<String>, run: RunFn) -> Result<(), String> {
    ENTRY.set((argv, run)).map_err(|_| "tjänsten startades två gånger".to_string())?;
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| {
        format!(
            "--service: programmet startades inte av Windows tjänsthanterare ({e}); \
             starta tjänsten med sc.exe start {SERVICE_NAME} eller kör utan --service"
        )
    })
}

fn report(state: ServiceState, accept: ServiceControlAccept, exit_code: ServiceExitCode, checkpoint: u32, wait_hint: Duration) {
    let Some(h) = STATUS.get() else { return };
    let st = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code,
        checkpoint,
        wait_hint,
        process_id: None,
    };
    if let Err(e) = h.set_service_status(st) {
        log(&format!("tjänstens läge kunde inte rapporteras: {e}"));
    }
}

fn on_control(c: ServiceControl) -> ServiceControlHandlerResult {
    let c = match c {
        ServiceControl::Stop => Control::Stop,
        ServiceControl::Shutdown => Control::Shutdown,
        ServiceControl::Interrogate => Control::Interrogate,
        _ => Control::Other,
    };
    let stop_pending = || {
        report(ServiceState::StopPending, ServiceControlAccept::empty(), ServiceExitCode::Win32(0), 1, STOP_WAIT_HINT)
    };
    let request = |cause: &'static str| {
        super::request_stop(cause);
        let guard = spawn_guard(STOP_GUARD, &FINISH, || {
            log("stoppet var inte klart efter 18 s (tjänsten startade fortfarande eller ett uppslag väntar på nätet), avslutar processen");
            report(ServiceState::Stopped, ServiceControlAccept::empty(), ServiceExitCode::Win32(0), 0, Duration::ZERO);
            std::process::exit(0);
        });
        if let Err(e) = guard {
            log(&format!("obs: vakten för stoppet kunde inte startas: {e}"));
        }
    };
    match CONTROL.on_control(c, stop_pending, request) {
        Reply::Handled => ServiceControlHandlerResult::NoError,
        Reply::NotImplemented => ServiceControlHandlerResult::NotImplemented,
    }
}

fn service_main(_args: Vec<OsString>) {
    // Först nu: ett --service som inte kom från tjänsthanteraren skriver
    // bara till stderr.
    super::log_to_event_log(SERVICE_NAME);
    let Some((argv, run)) = ENTRY.get() else { return };
    let handle = match service_control_handler::register(SERVICE_NAME, on_control) {
        Ok(h) => h,
        Err(e) => {
            log(&format!("fel: kontrollhanteraren kunde inte registreras: {e}"));
            return;
        }
    };
    let _ = STATUS.set(handle);
    report(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ServiceExitCode::Win32(0),
        0,
        Duration::ZERO,
    );
    let result = run(argv);
    if let Err(e) = &result {
        log(&format!("fel: {e}"));
    }
    let exit_code = if stopped_cleanly(result.is_ok(), CONTROL.requested()) {
        ServiceExitCode::Win32(0)
    } else {
        ServiceExitCode::ServiceSpecific(1)
    };
    // Har vakten redan rapporterat håller den på att avsluta processen.
    if FINISH.claim() {
        report(ServiceState::Stopped, ServiceControlAccept::empty(), exit_code, 0, Duration::ZERO);
    }
}
