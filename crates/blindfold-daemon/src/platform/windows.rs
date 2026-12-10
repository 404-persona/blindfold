//! Windows: Ctrl-C och Ctrl-Break i ett konsolfönster, och statistiken med
//! nyckeln bara i minnet.
//!
//! Som Windows-tjänst finns ingen konsol. Stoppet kommer då från
//! tjänsthanteraren (se [`super::scm`]), och journalens rader går till
//! Windows händelselogg (programloggen, källan `blindfold`) i stället för
//! till stderr, som ingen läser under en tjänst.

use super::{request_stop, wait_for_request};
use crate::log;
use blindfold_client::stats::Stats;
use std::ffi::c_void;
use std::path::Path;
use std::sync::OnceLock;

const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;

type HandlerRoutine = unsafe extern "system" fn(ctrl_type: u32) -> i32;

#[link(name = "kernel32")]
extern "system" {
    /// `SetConsoleCtrlHandler` i `consoleapi.h`.
    fn SetConsoleCtrlHandler(handler: Option<HandlerRoutine>, add: i32) -> i32;
}

const EVENTLOG_ERROR_TYPE: u16 = 0x0001;
const EVENTLOG_WARNING_TYPE: u16 = 0x0002;
const EVENTLOG_INFORMATION_TYPE: u16 = 0x0004;
/// Händelsens nummer. Alla rader har samma; texten står i händelsen.
const EVENT_ID: u32 = 1;

#[link(name = "advapi32")]
extern "system" {
    /// `RegisterEventSourceW` i `winbase.h`.
    fn RegisterEventSourceW(server: *const u16, source: *const u16) -> *mut c_void;
    /// `ReportEventW` i `winbase.h`.
    fn ReportEventW(
        log: *mut c_void,
        kind: u16,
        category: u16,
        event_id: u32,
        sid: *const c_void,
        num_strings: u16,
        data_size: u32,
        strings: *const *const u16,
        data: *const c_void,
    ) -> i32;
}

/// Händelseloggens källa när tjänsten kör under tjänsthanteraren, som tal
/// (ett handtag går inte att dela mellan trådar som pekare).
static EVENT_SOURCE: OnceLock<usize> = OnceLock::new();

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Från och med nu går varje rad i journalen också till händelseloggen,
/// med källan `source`. Källan behöver inte vara registrerad: utan
/// registrering visar Loggboken ett tillägg om att beskrivningen saknas,
/// men texten finns med. Går det inte skrivs raderna bara till stderr.
pub fn log_to_event_log(source: &str) {
    let name = wide(source);
    // SAFETY: `name` är en nollterminerad UTF-16-sträng som lever under
    // anropet; en nollpekare som server betyder den egna datorn.
    let h = unsafe { RegisterEventSourceW(std::ptr::null(), name.as_ptr()) };
    if !h.is_null() {
        let _ = EVENT_SOURCE.set(h as usize);
    }
}

/// Skriver en rad i händelseloggen när [`log_to_event_log`] har slagits
/// på. Rader som börjar med "fel" eller "internt fel" blir fel, rader som
/// börjar med "obs" eller "varning" blir varningar och resten information.
/// Raden innehåller aldrig något namn (se [`crate::log`]).
pub(crate) fn write_event(msg: &str) {
    let Some(&h) = EVENT_SOURCE.get() else { return };
    let kind = if msg.starts_with("fel") || msg.starts_with("internt fel") {
        EVENTLOG_ERROR_TYPE
    } else if msg.starts_with("obs") || msg.starts_with("varning") {
        EVENTLOG_WARNING_TYPE
    } else {
        EVENTLOG_INFORMATION_TYPE
    };
    let text = wide(msg);
    let strings = [text.as_ptr()];
    // SAFETY: `h` kommer från RegisterEventSourceW och stängs aldrig;
    // `strings` pekar på en nollterminerad sträng som lever under anropet.
    unsafe {
        ReportEventW(h as *mut c_void, kind, 0, EVENT_ID, std::ptr::null(), 1, 0, strings.as_ptr(), std::ptr::null());
    }
}

/// Körs av Windows i en egen tråd för varje händelse. Ctrl-C och Ctrl-Break
/// blir en stoppbegäran (`TRUE`: händelsen är hanterad). Allt annat lämnas
/// till nästa hanterare (`FALSE`): stängs konsolfönstret avslutar Windows
/// processen som vanligt, och som tjänst avslutar Windows standardhanterare
/// inte processen när en användare loggar ut eller datorn stängs av.
unsafe extern "system" fn on_console_event(ctrl_type: u32) -> i32 {
    match ctrl_type {
        CTRL_C_EVENT => request_stop("Ctrl-C"),
        CTRL_BREAK_EVENT => request_stop("Ctrl-Break"),
        _ => return 0,
    }
    1
}

/// Fångar Ctrl-C och Ctrl-Break. Anropas först i `main`. Går det inte (det
/// ska inte hända) skrivs en rad i journalen och tjänsten startar ändå:
/// stoppet från tjänsthanteraren fungerar utan konsolen.
pub fn prepare_stop() -> Result<(), String> {
    // SAFETY: `on_console_event` har den signatur Windows kräver och lever
    // lika länge som processen.
    let ok = unsafe { SetConsoleCtrlHandler(Some(on_console_event), 1) };
    if ok == 0 {
        log("obs: Ctrl-C och Ctrl-Break kunde inte fångas, stoppa tjänsten på annat sätt");
    }
    Ok(())
}

/// Väntar på en stoppbegäran: Ctrl-C, Ctrl-Break eller [`request_stop`]
/// från tjänsthanteraren.
pub fn wait_for_stop() -> Result<&'static str, String> {
    Ok(wait_for_request())
}

/// Statistiken med nyckeln och registren bara i minnet (planens beslut 4),
/// se [`Stats::open_in_memory`]. `runtime` används inte: på Windows finns
/// ingen runtime-katalog för statistiken.
pub fn open_stats(state: &Path, _runtime: Option<&Path>) -> Result<Stats, String> {
    Stats::open_in_memory(state)
}
