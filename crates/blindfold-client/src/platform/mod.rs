//! Det som skiljer mellan operativsystemen i klientbiblioteket (etapp 6).
//!
//! Gränssnittet är detsamma på alla system, med en implementation i
//! [`unix`] (Linux och Mac) och en i [`windows`] (allt som inte är Unix, i
//! praktiken Windows):
//!
//! - [`is_ram_fs`]: ligger en katalog på ett minnesfilsystem (tmpfs eller
//!   ramfs)? `None` när det inte går att avgöra, och alltid på Windows.
//! - [`create_new`]: skapar en ny fil, på Unix med `0600` så att bara
//!   ägaren kan läsa den. På Windows sätts ingen egen åtkomstlista: filen
//!   får katalogens ärvda rättigheter. [`OWNER_ONLY_FILES`] säger vilket som
//!   gäller, och koden lägger aldrig något hemligt i en fil där den är
//!   `false`.
//! - `ensure_private` (bara Unix): gör en befintlig fil `0600` om andra än
//!   ägaren har någon rättighet till den.
//! - [`sync_dir`]: skriver en katalogs innehåll till disk efter ett byte av
//!   namn. På Windows går en katalog inte att öppna som fil, och där är bytet
//!   av namn det sista steget.
//!
//! Låset på den lokala kopian (`layer1::StateLock`) behöver ingen egen
//! implementation: `File::try_lock` i standardbiblioteket är `flock` på Unix
//! och `LockFileEx` på Windows, och båda släpps när filen stängs.
//!
//! Signaler och stopp av tjänsten finns i `blindfold-daemon`
//! (`blindfold_daemon::platform`), inte här.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

#[cfg(not(unix))]
mod windows;
#[cfg(not(unix))]
pub use windows::*;
