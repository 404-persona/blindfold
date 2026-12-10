//! Windows (och allt annat som inte är Unix).

use std::fs::{File, OpenOptions};
use std::path::Path;

/// Filer från [`create_new`] får katalogens ärvda rättigheter och
/// skyddas inte särskilt. Något hemligt skrivs därför aldrig till en fil på
/// Windows: statistikens nyckel finns bara i minnet där.
pub const OWNER_ONLY_FILES: bool = false;

/// Windows har inget tmpfs att fråga efter, och en RAM-disk från ett annat
/// program går inte att känna igen säkert: svaret är alltid okänt.
pub fn is_ram_fs(_path: &Path) -> Option<bool> {
    None
}

/// Skapar `path` för skrivning. Fel om filen redan finns. Ingen egen
/// åtkomstlista sätts, se [`OWNER_ONLY_FILES`].
pub fn create_new(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

/// En katalog går inte att öppna som fil på Windows. Bytet av namn är där
/// det sista steget, så det finns inget att göra.
pub fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}
