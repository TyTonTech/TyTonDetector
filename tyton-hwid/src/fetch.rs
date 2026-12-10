//! Download and cache `pci.ids` / `usb.ids`.
//!
//! The scanner should call [`load_or_update`] at start-up (ideally on a
//! background thread so the window stays responsive). If the network is down,
//! it falls back to the cached copy, however old.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::db::{Databases, DbError, DbKind, IdDatabase};

/// Official sources. Both are dual-licensed GPL-2.0+/BSD-3-Clause.
pub fn source_url(kind: DbKind) -> &'static str {
    match kind {
        DbKind::Pci => "https://pci-ids.ucw.cz/v2.2/pci.ids",
        DbKind::Usb => "http://www.linux-usb.org/usb.ids",
    }
}

pub fn cache_path(cache_dir: &Path, kind: DbKind) -> PathBuf {
    cache_dir.join(kind.to_string())
}

/// Download one database and write it to `cache_dir`. The file is only replaced
/// if the download parses, so a bad download never destroys a good cache.
pub fn download(cache_dir: &Path, kind: DbKind) -> Result<IdDatabase, DbError> {
    let resp = ureq::get(source_url(kind))
        .timeout(Duration::from_secs(30))
        .set("User-Agent", "tyton-hwid/0.1")
        .call()
        .map_err(|e| DbError::Http(e.to_string()))?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut resp.into_reader(), &mut bytes)?;
    let db = IdDatabase::parse(kind, &String::from_utf8_lossy(&bytes))?;
    std::fs::create_dir_all(cache_dir)?;
    let path = cache_path(cache_dir, kind);
    let tmp = path.with_extension("ids.tmp");
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, &path)?;
    Ok(db)
}

/// How one database was obtained.
#[derive(Debug)]
pub enum LoadOutcome {
    Downloaded,
    FromCache { age: Option<Duration> },
    /// Download failed and the cache was stale, so the stale copy is used.
    StaleCache { age: Option<Duration>, error: DbError },
    Unavailable(DbError),
}

fn age_of(path: &Path) -> Option<Duration> {
    let m = std::fs::metadata(path).ok()?.modified().ok()?;
    SystemTime::now().duration_since(m).ok()
}

/// Use the cached file if younger than `max_age`, otherwise download, and fall
/// back to any cached copy if the download fails.
pub fn load_or_update_one(cache_dir: &Path, kind: DbKind, max_age: Duration) -> (Option<IdDatabase>, LoadOutcome) {
    let path = cache_path(cache_dir, kind);
    let age = age_of(&path);
    if age.is_some_and(|a| a < max_age) {
        if let Ok(db) = IdDatabase::from_path(kind, &path) {
            return (Some(db), LoadOutcome::FromCache { age });
        }
    }
    match download(cache_dir, kind) {
        Ok(db) => (Some(db), LoadOutcome::Downloaded),
        Err(error) => match IdDatabase::from_path(kind, &path) {
            Ok(db) => (Some(db), LoadOutcome::StaleCache { age, error }),
            Err(_) => (None, LoadOutcome::Unavailable(error)),
        },
    }
}

/// Load both databases. Suggested `max_age`: 7 days.
pub fn load_or_update(cache_dir: &Path, max_age: Duration) -> (Databases, [LoadOutcome; 2]) {
    let (pci, a) = load_or_update_one(cache_dir, DbKind::Pci, max_age);
    let (usb, b) = load_or_update_one(cache_dir, DbKind::Usb, max_age);
    (Databases { pci, usb }, [a, b])
}
