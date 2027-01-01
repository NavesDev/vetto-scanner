//! Where Vetto keeps things. One place for the CLI and the app. Environment
//! variables override the defaults (tests, portable use, development).

use std::path::PathBuf;

fn env_path(var: &str, default: impl FnOnce() -> PathBuf) -> PathBuf {
    std::env::var_os(var).map_or_else(default, PathBuf::from)
}

/// D11: the Dev channel installs side by side with its own folder. Set at
/// build time with `VETTO_CHANNEL=dev`.
pub const APP_FOLDER: &str = match option_env!("VETTO_CHANNEL") {
    Some(c) => match c.as_bytes() {
        b"dev" => "Vetto Dev",
        _ => "Vetto",
    },
    None => "Vetto",
};

/// `%LOCALAPPDATA%\Vetto` (or `Vetto Dev`).
pub fn app_data() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
        .join(APP_FOLDER)
}

/// Folder with `clamscan.exe` and `freshclam.exe`: `VETTO_CLAMAV_DIR`, else
/// `clamav\` next to the running executable (the installer puts it there).
pub fn clamav_dir() -> PathBuf {
    env_path("VETTO_CLAMAV_DIR", || {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("clamav")))
            .unwrap_or_else(|| PathBuf::from("clamav"))
    })
}

pub fn clamav_db() -> PathBuf {
    env_path("VETTO_CLAMAV_DB", || app_data().join("clamav").join("db"))
}

/// `freshclam.conf`, written next to the database folder.
pub fn freshclam_conf() -> PathBuf {
    let db = clamav_db();
    db.parent()
        .map_or_else(|| db.join("freshclam.conf"), |p| p.join("freshclam.conf"))
}

pub fn reports() -> PathBuf {
    env_path("VETTO_REPORTS_DIR", || app_data().join("reports"))
}

/// Scan logs (one per scan, the newest 50 kept).
pub fn logs() -> PathBuf {
    env_path("VETTO_LOGS_DIR", || app_data().join("logs"))
}

/// D13: the journal of the last scan that did not finish (one at a time).
pub fn resume_journal() -> PathBuf {
    env_path("VETTO_RESUME_FILE", || app_data().join("resume.jsonl"))
}

pub fn vt_cache() -> PathBuf {
    env_path("VETTO_CACHE_DIR", || app_data().join("cache")).join("vt")
}

#[cfg(test)]
mod tests {
    #[test]
    fn stable_build_uses_the_vetto_folder() {
        if option_env!("VETTO_CHANNEL").is_none() {
            assert_eq!(super::APP_FOLDER, "Vetto");
            assert!(super::app_data().ends_with("Vetto"));
        }
    }
}
