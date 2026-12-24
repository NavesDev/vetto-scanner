//! Default wiring shared by the CLI and the app (D1): where the engines are,
//! which VirusTotal key to use, and what state the engines are in. Front ends
//! call these and only render the results.

use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde::Serialize;

use crate::engines::clamav::{self, ClamavConfig};
use crate::engines::defender::DefenderConfig;
use crate::engines::freshclam::FreshclamConfig;
use crate::engines::virustotal::client::{ApiKey, PUBLIC_API, VtClient};
use crate::error::SystemError;
use crate::inventory::InventoryConfig;
use crate::locations;
use crate::platform::credentials;
use crate::platform::signature::SignatureConfig;
use crate::report::Mode;
use crate::resume;
use crate::scan::{Performance, ScanConfig, VtUnused};

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum KeySource {
    Environment,
    CredentialManager,
}

/// D6: `VT_API_KEY` overrides the key stored in Credential Manager. Never logged.
pub fn vt_key() -> Result<Option<(ApiKey, KeySource)>, SystemError> {
    if let Some(k) = std::env::var("VT_API_KEY").ok().and_then(ApiKey::new) {
        return Ok(Some((k, KeySource::Environment)));
    }
    Ok(credentials::get()?.map(|k| (k, KeySource::CredentialManager)))
}

pub fn vt_client(key: ApiKey) -> VtClient {
    VtClient::new(PUBLIC_API, key, Duration::from_secs(30))
}

pub fn clamav_config() -> ClamavConfig {
    ClamavConfig::new(
        locations::clamav_dir().join("clamscan.exe"),
        locations::clamav_db(),
    )
}

pub fn freshclam_config() -> FreshclamConfig {
    FreshclamConfig {
        freshclam: locations::clamav_dir().join("freshclam.exe"),
        config_file: locations::freshclam_conf(),
        database: locations::clamav_db(),
        timeout: Duration::from_secs(30 * 60),
    }
}

/// The scan configuration with the default locations. `mode: None` lets the
/// core pick simple or composite. `offline` records why VirusTotal is unused
/// when no client is given.
pub fn scan_config(mode: Option<Mode>, offline: bool, performance: Performance) -> ScanConfig {
    ScanConfig {
        clamav: clamav_config(),
        defender: DefenderConfig::default(),
        inventory: InventoryConfig::default(),
        signature: SignatureConfig::default(),
        mode,
        vt_unused: if offline {
            VtUnused::Offline
        } else {
            VtUnused::NotConfigured
        },
        vt_cache: Some(locations::vt_cache()),
        performance,
        log_dir: Some(locations::logs()),
        resume: None,
        clamav_scope: crate::report::ClamavScope::All,
    }
}

/// D13: the scan that stopped before the end, if it can still be resumed.
/// One older than [`resume::MAX_AGE_SECS`] is not offered: the next scan
/// replaces it.
pub fn pending_scan(now_unix: i64) -> Result<Option<resume::Saved>, SystemError> {
    Ok(resume::load(&locations::resume_journal())?.filter(|s| !s.expired(now_unix)))
}

/// D13: forgets the unfinished scan.
pub fn discard_pending() -> std::io::Result<()> {
    resume::clear(&locations::resume_journal())
}

/// The scan configuration for `settings`, with a resume journal. `from`: go
/// on from that unfinished scan (its settings win).
pub fn resumable_config(settings: resume::Settings, from: Option<resume::Saved>) -> ScanConfig {
    let settings = from.as_ref().map_or(settings, |s| s.settings.clone());
    let mut cfg = scan_config(settings.mode, settings.offline, settings.performance);
    cfg.clamav_scope = settings.clamav_scope;
    cfg.resume = Some(crate::scan::Resume {
        journal: locations::resume_journal(),
        settings,
        from,
    });
    cfg
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct EnginesStatus {
    pub clamav: ClamavStatus,
    pub defender: DefenderStatus,
    pub virustotal: VtStatus,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ClamavStatus {
    pub clamscan: String,
    pub version: Option<String>,
    pub database: String,
    pub daily_version: Option<u32>,
    pub database_built_at: Option<String>,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DefenderStatus {
    pub mpcmdrun: String,
    pub found: bool,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct VtStatus {
    pub key_source: Option<KeySource>,
}

impl EnginesStatus {
    /// ClamAV with a database and Defender are both there. VirusTotal is optional.
    pub fn ready(&self) -> bool {
        self.clamav.version.is_some() && self.clamav.daily_version.is_some() && self.defender.found
    }
}

/// What is installed and configured. Runs `clamscan --version`; a missing or
/// broken ClamAV shows as `version: None`, not as an error (this is a status
/// screen; a scan still stops on it, D3).
pub fn engines_status(cancel: &AtomicBool) -> Result<EnginesStatus, SystemError> {
    let clam = clamav_config();
    let version = clamav::version(&clam, cancel).ok();
    let db = clamav::database_info(&clam.database);
    let defender = DefenderConfig::default();
    let key_source = vt_key()?.map(|(_, s)| s);
    Ok(EnginesStatus {
        clamav: ClamavStatus {
            clamscan: clam.clamscan.to_string_lossy().into_owned(),
            version,
            database: clam.database.to_string_lossy().into_owned(),
            daily_version: db.as_ref().map(|d| d.daily_version),
            database_built_at: db.map(|d| d.built_at),
        },
        defender: DefenderStatus {
            mpcmdrun: defender.mpcmdrun.to_string_lossy().into_owned(),
            found: defender.mpcmdrun.is_file(),
        },
        virustotal: VtStatus { key_source },
    })
}
