//! D6: the VirusTotal key in Windows Credential Manager (`keyring`). The key
//! is never logged, printed or passed as an argument.

use crate::engines::virustotal::client::ApiKey;
use crate::error::{SystemError, SystemErrorCode};

const SERVICE: &str = "Vetto";
const ACCOUNT: &str = "virustotal-api-key";

fn entry(service: &str) -> Result<keyring::Entry, SystemError> {
    keyring::Entry::new(service, ACCOUNT).map_err(|e| err("cannot open Credential Manager", &e))
}

fn err(what: &str, e: &keyring::Error) -> SystemError {
    // keyring errors never contain the secret.
    SystemError::new(SystemErrorCode::Internal, format!("{what}: {e}"))
}

fn get_in(service: &str) -> Result<Option<ApiKey>, SystemError> {
    match entry(service)?.get_password() {
        Ok(k) => ApiKey::new(k).map(Some).ok_or_else(|| {
            SystemError::new(
                SystemErrorCode::VtAuth,
                "the stored VirusTotal key is malformed; set it again",
            )
        }),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(err("cannot read the VirusTotal key", &e)),
    }
}

fn set_in(service: &str, key: &ApiKey) -> Result<(), SystemError> {
    entry(service)?
        .set_password(key.expose())
        .map_err(|e| err("cannot store the VirusTotal key", &e))
}

/// `Ok(false)` when there was no key.
fn clear_in(service: &str) -> Result<bool, SystemError> {
    match entry(service)?.delete_credential() {
        Ok(()) => Ok(true),
        Err(keyring::Error::NoEntry) => Ok(false),
        Err(e) => Err(err("cannot remove the VirusTotal key", &e)),
    }
}

pub fn get() -> Result<Option<ApiKey>, SystemError> {
    get_in(SERVICE)
}

pub fn set(key: &ApiKey) -> Result<(), SystemError> {
    set_in(SERVICE, key)
}

pub fn clear() -> Result<bool, SystemError> {
    clear_in(SERVICE)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes to the real Credential Manager under a test-only name and removes
    /// it again. Opt-in: set `VETTO_KEYRING_TEST=1`.
    #[test]
    fn round_trip_in_credential_manager() {
        if std::env::var_os("VETTO_KEYRING_TEST").is_none() {
            eprintln!("skipped: set VETTO_KEYRING_TEST=1 to use the real Credential Manager");
            return;
        }
        let service = "Vetto-test-round-trip";
        let _ = clear_in(service);
        assert!(get_in(service).unwrap().is_none());
        set_in(service, &ApiKey::new("abc123TESTKEY").unwrap()).unwrap();
        assert_eq!(
            get_in(service)
                .unwrap()
                .map(|k| k.expose().to_owned())
                .as_deref(),
            Some("abc123TESTKEY")
        );
        assert!(clear_in(service).unwrap());
        assert!(!clear_in(service).unwrap());
        assert!(get_in(service).unwrap().is_none());
    }
}
