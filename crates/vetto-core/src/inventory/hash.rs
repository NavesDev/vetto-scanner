//! D8: SHA-256 in streaming 1 MiB chunks, keeping the first bytes for type
//! detection so each file is read once.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use sha2::{Digest, Sha256};

use super::file_type::HEAD_LEN;

const CHUNK: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hashed {
    /// Lowercase hex, 64 characters.
    pub sha256: String,
    pub size: u64,
    pub head: Vec<u8>,
}

#[derive(Debug)]
pub enum HashError {
    Io(io::Error),
    Cancelled,
}

impl From<io::Error> for HashError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Hashes a file. Checks `cancel` between chunks so huge files stop quickly.
pub fn hash_file(path: &Path, cancel: &AtomicBool) -> Result<Hashed, HashError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut head = Vec::with_capacity(HEAD_LEN);
    let mut size: u64 = 0;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(HashError::Cancelled);
        }
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        let chunk = buf
            .get(..n)
            .ok_or_else(|| io::Error::other("read past buffer"))?;
        if head.len() < HEAD_LEN {
            let take = (HEAD_LEN - head.len()).min(n);
            head.extend_from_slice(chunk.get(..take).unwrap_or_default());
        }
        hasher.update(chunk);
        size += n as u64;
    }
    let digest = hasher.finalize();
    let sha256 = digest.iter().map(|b| format!("{b:02x}")).collect();
    Ok(Hashed { sha256, size, head })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_cancel() -> AtomicBool {
        AtomicBool::new(false)
    }

    #[test]
    fn known_digest() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("abc.txt");
        std::fs::write(&p, b"abc").unwrap();
        let h = hash_file(&p, &no_cancel()).unwrap();
        assert_eq!(
            h.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(h.size, 3);
        assert_eq!(h.head, b"abc");
    }

    #[test]
    fn empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("empty");
        std::fs::write(&p, b"").unwrap();
        let h = hash_file(&p, &no_cancel()).unwrap();
        assert_eq!(
            h.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(h.size, 0);
    }

    #[test]
    fn multi_chunk_file_keeps_only_the_head() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("big.bin");
        let data: Vec<u8> = (0..(CHUNK * 2 + 123)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        let h = hash_file(&p, &no_cancel()).unwrap();
        let expected: String = Sha256::digest(&data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(h.sha256, expected);
        assert_eq!(h.size, data.len() as u64);
        assert_eq!(h.head, data[..HEAD_LEN]);
    }

    #[test]
    fn cancel_stops_hashing() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x");
        std::fs::write(&p, b"abc").unwrap();
        let cancel = AtomicBool::new(true);
        assert!(matches!(hash_file(&p, &cancel), Err(HashError::Cancelled)));
    }

    #[test]
    fn missing_file_is_an_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let r = hash_file(&dir.path().join("nope"), &no_cancel());
        assert!(matches!(r, Err(HashError::Io(e)) if e.kind() == io::ErrorKind::NotFound));
    }
}
