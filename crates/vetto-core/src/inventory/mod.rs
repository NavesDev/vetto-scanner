//! D8: inventory. Lists every file, detects its real type, hashes it, groups
//! identical files by SHA-256 and orders them by priority. Never runs, moves or
//! changes a file.

pub mod file_type;
pub mod hash;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use walkdir::WalkDir;

use crate::error::{GapReason, Interrupt, IoContext, Problem, SystemError, classify_io};
use crate::report::{Gap, ReasonCategory};
use file_type::FileKind;
use hash::HashError;

/// Order in which files go to the engines (and the VirusTotal queue).
/// Lower comes first. Signature-based priority (no valid signature first)
/// is added when Authenticode checking lands (D10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// Name tricks: hidden executable, double extension, type mismatch.
    NameTrick,
    /// A Windows system DLL name outside the system folders (DLL hijacking).
    SystemDllOutOfPlace,
    SteamDll,
    Executable,
    Script,
    Archive,
    Data,
    /// Data files above [`InventoryConfig::large_file`].
    LargeData,
}

/// System DLL names commonly planted next to a game or program.
const SYSTEM_DLL_NAMES: &[&str] = &[
    "winmm.dll",
    "version.dll",
    "dinput8.dll",
    "dinput.dll",
    "d3d9.dll",
    "d3d10.dll",
    "d3d11.dll",
    "d3d12.dll",
    "dxgi.dll",
    "dsound.dll",
    "xinput1_3.dll",
    "xinput1_4.dll",
    "xinput9_1_0.dll",
    "winhttp.dll",
    "wininet.dll",
    "dbghelp.dll",
    "msimg32.dll",
    "opengl32.dll",
    "ddraw.dll",
    "uxtheme.dll",
    "userenv.dll",
    "cryptbase.dll",
    "dwmapi.dll",
    "iphlpapi.dll",
    "wtsapi32.dll",
    "secur32.dll",
    "profapi.dll",
    "mswsock.dll",
    "hid.dll",
    "dbgcore.dll",
];

#[derive(Debug, Clone)]
pub struct InventoryConfig {
    /// Folders where system DLL names are expected (System32, SysWOW64, WinSxS).
    pub system_dirs: Vec<PathBuf>,
    /// Data files at least this big go last.
    pub large_file: u64,
}

impl Default for InventoryConfig {
    fn default() -> Self {
        let root = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        Self {
            system_dirs: vec![
                root.join("System32"),
                root.join("SysWOW64"),
                root.join("WinSxS"),
            ],
            large_file: 64 << 20,
        }
    }
}

/// One unique content, with every path where it appears.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniqueFile {
    pub sha256: String,
    pub size: u64,
    pub kind: FileKind,
    /// Sorted; the first one is shown as the main path.
    pub paths: Vec<PathBuf>,
    /// Static signals found on any of the paths (deduplicated).
    pub signals: Vec<ReasonCategory>,
    pub priority: Priority,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inventory {
    /// Ordered by priority, then path.
    pub files: Vec<UniqueFile>,
    pub gaps: Vec<Gap>,
    /// Files found, counting duplicates.
    pub total_files: u64,
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn is_under(path: &Path, dirs: &[PathBuf]) -> bool {
    let lower = path.to_string_lossy().to_lowercase();
    dirs.iter().any(|d| {
        let d = d.to_string_lossy().to_lowercase();
        let d = d.trim_end_matches(['\\', '/']);
        lower.starts_with(d) && matches!(lower.as_bytes().get(d.len()), Some(b'\\' | b'/'))
    })
}

fn path_priority(
    path: &Path,
    kind: FileKind,
    size: u64,
    signals: &[ReasonCategory],
    cfg: &InventoryConfig,
) -> Priority {
    let name = file_name(path).to_lowercase();
    if !signals.is_empty() {
        Priority::NameTrick
    } else if kind.is_executable()
        && SYSTEM_DLL_NAMES.contains(&name.as_str())
        && !is_under(path, &cfg.system_dirs)
    {
        Priority::SystemDllOutOfPlace
    } else if kind.is_executable()
        && (name.starts_with("steam_api") || name.starts_with("steamclient"))
    {
        Priority::SteamDll
    } else {
        match kind {
            FileKind::Executable { .. } => Priority::Executable,
            FileKind::Script(_) => Priority::Script,
            FileKind::Archive(_) => Priority::Archive,
            FileKind::Data if size >= cfg.large_file => Priority::LargeData,
            FileKind::Data => Priority::Data,
        }
    }
}

/// Signals that depend on where the file is, not only on its name.
fn location_signals(path: &Path, kind: FileKind, cfg: &InventoryConfig) -> Vec<ReasonCategory> {
    let name = file_name(path).to_lowercase();
    let mut out = Vec::new();
    if kind.is_executable()
        && SYSTEM_DLL_NAMES.contains(&name.as_str())
        && !is_under(path, &cfg.system_dirs)
    {
        out.push(ReasonCategory::SystemDllOutOfPlace);
    }
    if kind.is_executable() && (name.starts_with("steam_api") || name.starts_with("steamclient")) {
        out.push(ReasonCategory::SteamEmulator);
    }
    out
}

struct Entry {
    path: PathBuf,
    hashed: hash::Hashed,
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), Interrupt> {
    if cancel.load(Ordering::Relaxed) {
        Err(Interrupt::Cancelled)
    } else {
        Ok(())
    }
}

/// Hashes one file, turning file-level problems into gaps (D3).
fn visit_file(
    path: &Path,
    cancel: &AtomicBool,
    entries: &mut Vec<Entry>,
    gaps: &mut Vec<Gap>,
) -> Result<(), Interrupt> {
    match hash::hash_file(path, cancel) {
        Ok(hashed) => entries.push(Entry {
            path: path.to_path_buf(),
            hashed,
        }),
        Err(HashError::Cancelled) => return Err(Interrupt::Cancelled),
        Err(HashError::Io(e)) => {
            let shown = path.to_string_lossy();
            match classify_io(
                &e,
                IoContext {
                    existed_at_start: true,
                },
                &shown,
            ) {
                Problem::Gap(reason) => gaps.push(Gap::new(shown, reason)),
                Problem::Stop(err) => return Err(err.into()),
            }
        }
    }
    Ok(())
}

fn walk_input(
    input: &Path,
    cancel: &AtomicBool,
    entries: &mut Vec<Entry>,
    gaps: &mut Vec<Gap>,
) -> Result<(), Interrupt> {
    let shown = input.to_string_lossy().into_owned();
    // An input the user named must exist: a typo is not the file's fault.
    let meta = std::fs::symlink_metadata(input).map_err(|e| {
        SystemError::new(
            crate::error::SystemErrorCode::IoFailure,
            format!("cannot open input: {e}"),
        )
        .with_path(&shown)
    })?;
    if meta.is_file() {
        return visit_file(input, cancel, entries, gaps);
    }
    for item in WalkDir::new(input).follow_links(false).sort_by_file_name() {
        check_cancel(cancel)?;
        let item = match item {
            Ok(i) => i,
            Err(e) => {
                let path = e
                    .path()
                    .map_or_else(|| shown.clone(), |p| p.to_string_lossy().into_owned());
                let io = e
                    .into_io_error()
                    .unwrap_or_else(|| std::io::Error::other("directory walk failed"));
                match classify_io(
                    &io,
                    IoContext {
                        existed_at_start: true,
                    },
                    &path,
                ) {
                    Problem::Gap(reason) => gaps.push(Gap::new(path, reason)),
                    Problem::Stop(err) => return Err(err.into()),
                }
                continue;
            }
        };
        let ft = item.file_type();
        if ft.is_symlink() {
            // Links and junctions are not followed: their target may be outside
            // the folder or form a loop. Recorded so the user knows.
            let mut gap = Gap::new(item.path().to_string_lossy(), GapReason::UnsupportedFormat);
            gap.detail = Some("symbolic link or junction not followed".into());
            gaps.push(gap);
        } else if ft.is_file() {
            visit_file(item.path(), cancel, entries, gaps)?;
        }
    }
    Ok(())
}

/// Builds the inventory of the given inputs (files and/or folders).
pub fn build(
    inputs: &[PathBuf],
    cfg: &InventoryConfig,
    cancel: &AtomicBool,
) -> Result<Inventory, Interrupt> {
    let mut entries = Vec::new();
    let mut gaps = Vec::new();
    for input in inputs {
        check_cancel(cancel)?;
        walk_input(input, cancel, &mut entries, &mut gaps)?;
    }

    let total_files = entries.len() as u64;
    let mut groups: BTreeMap<String, UniqueFile> = BTreeMap::new();
    for Entry { path, hashed } in entries {
        let kind = file_type::detect(&hashed.head, &file_name(&path));
        let mut signals = file_type::name_signals(kind, &file_name(&path));
        let tricks = signals.clone();
        signals.extend(location_signals(&path, kind, cfg));
        if kind.is_executable() && file_type::protector(&hashed.head).is_some() {
            signals.push(ReasonCategory::Protector);
        }
        let priority = path_priority(&path, kind, hashed.size, &tricks, cfg);
        let unique = groups
            .entry(hashed.sha256.clone())
            .or_insert_with(|| UniqueFile {
                sha256: hashed.sha256.clone(),
                size: hashed.size,
                kind,
                paths: Vec::new(),
                signals: Vec::new(),
                priority,
            });
        unique.paths.push(path);
        unique.priority = unique.priority.min(priority);
        for s in signals {
            if !unique.signals.contains(&s) {
                unique.signals.push(s);
            }
        }
    }

    let mut files: Vec<UniqueFile> = groups.into_values().collect();
    for f in &mut files {
        f.paths.sort();
    }
    files.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.paths.cmp(&b.paths))
    });
    Ok(Inventory {
        files,
        gaps,
        total_files,
    })
}

#[cfg(test)]
mod tests {
    use super::file_type::tests::fake_pe;
    use super::*;
    use crate::error::SystemErrorCode;
    use std::fs;

    fn cfg() -> InventoryConfig {
        InventoryConfig {
            system_dirs: vec![PathBuf::from(r"C:\Windows\System32")],
            large_file: 1024,
        }
    }

    fn run(inputs: &[PathBuf]) -> Result<Inventory, Interrupt> {
        build(inputs, &cfg(), &AtomicBool::new(false))
    }

    fn names(inv: &Inventory) -> Vec<String> {
        inv.files.iter().map(|f| file_name(&f.paths[0])).collect()
    }

    #[test]
    fn game_folder_is_ordered_by_priority() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        fs::create_dir_all(p.join("bin")).unwrap();
        fs::write(p.join("bin/game.exe"), fake_pe(true, false)).unwrap();
        fs::write(p.join("bin/winmm.dll"), fake_pe(true, true)).unwrap();
        fs::write(
            p.join("bin/steam_api64.dll"),
            [fake_pe(true, true), b"emu".to_vec()].concat(),
        )
        .unwrap();
        fs::write(p.join("readme.txt"), b"hi").unwrap();
        fs::write(p.join("data.pak"), vec![7u8; 4096]).unwrap();
        fs::write(
            p.join("cover.png"),
            [fake_pe(false, false), b"x".to_vec()].concat(),
        )
        .unwrap();
        fs::write(p.join("run.bat"), b"@echo off").unwrap();

        let inv = run(&[p.to_path_buf()]).unwrap();
        assert_eq!(
            names(&inv),
            [
                "cover.png",
                "winmm.dll",
                "steam_api64.dll",
                "game.exe",
                "run.bat",
                "readme.txt",
                "data.pak"
            ]
        );
        assert_eq!(inv.total_files, 7);
        assert!(inv.gaps.is_empty());
        let winmm = &inv.files[1];
        assert_eq!(winmm.signals, vec![ReasonCategory::SystemDllOutOfPlace]);
        assert_eq!(inv.files[0].signals, vec![ReasonCategory::HiddenExecutable]);
        assert_eq!(inv.files[6].priority, Priority::LargeData);
    }

    #[test]
    fn duplicates_are_scanned_once() {
        let d = tempfile::tempdir().unwrap();
        for sub in ["a", "b", "c"] {
            fs::create_dir_all(d.path().join(sub)).unwrap();
            fs::write(d.path().join(sub).join("same.dll"), fake_pe(true, true)).unwrap();
        }
        let inv = run(&[d.path().to_path_buf()]).unwrap();
        assert_eq!(inv.total_files, 3);
        assert_eq!(inv.files.len(), 1);
        assert_eq!(inv.files[0].paths.len(), 3);
    }

    #[test]
    fn signals_from_any_duplicate_path_are_kept() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("tool.exe"), fake_pe(false, false)).unwrap();
        fs::write(d.path().join("invoice.pdf.exe"), fake_pe(false, false)).unwrap();
        let inv = run(&[d.path().to_path_buf()]).unwrap();
        assert_eq!(inv.files.len(), 1);
        assert_eq!(inv.files[0].signals, vec![ReasonCategory::DoubleExtension]);
        assert_eq!(inv.files[0].priority, Priority::NameTrick);
    }

    #[test]
    fn single_file_input() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("patch.bps");
        fs::write(&f, b"BPS1").unwrap();
        let inv = run(std::slice::from_ref(&f)).unwrap();
        assert_eq!(inv.files.len(), 1);
        assert_eq!(inv.files[0].kind, FileKind::Data);
    }

    #[test]
    fn missing_input_stops_with_a_system_error() {
        let d = tempfile::tempdir().unwrap();
        match run(&[d.path().join("typo")]) {
            Err(Interrupt::Failed(e)) => assert_eq!(e.code, SystemErrorCode::IoFailure),
            other => panic!("expected system error, got {other:?}"),
        }
    }

    #[test]
    fn cancel_stops_the_inventory() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("a"), b"a").unwrap();
        let r = build(&[d.path().to_path_buf()], &cfg(), &AtomicBool::new(true));
        assert_eq!(r, Err(Interrupt::Cancelled));
    }

    #[test]
    fn system_dll_inside_system_folder_is_not_flagged() {
        let d = tempfile::tempdir().unwrap();
        let sys = d.path().join("Windows").join("System32");
        fs::create_dir_all(&sys).unwrap();
        fs::write(sys.join("winmm.dll"), fake_pe(true, true)).unwrap();
        let c = InventoryConfig {
            system_dirs: vec![sys.clone()],
            large_file: 1024,
        };
        let inv = build(&[d.path().to_path_buf()], &c, &AtomicBool::new(false)).unwrap();
        assert!(inv.files[0].signals.is_empty());
        assert_eq!(inv.files[0].priority, Priority::Executable);
    }

    #[test]
    fn folder_name_prefix_is_not_the_system_folder() {
        assert!(!is_under(
            Path::new(r"C:\Windows\System32Evil\winmm.dll"),
            &[PathBuf::from(r"C:\Windows\System32")]
        ));
        assert!(is_under(
            Path::new(r"c:\windows\system32\winmm.dll"),
            &[PathBuf::from(r"C:\Windows\System32\")]
        ));
    }

    #[test]
    fn accents_spaces_and_long_paths_work() {
        let d = tempfile::tempdir().unwrap();
        let mut deep = d.path().join("ação com espaço");
        while deep.as_os_str().len() < 300 {
            deep = deep.join("pasta muito longa de tradução");
        }
        fs::create_dir_all(&deep).unwrap();
        let f = deep.join("jogo final.exe");
        fs::write(&f, fake_pe(true, false)).unwrap();
        assert!(f.as_os_str().len() > 260);
        let inv = run(&[d.path().to_path_buf()]).unwrap();
        assert_eq!(inv.files.len(), 1);
        assert_eq!(inv.files[0].paths[0], f);
        assert!(inv.gaps.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn junctions_are_not_followed_and_are_recorded() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("x.exe"), fake_pe(true, false)).unwrap();
        let scan = d.path().join("scan");
        fs::create_dir_all(&scan).unwrap();
        let link = scan.join("link");
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "could not create junction");
        let inv = run(&[scan]).unwrap();
        assert!(inv.files.is_empty());
        assert_eq!(inv.gaps.len(), 1);
        assert_eq!(inv.gaps[0].reason, GapReason::UnsupportedFormat);
    }
}
