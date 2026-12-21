//! D8: real file type from content, and name tricks (hidden executable,
//! double extension, type mismatch). Never trusts the extension alone.

use crate::report::ReasonCategory;

/// How many leading bytes [`detect`] needs. The hasher keeps this much.
pub const HEAD_LEN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExeFormat {
    /// `MZ` header without a valid PE header (DOS program or damaged PE).
    DosMz,
    Pe32,
    Pe32Plus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    Zip,
    SevenZip,
    Rar,
    Gzip,
    Tar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptKind {
    Batch,
    PowerShell,
    VbScript,
    JScript,
    Hta,
    Wsf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Executable { format: ExeFormat, dll: bool },
    Script(ScriptKind),
    Archive(ArchiveKind),
    Data,
}

impl FileKind {
    pub const fn is_executable(self) -> bool {
        matches!(self, Self::Executable { .. })
    }

    /// Short machine name for `findings[].realType`.
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Executable {
                format: ExeFormat::DosMz,
                ..
            } => "mz",
            Self::Executable {
                format: ExeFormat::Pe32,
                dll: false,
            } => "pe32_exe",
            Self::Executable {
                format: ExeFormat::Pe32,
                dll: true,
            } => "pe32_dll",
            Self::Executable {
                format: ExeFormat::Pe32Plus,
                dll: false,
            } => "pe32+_exe",
            Self::Executable {
                format: ExeFormat::Pe32Plus,
                dll: true,
            } => "pe32+_dll",
            Self::Script(ScriptKind::Batch) => "script_batch",
            Self::Script(ScriptKind::PowerShell) => "script_powershell",
            Self::Script(ScriptKind::VbScript) => "script_vbs",
            Self::Script(ScriptKind::JScript) => "script_js",
            Self::Script(ScriptKind::Hta) => "script_hta",
            Self::Script(ScriptKind::Wsf) => "script_wsf",
            Self::Archive(ArchiveKind::Zip) => "zip",
            Self::Archive(ArchiveKind::SevenZip) => "7z",
            Self::Archive(ArchiveKind::Rar) => "rar",
            Self::Archive(ArchiveKind::Gzip) => "gzip",
            Self::Archive(ArchiveKind::Tar) => "tar",
            Self::Data => "data",
        }
    }
}

/// Extensions Windows treats as PE images.
const EXE_EXTS: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "cpl", "ocx", "drv", "efi", "mui", "ax", "pif", "node",
    "asi", "xll", "tlb",
];

/// Containers that are ZIP files by design.
const ZIP_CONTAINERS: &[&str] = &[
    "zip", "docx", "xlsx", "pptx", "odt", "ods", "odp", "jar", "apk", "aab", "nupkg", "vsix",
    "xpi", "epub", "appx", "msix", "whl", "pak", "pk3", "pk4", "ipa", "crx", "kmz",
];

/// Extensions used to disguise an executable as something harmless.
const DECOY_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif",
    "bmp", "mp3", "mp4", "avi", "mkv", "wav", "zip", "rar", "7z", "iso", "html", "htm",
];

const RIGHT_TO_LEFT_OVERRIDE: char = '\u{202E}';

fn extensions(file_name: &str) -> Vec<String> {
    let lower = file_name.to_lowercase();
    let mut parts: Vec<String> = lower.split('.').skip(1).map(str::to_owned).collect();
    parts.retain(|p| !p.is_empty());
    parts
}

fn last_ext(file_name: &str) -> Option<String> {
    extensions(file_name).pop()
}

fn script_kind(ext: &str) -> Option<ScriptKind> {
    Some(match ext {
        "bat" | "cmd" => ScriptKind::Batch,
        "ps1" | "psm1" | "psd1" => ScriptKind::PowerShell,
        "vbs" | "vbe" => ScriptKind::VbScript,
        "js" | "jse" => ScriptKind::JScript,
        "hta" => ScriptKind::Hta,
        "wsf" | "wsh" => ScriptKind::Wsf,
        _ => return None,
    })
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(at)?,
        *b.get(at + 1)?,
        *b.get(at + 2)?,
        *b.get(at + 3)?,
    ]))
}

const IMAGE_FILE_DLL: u16 = 0x2000;

fn pe_info(head: &[u8]) -> Option<(ExeFormat, bool)> {
    let pe = usize::try_from(u32_at(head, 0x3C)?).ok()?;
    if head.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let characteristics = u16_at(head, pe + 22)?;
    let format = match u16_at(head, pe + 24)? {
        0x10b => ExeFormat::Pe32,
        0x20b => ExeFormat::Pe32Plus,
        _ => return None,
    };
    Some((format, characteristics & IMAGE_FILE_DLL != 0))
}

/// Section names written only by protectors (D5: "code that cannot be read").
const PROTECTOR_SECTIONS: &[(&str, &str)] = &[
    (".vmp0", "VMProtect"),
    (".vmp1", "VMProtect"),
    (".vmp2", "VMProtect"),
    (".themida", "Themida"),
    (".winlice", "WinLicense"),
    (".enigma1", "Enigma Protector"),
    (".enigma2", "Enigma Protector"),
];

/// PE section names, as far as the section table fits in `head`.
pub fn pe_sections(head: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    let Some(pe) = u32_at(head, 0x3C).and_then(|v| usize::try_from(v).ok()) else {
        return names;
    };
    if head.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0".as_slice()) {
        return names;
    }
    let (Some(count), Some(opt)) = (u16_at(head, pe + 6), u16_at(head, pe + 20)) else {
        return names;
    };
    let table = pe + 24 + usize::from(opt);
    for i in 0..usize::from(count.min(96)) {
        let Some(raw) = head.get(table + 40 * i..table + 40 * i + 8) else {
            break;
        };
        let end = raw.iter().position(|b| *b == 0).unwrap_or(8);
        names.push(String::from_utf8_lossy(&raw[..end]).into_owned());
    }
    names
}

/// The protector that wrote this executable, if its sections say so.
pub fn protector(head: &[u8]) -> Option<&'static str> {
    let names = pe_sections(head);
    PROTECTOR_SECTIONS
        .iter()
        .find(|(s, _)| names.iter().any(|n| n.eq_ignore_ascii_case(s)))
        .map(|(_, p)| *p)
}

/// Detects the real type from the first bytes. The name is used only for
/// scripts, which are plain text and have no magic number.
pub fn detect(head: &[u8], file_name: &str) -> FileKind {
    if head.starts_with(b"MZ") {
        let (format, dll) = pe_info(head).unwrap_or((ExeFormat::DosMz, false));
        return FileKind::Executable { format, dll };
    }
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        return FileKind::Archive(ArchiveKind::Zip);
    }
    if head.starts_with(b"7z\xBC\xAF\x27\x1C") {
        return FileKind::Archive(ArchiveKind::SevenZip);
    }
    if head.starts_with(b"Rar!\x1A\x07") {
        return FileKind::Archive(ArchiveKind::Rar);
    }
    if head.starts_with(&[0x1F, 0x8B]) {
        return FileKind::Archive(ArchiveKind::Gzip);
    }
    if head.get(257..262) == Some(b"ustar") {
        return FileKind::Archive(ArchiveKind::Tar);
    }
    match last_ext(file_name).as_deref().and_then(script_kind) {
        Some(kind) => FileKind::Script(kind),
        None => FileKind::Data,
    }
}

/// Name tricks for one path of a file with the given real type.
pub fn name_signals(kind: FileKind, file_name: &str) -> Vec<ReasonCategory> {
    let mut out = Vec::new();
    let exts = extensions(file_name);
    let last = exts.last().map(String::as_str);
    let runnable = kind.is_executable() || matches!(kind, FileKind::Script(_));

    if kind.is_executable() && !last.is_some_and(|e| EXE_EXTS.contains(&e)) {
        out.push(ReasonCategory::HiddenExecutable);
    }

    let decoy_before_last = exts.len() >= 2
        && DECOY_EXTS.contains(&exts[exts.len() - 2].as_str())
        && last.is_some_and(|e| EXE_EXTS.contains(&e) || script_kind(e).is_some());
    if (runnable && decoy_before_last) || file_name.contains(RIGHT_TO_LEFT_OVERRIDE) {
        out.push(ReasonCategory::DoubleExtension);
    }

    if let FileKind::Archive(a) = kind {
        let expected = match a {
            ArchiveKind::Zip => last.is_some_and(|e| ZIP_CONTAINERS.contains(&e)),
            ArchiveKind::SevenZip => last == Some("7z"),
            ArchiveKind::Rar => last.is_some_and(|e| {
                e == "rar"
                    || (e.len() == 3
                        && e.starts_with('r')
                        && e[1..].bytes().all(|c| c.is_ascii_digit()))
            }),
            ArchiveKind::Gzip => matches!(last, Some("gz" | "tgz")),
            ArchiveKind::Tar => last == Some("tar"),
        };
        if !expected && last.is_some_and(|e| DECOY_EXTS.contains(&e)) {
            out.push(ReasonCategory::TypeMismatch);
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal PE header: enough for [`detect`], not a runnable program.
    pub(crate) fn fake_pe(bits64: bool, dll: bool) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        let ch: u16 = if dll { 0x2022 } else { 0x0022 };
        b[0x80 + 22..0x80 + 24].copy_from_slice(&ch.to_le_bytes());
        let magic: u16 = if bits64 { 0x20b } else { 0x10b };
        b[0x80 + 24..0x80 + 26].copy_from_slice(&magic.to_le_bytes());
        b
    }

    fn with_sections(names: &[&str]) -> Vec<u8> {
        let mut b = fake_pe(true, true);
        b.resize(1024, 0);
        let pe = 0x80;
        b[pe + 6..pe + 8].copy_from_slice(&u16::try_from(names.len()).unwrap().to_le_bytes());
        b[pe + 20..pe + 22].copy_from_slice(&0xF0u16.to_le_bytes());
        let table = pe + 24 + 0xF0;
        for (i, n) in names.iter().enumerate() {
            b[table + 40 * i..table + 40 * i + n.len()].copy_from_slice(n.as_bytes());
        }
        b
    }

    #[test]
    fn finds_protector_sections() {
        assert_eq!(
            pe_sections(&with_sections(&[".text", ".vmp0"])),
            [".text", ".vmp0"]
        );
        assert_eq!(
            protector(&with_sections(&[".text", ".vmp0", ".vmp1"])),
            Some("VMProtect")
        );
        assert_eq!(
            protector(&with_sections(&[".text", ".themida"])),
            Some("Themida")
        );
        assert_eq!(
            protector(&with_sections(&[".text", ".rdata", "UPX0"])),
            None
        );
        assert_eq!(protector(b"MZ"), None);
        // A count bigger than the bytes we have stops at the end of the head.
        let mut b = with_sections(&[".text"]);
        b[0x80 + 6] = 90;
        assert_eq!(pe_sections(&b).len(), 16); // (1024 - 392) / 40, names need 8 bytes
    }

    #[test]
    fn detects_pe_dll_and_exe() {
        assert_eq!(
            detect(&fake_pe(true, true), "x.dll"),
            FileKind::Executable {
                format: ExeFormat::Pe32Plus,
                dll: true
            }
        );
        assert_eq!(
            detect(&fake_pe(false, false), "x.exe"),
            FileKind::Executable {
                format: ExeFormat::Pe32,
                dll: false
            }
        );
    }

    #[test]
    fn mz_without_valid_pe_is_still_executable() {
        assert_eq!(
            detect(b"MZ\x90\x00", "old.com"),
            FileKind::Executable {
                format: ExeFormat::DosMz,
                dll: false
            }
        );
        let mut b = fake_pe(true, false);
        b[0x3C..0x40].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes()); // pointer out of range
        assert!(detect(&b, "x.exe").is_executable());
    }

    #[test]
    fn extension_does_not_decide_the_type() {
        assert!(detect(&fake_pe(true, false), "readme.txt").is_executable());
        assert_eq!(detect(b"hello", "setup.exe"), FileKind::Data);
    }

    #[test]
    fn detects_archives_by_magic() {
        assert_eq!(
            detect(b"PK\x03\x04rest", "a"),
            FileKind::Archive(ArchiveKind::Zip)
        );
        assert_eq!(
            detect(b"7z\xBC\xAF\x27\x1C..", "a"),
            FileKind::Archive(ArchiveKind::SevenZip)
        );
        assert_eq!(
            detect(b"Rar!\x1A\x07\x01\x00", "a"),
            FileKind::Archive(ArchiveKind::Rar)
        );
        assert_eq!(
            detect(&[0x1F, 0x8B, 8], "a"),
            FileKind::Archive(ArchiveKind::Gzip)
        );
        let mut tar = vec![0u8; 512];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(detect(&tar, "a"), FileKind::Archive(ArchiveKind::Tar));
    }

    #[test]
    fn scripts_by_extension() {
        assert_eq!(
            detect(b"@echo off", "run.CMD"),
            FileKind::Script(ScriptKind::Batch)
        );
        assert_eq!(
            detect(b"Write-Host", "a.ps1"),
            FileKind::Script(ScriptKind::PowerShell)
        );
    }

    #[test]
    fn executable_hidden_behind_a_data_extension() {
        let k = detect(&fake_pe(true, false), "image.png");
        assert_eq!(
            name_signals(k, "image.png"),
            vec![ReasonCategory::HiddenExecutable]
        );
    }

    #[test]
    fn executable_without_extension_is_hidden() {
        let k = detect(&fake_pe(true, false), "payload");
        assert!(name_signals(k, "payload").contains(&ReasonCategory::HiddenExecutable));
    }

    #[test]
    fn normal_dll_has_no_signal() {
        let k = detect(&fake_pe(true, true), "steam_api64.dll");
        assert!(name_signals(k, "steam_api64.dll").is_empty());
    }

    #[test]
    fn double_extension() {
        let k = detect(&fake_pe(false, false), "invoice.pdf.exe");
        assert_eq!(
            name_signals(k, "invoice.pdf.exe"),
            vec![ReasonCategory::DoubleExtension]
        );
        let s = detect(b"x", "photo.jpg.vbs");
        assert_eq!(
            name_signals(s, "photo.jpg.vbs"),
            vec![ReasonCategory::DoubleExtension]
        );
    }

    #[test]
    fn version_numbers_are_not_double_extensions() {
        let k = detect(&fake_pe(true, false), "game.v1.2.exe");
        assert!(name_signals(k, "game.v1.2.exe").is_empty());
    }

    #[test]
    fn right_to_left_override_is_flagged() {
        let name = "invoice\u{202E}fdp.exe";
        let k = detect(&fake_pe(false, false), name);
        assert!(name_signals(k, name).contains(&ReasonCategory::DoubleExtension));
    }

    #[test]
    fn zip_disguised_as_image_is_a_mismatch() {
        let k = detect(b"PK\x03\x04", "cover.jpg");
        assert_eq!(
            name_signals(k, "cover.jpg"),
            vec![ReasonCategory::TypeMismatch]
        );
    }

    #[test]
    fn zip_based_formats_are_not_mismatches() {
        for name in ["report.docx", "mod.jar", "data.pak", "a.zip", "x.nupkg"] {
            let k = detect(b"PK\x03\x04", name);
            assert!(name_signals(k, name).is_empty(), "{name}");
        }
    }

    #[test]
    fn rar_volumes_are_not_mismatches() {
        let k = detect(b"Rar!\x1A\x07\x00", "game.r01");
        assert!(name_signals(k, "game.r01").is_empty());
    }

    #[test]
    fn rar_disguised_as_document_is_a_mismatch() {
        let k = detect(b"Rar!\x1A\x07\x00", "notes.rtf");
        assert_eq!(
            name_signals(k, "notes.rtf"),
            vec![ReasonCategory::TypeMismatch]
        );
    }
}
