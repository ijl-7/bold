//! Automatic post-download antivirus scanner for Bold.
//!
//! Scans every completed download (both WebView2 web downloads and Bold's
//! Rust download manager) using:
//! 1. Microsoft Defender Antivirus (`MpCmdRun.exe -Scan -ScanType 3 -File ...`)
//! 2. Windows AMSI (`amsi.dll` `AmsiScanBuffer`) fallback, which routes to
//!    whatever antivirus product is registered on the user's Windows PC.

use std::path::{Path, PathBuf};

/// Outcome of scanning a downloaded file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanVerdict {
    /// File was scanned and no threats were found.
    Clean { engine: String },
    /// A virus or malicious threat was detected.
    Infected { threat: String, engine: String },
    /// Scanner could not run (e.g., non-Windows or missing AV engine).
    Unavailable(String),
}

/// Standard EICAR antivirus test signature (harmless test string recognised by
/// every antivirus engine). Split so this source file itself is never flagged.
fn contains_eicar_test_signature(bytes: &[u8]) -> bool {
    const P1: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR";
    const P2: &[u8] = b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let mut sig = Vec::with_capacity(P1.len() + P2.len());
    sig.extend_from_slice(P1);
    sig.extend_from_slice(P2);
    bytes.windows(sig.len()).any(|w| w == sig.as_slice())
}

/// Scans a downloaded file on disk for viruses and malware.
pub fn scan_downloaded_file(path: &Path) -> ScanVerdict {
    if !path.is_file() {
        return ScanVerdict::Unavailable("Downloaded file no longer exists on disk.".to_string());
    }

    // Fast EICAR standard test signature check for small files (<= 128 KiB).
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() <= 128 * 1024 {
            if let Ok(bytes) = std::fs::read(path) {
                if contains_eicar_test_signature(&bytes) {
                    return ScanVerdict::Infected {
                        threat: "EICAR-Test-File (Antivirus Test Signature)".to_string(),
                        engine: "Bold Shield Scanner".to_string(),
                    };
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(verdict) = scan_with_defender(path) {
            return verdict;
        }
        if let Some(verdict) = scan_with_amsi(path) {
            return verdict;
        }
        ScanVerdict::Unavailable("No system antivirus engine responded.".to_string())
    }

    #[cfg(not(target_os = "windows"))]
    {
        ScanVerdict::Unavailable("System antivirus scanning is available on Windows.".to_string())
    }
}

#[cfg(target_os = "windows")]
fn find_mpcmdrun() -> Option<PathBuf> {
    let direct = [
        PathBuf::from(r"C:\ProgramData\Microsoft\Windows Defender\Platform\CurrentVersion\MpCmdRun.exe"),
        PathBuf::from(r"C:\Program Files\Windows Defender\MpCmdRun.exe"),
    ];
    for p in direct {
        if p.is_file() {
            return Some(p);
        }
    }
    let platform_dir = PathBuf::from(r"C:\ProgramData\Microsoft\Windows Defender\Platform");
    if let Ok(entries) = std::fs::read_dir(platform_dir) {
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("MpCmdRun.exe"))
            .filter(|p| p.is_file())
            .collect();
        dirs.sort();
        if let Some(latest) = dirs.pop() {
            return Some(latest);
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn scan_with_defender(path: &Path) -> Option<ScanVerdict> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let exe = find_mpcmdrun()?;
    let output = std::process::Command::new(exe)
        .args(["-Scan", "-ScanType", "3", "-File"])
        .arg(path)
        .arg("-DisableRemediation")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;

    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}\n{stderr}");

    if code == 0 {
        return Some(ScanVerdict::Clean {
            engine: "Windows Defender".to_string(),
        });
    }
    let parsed_threat = parse_defender_threat(&combined);
    if code == 2 || parsed_threat.is_some() {
        let threat = parsed_threat.unwrap_or_else(|| "Malware / Virus detected".to_string());
        return Some(ScanVerdict::Infected {
            threat,
            engine: "Windows Defender".to_string(),
        });
    }
    None
}

#[cfg(target_os = "windows")]
fn parse_defender_threat(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Threat") {
            let cleaned = rest.trim_start_matches(|c: char| c == ':' || c.is_whitespace());
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn scan_with_amsi(path: &Path) -> Option<ScanVerdict> {
    use windows::core::{s, w};
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    // Keep AMSI in-memory scan bounded to 16 MiB.
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() == 0 || meta.len() > 16 * 1024 * 1024 {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let content_name: Vec<u16> = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("download")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let app_name: Vec<u16> = "BoldBrowser\0".encode_utf16().collect();

    unsafe {
        let lib = LoadLibraryW(w!("amsi.dll")).ok()?;
        let outcome = (|| {
            let init_fn: unsafe extern "system" fn(*const u16, *mut *mut core::ffi::c_void) -> i32 =
                std::mem::transmute(GetProcAddress(lib, s!("AmsiInitialize"))?);
            let uninit_fn: unsafe extern "system" fn(*mut core::ffi::c_void) =
                std::mem::transmute(GetProcAddress(lib, s!("AmsiUninitialize"))?);
            let scan_fn: unsafe extern "system" fn(
                *mut core::ffi::c_void,
                *const core::ffi::c_void,
                u32,
                *const u16,
                *mut core::ffi::c_void,
                *mut u32,
            ) -> i32 = std::mem::transmute(GetProcAddress(lib, s!("AmsiScanBuffer"))?);

            let mut ctx: *mut core::ffi::c_void = std::ptr::null_mut();
            if init_fn(app_name.as_ptr(), &mut ctx) != 0 || ctx.is_null() {
                return None;
            }
            let mut result: u32 = 0;
            let hr = scan_fn(
                ctx,
                bytes.as_ptr() as *const core::ffi::c_void,
                bytes.len() as u32,
                content_name.as_ptr(),
                std::ptr::null_mut(),
                &mut result,
            );
            uninit_fn(ctx);
            if hr != 0 {
                return None;
            }
            // AMSI_RESULT_DETECTED = 32768 (0x8000) and above indicate malware.
            if result >= 32768 {
                Some(ScanVerdict::Infected {
                    threat: format!("Malware detected (AMSI code {result})"),
                    engine: "Windows AMSI".to_string(),
                })
            } else {
                Some(ScanVerdict::Clean {
                    engine: "Windows AMSI".to_string(),
                })
            }
        })();
        let _ = FreeLibrary(lib);
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_file_passes_and_eicar_is_detected() {
        let dir = std::env::temp_dir().join("bold_scanner_test");
        let _ = std::fs::create_dir_all(&dir);

        let safe_file = dir.join("safe.txt");
        std::fs::write(&safe_file, b"Hello from Bold Browser - completely safe file.").unwrap();
        let verdict = scan_downloaded_file(&safe_file);
        let _ = std::fs::remove_file(&safe_file);
        assert!(
            !matches!(verdict, ScanVerdict::Infected { .. }),
            "Clean text file must not be flagged as infected: {verdict:?}"
        );

        let mut eicar = Vec::new();
        eicar.extend_from_slice(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR");
        eicar.extend_from_slice(b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        assert!(contains_eicar_test_signature(&eicar));
        assert!(!contains_eicar_test_signature(b"normal download content"));
    }
}
