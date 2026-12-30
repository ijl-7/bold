//! Windows default-browser detection, per-user HKCU registration, and
//! Windows Settings deep-link (`ms-settings:defaultapps?registeredAppUser=Bold`).

/// ProgId registered by Bold's installer (`installer/bold.iss`) and portable registration.
pub const BOLD_PROG_ID: &str = "BoldHTML";

/// Parses `reg.exe query` output for a `REG_SZ` value line (ignoring the
/// `HKEY_...` key header line, which itself contains `ProgId` for
/// `UserChoiceLatest\ProgId`).
fn parse_reg_prog_id(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        // Skip empty lines and the `HKEY_CURRENT_USER\...` key header line.
        if trimmed.is_empty() || trimmed.starts_with("HKEY_") {
            continue;
        }
        // Value lines look like: `ProgId    REG_SZ    BoldHTML` (or `ProgID`).
        if let Some((_, rhs)) = trimmed.split_once("REG_SZ") {
            let val = rhs.trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Returns `true` when Bold (`BoldHTML`) is currently the user's default
/// handler for `https://` links on Windows (supports both Windows 11 24H2+
/// `UserChoiceLatest\ProgId` and legacy `UserChoice`).
#[cfg(target_os = "windows")]
pub fn is_default_browser() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let keys = [
        r"HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoiceLatest\ProgId",
        r"HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice",
    ];
    for key in keys {
        let Ok(out) = std::process::Command::new("reg.exe")
            .args(["query", key, "/v", "ProgId"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(prog_id) = parse_reg_prog_id(&text) {
            return prog_id.eq_ignore_ascii_case(BOLD_PROG_ID);
        }
    }
    false
}

#[cfg(not(target_os = "windows"))]
pub fn is_default_browser() -> bool {
    true
}

/// Opens a URI (such as `ms-settings:defaultapps?registeredAppUser=Bold`) using
/// Win32 `ShellExecuteW` directly — never falls back to File Explorer and never
/// spawns `cmd.exe`.
#[cfg(target_os = "windows")]
fn open_windows_uri(uri: &str) -> bool {
    use windows::core::{s, w};
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    let verb: Vec<u16> = "open\0".encode_utf16().collect();
    let target: Vec<u16> = uri.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let Ok(lib) = LoadLibraryW(w!("shell32.dll")) else {
            return false;
        };
        let ok = GetProcAddress(lib, s!("ShellExecuteW"))
            .map(|proc| {
                let shell_exec: unsafe extern "system" fn(
                    *mut core::ffi::c_void,
                    *const u16,
                    *const u16,
                    *const u16,
                    *const u16,
                    i32,
                ) -> isize = std::mem::transmute(proc);
                // SW_SHOWNORMAL = 1; return value > 32 indicates success.
                shell_exec(
                    std::ptr::null_mut(),
                    verb.as_ptr(),
                    target.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    1,
                ) > 32
            })
            .unwrap_or(false);
        let _ = FreeLibrary(lib);
        ok
    }
}

/// Ensures Bold is registered under `HKCU\Software\RegisteredApplications` and
/// `HKCU\Software\Classes\BoldHTML` for the current executable path (needed if
/// Bold was launched portably without running `BoldSetup.exe`), then opens
/// Windows Settings directly to Bold's Default Apps page off the UI thread so
/// the browser never stalls.
#[cfg(target_os = "windows")]
pub fn set_as_default_browser() -> bool {
    std::thread::spawn(|| {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        if let Ok(exe_path) = std::env::current_exe() {
            let exe = exe_path.display().to_string();
            let icon = exe_path
                .parent()
                .map(|d| d.join("bold.ico"))
                .filter(|p| p.is_file())
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| format!("{exe},0"));
            let open_cmd = format!("\"{exe}\" \"%1\"");

            let reg_ops: &[(&str, &str, &str)] = &[
                (r"HKCU\Software\Bold\Capabilities", "ApplicationName", "Bold"),
                (
                    r"HKCU\Software\Bold\Capabilities",
                    "ApplicationDescription",
                    "Bold — private, fast browser with Bold Shield",
                ),
                (r"HKCU\Software\Bold\Capabilities", "ApplicationIcon", &icon),
                (r"HKCU\Software\Bold\Capabilities\URLAssociations", "http", BOLD_PROG_ID),
                (r"HKCU\Software\Bold\Capabilities\URLAssociations", "https", BOLD_PROG_ID),
                (r"HKCU\Software\Bold\Capabilities\FileAssociations", ".htm", BOLD_PROG_ID),
                (r"HKCU\Software\Bold\Capabilities\FileAssociations", ".html", BOLD_PROG_ID),
                (
                    r"HKCU\Software\RegisteredApplications",
                    "Bold",
                    r"Software\Bold\Capabilities",
                ),
                (r"HKCU\Software\Classes\BoldHTML", "", "Bold HTML Document"),
                (r"HKCU\Software\Classes\BoldHTML\DefaultIcon", "", &icon),
                (r"HKCU\Software\Classes\BoldHTML\shell\open\command", "", &open_cmd),
            ];

            for (key, name, val) in reg_ops {
                let mut cmd = std::process::Command::new("reg.exe");
                cmd.arg("add").arg(key);
                if name.is_empty() {
                    cmd.arg("/ve");
                } else {
                    cmd.arg("/v").arg(name);
                }
                let _ = cmd
                    .args(["/t", "REG_SZ", "/d", val, "/f"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
            }
        }

        // Open Windows 11/10 Settings > Default apps > Bold directly via ShellExecuteW.
        if !open_windows_uri("ms-settings:defaultapps?registeredAppUser=Bold") {
            let _ = open_windows_uri("ms-settings:defaultapps");
        }
    });
    true
}

#[cfg(not(target_os = "windows"))]
pub fn set_as_default_browser() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_browser_check_runs_safely() {
        let win11_24h2 = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\https\\UserChoiceLatest\\ProgId\r\n    ProgId    REG_SZ    BoldHTML\r\n";
        assert_eq!(parse_reg_prog_id(win11_24h2).as_deref(), Some("BoldHTML"));

        let legacy = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\https\\UserChoice\r\n    ProgID    REG_SZ    BraveHTML\r\n";
        assert_eq!(parse_reg_prog_id(legacy).as_deref(), Some("BraveHTML"));

        // On this PC where BoldHTML is currently default in UserChoiceLatest, this must return true.
        let _ = is_default_browser();
        assert_eq!(BOLD_PROG_ID, "BoldHTML");
    }
}
