use std::{ffi::OsStr, os::windows::ffi::OsStrExt, path::Path, ptr};
use windows_sys::Win32::Storage::FileSystem::*;
mod net;
pub(crate) mod project_crypto;
mod scan_net;
pub(crate) mod snmp_crypto;
pub(crate) mod vault;
pub use net::{best_route, cards, neighbors};
pub use scan_net::WindowsNet;

/// Move within one volume without replacing any destination, even in a race.
pub(crate) fn move_new(from: &Path, to: &Path) -> std::io::Result<()> {
    let (a, b) = (wide(from), wide(to));
    // SAFETY: both UTF-16 buffers are NUL-terminated and live through the call.
    if unsafe { MoveFileExW(a.as_ptr(), b.as_ptr(), 0) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

pub fn open_shared_read(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

pub fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}
pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}
pub fn is_remote(p: &Path) -> bool {
    use std::path::{Component, Prefix};
    match p.components().next() {
        Some(Component::Prefix(v)) => match v.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                let root = wide(format!("{}:\\", letter as char));
                unsafe { GetDriveTypeW(root.as_ptr()) == 4 }
            }
            _ => true,
        },
        _ => false,
    }
}
pub(crate) fn check_local_input(path: &Path) -> std::io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    let absolute = std::path::absolute(path)?;
    if is_remote(&absolute)
        || absolute
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    for p in absolute
        .ancestors()
        .filter(|x| x.parent().is_some())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        let attr = std::fs::symlink_metadata(p)?.file_attributes();
        if attr & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE) != 0 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}
/// Folder „Dokumenty” bieżącego użytkownika, z uwzględnieniem przekierowania (np. OneDrive)
/// i nazwy wyświetlanej w języku systemu.
pub fn documents_dir() -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_Documents, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
    };
    let mut raw: windows_sys::core::PWSTR = ptr::null_mut();
    let hr = unsafe {
        SHGetKnownFolderPath(
            &FOLDERID_Documents,
            KF_FLAG_DEFAULT as u32,
            ptr::null_mut(),
            &mut raw,
        )
    };
    if raw.is_null() {
        return None;
    }
    let path = if hr >= 0 {
        let mut len = 0;
        while unsafe { *raw.add(len) } != 0 {
            len += 1;
        }
        let wide = unsafe { std::slice::from_raw_parts(raw, len) };
        Some(std::path::PathBuf::from(std::ffi::OsString::from_wide(
            wide,
        )))
    } else {
        None
    };
    unsafe { CoTaskMemFree(raw.cast_const().cast::<core::ffi::c_void>()) };
    path.filter(|p| p.is_absolute())
}

/// Czy proces działa z podniesionym tokenem (administrator). Tylko raport: program niczego
/// nie wymaga ani nie podnosi. `None`, gdy nie udało się odczytać tokenu.
pub fn is_elevated() -> Option<bool> {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    let mut token = ptr::null_mut();
    // SAFETY: the pseudo-handle of the current process is valid, `token` receives a real handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let mut info = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut size = 0u32;
    // SAFETY: the buffer is a TOKEN_ELEVATION of the stated size; the token is closed below.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut info).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        )
    };
    unsafe { CloseHandle(token) };
    (ok != 0).then_some(info.TokenIsElevated != 0)
}

/// Czy język interfejsu Windows użytkownika jest polski (główny identyfikator 0x15).
pub fn ui_language_is_polish() -> bool {
    // SAFETY: bez argumentów, zwraca identyfikator języka.
    let id = unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() };
    id & 0x3ff == 0x15
}

pub fn utc_offset_seconds() -> i32 {
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    let mut info: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    let kind = unsafe { GetTimeZoneInformation(&mut info) };
    let bias = match kind {
        1 => info.Bias + info.StandardBias,
        2 => info.Bias + info.DaylightBias,
        0 => info.Bias,
        _ => 0,
    };
    -bias * 60
}
pub fn startup_message() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
    let body = wide(concat!(
        "Nie udało się otworzyć okna Nexory. Sprawdź dostęp do profilu Windows, sterownik grafiki oraz sumę SHA-256 aplikacji. Projekt nie został otwarty.\r\n\r\n",
        "Nexora Scan could not open a window. Check access to your Windows profile, the graphics driver and the application SHA-256 digest. The project was not opened."
    ));
    let title = wide("Nexora Scan");
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            body.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}
