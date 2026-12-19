#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use anyhow::{Context, Result, ensure};
use nexora_scan::system;
use std::path::{Path, PathBuf};
fn main() -> Result<()> {
    nexora_scan::domain::offset();
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args
        .first()
        .is_some_and(|x| x == "--verify-runtime" || x == "--verify-licenses")
    {
        ensure!(
            args.len() == 3 && args[1] == "--out",
            "Wskaż nowy folder przez --out."
        );
        let path = Path::new(&args[2]);
        ensure!(
            !path.as_os_str().is_empty() && !system::is_remote(path),
            "Wybierz folder lokalny."
        );
        if path.exists() {
            ensure!(
                path.is_dir() && std::fs::read_dir(path)?.next().is_none(),
                "Wybierz pusty folder."
            );
        } else {
            std::fs::create_dir_all(path)?;
        }
        if args[0] == "--verify-runtime" {
            let result = runtime_check(path);
            if let Err(e) = &result {
                // Program okienkowy nie ma konsoli: przyczynę zapisujemy obok wyniku.
                let _ = std::fs::write(path.join("error.txt"), format!("{e:#}"));
            }
            return result;
        }
        return nexora_scan::notices::Notices::read()?.write_to(path);
    }
    let file = match &args[..] {
        [] => None,
        [path]
            if Path::new(path)
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("nexora")) =>
        {
            Some(PathBuf::from(path))
        }
        [open, path] if open == "--open" => Some(PathBuf::from(path)),
        _ => anyhow::bail!("Nieznany parametr."),
    };
    let result = nexora_scan::ui::run(file);
    if result.is_err() {
        system::startup_message();
    }
    result
}

fn write_new(path: &Path, bytes: impl AsRef<[u8]>) -> Result<()> {
    use std::io::Write;
    let mut out = std::fs::File::create_new(path).context("Nie udało się utworzyć pliku.")?;
    out.write_all(bytes.as_ref())?;
    out.sync_all()?;
    Ok(())
}
fn runtime_check(path: &Path) -> Result<()> {
    use std::{
        panic,
        sync::atomic::{AtomicUsize, Ordering},
        thread,
    };
    static DROPPED: AtomicUsize = AtomicUsize::new(0);
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            DROPPED.fetch_add(1, Ordering::SeqCst);
        }
    }
    thread_local! {static TLS:Guard=const{Guard};}
    const N: usize = 50;
    let previous = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let exercise = || -> Result<()> {
        for _ in 0..N {
            let result = thread::Builder::new().name("Runtime".into()).spawn(|| {
                TLS.with(|_| {});
                panic::catch_unwind(|| {
                    let _stack = Guard;
                    panic!("Expected unwind in isolated portable self-test");
                })
                .is_err()
            })?;
            ensure!(matches!(result.join(), Ok(true)), "Unwind check failed");
        }
        Ok(())
    };
    let status = exercise();
    panic::set_hook(previous);
    status?;
    for _ in 0..250 {
        if DROPPED.load(Ordering::SeqCst) == 2 * N {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(1))
    }
    let count = DROPPED.load(Ordering::SeqCst);
    ensure!(count == 2 * N, "TLS or stack destructor failed");
    let access = access_check()?;
    let body = serde_json::json!({"version":env!("CARGO_PKG_VERSION"),"threads":N,"caught":N,"destructors":count,"sqlite":rusqlite::version(),"access":access});
    write_new(
        &path.join("runtime.json"),
        serde_json::to_vec_pretty(&body)?,
    )
}

/// Raport dostępu do plików i uprawnień: token (tylko informacja), zapis i odczyt w
/// %APPDATA% i w Dokumentach oraz brak zmian w folderze z programem.
fn access_check() -> Result<serde_json::Value> {
    use std::collections::BTreeSet;
    let exe_dir = std::env::current_exe()?
        .parent()
        .map(Path::to_path_buf)
        .context("Brak folderu programu.")?;
    let listing = |dir: &Path| -> BTreeSet<std::ffi::OsString> {
        std::fs::read_dir(dir)
            .map(|d| d.flatten().map(|e| e.file_name()).collect())
            .unwrap_or_default()
    };
    let before = listing(&exe_dir);
    let roundtrip = |dir: Option<PathBuf>| -> bool {
        let Some(dir) = dir else {
            return false;
        };
        let name = format!("nexora-probe-{}.tmp", uuid::Uuid::new_v4().simple());
        let file = dir.join(&name);
        let ok = std::fs::create_dir_all(&dir).is_ok()
            && std::fs::write(&file, b"probe").is_ok()
            && std::fs::read(&file).is_ok_and(|b| b == b"probe");
        let _ = std::fs::remove_file(&file);
        ok
    };
    let appdata = std::env::var_os("APPDATA")
        .filter(|v| !v.is_empty())
        .map(|v| PathBuf::from(v).join("nexora-scan"));
    let report = serde_json::json!({
        "elevated": system::is_elevated(),
        "appdata_roundtrip": roundtrip(appdata),
        "documents_roundtrip": roundtrip(system::documents_dir()),
        "exe_dir_untouched": listing(&exe_dir) == before,
    });
    ensure!(
        report["appdata_roundtrip"] == true && report["documents_roundtrip"] == true,
        "Zapis w %APPDATA% albo w Dokumentach nie działa: {report}"
    );
    ensure!(
        report["exe_dir_untouched"] == true,
        "Program zmienił folder z plikiem exe."
    );
    Ok(report)
}
