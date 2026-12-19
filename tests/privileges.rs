//! Statyczna kontrola zasady „bez uprawnień administratora”: kod, manifesty i pakiet
//! nie mogą używać mechanizmów, które wymagają podniesienia uprawnień albo zmieniają
//! konfigurację sieci systemu.

use std::{fs, path::Path};

const FORBIDDEN: [&str; 14] = [
    "requireAdministrator",
    "highestAvailable",
    "SOCK_RAW",
    "IPPROTO_RAW",
    "SIO_RCVALL",
    "HKEY_LOCAL_MACHINE",
    "CreateUnicastIpAddressEntry",
    "CreateIpForwardEntry2",
    "SetIpInterfaceEntry",
    "OpenSCManager",
    "CreateService",
    "AdjustTokenPrivileges",
    "TcpListener",
    "UdpSocket::bind",
];

fn collect(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect(&p, out);
        } else if matches!(
            p.extension().and_then(|e| e.to_str()),
            Some("rs" | "xml" | "manifest" | "rc" | "cpp" | "ps1")
        ) {
            out.push(p);
        }
    }
}

#[test]
fn sources_and_manifests_do_not_use_privileged_mechanisms() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![root.join("build.rs")];
    for dir in ["src", "native", "packaging"] {
        collect(&root.join(dir), &mut files);
    }
    assert!(files.len() > 20);
    for file in files {
        let Ok(text) = fs::read_to_string(&file) else {
            continue;
        };
        for token in FORBIDDEN {
            assert!(
                !text.contains(token),
                "{} używa zabronionego „{token}”",
                file.display()
            );
        }
    }
}

#[test]
fn app_manifest_runs_as_invoker_and_listens_on_nothing() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = fs::read_to_string(root.join("native/app.manifest")).unwrap();
    assert!(manifest.contains("level=\"asInvoker\""));
    let mut files = Vec::new();
    collect(&root.join("src"), &mut files);
    for file in files {
        let text = fs::read_to_string(&file).unwrap_or_default();
        assert!(
            !text.contains(".listen("),
            "{} nasłuchuje na porcie",
            file.display()
        );
    }
}
