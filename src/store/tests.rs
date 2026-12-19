use super::*;
use crate::domain as old;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tempfile::tempdir;

fn sample() -> (Scan, Vec<Host>) {
    let a = Uuid::from_u128(1);
    let b = Uuid::from_u128(2);
    let mut hosts = vec![Host::new(a, 25), Host::new(b, 30)];
    hosts[0].label = "Kamera Łódź".into();
    hosts[0].role = "Podgląd".into();
    hosts[0].location = "Hala".into();
    hosts[0].note = "O'Brien 🎥".into();
    hosts[0].class = HostClass::Cctv;
    hosts[0].class_reason = "Test".into();
    let mut scan = Scan::new(20, ScanStatus::Import);
    scan.finished = Some(40);
    scan.iface_guid = Uuid::new_v4().to_string();
    scan.iface_name = "Ethernet 1".into();
    scan.local_ip = "192.0.2.3".into();
    scan.ranges = vec!["192.0.2.0/28".into(), "2001:db8::1".into()];
    scan.profile = "passive".into();
    scan.flags.insert("listen".into(), false);
    scan.observations.push(Observation {
        host_id: a,
        source: Source::Table,
        key: ObservationKey::Ip,
        value: "192.0.2.7".into(),
        at: 25,
    });
    scan.links.push(Link {
        a_host: a,
        a_port: "A".into(),
        b_host: b,
        b_port: "B".into(),
        kind: LinkKind::Lldp,
        confidence: Confidence::Confirmed,
    });
    scan.services.push(Service {
        host_id: b,
        proto: "udp".into(),
        port: 4599,
        state: PortState::OpenOrFiltered,
        name: String::new(),
        banner: "raw\0text".into(),
        at: 30,
    });
    scan.imports.push(Import {
        id: Uuid::new_v4(),
        name: "sieć.csv".into(),
        kind: "csv".into(),
        sha256: old::hash(b"csv"),
        imported: 40,
    });
    (scan, hosts)
}

#[test]
fn uncertain_udp_state_keeps_its_label_and_only_suppresses_reply_only_differences() {
    use PortState::*;
    assert_eq!(OpenOrFiltered.label_pl(), "otwarty lub filtrowany");
    for (before, after) in [(Open, OpenOrFiltered), (OpenOrFiltered, Open)] {
        assert!(!after.changed_from(before, true));
        assert!(after.changed_from(before, false));
    }
    assert!(Closed.changed_from(OpenOrFiltered, true));
    assert!(Filtered.changed_from(Open, true));
    assert!(!Open.changed_from(Open, false));
}

#[test]
fn schema_roundtrip_and_persistent_identity() -> Result<()> {
    let tmp = tempdir()?;
    let path = tmp.path().join("Łódź 例.nexora");
    let (scan, mut hosts) = sample();
    {
        let mut store = Store::create(&path, "Łódź")?;
        assert_eq!(version(&store.db)?, 3);
        assert_eq!(
            store
                .db
                .pragma_query_value(None, "journal_mode", |r| r.get::<_, String>(0))?,
            "wal"
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT value FROM meta WHERE key='app_version'", [], |r| {
                    r.get::<_, String>(0)
                })?,
            env!("CARGO_PKG_VERSION")
        );
        store.save_scan(&scan, &hosts)?;
        assert_eq!(
            store
                .db
                .query_row("SELECT state FROM service", [], |r| r.get::<_, String>(0))?,
            "open_or_filtered"
        );
        assert!(store.save_scan(&scan, &hosts).is_err());
    }
    assert!(Store::create(&path, "inna nazwa").is_err());
    let mut store = Store::open(&path)?;
    assert!(!store.is_read_only());
    assert_eq!(store.site()?, "Łódź");
    assert_eq!(store.load_scan(scan.id)?, scan);
    assert_eq!(store.hosts()?, hosts);
    assert_eq!(
        serde_json::from_slice::<Scan>(&serde_json::to_vec(&scan)?)?,
        scan
    );
    let mut newer = Host::new(hosts[0].id, 70);
    newer.class = HostClass::Network;
    newer.class_reason = "nowe dane".into();
    let stopped = Scan::new(70, ScanStatus::Stopped);
    store.save_scan(&stopped, &[newer])?;
    let earlier = Scan::new(10, ScanStatus::Interrupted);
    store.save_scan(&earlier, &[Host::new(hosts[0].id, 10)])?;
    hosts[0].last_seen = 70;
    hosts[0].first_seen = 10;
    hosts[0].class = HostClass::Network;
    hosts[0].class_reason = "nowe dane".into();
    assert_eq!(store.hosts()?, hosts);
    assert_eq!(store.scans()?, [earlier.id, scan.id, stopped.id]);
    assert_eq!(store.load_scan(scan.id)?, scan);
    Ok(())
}

#[test]
fn interrupt_second_batch_rolls_back_first_batch_and_host_updates() -> Result<()> {
    let tmp = tempdir()?;
    let path = tmp.path().join("interrupted.nexora");
    let mut store = Store::create(&path, "Próba")?;
    let (first, hosts) = sample();
    store.save_scan(&first, &hosts)?;
    let mut next = Scan::new(75, ScanStatus::Complete);
    next.observations = vec![first.observations[0].clone(); 1001];
    let updated = [Host::new(hosts[0].id, 80), Host::new(Uuid::new_v4(), 80)];

    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    store
        .db
        .update_hook(Some(move |_, _: &str, table: &str, _| {
            if table == "observation" {
                seen.fetch_add(1, Ordering::Relaxed);
            }
        }))?;
    let progress = count.clone();
    store.db.progress_handler(
        1,
        Some(move || progress.load(Ordering::Relaxed) > BATCH_SIZE),
    )?;
    let error = store.save_scan(&next, &updated).unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<rusqlite::Error>()
            .unwrap()
            .sqlite_error_code(),
        Some(rusqlite::ErrorCode::OperationInterrupted)
    );
    assert_eq!(count.load(Ordering::Relaxed), 501);
    drop(store);
    let mut store = Store::open(&path)?;
    assert_eq!(store.scans()?, [first.id]);
    assert_eq!(store.load_scan(first.id)?, first);
    assert_eq!(store.hosts()?, hosts);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM observation", [], |r| r
                .get::<_, i64>(0))?,
        1
    );
    store.save_scan(&next, &updated)?;
    assert_eq!(store.load_scan(next.id)?, next);
    Ok(())
}

#[test]
fn large_inventory_round_trip_crosses_all_batch_boundaries() -> Result<()> {
    let tmp = tempdir()?;
    let path = tmp.path().join("hosts.nexora");
    let mut scan = Scan::new(1, ScanStatus::Complete);
    let hosts: Vec<_> = (1..=5000)
        .map(|id| Host::new(Uuid::from_u128(id), 1))
        .collect();
    scan.observations = hosts
        .iter()
        .map(|h| Observation {
            host_id: h.id,
            source: Source::Table,
            key: ObservationKey::Name,
            value: h.id.to_string(),
            at: 1,
        })
        .collect();
    Store::create(&path, "A")?.save_scan(&scan, &hosts)?;
    let store = Store::open(&path)?;
    assert_eq!(store.hosts()?, hosts);
    assert_eq!(store.load_scan(scan.id)?, scan);
    Ok(())
}

#[test]
fn late_foreign_key_failure_leaves_no_partial_scan() -> Result<()> {
    let tmp = tempdir()?;
    let mut store = Store::create(&tmp.path().join("fk.nexora"), "A")?;
    let (mut scan, hosts) = sample();
    scan.links[0].b_host = Uuid::new_v4();
    assert!(store.save_scan(&scan, &hosts).is_err());
    assert!(store.hosts()?.is_empty());
    assert!(store.scans()?.is_empty());
    Ok(())
}

#[test]
fn read_only_allows_queries_rejects_writes() -> Result<()> {
    let tmp = tempdir()?;
    let path = tmp.path().join("read-only.nexora");
    let (scan, hosts) = sample();
    Store::create(&path, "A")?.save_scan(&scan, &hosts)?;
    let before = fs::read(&path)?;
    let original = path.metadata()?.permissions();
    let mut locked = original.clone();
    locked.set_readonly(true);
    fs::set_permissions(&path, locked)?;
    let mut store = Store::open(&path)?;
    assert!(store.is_read_only());
    assert_eq!(store.load_scan(scan.id)?, scan);
    let err = store
        .save_scan(&Scan::new(120, ScanStatus::Stopped), &[])
        .unwrap_err();
    assert!(err.to_string().contains("tylko do odczytu"));
    drop(store);
    fs::set_permissions(&path, original)?;
    assert_eq!(before, fs::read(&path)?);
    Ok(())
}

#[test]
fn future_version_and_unrelated_files_are_unchanged() -> Result<()> {
    let tmp = tempdir()?;
    let path = tmp.path().join("future.nexora");
    assert!(Store::open(&path).is_err());
    assert!(!path.exists());
    for v in [SCHEMA + 1, SCHEMA, 0] {
        let db = Connection::open(&path)?;
        db.pragma_update(None, "user_version", v)?;
        drop(db);
        let before = fs::read(&path)?;
        let error = Store::open(&path).err().unwrap();
        if v > SCHEMA {
            assert!(error.to_string().contains("nowszej wersji"));
        }
        assert_eq!(before, fs::read(&path)?);
    }
    Ok(())
}

#[test]
fn legacy_action_imports_only_eligible_records_without_touching_original() -> Result<()> {
    let tmp = tempdir()?;
    let path = tmp.path().join("old.nexora");
    fs::write(&path, include_bytes!("../../fixtures/legacy/project.bin"))?;
    let mut target = Store::create(&tmp.path().join("new.nexora"), "A")?;
    for v in [0, 2] {
        if v == 2 {
            Connection::open(&path)?.pragma_update(None, "user_version", v)?;
        }
        assert_eq!(version(&Connection::open(&path)?)?, v);
        let before = fs::read(&path)?;
        let error = Store::open(&path).err().unwrap();
        assert_eq!(
            error.to_string(),
            "To projekt Nexora Scan 1.x. Otwórz go w wersji archiwalnej albo zaimportuj hosty"
        );
        assert!(error.downcast_ref::<LegacyProject>().unwrap().can_import());
        let id = target.import_legacy(&path)?;
        let scan = target.load_scan(id)?;
        assert_eq!(scan.status, ScanStatus::Import);
        assert_eq!(scan.imports.len(), 2);
        assert_eq!(scan.imports[0].sha256, old::hash(&before));
        assert_eq!(scan.imports[1].kind, "Nmap XML");
        assert_eq!(scan.services.len(), 1);
        assert_eq!(scan.services[0].state, PortState::OpenOrFiltered);
        assert_eq!(
            scan.observations
                .iter()
                .filter(|o| o.key == ObservationKey::Ip)
                .count(),
            1
        );
        assert!(
            scan.observations
                .iter()
                .any(|o| o.key == ObservationKey::Firmware && o.value == "v2.1")
        );
        let hosts = target.hosts()?;
        assert_eq!(hosts.len(), 2);
        assert!(
            hosts
                .iter()
                .any(|h| h.id == scan.services[0].host_id && h.note == "ważne")
        );
        assert!(!serde_json::to_string(&(scan, hosts))?.contains("EXCLUDED"));
        assert_eq!(before, fs::read(&path)?);
    }
    Ok(())
}

#[test]
fn inconsistent_legacy_project_cannot_produce_a_partial_import() -> Result<()> {
    let tmp = tempdir()?;
    let source = tmp.path().join("damaged.nexora");
    fs::write(
        &source,
        include_bytes!("../../fixtures/legacy/inconsistent.bin"),
    )?;
    let mut target = Store::create(&tmp.path().join("new.nexora"), "A")?;
    let error = target.import_legacy(&source).unwrap_err();
    assert!(error.to_string().contains("stanu portu"));
    Connection::open(&source)?.execute("UPDATE item SET body=x'00'", [])?;
    let before = fs::read(&source)?;
    assert!(target.import_legacy(&source).is_err());
    assert_eq!(before, fs::read(&source)?);
    assert!(target.hosts()?.is_empty());
    assert!(target.scans()?.is_empty());
    Ok(())
}

#[test]
fn damaged_legacy_manifest_and_item_never_commit_a_review() -> Result<()> {
    let tmp = tempdir()?;
    let path = tmp.path().join("damaged.nexora");
    let mut target = Store::create(&tmp.path().join("new.nexora"), "B")?;
    for sql in [
        "UPDATE meta SET payload=zeroblob(length(payload))",
        "UPDATE item SET body=zeroblob(length(body))",
    ] {
        fs::write(&path, include_bytes!("../../fixtures/legacy/project.bin"))?;
        assert!(Connection::open(&path)?.execute(sql, [])? > 0);
        let before = fs::read(&path)?;
        assert!(target.import_legacy(&path).is_err());
        assert_eq!(before, fs::read(&path)?);
        assert!(target.scans()?.is_empty());
        assert!(target.hosts()?.is_empty());
    }
    Ok(())
}

#[test]
fn encrypted_legacy_has_only_a_message_and_cannot_be_imported() -> Result<()> {
    let tmp = tempdir()?;
    let path = tmp.path().join("locked.nexora");
    fs::write(&path, include_bytes!("../../fixtures/legacy/encrypted.bin"))?;
    let before = fs::read(&path)?;
    let mut target = Store::create(&tmp.path().join("new.nexora"), "B")?;
    for error in [
        Store::open(&path).err().unwrap(),
        target.import_legacy(&path).unwrap_err(),
    ] {
        assert!(!error.downcast_ref::<LegacyProject>().unwrap().can_import());
        assert!(!error.to_string().contains("zaimportuj"));
    }
    assert!(target.scans()?.is_empty());
    assert!(target.hosts()?.is_empty());
    assert_eq!(before, fs::read(&path)?);
    Ok(())
}

#[test]
fn site_and_meta_updates_persist_and_respect_read_only() -> Result<()> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("meta.nexora");
    let mut db = Store::create(&path, "Pierwsza")?;
    assert_eq!(db.meta("ui.scan")?, None);
    db.set_site("Druga")?;
    db.set_meta("ui.scan", "{}")?;
    db.set_meta("ui.scan", r#"{"range":"10.0.0.0/24"}"#)?;
    drop(db);
    let db = Store::open(&path)?;
    assert_eq!(db.site()?, "Druga");
    assert_eq!(
        db.meta("ui.scan")?.as_deref(),
        Some(r#"{"range":"10.0.0.0/24"}"#)
    );
    Ok(())
}

#[test]
fn manual_vendor_model_firmware_survive_save_edit_and_reopen() -> Result<()> {
    let d = tempdir()?;
    let path = d.path().join("manual.nexora");
    let (scan, mut hosts) = sample();
    hosts[0].vendor = "Siemens".into();
    let mut db = Store::create(&path, "Obiekt")?;
    db.save_scan(&scan, &hosts)?;
    let mut h = db.hosts()?[0].clone();
    assert_eq!(h.vendor, "Siemens");
    h.model = "S7-1500".into();
    h.firmware = "V2.9".into();
    db.edit_host(&h)?;
    drop(db);
    let db = Store::open(&path)?;
    let h = &db.hosts()?[0];
    assert_eq!(
        (h.vendor.as_str(), h.model.as_str(), h.firmware.as_str()),
        ("Siemens", "S7-1500", "V2.9")
    );
    assert_eq!(h.manual(ObservationKey::Model), Some("S7-1500"));
    assert!(db.hosts()?[1].vendor.is_empty());
    Ok(())
}

#[test]
fn asset_register_fields_survive_edit_and_reopen_and_clear_cleanly() -> Result<()> {
    use crate::model::{Asset, Criticality};
    let d = tempdir()?;
    let path = d.path().join("asset.nexora");
    let (scan, hosts) = sample();
    let mut db = Store::create(&path, "Obiekt")?;
    db.save_scan(&scan, &hosts)?;
    let mut h = db.hosts()?[0].clone();
    h.asset = Asset {
        owner: "Dział AKPiA".into(),
        criticality: Criticality::High,
        function: "Sterowanie pompą P2".into(),
        eol: "2028-12-31".into(),
        verified: Some(1_700_000_000_000),
        asset_id: "INW/2021/044".into(),
    };
    db.edit_host(&h)?;
    drop(db);
    let mut db = Store::open(&path)?;
    let mut h = db.hosts()?[0].clone();
    assert_eq!(h.asset.owner, "Dział AKPiA");
    assert_eq!(h.asset.criticality, Criticality::High);
    assert_eq!(h.asset.verified, Some(1_700_000_000_000));
    assert!(db.hosts()?[1].asset.is_empty());
    assert_eq!(
        h.asset.missing(&["owner", "eol", "asset_id"]),
        Vec::<&str>::new()
    );
    h.asset = Asset::default();
    db.edit_host(&h)?;
    assert!(db.hosts()?[0].asset.is_empty());
    let mut copy = db.hosts()?[1].clone();
    copy.copy_description(&{
        let mut a = h.clone();
        a.asset.owner = "X".into();
        a
    });
    assert_eq!(copy.asset.owner, "X");
    Ok(())
}
