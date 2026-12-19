mod baseline;
mod edit;
mod legacy;
mod protected;
mod reader;
#[cfg(test)]
mod tests;

use crate::{model::*, system};
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{
    Connection, OpenFlags, Row, TransactionBehavior, config::DbConfig, params, params_from_iter,
    types::Value,
};
use serde::{Serialize, de::DeserializeOwned};
use std::{fs, path::Path};
use uuid::Uuid;

pub use legacy::LegacyProject;
pub const SCHEMA: i64 = 3;
const BATCH_SIZE: usize = 500;

const SCHEMA_SQL: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE scan (
    id TEXT PRIMARY KEY, started INTEGER NOT NULL, finished INTEGER CHECK(finished >= started),
    iface_guid TEXT NOT NULL, iface_name TEXT NOT NULL, local_ip TEXT NOT NULL,
    ranges TEXT NOT NULL, profile TEXT NOT NULL, flags TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('complete','stopped','interrupted','import'))
) STRICT;
CREATE TABLE host (
    id TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL CHECK(last_seen >= first_seen),
    class TEXT NOT NULL, class_reason TEXT NOT NULL, label TEXT NOT NULL, role TEXT NOT NULL,
    location TEXT NOT NULL, note TEXT NOT NULL
) STRICT;
CREATE TABLE observation (
    scan_id TEXT NOT NULL REFERENCES scan(id), host_id TEXT NOT NULL REFERENCES host(id),
    source TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, at INTEGER NOT NULL
) STRICT;
CREATE TABLE service (
    scan_id TEXT NOT NULL REFERENCES scan(id), host_id TEXT NOT NULL REFERENCES host(id),
    proto TEXT NOT NULL, port INTEGER NOT NULL CHECK(port BETWEEN 0 AND 65535),
    state TEXT NOT NULL CHECK(state IN ('open','closed','filtered','open_or_filtered')),
    name TEXT NOT NULL, banner TEXT NOT NULL, at INTEGER NOT NULL
) STRICT;
CREATE TABLE link (
    scan_id TEXT NOT NULL REFERENCES scan(id), a_host TEXT NOT NULL REFERENCES host(id),
    a_port TEXT NOT NULL, b_host TEXT NOT NULL REFERENCES host(id), b_port TEXT NOT NULL,
    kind TEXT NOT NULL, confidence TEXT NOT NULL
) STRICT;
CREATE TABLE import (
    id TEXT PRIMARY KEY, scan_id TEXT NOT NULL REFERENCES scan(id), name TEXT NOT NULL,
    kind TEXT NOT NULL, sha256 TEXT NOT NULL CHECK(length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-fA-F]*'),
    imported INTEGER NOT NULL
) STRICT;
CREATE INDEX observation_scan ON observation(scan_id);
CREATE INDEX service_scan ON service(scan_id);
CREATE INDEX link_scan ON link(scan_id);
CREATE INDEX import_scan ON import(scan_id);
";

fn tag(value: impl Serialize) -> Result<Value> {
    match serde_json::to_value(value)? {
        serde_json::Value::String(s) => Ok(Value::Text(s)),
        _ => bail!("Oczekiwano tekstowego identyfikatora."),
    }
}

fn field<T: DeserializeOwned>(row: &Row, index: usize) -> Result<T> {
    Ok(serde_json::from_value(serde_json::Value::String(
        row.get(index)?,
    ))?)
}

fn connect(path: &Path, flags: OpenFlags) -> Result<Connection> {
    let db = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;",
    )?;
    Ok(db)
}

fn version(db: &Connection) -> Result<i64> {
    Ok(db.pragma_query_value(None, "user_version", |r| r.get(0))?)
}

fn check_schema(db: &Connection, memory: bool) -> Result<()> {
    ensure!(version(db)? == SCHEMA, "Nieobsługiwany schemat projektu.");
    let (tables, unsafe_objects): (i64, i64) = db.query_row(
        "SELECT count(*) FILTER (WHERE type='table' AND name IN
            ('meta','scan','host','observation','service','link','import')),
            count(*) FILTER (WHERE type IN ('trigger','view') OR sql LIKE 'CREATE VIRTUAL%')
         FROM sqlite_schema",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    ensure!(
        tables == 7 && unsafe_objects == 0,
        "Niepoprawna struktura projektu."
    );
    let mode: String = db.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
    ensure!(memory || mode == "wal", "Projekt wymaga trybu WAL.");
    Ok(())
}

pub struct Store {
    db: Connection,
    read_only: bool,
    protected: Option<protected::FileState>,
}

impl Store {
    pub fn create(path: &Path, site: &str) -> Result<Self> {
        let path = std::path::absolute(path)?;
        system::check_local_input(path.parent().context("Brak katalogu projektu.")?)?;
        fs::File::create_new(&path).context("Nie można utworzyć nowego pliku projektu.")?;
        let db = connect(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        ensure!(mode == "wal", "Nie udało się włączyć WAL.");
        Self::initialize(db, site)
    }
    fn initialize(mut db: Connection, site: &str) -> Result<Self> {
        let tx = db.transaction()?;
        tx.execute_batch(SCHEMA_SQL)?;
        tx.execute_batch(baseline::TABLES)?;
        tx.pragma_update(None, "user_version", SCHEMA)?;
        tx.execute(
            "INSERT INTO meta(key,value) VALUES ('site',?1),('app_version',?2)",
            params![site, env!("CARGO_PKG_VERSION")],
        )?;
        tx.commit()?;
        Ok(Self {
            db,
            read_only: false,
            protected: None,
        })
    }

    pub fn open(path: &Path) -> Result<Self> {
        system::check_local_input(path)?;
        let db = connect(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        match version(&db)? {
            SCHEMA => check_schema(&db, false)?,
            n if n > SCHEMA => {
                bail!("Projekt pochodzi z nowszej wersji Nexora Scan (schemat {n}).")
            }
            0 | 2 => {
                drop(db);
                return Err(legacy::inspect(path)?.into());
            }
            _ => bail!("Nieobsługiwany schemat projektu."),
        }
        let write_flags = OpenFlags::SQLITE_OPEN_READ_WRITE;
        if !path.metadata()?.permissions().readonly()
            && let Ok(writer) = connect(path, write_flags)
            && !writer.is_readonly(rusqlite::MAIN_DB)?
        {
            check_schema(&writer, false)?;
            return Ok(Self {
                db: writer,
                read_only: false,
                protected: None,
            });
        }
        Ok(Self {
            db,
            read_only: true,
            protected: None,
        })
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn site(&self) -> Result<String> {
        Ok(self
            .db
            .query_row("SELECT value FROM meta WHERE key='site'", [], |r| r.get(0))?)
    }

    pub fn hosts(&self) -> Result<Vec<Host>> {
        let mut stmt = self.db.prepare(
            "SELECT id,first_seen,last_seen,class,class_reason,label,role,location,note
             FROM host ORDER BY id",
        )?;
        stmt.query_and_then([], |r| {
            Ok(Host {
                id: field(r, 0)?,
                first_seen: r.get(1)?,
                last_seen: r.get(2)?,
                class: field(r, 3)?,
                class_reason: r.get(4)?,
                label: r.get(5)?,
                role: r.get(6)?,
                location: r.get(7)?,
                note: r.get(8)?,
                ..Host::new(Uuid::nil(), 0)
            })
        })?
        .collect::<Result<Vec<Host>>>()
        .and_then(|mut hosts| {
            let mut stmt = self
                .db
                .prepare("SELECT key,value FROM meta WHERE key GLOB 'host.*.manual'")?;
            let manual = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (key, value) in manual {
                let Some(id) = key
                    .strip_prefix("host.")
                    .and_then(|k| k.strip_suffix(".manual"))
                else {
                    continue;
                };
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&value) else {
                    continue;
                };
                if let Some(h) = hosts.iter_mut().find(|h| h.id.to_string() == id) {
                    let text = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
                    h.vendor = text("vendor");
                    h.model = text("model");
                    h.firmware = text("firmware");
                    h.category = serde_json::from_value(v["category"].clone()).unwrap_or_default();
                    h.details = serde_json::from_value(v["details"].clone()).unwrap_or_default();
                    h.asset = serde_json::from_value(v["asset"].clone()).unwrap_or_default();
                }
            }
            Ok(hosts)
        })
    }

    pub fn scans(&self) -> Result<Vec<Uuid>> {
        self.db
            .prepare("SELECT id FROM scan ORDER BY started, rowid")?
            .query_and_then([], |r| field(r, 0))?
            .collect()
    }

    pub fn load_scan(&self, id: Uuid) -> Result<Scan> {
        let tx = self.db.unchecked_transaction()?;
        let id_text = id.to_string();
        let mut scan = {
            let mut query = tx.prepare(
                "SELECT started,finished,iface_guid,iface_name,local_ip,ranges,profile,flags,status
                 FROM scan WHERE id=?1",
            )?;
            let mut rows = query.query([&id_text])?;
            let r = rows.next()?.context("Nie znaleziono przeglądu.")?;
            Scan {
                id,
                finished: r.get(1)?,
                iface_guid: r.get(2)?,
                iface_name: r.get(3)?,
                local_ip: r.get(4)?,
                ranges: serde_json::from_str(&r.get::<_, String>(5)?)?,
                profile: r.get(6)?,
                flags: serde_json::from_str(&r.get::<_, String>(7)?)?,
                started: r.get(0)?,
                status: field(r, 8)?,
                observations: Vec::new(),
                services: Vec::new(),
                links: Vec::new(),
                imports: Vec::new(),
                coverage: Default::default(),
            }
        };
        scan.observations = rows(
            &tx,
            &id_text,
            "SELECT host_id, source, key, value, at
             FROM observation WHERE scan_id=?1 ORDER BY rowid",
            |r| {
                Ok(Observation {
                    host_id: field(r, 0)?,
                    source: field(r, 1)?,
                    key: field(r, 2)?,
                    value: r.get(3)?,
                    at: r.get(4)?,
                })
            },
        )?;
        scan.services = rows(
            &tx,
            &id_text,
            "SELECT host_id, proto, port, state, name, banner, at
             FROM service WHERE scan_id=?1 ORDER BY rowid",
            |r| {
                Ok(Service {
                    host_id: field(r, 0)?,
                    proto: r.get(1)?,
                    port: r.get(2)?,
                    state: field(r, 3)?,
                    name: r.get(4)?,
                    banner: r.get(5)?,
                    at: r.get(6)?,
                })
            },
        )?;
        scan.links = rows(
            &tx,
            &id_text,
            "SELECT a_host, a_port, b_host, b_port, kind, confidence
             FROM link WHERE scan_id=?1 ORDER BY rowid",
            |r| {
                Ok(Link {
                    a_host: field(r, 0)?,
                    a_port: r.get(1)?,
                    b_host: field(r, 2)?,
                    b_port: r.get(3)?,
                    kind: field(r, 4)?,
                    confidence: field(r, 5)?,
                })
            },
        )?;
        scan.imports = rows(
            &tx,
            &id_text,
            "SELECT id, name, kind, sha256, imported
             FROM import WHERE scan_id=?1 ORDER BY rowid",
            |r| {
                Ok(Import {
                    id: field(r, 0)?,
                    name: r.get(1)?,
                    kind: r.get(2)?,
                    sha256: r.get(3)?,
                    imported: r.get(4)?,
                })
            },
        )?;
        tx.commit()?;
        Ok(scan)
    }

    pub fn save_scan(&mut self, scan: &Scan, hosts: &[Host]) -> Result<()> {
        self.ensure_writable()?;
        ensure!(!scan.id.is_nil(), "Brak identyfikatora przeglądu.");
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id = scan.id.to_string();
        tx.execute(
            "INSERT INTO scan(id,started,finished,iface_guid,iface_name,local_ip,ranges,profile,flags,status)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                id, scan.started, scan.finished, scan.iface_guid, scan.iface_name, scan.local_ip,
                serde_json::to_string(&scan.ranges)?, scan.profile, serde_json::to_string(&scan.flags)?,
                tag(scan.status)?,
            ],
        )?;

        insert(
            &tx,
            "host(id,first_seen,last_seen,class,class_reason,label,role,location,note)",
            "ON CONFLICT(id) DO UPDATE SET
               first_seen=min(first_seen,excluded.first_seen),
               last_seen=max(last_seen,excluded.last_seen),
               class=CASE WHEN excluded.last_seen>=last_seen THEN excluded.class ELSE class END,
               class_reason=CASE WHEN excluded.last_seen>=last_seen
                                 THEN excluded.class_reason ELSE class_reason END",
            hosts,
            |h| {
                ensure!(!h.id.is_nil(), "Brak identyfikatora hosta.");
                Ok([
                    h.id.to_string().into(),
                    h.first_seen.into(),
                    h.last_seen.into(),
                    tag(h.class)?,
                    h.class_reason.clone().into(),
                    h.label.clone().into(),
                    h.role.clone().into(),
                    h.location.clone().into(),
                    h.note.clone().into(),
                ])
            },
        )?;
        save_manual(&tx, hosts)?;
        insert(
            &tx,
            "observation(scan_id,host_id,source,key,value,at)",
            "",
            &scan.observations,
            |o| {
                Ok([
                    id.clone().into(),
                    o.host_id.to_string().into(),
                    tag(o.source)?,
                    tag(o.key)?,
                    o.value.clone().into(),
                    o.at.into(),
                ])
            },
        )?;
        insert(
            &tx,
            "service(scan_id,host_id,proto,port,state,name,banner,at)",
            "",
            &scan.services,
            |s| {
                Ok([
                    id.clone().into(),
                    s.host_id.to_string().into(),
                    s.proto.clone().into(),
                    s.port.into(),
                    tag(s.state)?,
                    s.name.clone().into(),
                    s.banner.clone().into(),
                    s.at.into(),
                ])
            },
        )?;
        insert(
            &tx,
            "link(scan_id,a_host,a_port,b_host,b_port,kind,confidence)",
            "",
            &scan.links,
            |l| {
                Ok([
                    id.clone().into(),
                    l.a_host.to_string().into(),
                    l.a_port.clone().into(),
                    l.b_host.to_string().into(),
                    l.b_port.clone().into(),
                    tag(l.kind)?,
                    tag(l.confidence)?,
                ])
            },
        )?;
        insert(
            &tx,
            "import(id,scan_id,name,kind,sha256,imported)",
            "",
            &scan.imports,
            |i| {
                Ok([
                    i.id.to_string().into(),
                    id.clone().into(),
                    i.name.clone().into(),
                    i.kind.clone().into(),
                    i.sha256.clone().into(),
                    i.imported.into(),
                ])
            },
        )?;
        tx.commit()?;
        self.persist()
    }

    /// Zastępuje wiersze usług TCP hosta w istniejącym przeglądzie i dopisuje obserwacje
    /// (np. po ręcznym sprawdzeniu usług OT). Schemat pliku bez zmian.
    pub fn update_services(
        &mut self,
        scan: Uuid,
        host: Uuid,
        services: &[Service],
        observations: &[Observation],
    ) -> Result<()> {
        self.ensure_writable()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id = scan.to_string();
        let host_text = host.to_string();
        for s in services {
            ensure!(s.host_id == host, "Usługa innego hosta.");
            tx.execute(
                "DELETE FROM service WHERE scan_id=?1 AND host_id=?2 AND proto=?3 AND port=?4",
                params![id, host_text, s.proto, s.port],
            )?;
        }
        insert(
            &tx,
            "service(scan_id,host_id,proto,port,state,name,banner,at)",
            "",
            services,
            |s| {
                Ok([
                    id.clone().into(),
                    s.host_id.to_string().into(),
                    s.proto.clone().into(),
                    s.port.into(),
                    tag(s.state)?,
                    s.name.clone().into(),
                    s.banner.clone().into(),
                    s.at.into(),
                ])
            },
        )?;
        insert(
            &tx,
            "observation(scan_id,host_id,source,key,value,at)",
            "",
            observations,
            |o| {
                ensure!(o.host_id == host, "Obserwacja innego hosta.");
                Ok([
                    id.clone().into(),
                    o.host_id.to_string().into(),
                    tag(o.source)?,
                    tag(o.key)?,
                    o.value.clone().into(),
                    o.at.into(),
                ])
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    fn ensure_writable(&self) -> Result<()> {
        ensure!(
            !self.read_only,
            "Projekt jest tylko do odczytu. Zapisz zmiany w innej lokalizacji."
        );
        Ok(())
    }
}

fn rows<T>(
    db: &Connection,
    scan: &str,
    sql: &str,
    decode: impl FnMut(&Row) -> Result<T>,
) -> Result<Vec<T>> {
    db.prepare(sql)?.query_and_then([scan], decode)?.collect()
}

/// Ręczne pola hosta (producent, model, firmware) w tabeli meta, bez zmiany schematu pliku.
pub(crate) fn save_manual(db: &Connection, hosts: &[Host]) -> Result<()> {
    for h in hosts {
        let key = format!("host.{}.manual", h.id);
        if h.vendor.is_empty()
            && h.model.is_empty()
            && h.firmware.is_empty()
            && h.category == crate::model::Kind::Other
            && h.details.is_empty()
            && h.asset.is_empty()
        {
            db.execute("DELETE FROM meta WHERE key=?1", params![key])?;
        } else {
            let value = serde_json::json!({
                "vendor": h.vendor, "model": h.model, "firmware": h.firmware, "category":h.category, "details":h.details, "asset":h.asset,
            })
            .to_string();
            db.execute(
                "INSERT INTO meta(key,value) VALUES (?1,?2)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![key, value],
            )?;
        }
    }
    Ok(())
}

fn insert<T, const N: usize>(
    db: &Connection,
    columns: &'static str,
    conflict: &'static str,
    rows: &[T],
    values: impl Fn(&T) -> Result<[Value; N]>,
) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let row = format!("({})", vec!["?"; N].join(","));
    for batch in rows.chunks(BATCH_SIZE) {
        let placeholders = vec![row.as_str(); batch.len()].join(",");
        let sql = format!("INSERT INTO {columns} VALUES {placeholders} {conflict}");
        let mut args = Vec::with_capacity(batch.len() * N);
        for item in batch {
            args.extend(values(item)?);
        }
        db.prepare_cached(&sql)?.execute(params_from_iter(args))?;
    }
    Ok(())
}
