use super::*;
use crate::model::HostClass;

fn frame(app: &mut App, ctx: &egui::Context, size: egui::Vec2) -> usize {
    let mut output = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            ..Default::default()
        },
        |ui| app.shell(ui),
    );
    output.textures_delta.clear();
    output.shapes.len()
}

#[test]
fn focused_search_keeps_the_caret_without_an_extra_outline() {
    let ctx = egui::Context::default();
    let mut app = App::default();
    app.show_sample().unwrap();
    app.jump(1);
    app.view = View::L3;
    for mode in [Mode::Light, Mode::Dark] {
        app.set_mode(&ctx, mode);
        app.focus_search = true;
        let size = vec2(1366., 768.);
        frame(&mut app, &ctx, size);
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                ..Default::default()
            },
            |ui| app.shell(ui),
        );
        out.textures_delta.clear();
        assert!(ctx.text_edit_focused());
        assert!(
            ctx.style_of(if mode == Mode::Dark {
                egui::Theme::Dark
            } else {
                egui::Theme::Light
            })
            .visuals
            .text_cursor
            .blink
        );
        let id = ctx.memory(|m| m.focused()).unwrap();
        let field = ctx.read_response(id).unwrap().rect;
        assert!(
            !out.shapes
                .iter()
                .any(|s| matches!(&s.shape,egui::Shape::Rect(r)
            if r.rect==field.expand(2.) && r.stroke.width>=2.))
        );
    }
}

#[test]
fn pages_are_independent_and_only_scan_has_the_action() {
    let ctx = egui::Context::default();
    let mut app = App::default();
    app.show_sample().unwrap();
    app.set_mode(&ctx, Mode::Dark);
    for size in [vec2(1366., 768.), vec2(1040., 640.)] {
        for (page, open) in [
            (0, false),
            (0, true),
            (1, false),
            (1, true),
            (2, false),
            (2, true),
            (0, false),
        ] {
            app.jump(page);
            if app.panel_open() != open {
                app.toggle_panel();
            }
            ctx.clear_animations();
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                    ..Default::default()
                },
                |ui| app.shell(ui),
            );
            output.textures_delta.clear();
            let has = |label: &str| {
                output
                    .shapes
                    .iter()
                    .any(|s| matches!(&s.shape,egui::Shape::Text(t) if t.galley.text()==label))
            };
            assert!(!output.shapes.iter().any(|shape| matches!(&shape.shape, egui::Shape::Text(t) if t.pos.x>chrome::RAIL && matches!(t.galley.text(),"Skan"|"Sieć"|"Przeglądy"))));
            assert_eq!(has(app.panel_name().unwrap()), open, "{size:?} page {page}");
            assert_eq!(has("Skanuj ponownie"), page == 0, "{size:?} page {page}");
            assert_eq!(has("Połączenie"), page == 0);
            assert_eq!(has("Lista hostów"), page == 1);
            assert_eq!(has("Porównanie"), page == 2);
        }
    }
}

#[test]
fn views_render_in_every_theme_and_preserve_project_isolation() -> Result<()> {
    let ctx = egui::Context::default();
    let mut app = App::default();
    app.show_sample()?;
    assert!(app.project.db.is_none());
    // The replacement at .28 and its predecessor used to appear side by side.
    assert_eq!(app.rows.len(), 28);
    let at_28 = app
        .rows
        .iter()
        .filter(|row| row.fields[1] == "192.0.2.28")
        .collect::<Vec<_>>();
    assert_eq!(at_28.len(), 1);
    assert_eq!(at_28[0].fields[5], "Kamera-29");
    assert!(app.delta.added.contains(&at_28[0].h.id));
    assert_eq!(app.delta.missing.len(), 1);
    assert!(
        app.project.reviews[0]
            .hosts
            .iter()
            .any(|h| app.delta.missing.contains(&h.id))
    );
    assert_eq!(app.delta.changed.len(), 3);
    let hosts = &app.project.reviews[0].hosts;
    assert!(hosts.iter().all(|h| h.class == HostClass::Unknown));
    for mode in [Mode::Dark, Mode::Light, Mode::Contrast] {
        app.set_mode(&ctx, mode);
        for page in [0, 1, 2, 1, 0] {
            app.jump(page);
            for size in [vec2(1366., 768.), vec2(1040., 640.), vec2(1920., 1080.)] {
                assert!(frame(&mut app, &ctx, size) > 0);
            }
            if page == 1 {
                app.view = match app.view {
                    View::L3 => View::L2,
                    View::L2 => View::Zones,
                    View::Zones => View::L3,
                };
            }
            if page == 2 {
                app.table_state.focus(app.rows[0].h.id);
            }
        }
    }
    let d = tempfile::tempdir()?;
    let path = d.path().join("real.nexora");
    drop(Store::create(&path, "Test")?);
    app.open(path)?;
    assert!(app.rows.is_empty() && app.table_state.selected.is_none() && !app.project.simulated());
    Ok(())
}

#[test]
fn host_history_from_both_fixtures() -> Result<()> {
    let reviews = state::sample(&AtomicBool::new(false))?;
    let d = crate::diff::diff(&reviews[0], &reviews[1]);
    let first = |id| crate::diff::timeline(&reviews, id).remove(0).events;
    let ip = *d
        .changed
        .iter()
        .find(|(_, changes)| changes.iter().any(|d| d.field == "IP"))
        .unwrap()
        .0;
    assert!(first(ip).iter().any(|v| v.starts_with("Zmiana IP:")));
    assert_eq!(first(*d.added.first().unwrap()), ["Pojawił się"]);
    assert_eq!(first(*d.missing.first().unwrap()), ["Nie wykryto"]);
    assert!(
        d.changed
            .keys()
            .any(|id| first(*id).iter().any(|s| s == "Nowy otwarty port tcp/443"))
    );
    Ok(())
}

#[test]
fn large_review_virtualizes_and_searches_all_addresses() {
    let mut a = App::default();
    let mut s = Scan::new(1, crate::model::ScanStatus::Import);
    for n in 0..5000 {
        s.observations.push(crate::model::Observation {
            host_id: Uuid::new_v4(),
            key: crate::model::ObservationKey::Ip,
            source: crate::model::Source::Table,
            value: format!("192.0.{}.{}", n / 250, n % 250 + 1),
            at: 1,
        });
    }
    a.replace(Project {
        reviews: vec![Review::new(s, &[])],
        ..Default::default()
    });
    assert_eq!(a.rows[1].fields[1], "192.0.0.2");
    assert_eq!(a.rows.len(), 5000);
    let ctx = egui::Context::default();
    theme::configure(&ctx, Mode::Dark);
    assert!(frame(&mut a, &ctx, vec2(1366., 768.)) < 3000);
    for row in a.rows.iter().take(3) {
        a.table_state.focus(row.h.id);
    }
    for _ in 0..3 {
        frame(&mut a, &ctx, vec2(1366., 768.));
    }
    assert!((1..40).contains(&a.table_state.rendered));
    assert_eq!(a.table_state.selected, Some(a.rows[2].h.id));
    ctx.clear_animations();
    let mut previous = None;
    for n in [0, 1, 2, 1, 0, 4900, 4899, 4900, 4899, 4999, 4998, 4999] {
        a.navigate((1, Some(a.rows[n].h.id)), true);
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(1640., 900.),
                )),
                ..Default::default()
            },
            |ui| a.shell(ui),
        );
        out.textures_delta.clear();
        let positions = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t)
                    if t.pos.x < 1100.
                        && t.galley.text().starts_with("192.0.")
                        && s.clip_rect.contains(t.pos + vec2(1., 6.)) =>
                {
                    Some((t.galley.text().to_owned(), t.pos.y))
                }
                _ => None,
            })
            .collect::<BTreeMap<_, _>>();
        assert!(
            positions.contains_key(&a.rows[n].fields[1]),
            "host {n} {positions:?}"
        );
        if !matches!(n, 0 | 4900 | 4999)
            && let Some(ref before) = previous
        {
            assert_eq!(
                before, &positions,
                "Tabela przesunięta mimo widocznego hosta {n}"
            );
        }
        previous = Some(positions);
    }
}

#[test]
fn port_lists_parse_ranges_and_reject_zero() {
    assert_eq!(
        scan::parse_ports("22, 80 443,8000-8002").unwrap(),
        [22, 80, 443, 8000, 8001, 8002]
    );
    assert_eq!(scan::parse_ports("22, 80 ,443").unwrap(), [22, 80, 443]);
    assert!(scan::parse_ports("22;abc").is_err());
    assert!(scan::parse_ports("22;80").is_err());
    assert!(scan::parse_ports("0").is_err());
    assert!(scan::parse_ports("90-80").is_err());
    assert!(scan::parse_ports("1-65535").is_err());
    assert!(scan::parse_ports("").unwrap().is_empty());
}

fn lab_card() -> Adapter {
    Adapter {
        guid: "LAB-GUID".into(),
        luid: 7,
        status: 1,
        addresses_ok: true,
        name: "Ethernet".into(),
        ips: vec!["10.20.0.9/16".into()],
        gateways: vec!["10.20.0.1".into()],
        ..Adapter::default()
    }
}

#[test]
fn project_required_before_scan() {
    let mut a = App::default();
    assert!(a.can_scan().unwrap_err().contains("projekt"));
    assert!(a.start_scan().unwrap_err().to_string().contains("projekt"));
    assert!(a.live.is_none());
}

#[test]
fn large_range_only_warns_and_keeps_hard_limits() {
    let mut app = App {
        cards: vec![lab_card()],
        ..App::default()
    };
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("Test.nexora");
    app.create_protected(path, None, "Testowe1!").unwrap();
    app.range = "10.20.0.0/21".into();
    assert!(app.can_scan().is_ok(), "{:?}", app.can_scan());
    app.range = "10.20.0.0/16".into();
    assert!(app.can_scan().is_ok());
    app.range = "10.0.0.0/15".into();
    assert!(app.can_scan().unwrap_err().contains("65 536"));
    app.preset = scan::Preset::Custom;
    app.profile = Profile::PassiveOnly;
    app.range = "10.20.0.0/24".into();
    assert!(app.can_scan().is_err());
}

#[test]
fn presets_map_to_engine_profiles_and_settings_round_trip() {
    let mut app = App {
        cards: vec![lab_card()],
        ..App::default()
    };
    app.range = "10.20.1.0/24".into();
    app.preset = scan::Preset::Custom;
    app.custom = Profile::ItStandard.limits().bounded();
    app.profile = Profile::Custom(app.custom);
    app.ports = "22, 502".into();
    app.ot.modbus = true;
    app.snmp = false;
    let json = app.settings_json();
    assert!(!json.contains("public"), "community must not be stored");
    let mut other = App::default();
    other.restore_settings(&json);
    assert_eq!(other.range, "10.20.1.0/24");
    assert_eq!(other.preset, scan::Preset::Custom);
    assert_eq!(other.profile, Profile::Custom(app.custom));
    assert_eq!(other.custom.per_second, 100);
    assert_eq!(other.ports, "22, 502");
    assert!(!other.snmp);
    assert!(
        !json.contains("modbus") && !other.ot.modbus,
        "OT probes are never persisted"
    );
    other.restore_settings(r#"{"preset":"ot","tempo":"it"}"#);
    assert_eq!(
        other.profile,
        Profile::OtSafe,
        "OT preset always uses the OT limits"
    );
}

#[test]
fn export_names_get_extension_and_safe_characters() {
    use std::path::PathBuf;
    assert_eq!(state::file_name("Zakład: hala 2/3?"), "Zakład hala 2 3");
    assert_eq!(state::file_name("  ..  "), "nexora-scan");
    assert_eq!(state::file_name("com1"), "nexora-scan");
    assert_eq!(
        state::export_file_name("Review", "Hala: A/1", "2026-12-17 16:27"),
        "Review_Hala A 1_2026-12-17_1627"
    );
    assert_eq!(
        state::export_file_name("Hosts", "Obiekt", "—"),
        "Hosts_Obiekt"
    );
    let (path, changed) = state::with_extension(PathBuf::from("raport"), "pdf");
    assert_eq!(path, PathBuf::from("raport.pdf"));
    assert!(changed);
    let (path, changed) = state::with_extension(PathBuf::from("raport.PDF"), "pdf");
    assert_eq!(path, PathBuf::from("raport.PDF"));
    assert!(!changed);
    let (path, _) = state::with_extension(PathBuf::from("wersja.1.2"), "csv");
    assert_eq!(path, PathBuf::from("wersja.1.2.csv"));
}

#[test]
fn atomic_write_refuses_to_replace_unconfirmed_files() -> Result<()> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("a.csv");
    state::write_file(&path, b"1", false)?;
    assert!(state::write_file(&path, b"2", false).is_err());
    state::write_file(&path, b"3", true)?;
    assert_eq!(std::fs::read(&path)?, b"3");
    assert_eq!(std::fs::read_dir(d.path())?.count(), 1);
    Ok(())
}

#[test]
fn terminal_wraps_long_commands_and_keeps_a_bounded_log() {
    let mut t = scan::Terminal::default();
    t.command("nexora-scan --iface Ethernet --range 10.20.0.0/24 --profile ot --rate 20/s --hosts 4 --snmp-get");
    assert!(t.contains("\\"));
    assert!(t.contains("--snmp-get"));
    for n in 0..7000 {
        t.push(scan::Tone::Quiet, n.to_string());
    }
    assert!(!t.contains("nexora-scan --iface"));
    assert!(t.contains("6999"));
}

#[test]
fn autosave_writes_site_and_settings_after_first_save() -> Result<()> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("obiekt.nexora");
    drop(Store::create(&path, "Stara nazwa")?);
    let mut app = App::default();
    app.open(path.clone())?;
    assert!(app.autosave);
    app.project.site = "Nowa nazwa".into();
    app.range = "10.1.2.0/24".into();
    app.touch(|d| {
        d.site = true;
        d.settings = true;
    });
    app.flush()?;
    assert!(!app.dirty.any());
    let mut again = App::default();
    again.open(path)?;
    assert_eq!(again.project.site, "Nowa nazwa");
    assert_eq!(again.range, "10.1.2.0/24");
    Ok(())
}

#[test]
fn provenance_lists_each_field_once_with_all_sources() {
    use crate::model::{Observation, ObservationKey, Scan, ScanStatus, Source};
    let id = Uuid::new_v4();
    let mut scan = Scan::new(1, ScanStatus::Complete);
    for (key, source, at) in [
        (ObservationKey::Ip, Source::Table, 5),
        (ObservationKey::Mac, Source::Table, 5),
        (ObservationKey::Ip, Source::Arp, 7),
        (ObservationKey::Mac, Source::Arp, 6),
        (ObservationKey::Ip, Source::Arp, 4),
    ] {
        scan.observations.push(Observation {
            host_id: id,
            key,
            value: "x".into(),
            at,
            source,
        });
    }
    let lines = super::hosts::provenance(&scan, id);
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0].1.len(), 2);
    assert_eq!(lines[0].2, 7);
    assert_eq!(lines[1].2, 6);
}

#[test]
fn app_prefs_preserve_egress_but_never_ot_probes() {
    let mut app = App {
        cards: vec![lab_card()],
        ..App::default()
    };
    app.mode = Mode::Light;
    app.operator = "Serwis OT".into();
    app.wide = false;
    app.range = "10.20.1.0/24".into();
    app.preset = scan::Preset::It;
    app.profile = Profile::ItStandard;
    app.ot.s7 = true;
    app.egress = true;
    let json = app.prefs_json();
    assert!(!json.contains("s7") && json.contains("egress"));
    let mut other = App::default();
    other.restore_prefs(&json);
    assert_eq!(other.mode, Mode::Light);
    assert_eq!(other.operator, "Serwis OT");
    assert!(!other.wide);
    assert_eq!(other.range, "10.20.1.0/24");
    assert_eq!(other.preset, scan::Preset::It);
    assert_eq!(
        other.preferred_card.as_deref(),
        Some(lab_card().guid.as_str())
    );
    assert!(!other.ot.s7 && other.egress);
    assert_eq!(
        other.saved_prefs,
        other.prefs_json(),
        "no write right after load"
    );
    other.restore_prefs("nie json");
    assert_eq!(other.operator, "Serwis OT", "a broken file changes nothing");
}

#[test]
fn old_nexora_folder_moves_to_nexora_scan() {
    let d = tempfile::tempdir().unwrap();
    let (old, new) = (d.path().join("Nexora"), d.path().join("nexora-scan"));
    std::fs::create_dir(&old).unwrap();
    std::fs::write(old.join("logo-raportu.png"), b"x").unwrap();
    assert_eq!(state::migrate(&old, &new), new);
    assert!(new.join("logo-raportu.png").is_file() && !old.exists());
    std::fs::create_dir(&old).unwrap();
    assert_eq!(state::migrate(&old, &new), new, "existing new folder wins");
    assert!(old.exists(), "the old folder is left alone then");
}

#[test]
fn reversed_pair_uses_chronology_and_survives_reopen() -> Result<()> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("para.nexora");
    let reviews = state::sample(&AtomicBool::new(false))?;
    let mut db = Store::create(&path, "Test")?;
    let mut middle = Scan::new(
        reviews[0].scan.started + 3600000,
        crate::model::ScanStatus::Complete,
    );
    middle.profile = "Drugi".into();
    db.save_scan(&reviews[0].scan, &reviews[0].hosts)?;
    db.save_scan(&middle, &[])?;
    db.save_scan(&reviews[1].scan, &reviews[1].hosts)?;
    drop(db);
    let mut app = App::default();
    app.open(path.clone())?;
    app.select_pair(2, 0);
    assert!(app.reversed);
    assert_eq!((app.previous, app.current), (Some(0), 2));
    assert_eq!(app.delta, crate::diff::diff(&reviews[0], &reviews[1]));
    let r = &app.project.reviews;
    let report = Report::changes("Test", "", app.previous.map(|i| &r[i]), &r[app.current])?;
    let json = String::from_utf8(report.json()?)?;
    for review in &reviews {
        assert!(json.contains(&crate::domain::iso(review.scan.started)));
    }
    drop(app);
    let mut restored = App::default();
    restored.open(path)?;
    assert!(restored.reversed);
    assert_eq!((restored.previous, restored.current), (Some(0), 2));
    restored.select_pair(0, 2);
    assert!(!restored.reversed);
    Ok(())
}

#[test]
fn title_bar_controls_and_menu() {
    use egui::{Event, ViewportCommand as W, ViewportId};
    let ctx = egui::Context::default();
    let mut a = App::default();
    a.set_mode(&ctx, Mode::Dark);
    let mut frame = |x: f32, pressed: Option<bool>, maximized: bool| {
        let pos = egui::pos2(x, 20.);
        let mut input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                vec2(1366., 768.),
            )),
            ..Default::default()
        };
        input
            .viewports
            .get_mut(&ViewportId::ROOT)
            .unwrap()
            .maximized = Some(maximized);
        input.events.push(Event::PointerMoved(pos));
        if let Some(pressed) = pressed {
            input.events.push(Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            });
        }
        let mut out = ctx.run_ui(input, |ui| a.shell(ui));
        out.textures_delta.clear();
        out
    };
    frame(0., None, false);
    for (x, maximized, kind) in [
        (1251., false, 0),
        (1297., false, 1),
        (1297., true, 2),
        (1343., false, 3),
    ] {
        frame(x, Some(true), maximized);
        let out = frame(x, Some(false), maximized);
        assert!(
            out.viewport_output[&ViewportId::ROOT]
                .commands
                .iter()
                .any(|cmd| matches!(
                    (kind, cmd),
                    (0, W::Minimized(true))
                        | (1, W::Maximized(true))
                        | (2, W::Maximized(false))
                        | (3, W::Close)
                )),
            "Brak polecenia {kind}"
        );
    }
    let locate = |out: &egui::FullOutput, label: &str| {
        out.shapes.iter().find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == label => Some(t.pos.x + 5.),
            _ => None,
        })
    };
    let x = 1366. - 138. - 26.;
    frame(x, Some(true), false);
    frame(x, Some(false), false);
    // Sprawdź ruch panelu i dopiero po zakończeniu animacji otwórz menu.
    let mut positions = Vec::new();
    for _ in 0..20 {
        let out = frame(x, None, false);
        if let Some(pos) = locate(&out, "Profil skanu") {
            positions.push(pos);
        }
    }
    assert!(positions.windows(2).any(|pair| pair[0] > pair[1]));
    let shown = frame(x, None, false);
    assert!(locate(&shown, "Profil skanu").is_some());
    let file = locate(&shown, "Plik").unwrap();
    frame(file, Some(true), false);
    frame(file, Some(false), false);
    let out = frame(file, None, false);
    let bounds = |label: &str| {
        out.shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == label => Some(t.visual_bounding_rect()),
                _ => None,
            })
            .unwrap()
    };
    let edge = bounds("Ctrl+N").right();
    for (name, key) in [
        ("Nowy projekt…", "Ctrl+N"),
        ("Otwórz…", "Ctrl+O"),
        ("Zapisz", "Ctrl+S"),
    ] {
        let text = bounds(name);
        let shortcut = bounds(key);
        assert!(text.right() + 12. < shortcut.left());
        assert!((edge - shortcut.right()).abs() < 3.);
    }
    for label in ["Plik", "Edytuj", "Widok", "Pomoc", "Nowy folder…"] {
        assert!(
            out.shapes
                .iter()
                .any(|s| matches!(&s.shape,egui::Shape::Text(t) if t.galley.text()==label)),
            "Brak pozycji {label}"
        );
    }
}

#[test]
fn dark_shell_migrates_once_and_preserves_project_lists() {
    let mut app = App::default();
    app.restore_prefs(r#"{"mode":"light","wide":false}"#);
    assert_eq!(app.mode, Mode::Dark);
    assert!(app.wide);
    app.mode = Mode::Light;
    app.workspace.pinned.push("Biuro.nexora".into());
    app.workspace.recent.push("Hala.nexora".into());
    let mut again = App::default();
    again.restore_prefs(&app.prefs_json());
    assert_eq!(again.mode, Mode::Light);
    assert_eq!(again.workspace.pinned, app.workspace.pinned);
    assert_eq!(again.workspace.recent, app.workspace.recent);
}

#[test]
fn retired_profiles_stay_blocked_after_render_and_reload() {
    let ctx = egui::Context::default();
    let mut a = App {
        cards: vec![lab_card()],
        ..Default::default()
    };
    a.set_mode(&ctx, Mode::Dark);
    for legacy in [
        r#"{"tempo":"passive","preset":"custom"}"#,
        r#"{"listen":true,"preset":"custom"}"#,
    ] {
        a.restore_settings(legacy);
        for size in [vec2(1040., 640.), vec2(1366., 768.)] {
            frame(&mut a, &ctx, size);
        }
        assert_eq!(a.profile, Profile::PassiveOnly);
        assert!(a.can_scan().is_err());
        let saved = a.settings_json();
        assert!(!saved.contains("listen"));
        a.restore_settings(&saved);
        assert_eq!(a.profile, Profile::PassiveOnly);
    }
}

#[test]
fn scan_page_reflows_without_import_or_listen_controls() {
    let ctx = egui::Context::default();
    let mut a = App {
        cards: vec![lab_card()],
        ..Default::default()
    };
    a.set_mode(&ctx, Mode::Dark);
    a.preset = scan::Preset::Custom;
    a.profile = Profile::Custom(a.custom);
    for (width, open) in [
        (1040., false),
        (1916., false),
        (1460., false),
        (1040., true),
        (1366., true),
        (1916., true),
    ] {
        a.scan_options = open;
        ctx.clear_animations();
        let mut input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                vec2(width, 1200.),
            )),
            ..Default::default()
        };
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .monitor_size = Some(vec2(1916., 1200.));
        let mut out = ctx.run_ui(input, |ui| a.shell(ui));
        out.textures_delta.clear();
        let labels = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some((t.galley.text(), t.pos)),
                _ => None,
            })
            .collect::<BTreeMap<_, _>>();
        assert!(
            !labels
                .keys()
                .any(|label| label.contains("Import z pliku") || label.contains("Tylko nasłuch"))
        );
        let range = labels["Zakres adresów"];
        assert!(labels["Połączenie"].y < range.y);
        assert!(labels["Skanuj"].y > 1100.);
        for name in ["Plik", "Edytuj", "Widok", "Pomoc"] {
            assert!(labels[name].y < 40.);
        }
        if !open {
            assert!(!labels.contains_key("Profil skanu"));
            let available = width - chrome::RAIL;
            let gap = 2. * App::page_margin(available);
            let free = ((available - (1916. - chrome::RAIL) * 2. / 3.) / 2.).max(0.);
            let start = chrome::RAIL + free + gap;
            let end = width - free - gap;
            assert!((range.x - start - 30.).abs() < 5.);
            assert!((end - 120. ..end).contains(&labels["Skanuj"].x));
            continue;
        }
        let profile = labels["Profil skanu"];
        let options = labels["Opcje dodatkowe"];
        let ot = labels["Zapytania do sterowników OT"];
        let left = if width < 1304. { 0. } else { chrome::RAIL };
        let split = left + (width - left) * 2. / 3.;
        assert!(range.x < left + 85. && labels["Skanuj"].x < split);
        assert!(
            (profile.x - split - 2. * App::page_margin(width - left) - 28.).abs() < 5.
                && options.y > profile.y
                && ot.y > options.y
        );
        assert!(labels["Modbus TCP"].y > ot.y);
    }
}

#[test]
fn terminal_and_map_are_kept_in_the_project_file() -> Result<()> {
    let ctx = egui::Context::default();
    let d = tempfile::tempdir()?;
    let path = d.path().join("log.nexora");
    drop(Store::create(&path, "Test")?);
    let mut app = App::default();
    app.open(path.clone())?;
    app.term
        .push(scan::Tone::Good, "tcp    192.0.2.7:502  otwarty  Modbus");
    frame(&mut app, &ctx, vec2(1366., 768.));
    assert!(app.dirty.terminal);
    app.flush()?;
    // Inny projekt nie dziedziczy dziennika, a ponowne otwarcie go przywraca.
    let other = d.path().join("other.nexora");
    drop(Store::create(&other, "Inny")?);
    app.open(other)?;
    assert!(!app.term.contains("192.0.2.7:502"));
    app.open(path)?;
    assert!(app.term.contains("192.0.2.7:502  otwarty  Modbus"));
    assert!(!app.dirty.any());
    Ok(())
}

#[test]
fn old_column_widths_follow_their_fields_once() {
    let mut app = App::default();
    app.restore_prefs(r#"{"columns":[100,110,120,130,140,150,160],"verbose":true}"#);
    let expected = [110., 120., 130., 140., 150.];
    assert_eq!(app.table_state.widths, expected);
    let json = app.prefs_json();
    app.restore_prefs(&json);
    assert_eq!(app.table_state.widths, expected);
    assert!(app.term.verbose);
}

#[test]
fn scan_notification_setting_persists_and_defaults_on() {
    let mut app = App::default();
    app.restore_prefs("{}");
    assert!(!app.audit.notify_off);
    app.audit.notify_off = true;
    let json = app.prefs_json();
    let mut other = App::default();
    other.restore_prefs(&json);
    assert!(other.audit.notify_off);
}

#[test]
fn host_panel_is_right_of_the_table_and_stable_across_tabs() {
    for size in [vec2(1040., 640.), vec2(1366., 768.), vec2(1920., 1080.)] {
        let ctx = egui::Context::default();
        let mut a = App::default();
        a.show_sample().unwrap();
        a.set_mode(&ctx, Mode::Dark);
        let mut baseline = None;
        for (n, tab) in [
            (None, 0),
            (Some(0), 0),
            (Some(2), 1),
            (Some(1), 4),
            (Some(1), 2),
            (Some(0), 3),
            (Some(0), 5),
            (None, 0),
        ] {
            a.table_state.collapse();
            if let Some(i) = n {
                a.table_state.focus(a.rows[i].h.id);
                a.table_state.tab = tab;
            }
            ctx.clear_animations();
            frame(&mut a, &ctx, size);
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                    ..Default::default()
                },
                |ui| a.shell(ui),
            );
            out.textures_delta.clear();
            let rects = out
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::Shape::Rect(r) if r.fill == a.p.surface || r.fill == a.p.raised => {
                        Some(r.rect)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            let header = rects
                .iter()
                .find(|r| (r.height() - 38.).abs() < 1. && r.width() > 400.)
                .unwrap();
            let title = out.shapes.iter().find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "Dane" => Some(t.pos),
                _ => None,
            });
            assert_eq!(title.is_some(), n.is_some());
            if let Some(title) = title {
                let left = if size.x < 1304. { 0. } else { chrome::RAIL };
                assert!(title.x > left + (size.x - left) * 2. / 3.);
                assert_eq!(*baseline.get_or_insert(*header), *header);
            }
            assert!(!out.shapes.iter().any(|s|matches!(&s.shape,egui::Shape::Text(t) if matches!(t.galley.text(),"Zmiana"|"Widziany"))));
            assert!(a.table_state.rendered > 0);
        }
    }
}

#[test]
fn host_card_lists_findings_of_that_host() {
    let ctx = egui::Context::default();
    let mut a = App::default();
    a.show_sample().unwrap();
    a.jump(1);
    let findings = a.findings_of(a.current);
    let Some(f) = findings.first() else {
        panic!("przykładowy projekt powinien mieć ustalenia");
    };
    let title = f.title.clone();
    a.table_state.focus(f.host);
    a.table_state.tab = 5;
    let size = vec2(1366., 768.);
    frame(&mut a, &ctx, size);
    let mut out = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            ..Default::default()
        },
        |ui| a.shell(ui),
    );
    out.textures_delta.clear();
    let texts: Vec<String> = out
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
            _ => None,
        })
        .collect();
    assert!(texts.iter().any(|t| t == &title), "{texts:?}");
    assert!(texts.iter().any(|t| t == "Otwórz w audycie"));
}

#[test]
fn adapter_table_reserves_six_rows_even_when_empty() {
    let ctx = egui::Context::default();
    let mut app = App::default();
    app.set_mode(&ctx, Mode::Dark);
    let mut baseline = None;
    for n in [0usize, 1, 3, 6, 9] {
        app.cards = (0..n)
            .map(|_| Adapter {
                kind: "Ethernet".into(),
                ..lab_card()
            })
            .collect();
        let mut height = 0.;
        let mut out = ctx.run_ui(Default::default(), |ui| {
            ui.set_width(800.);
            let y = ui.cursor().min.y;
            assert_eq!(app.adapter_table(ui), None);
            height = ui.cursor().min.y - y;
        });
        out.textures_delta.clear();
        assert_eq!(height, *baseline.get_or_insert(height));
        let marks = out
            .shapes
            .iter()
            .filter(|s| matches!(&s.shape,egui::Shape::Text(t) if t.galley.text()=="—"))
            .count();
        assert_eq!(marks, 4 * 6usize.saturating_sub(n.max(1)));
    }
}

#[test]
fn adapter_table_shows_six_rows_and_persists_dragged_widths() {
    use egui::{Event, PointerButton};
    let ctx = egui::Context::default();
    let mut app = App::default();
    app.set_mode(&ctx, Mode::Dark);
    app.cards = (0..9)
        .map(|i| Adapter {
            name: format!("Karta {i}"),
            ..lab_card()
        })
        .collect();
    let frame = |a: &mut App, events| {
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(800., 640.),
                )),
                events,
                ..Default::default()
            },
            |ui| {
                a.adapter_table(ui);
            },
        );
        out.textures_delta.clear();
        out.shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) if s.clip_rect.contains(t.visual_bounding_rect().center()) => {
                    Some((t.galley.text().to_owned(), t.pos))
                }
                _ => None,
            })
            .collect::<BTreeMap<_, _>>()
    };
    let before = frame(&mut app, vec![]);
    assert_eq!(before.keys().filter(|s| s.starts_with("Karta ")).count(), 6);
    let at = before["Typ"] + vec2(-5., 6.);
    let end = at + vec2(25., 0.);
    let click = |pos, pressed| Event::PointerButton {
        pos,
        button: PointerButton::Primary,
        pressed,
        modifiers: Default::default(),
    };
    frame(&mut app, vec![Event::PointerMoved(at)]);
    frame(&mut app, vec![click(at, true)]);
    frame(&mut app, vec![Event::PointerMoved(end)]);
    let after = frame(&mut app, vec![click(end, false)]);
    assert!((after["Typ"].x - before["Typ"].x - 25.).abs() < 1.);
    assert_eq!(after["Stan"], before["Stan"]);
    let mut again = App::default();
    again.restore_prefs(&app.prefs_json());
    assert_eq!(app.adapter_widths, again.adapter_widths);
}

#[test]
fn selection_does_not_change_adapter_or_open_host() -> Result<()> {
    use egui::{Event, PointerButton, Pos2, Rect, Shape};
    let ctx = egui::Context::default();
    let mut a = App::default();
    a.show_sample()?;
    a.set_mode(&ctx, Mode::Dark);
    a.cards = vec![
        lab_card(),
        Adapter {
            name: "WifiTest".into(),
            guid: "B".into(),
            ..lab_card()
        },
    ];
    a.card = 0;
    let frame = |app: &mut App, table: bool, events| {
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1280., 770.))),
                events,
                ..Default::default()
            },
            |ui| {
                if table {
                    app.network(ui);
                } else if let Some(index) = app.adapter_table(ui) {
                    app.card = index;
                }
            },
        );
        out.textures_delta.clear();
        let labels = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                Shape::Text(t) if s.clip_rect.contains(t.visual_bounding_rect().center()) => {
                    Some((t.galley.text().to_owned(), t.visual_bounding_rect()))
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        (labels, out.platform_output.commands)
    };
    let click = |pos, pressed| Event::PointerButton {
        pos,
        button: PointerButton::Primary,
        pressed,
        modifiers: Default::default(),
    };
    let press = |app: &mut App, table, pos| {
        frame(app, table, vec![Event::PointerMoved(pos)]);
        frame(app, table, vec![click(pos, true)]);
        frame(app, table, vec![click(pos, false)]);
    };
    let (labels, _) = frame(&mut a, false, vec![]);
    let name = labels.iter().find(|(t, _)| t == "WifiTest").unwrap().1;
    let start = name.left_center() - vec2(1., 0.);
    let end = name.right_center() + vec2(2., 0.);
    frame(&mut a, false, vec![Event::PointerMoved(start)]);
    frame(&mut a, false, vec![click(start, true)]);
    frame(&mut a, false, vec![Event::PointerMoved(end)]);
    frame(&mut a, false, vec![click(end, false)]);
    let (_, commands) = frame(&mut a, false, vec![Event::Copy]);
    assert!(
        commands
            .iter()
            .any(|c| matches!(c,egui::OutputCommand::CopyText(t) if t.contains("WifiTest"))),
        "{commands:?}"
    );
    press(&mut a, false, name.center());
    assert_eq!(a.card, 0);
    press(&mut a, false, egui::pos2(17., name.center().y));
    assert_eq!(a.card, 1);
    a.table_state.collapse();
    a.view = View::L3;
    frame(&mut a, true, vec![]);
    let (labels, _) = frame(&mut a, true, vec![]);
    let ip = labels
        .iter()
        .find(|(t, _)| *t == a.rows[0].fields[1])
        .unwrap()
        .1;
    let details = labels.iter().find(|(t, _)| t == "Szczegóły").unwrap().1;
    assert!((ip.center().y - details.center().y).abs() < 4.);
    press(&mut a, true, ip.center());
    assert!(!a.table_state.panel);
    press(&mut a, true, details.center());
    assert!(a.table_state.panel);
    assert_eq!(a.table_state.selected, Some(a.rows[0].h.id));
    Ok(())
}

#[test]
fn adapter_table_keyboard_selection() {
    let ctx = egui::Context::default();
    let mut a = App {
        cards: vec![
            lab_card(),
            Adapter {
                name: "Wi-Fi".into(),
                guid: "WIFI".into(),
                status: 1,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    a.set_mode(&ctx, Mode::Dark);
    let mut frame = |key: Option<egui::Key>| {
        let mut selection = None;
        let mut output = ctx.run_ui(
            egui::RawInput {
                events: key
                    .into_iter()
                    .map(|key| egui::Event::Key {
                        key,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: Default::default(),
                    })
                    .collect(),
                ..Default::default()
            },
            |ui| selection = a.adapter_table(ui),
        );
        output.textures_delta.clear();
        selection
    };
    assert_eq!(frame(None), None);
    assert_eq!(frame(Some(egui::Key::Tab)), None);
    assert_eq!(frame(Some(egui::Key::Tab)), None);
    assert_eq!(frame(Some(egui::Key::Enter)), Some(1));
}

#[test]
fn scan_action_stays_visible_when_scrolling_settings() {
    use egui::{Event, MouseWheelSource, MouseWheelUnit, TouchPhase};
    let mut a = App {
        scan_options: true,
        cards: vec![lab_card()],
        ..Default::default()
    };
    let ctx = egui::Context::default();
    a.set_mode(&ctx, Mode::Dark);
    let mut frame = |events| {
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(1040., 640.),
                )),
                events,
                ..Default::default()
            },
            |ui| a.shell(ui),
        );
        out.textures_delta.clear();
        out.shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) if s.clip_rect.contains(t.pos + vec2(3., 6.)) => {
                    Some((t.galley.text().to_owned(), t.pos))
                }
                _ => None,
            })
            .collect::<BTreeMap<_, _>>()
    };
    let initial = frame(vec![]);
    frame(vec![Event::PointerMoved(
        initial["Opcje dodatkowe"] + vec2(4., 4.),
    )]);
    frame(vec![Event::MouseWheel {
        unit: MouseWheelUnit::Point,
        delta: vec2(0., -80.),
        phase: TouchPhase::Move,
        source: MouseWheelSource::Unknown,
        modifiers: Default::default(),
    }]);
    let after = frame(vec![]);
    assert_eq!(initial["Skanuj"], after["Skanuj"]);
    assert_eq!(initial["Zakres adresów"], after["Zakres adresów"]);
    assert!(after["Opcje dodatkowe"].y < initial["Opcje dodatkowe"].y);
}

#[test]
fn archive_names_are_checked_before_writing() {
    for name in [
        "NUL.txt",
        "aux",
        "COM¹",
        "LPT9.test",
        "a/../b",
        "x:y",
        " test",
        "a.",
        "...",
        "abc?",
        "x‌y",
    ] {
        assert!(state::check_name(name).is_err(), "{name}");
    }
    assert!(state::check_name("Łódź 2 - Hala_A (1.2)").is_ok());
    assert!(state::check_name(&"ą".repeat(80)).is_ok());
    assert!(state::check_name(&"ą".repeat(81)).is_err());
    assert!(state::check_length(&PathBuf::from("a".repeat(241))).is_err());
}

fn host_scan(ip: &str, mac: &str, started: i64) -> Scan {
    let mut s = Scan::new(started, crate::model::ScanStatus::Complete);
    s.ranges = vec!["192.168.1.0/24".into()];
    s.finished = Some(started + 5);
    let id = Uuid::new_v4();
    for (key, value) in [
        (crate::model::ObservationKey::Ip, ip),
        (crate::model::ObservationKey::Mac, mac),
    ] {
        s.observations.push(crate::model::Observation {
            host_id: id,
            source: crate::model::Source::Arp,
            key,
            value: value.into(),
            at: started,
        });
    }
    s
}

#[test]
fn scan_keeps_profile_snapshot_and_segments_build_one_review() -> Result<()> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("wizyta.nexora");
    drop(Store::create(&path, "Wizyta")?);
    let mut app = App::default();
    app.open(path.clone())?;
    let mut profile = crate::scan::profiles::builtin("ot")
        .unwrap()
        .duplicate("Farma PV");
    app.profiles.running = Some(profile.clone());
    let a = crate::segments::Segment::new("Hala A", crate::segments::SegmentKind::Lan);
    let b = crate::segments::Segment::new("Hala B", crate::segments::SegmentKind::Vlan);
    app.project.segments.extend([a.clone(), b.clone()]);
    app.segment.pick = Some(a.id);
    let first = host_scan("192.168.1.10", "00:11:22:00:00:01", 100);
    let first_id = first.id;
    app.finish_review(first);
    app.segment.pick = Some(b.id);
    app.finish_review(host_scan("192.168.1.10", "00:11:22:00:00:02", 200));
    assert_eq!(app.project.reviews.len(), 1, "two segments, one review");
    assert_eq!(app.project.reviews[0].hosts.len(), 2);
    assert_eq!(app.project.scans.len(), 2);
    // Second scan of the same segment starts a new review.
    app.finish_review(host_scan("192.168.1.10", "00:11:22:00:00:02", 300));
    assert_eq!(app.project.reviews.len(), 2);
    profile.limits.per_second = 5;
    let key = format!("scan.{first_id}.profile");
    let mut again = App::default();
    again.open(path)?;
    assert_eq!(again.project.reviews.len(), 2);
    assert_eq!(again.project.segments.len(), 2);
    assert_eq!(again.project.segment_of(first_id), a.id);
    let saved = again.project.db.as_ref().unwrap().meta(&key)?.unwrap();
    let snapshot: crate::scan::profiles::ScanProfile = serde_json::from_str(&saved)?;
    assert_eq!(snapshot.name, "Farma PV");
    assert_eq!(snapshot.limits.per_second, 20);
    assert!(!saved.contains("community"));
    Ok(())
}

#[test]
fn legacy_project_opens_in_main_segment_with_same_comparison() -> Result<()> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("stary.nexora");
    let mut db = Store::create(&path, "Stary")?;
    let samples = state::sample(&std::sync::atomic::AtomicBool::new(false))?;
    for r in &samples {
        db.save_scan(&r.scan, &r.hosts)?;
    }
    drop(db);
    let mut app = App::default();
    app.open(path)?;
    assert_eq!(app.project.reviews.len(), samples.len());
    assert!(
        app.project
            .segments
            .iter()
            .any(|s| s.id == crate::segments::MAIN)
    );
    assert!(app.project.visits.iter().all(|v| !v.is_open()));
    let expected = crate::diff::diff(&samples[0], &samples[1]);
    let now = crate::diff::diff(&app.project.reviews[0], &app.project.reviews[1]);
    assert_eq!(now.added, expected.added);
    assert_eq!(now.missing, expected.missing);
    assert_eq!(now.unchecked, expected.unchecked);
    assert_eq!(now.changed, expected.changed);
    Ok(())
}

#[test]
fn snmp_secrets_stay_out_of_settings_and_profile() {
    let mut a = App {
        cards: vec![lab_card()],
        ..Default::default()
    };
    a.community = "tajna-community".into();
    a.profiles.snmp_v3 = true;
    a.profiles.v3_user = "audytor".into();
    a.profiles.v3_auth_pass = "haslo-uwierzytelniania".into();
    a.profiles.v3_priv_pass = "haslo-prywatnosci".into();
    let saved = a.settings_json();
    let profile = serde_json::to_string(&a.current_profile().unwrap()).unwrap();
    for text in [&saved, &profile] {
        for secret in ["tajna-community", "audytor", "haslo-"] {
            assert!(!text.contains(secret), "{secret} w zapisanych danych");
        }
    }
    assert!(saved.contains("snmp_v3"));
    let plan = a.plan().unwrap().0;
    assert_eq!(plan.snmp.communities, vec!["tajna-community".to_owned()]);
    assert!(
        plan.snmp
            .versions
            .contains(&crate::scan::plan::SnmpVersion::V3)
    );
    assert!(!format!("{:?}", plan.snmp).contains("haslo-"));
}

#[test]
fn consent_is_asked_once_per_visit_and_saved_in_the_visit() -> Result<()> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("zgoda.nexora");
    drop(Store::create(&path, "Zakład")?);
    let mut app = App::default();
    app.open(path.clone())?;
    assert!(app.consent_needed());
    app.segment.consent_given = true;
    app.segment.consent_at = Some(1234);
    app.segment.order_no = " ZL/7 ".into();
    assert!(!app.consent_needed());
    app.finish_review(host_scan("192.168.1.10", "00:11:22:00:00:01", 100));
    let visit = &app.project.visits[0];
    assert!(visit.meta.consent);
    assert_eq!(visit.meta.consent_at, Some(1234));
    assert_eq!(visit.meta.order_no, "ZL/7");
    assert_eq!(visit.meta.client, "Zakład");
    assert!(!visit.meta.app_version.is_empty());
    // Otwarta wizyta ze zgodą: bez ponownego pytania, nawet w nowej sesji.
    app.segment.consent_given = false;
    assert!(!app.consent_needed());
    let mut again = App::default();
    again.open(path)?;
    assert!(again.project.visits[0].meta.consent);
    Ok(())
}

#[test]
fn decisions_and_actions_persist_and_reconcile_with_new_reviews() -> Result<()> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("audyt.nexora");
    drop(Store::create(&path, "Zakład")?);
    let mut app = App::default();
    app.open(path.clone())?;
    app.finish_review(host_scan("192.168.1.10", "00:11:22:00:00:01", 100));
    app.project.actions.add_manual("Wymienić przełącznik", 5);
    app.save_actions()?;
    let key = "telnet.00000000-0000-0000-0000-000000000001.23".to_owned();
    app.audit.note = "  zaakceptowano w zleceniu  ".into();
    app.decide(&key, crate::findings::DecisionState::Accepted)?;
    assert_eq!(app.project.decisions[&key].note, "zaakceptowano w zleceniu");
    let mut again = App::default();
    again.open(path)?;
    assert_eq!(again.project.actions.items.len(), 1);
    assert!(again.project.decisions.contains_key(&key));
    again.undo_decision(&key)?;
    assert!(again.project.decisions.is_empty());
    Ok(())
}

#[test]
fn finished_scan_opens_the_summary_with_numbers_matching_the_review() -> Result<()> {
    let mut app = App::default();
    app.finish_review(host_scan("192.168.1.10", "00:11:22:00:00:01", 100));
    assert_eq!(app.workspace.review_tab, super::audit::ReviewTab::Summary);
    assert!(!app.workspace.reports);
    let s = app.build_summary();
    assert_eq!(s.hosts, app.project.reviews[app.current].hosts.len());
    assert_eq!(s.per_segment.iter().map(|(_, n)| n).sum::<usize>(), s.hosts);
    assert_eq!(s.findings(), app.findings_of(app.current).len());
    let notice = app.audit.notice.take().context("brak powiadomienia")?;
    assert!(notice.starts_with("Skan zakończony: "));
    assert!(notice.contains(&format!("{} ", s.hosts)));
    Ok(())
}

#[test]
fn template_sets_profile_segments_and_planned_visit_and_is_remembered() -> Result<()> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("szablon.nexora");
    drop(Store::create(&path, "Zakład")?);
    let mut app = App::default();
    app.open(path.clone())?;
    app.wizard.start(0);
    assert!(app.wizard_visible());
    let t = crate::templates::find("zaklad-przemyslowy", &[]).context("brak szablonu")?;
    app.apply_template(&t);
    assert_eq!(app.preset, super::scan::Preset::Ot);
    assert_eq!(app.project.segments.len(), t.segments.len());
    // Drugie zastosowanie nie dubluje segmentów.
    app.apply_template(&t);
    assert_eq!(app.project.segments.len(), t.segments.len());
    app.wizard.next();
    app.wizard.next();
    app.wizard.next();
    assert_eq!(app.wizard.step, 2);
    app.wizard.back();
    assert_eq!(app.wizard.step, 1);
    app.finish_review(host_scan("192.168.1.10", "00:11:22:00:00:01", 100));
    let visit = &app.project.visits[0];
    assert_eq!(visit.planned_segments.len(), t.segments.len() + 1);
    assert_eq!(visit.template_id.as_deref(), Some("zaklad-przemyslowy"));
    let mut again = App::default();
    again.open(path)?;
    assert_eq!(
        again.project.template.as_ref().map(|t| t.id.as_str()),
        Some("zaklad-przemyslowy")
    );
    again.wizard.off = true;
    again.wizard.start(0);
    assert!(!again.wizard.active);
    Ok(())
}

#[test]
fn intro_is_shown_until_closed_once_and_can_be_reopened() {
    let mut app = App::default();
    app.restore_prefs("{}");
    assert!(!app.intro.seen);
    app.intro.show();
    assert!(app.intro.open);
    app.intro.close();
    assert!(!app.intro.open && app.intro.seen);
    let mut again = App::default();
    again.restore_prefs(&app.prefs_json());
    assert!(again.intro.seen);
    again.intro.show();
    assert!(again.intro.open && again.intro.page == 0);
}

#[test]
fn interrupted_scan_resumes_in_the_same_visit_and_then_counts_as_done() -> Result<()> {
    let mut app = App::default();
    let mut first = host_scan("192.168.1.10", "00:11:22:00:00:01", 100);
    first.status = crate::model::ScanStatus::Interrupted;
    app.finish_review(first);
    assert!(app.resumable().is_some());
    assert_eq!(app.build_summary().interrupted, 1);
    app.resume_scan()?;
    assert!(app.segment.resume);
    assert_eq!(app.range, "192.168.1.0/24");
    app.finish_review(host_scan("192.168.1.10", "00:11:22:00:00:01", 200));
    assert_eq!(app.project.visits.len(), 1);
    assert_eq!(app.project.visits[0].scans.len(), 2);
    assert!(app.resumable().is_none());
    assert_eq!(app.build_summary().interrupted, 0);
    Ok(())
}

#[test]
fn normal_text_contrast() {
    fn luminance(c: C) -> f32 {
        let rgb = egui::Rgba::from(c);
        0.2126 * rgb.r() + 0.7152 * rgb.g() + 0.0722 * rgb.b()
    }
    for p in [theme::DARK, theme::LIGHT, theme::CONTRAST] {
        for fg in [p.text, p.muted, p.accent2] {
            for bg in [p.rail, p.bg, p.raised, p.card, p.surface] {
                let (x, y) = (luminance(fg), luminance(bg));
                assert!(
                    (x.max(y) + 0.05) / (x.min(y) + 0.05) >= 4.5,
                    "{fg:?} {bg:?}"
                );
            }
        }
    }
}

#[test]
fn same_address_replacement_keeps_history_without_showing_an_extra_row() -> Result<()> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("adres.nexora");
    drop(Store::create(&path, "Adres")?);
    let mut app = App::default();
    app.open(path)?;
    for (time, mac) in [(100, "00:11:22:00:00:01"), (200, "00:11:22:00:00:02")] {
        app.finish_review(host_scan("192.168.1.10", mac, time));
    }
    assert_eq!(app.project.reviews.len(), 2);
    assert_eq!(app.rows.len(), 1);
    assert_eq!(app.rows[0].h.id, app.project.reviews[1].hosts[0].id);
    assert_ne!(app.rows[0].h.id, app.project.reviews[0].hosts[0].id);
    let mut old = hosts::rows(&app.project.reviews[0], &app.delta);
    old[0].segment = Uuid::new_v4();
    hosts::append_history(&mut app.rows, old, BTreeSet::new());
    assert_eq!(app.rows.len(), 2);
    app.refresh();
    let visit = app.project.review_visits[app.current];
    app.set_removed_host(visit, Some(app.rows[0].h.id))?;
    assert!(
        app.rows.is_empty(),
        "removing the replacement must not resurface the old IP"
    );
    Ok(())
}

#[test]
fn removal_is_scoped_to_one_review_persists_and_can_be_undone() -> Result<()> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("host.nexora");
    drop(Store::create(&path, "Host")?);
    let mut app = App::default();
    app.open(path.clone())?;
    for time in [100, 200] {
        app.finish_review(host_scan("192.168.1.10", "00:11:22:00:00:01", time));
    }
    let id = app.rows[0].h.id;
    let visit = app.project.review_visits[app.current];
    assert!(app.set_removed_host(Uuid::new_v4(), Some(id)).is_err());
    app.set_removed_host(visit, Some(id))?;
    assert!(app.rows.is_empty());
    assert_eq!(app.project.reviews[0].hosts.len(), 1);
    assert!(app.project.reviews[1].scan.observations.is_empty());
    drop(app);
    let mut app = App::default();
    app.open(path)?;
    assert!(app.rows.is_empty());
    assert_eq!(app.project.scans[1].hosts.len(), 1);
    app.set_removed_host(visit, None)?;
    assert_eq!(app.rows.len(), 1);
    assert_eq!(app.rows[0].h.id, id);
    app.project.db.as_mut().unwrap().make_read_only();
    assert!(app.set_removed_host(visit, Some(id)).is_err());
    Ok(())
}
