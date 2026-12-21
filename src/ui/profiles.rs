//! Wybór i zarządzanie profilami skanu: OT i IT wbudowane, Własny (niezapisany) oraz
//! profile użytkownika zapisane pod nazwą.

use super::scan::{OT_KEYS, Preset, parse_ot_ports, parse_ports, port_list};
use super::*;
use crate::scan::plan::SnmpVersion;
use crate::scan::probes::snmpv3::{AuthProto, Credentials, PrivProto};
use crate::scan::profiles::{self, IT, Library, OT, ScanProfile, UNSAVED};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Dialog {
    SaveAs(String),
    Rename(String),
    Delete,
    /// Nazwa nowego szablonu z bieżącego projektu (E1).
    SaveTemplate(String),
}

#[derive(Default)]
pub(super) struct ProfileState {
    pub list: Vec<ScanProfile>,
    /// `ot`, `it`, `custom` (Własny niezapisany) albo identyfikator profilu użytkownika.
    pub id: String,
    pub dialog: Option<Dialog>,
    dialog_error: String,
    dialog_focused: bool,
    pub udp_ports: String,
    pub tcp_ping: bool,
    pub dns_names: bool,
    pub legacy_tls: bool,
    pub separation: bool,
    /// SNMP: dodatkowe wersje i dane v3. Hasła tylko w pamięci, nigdy w pliku.
    pub snmp_v1: bool,
    pub snmp_v3: bool,
    pub v3_user: String,
    pub v3_auth: AuthProto,
    pub v3_auth_pass: String,
    pub v3_priv: PrivProto,
    pub v3_priv_pass: String,
    /// Kopia profilu uruchomionego skanu (zapisywana w meta przy zapisie skanu).
    pub running: Option<ScanProfile>,
}

impl ProfileState {
    pub fn new() -> Self {
        Self {
            id: OT.into(),
            tcp_ping: true,
            dns_names: true,
            v3_auth: AuthProto::Sha1,
            v3_priv: PrivProto::Aes128,
            ..Default::default()
        }
    }

    pub fn versions(&self) -> Vec<SnmpVersion> {
        let mut v = vec![SnmpVersion::V2c];
        if self.snmp_v1 {
            v.push(SnmpVersion::V1);
        }
        if self.snmp_v3 {
            v.push(SnmpVersion::V3);
        }
        v
    }

    pub fn credentials(&self) -> Option<Credentials> {
        self.snmp_v3.then(|| Credentials {
            user: self.v3_user.trim().to_owned(),
            auth: self.v3_auth,
            auth_pass: Zeroizing::new(self.v3_auth_pass.clone()),
            privacy: if self.v3_auth == AuthProto::None {
                PrivProto::None
            } else {
                self.v3_priv
            },
            priv_pass: Zeroizing::new(self.v3_priv_pass.clone()),
        })
    }
}

pub(super) fn parse_udp(text: &str) -> Result<Vec<u16>> {
    let ports = if text.trim().is_empty() {
        Vec::new()
    } else {
        parse_ports(text)?
    };
    ensure!(
        ports.len() <= profiles::MAX_UDP,
        "Najwyżej {} portów UDP.",
        profiles::MAX_UDP
    );
    Ok(ports)
}

fn join(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

impl App {
    pub(super) fn load_profiles(&mut self) {
        if cfg!(test) {
            return;
        }
        if let Some(lib) = Library::user() {
            self.profiles.list = lib.load();
        }
    }

    fn profile_library(&self) -> Result<Library> {
        Library::user().context("Brak folderu ustawień użytkownika (%APPDATA%).")
    }

    pub(super) fn selected_profile(&self) -> Option<ScanProfile> {
        match self.profiles.id.as_str() {
            OT | IT => profiles::builtin(&self.profiles.id),
            UNSAVED => None,
            id => self.profiles.list.iter().find(|p| p.id == id).cloned(),
        }
    }

    /// Profil z bieżących pól widoku Skan.
    pub(super) fn current_profile(&self) -> Result<ScanProfile> {
        if let Some(p) = self
            .selected_profile()
            .filter(|p| p.builtin && self.preset != Preset::Custom)
        {
            let mut p = p;
            p.assume_up = self.assume_up;
            p.snmp = self.snmp;
            p.snmp_versions = self.profiles.versions();
            p.egress = self.egress;
            p.tcp_ping = self.profiles.tcp_ping;
            p.dns_names = self.profiles.dns_names;
            p.legacy_tls = self.profiles.legacy_tls;
            p.separation = self.profiles.separation;
            p.udp_ports = parse_udp(&self.profiles.udp_ports).unwrap_or_default();
            return Ok(p);
        }
        let base = self.selected_profile();
        let mut ot_ports = BTreeMap::new();
        for key in OT_KEYS {
            if let Some(text) = self.ot_ports.get(key) {
                let ports = parse_ot_ports(text)?;
                if !ports.is_empty() {
                    ot_ports.insert(key.to_owned(), ports);
                }
            }
        }
        Ok(ScanProfile {
            v: 1,
            id: base
                .as_ref()
                .map_or_else(|| UNSAVED.to_owned(), |p| p.id.clone()),
            name: base
                .as_ref()
                .map_or_else(|| "Własny".into(), |p| p.name.clone()),
            builtin: false,
            limits: self.custom.bounded(),
            tcp_ports: parse_ports(&self.ports)?,
            udp_ports: parse_udp(&self.profiles.udp_ports)?,
            identify: true,
            assume_up: self.assume_up,
            tcp_ping: self.profiles.tcp_ping,
            dns_names: self.profiles.dns_names,
            legacy_tls: self.profiles.legacy_tls,
            snmp: self.snmp,
            snmp_versions: self.profiles.versions(),
            ot_ports,
            egress: self.egress,
            separation: self.profiles.separation,
        })
    }

    /// Przepisuje profil do pól widoku. Zapytania OT pozostają wyłączone.
    pub(super) fn apply_profile(&mut self, p: &ScanProfile) {
        self.profiles.id.clone_from(&p.id);
        self.ot = OtOptions::default();
        match (p.builtin, p.id.as_str()) {
            (true, OT) => self.set_preset(Preset::Ot),
            (true, IT) => self.set_preset(Preset::It),
            _ => {
                self.custom = p.limits.bounded();
                self.ports = join(&p.tcp_ports);
                self.set_preset(Preset::Custom);
            }
        }
        if p.builtin {
            self.custom = p.limits.bounded();
            self.ports = port_list(p.engine());
        }
        self.profiles.udp_ports = join(&p.udp_ports);
        self.assume_up = p.assume_up;
        self.snmp = p.snmp;
        self.profiles.snmp_v1 = p.snmp_versions.contains(&SnmpVersion::V1);
        self.profiles.snmp_v3 = p.snmp_versions.contains(&SnmpVersion::V3);
        self.egress = p.egress;
        self.profiles.tcp_ping = p.tcp_ping;
        self.profiles.dns_names = p.dns_names;
        self.profiles.legacy_tls = p.legacy_tls;
        self.profiles.separation = p.separation;
        self.ot_ports.clear();
        for (k, v) in &p.ot_ports {
            self.ot_ports.insert(k.clone(), join(v));
        }
    }

    /// Czy pola różnią się od zapisanego profilu użytkownika.
    pub(super) fn profile_modified(&self) -> bool {
        let Some(saved) = self.selected_profile().filter(|p| !p.builtin) else {
            return false;
        };
        self.current_profile().map_or(true, |now| now != saved)
    }

    pub(super) fn save_profile(&mut self) -> Result<()> {
        let p = self.current_profile()?;
        ensure!(
            p.id != UNSAVED && !p.builtin,
            "Wybierz „Zapisz jako…”, aby nadać profilowi nazwę."
        );
        self.profile_library()?.save(&p)?;
        self.profiles.list.retain(|x| x.id != p.id);
        self.profiles.list.push(p.clone());
        self.profiles.list.sort_by_key(|p| p.name.to_lowercase());
        self.message = format!("Zapisano profil „{}”.", p.name);
        Ok(())
    }

    pub(super) fn save_profile_as(&mut self, name: &str) -> Result<()> {
        let name = name.trim();
        ensure!(!name.is_empty(), "Podaj nazwę profilu.");
        let mut p = self.current_profile()?;
        if p.builtin || self.preset != Preset::Custom {
            // Kopia OT/IT: limity i porty wbudowanego profilu.
            let base = self.selected_profile().unwrap_or_else(|| p.clone());
            p.limits = base.limits;
            p.tcp_ports.clone_from(&base.tcp_ports);
        }
        let p = p.duplicate(name);
        self.profile_library()?.save(&p)?;
        self.profiles.list.push(p.clone());
        self.profiles.list.sort_by_key(|p| p.name.to_lowercase());
        self.apply_profile(&p);
        self.message = format!("Zapisano profil „{}”.", p.name);
        Ok(())
    }

    fn rename_profile(&mut self, name: &str) -> Result<()> {
        let mut p = self
            .selected_profile()
            .filter(|p| !p.builtin)
            .context("Wybierz profil użytkownika.")?;
        p.name = name.trim().into();
        self.profile_library()?.save(&p)?;
        for x in &mut self.profiles.list {
            if x.id == p.id {
                x.name.clone_from(&p.name);
            }
        }
        Ok(())
    }

    fn delete_profile(&mut self) -> Result<()> {
        let p = self
            .selected_profile()
            .filter(|p| !p.builtin)
            .context("Wybierz profil użytkownika.")?;
        self.profile_library()?.delete(&p.id)?;
        self.profiles.list.retain(|x| x.id != p.id);
        self.profiles.id = UNSAVED.into();
        self.message = format!("Usunięto profil „{}”.", p.name);
        Ok(())
    }

    pub(super) fn export_profile(&mut self) -> Result<()> {
        let p = self.current_profile()?;
        let json = p.to_json()?;
        self.export(&format!("Profil_{}", p.name), "json", json.as_bytes())
    }

    pub(super) fn import_profile(&mut self) -> Result<()> {
        let Some(path) = self.ask_open("Profil skanu", &["json"]) else {
            return Ok(());
        };
        let p = self.profile_library()?.import(&path)?;
        self.profiles.list.push(p.clone());
        self.profiles.list.sort_by_key(|p| p.name.to_lowercase());
        self.apply_profile(&p);
        self.message = format!("Zaimportowano profil „{}”.", p.name);
        Ok(())
    }

    /// Lista profili i akcje nad polami profilu.
    pub(super) fn profile_picker(&mut self, ui: &mut Ui, width: f32) {
        let p = self.p;
        let modified = self.profile_modified();
        let selected = self.selected_profile();
        let label = match &selected {
            Some(s) if s.builtin => s.name.clone(),
            Some(s) => format!("{}{}", s.name, if modified { " ●" } else { "" }),
            None => "Własny (niezapisany)".into(),
        };
        let mut choice: Option<String> = None;
        let mut import = false;
        let compact = width < 460.;
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("scan-profile")
                .width(if compact { width } else { width - 230. })
                .truncate()
                .selected_text(label)
                .show_ui(ui, |ui| {
                    for b in profiles::builtin_profiles() {
                        if ui
                            .selectable_label(self.profiles.id == b.id, &b.name)
                            .clicked()
                        {
                            choice = Some(b.id.clone());
                        }
                    }
                    ui.separator();
                    for u in &self.profiles.list {
                        if ui
                            .selectable_label(self.profiles.id == u.id, &u.name)
                            .clicked()
                        {
                            choice = Some(u.id.clone());
                        }
                    }
                    if ui
                        .selectable_label(self.profiles.id == UNSAVED, "Własny (niezapisany)")
                        .clicked()
                    {
                        choice = Some(UNSAVED.into());
                    }
                    ui.separator();
                    if ui.selectable_label(false, "Importuj profil…").clicked() {
                        import = true;
                    }
                });
            let builtin = selected.as_ref().is_some_and(|s| s.builtin);
            if builtin {
                if ui
                    .add(ghost(&p, "Duplikuj jako własny"))
                    .on_hover_text("Profile OT i IT są stałe. Kopię można zmienić.")
                    .clicked()
                {
                    let name = format!("{} – kopia", selected.as_ref().map_or("", |s| &s.name));
                    self.action(|s| s.save_profile_as(&name));
                }
            } else {
                if selected.is_some() && ui.add_enabled(modified, ghost(&p, "Zapisz")).clicked() {
                    self.action(Self::save_profile);
                }
                if ui.add(ghost(&p, "Zapisz jako…")).clicked() {
                    self.profiles.dialog = Some(Dialog::SaveAs(String::new()));
                }
                ui.menu_button("…", |ui| {
                    let user = selected.is_some();
                    if ui.add_enabled(user, Button::new("Zmień nazwę")).clicked() {
                        let name = selected
                            .as_ref()
                            .map(|s| s.name.clone())
                            .unwrap_or_default();
                        self.profiles.dialog = Some(Dialog::Rename(name));
                        ui.close();
                    }
                    if ui.button("Duplikuj").clicked() {
                        let name = format!(
                            "{} – kopia",
                            selected.as_ref().map_or("Własny", |s| s.name.as_str())
                        );
                        self.action(|s| s.save_profile_as(&name));
                        ui.close();
                    }
                    if ui.button("Eksportuj (.json)").clicked() {
                        self.action(Self::export_profile);
                        ui.close();
                    }
                    if ui.add_enabled(user, Button::new("Usuń…")).clicked() {
                        self.profiles.dialog = Some(Dialog::Delete);
                        ui.close();
                    }
                });
            }
        });
        if import {
            self.action(Self::import_profile);
        }
        if let Some(id) = choice {
            if id == UNSAVED {
                self.profiles.id = id;
                self.set_preset(Preset::Custom);
            } else if let Some(profile) = profiles::builtin(&id)
                .or_else(|| self.profiles.list.iter().find(|p| p.id == id).cloned())
            {
                self.apply_profile(&profile);
            }
        }
    }

    pub(super) fn profile_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut form) = self.profiles.dialog.take() else {
            return;
        };
        let p = self.p;
        let (title, icon, action) = match form {
            Dialog::SaveAs(_) => ("Zapisz profil jako", chrome::Icon::Compose, "Zapisz profil"),
            Dialog::SaveTemplate(_) => (
                "Zapisz projekt jako szablon",
                chrome::Icon::Project,
                "Zapisz szablon",
            ),
            Dialog::Rename(_) => ("Zmień nazwę profilu", chrome::Icon::Compose, "Zapisz"),
            Dialog::Delete => ("Usuń profil", chrome::Icon::Trash, "Usuń profil"),
        };
        let template = matches!(form, Dialog::SaveTemplate(_));
        let mut cancel = false;
        let mut submit = false;
        let close = dialog::show(
            ctx,
            p,
            egui::Id::unique("profile-dialog"),
            icon,
            title,
            424.,
            |ui| {
                let mut enter = false;
                let mut enabled = true;
                match &mut form {
                    Dialog::SaveAs(name) | Dialog::Rename(name) | Dialog::SaveTemplate(name) => {
                        dialog::label(
                            ui,
                            p,
                            if template {
                                "Nazwa szablonu"
                            } else {
                                "Nazwa profilu"
                            },
                        );
                        let r = ui.add(
                            dialog::input(name, "np. Farma PV – falowniki")
                                .char_limit(if template { 80 } else { 60 }),
                        );
                        if !self.profiles.dialog_focused {
                            dialog::focus_name(ui, &r, name);
                            self.profiles.dialog_focused = true;
                        }
                        if r.changed() {
                            self.profiles.dialog_error.clear();
                        }
                        enabled = !name.trim().is_empty();
                        enter = r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        if template {
                            dialog::note(
                                ui,
                                p,
                                "Szablon zawiera segmenty, profil i test separacji. Hasła i dane uwierzytelniające SNMP pozostają poza szablonem.",
                            );
                        }
                    }
                    Dialog::Delete => {
                        let name = self.selected_profile().map(|s| s.name).unwrap_or_default();
                        ui.label(format!("Czy usunąć profil „{name}”?"));
                        dialog::note(ui, p, "Wykonane skany zachowają kopię profilu.");
                    }
                }
                dialog::error(ui, p, &self.profiles.dialog_error);
                (cancel, submit) =
                    dialog::footer(ui, p, action, enabled, icon == chrome::Icon::Trash);
                submit |= enter && enabled;
            },
        );
        if !close && !cancel {
            if !submit {
                self.profiles.dialog = Some(form);
                return;
            }
            let result = match &form {
                Dialog::SaveAs(name) => self.save_profile_as(name),
                Dialog::Rename(name) => self.rename_profile(name),
                Dialog::SaveTemplate(name) => self.save_project_template(name),
                Dialog::Delete => self.delete_profile(),
            };
            if let Err(e) = result {
                self.profiles.dialog_error = format!("{e:#}");
                self.profiles.dialog = Some(form);
                return;
            }
        }
        self.profiles.dialog_error.clear();
        self.profiles.dialog_focused = false;
    }
}
