//! Ekran pierwszego uruchomienia (G2): trzy karty, pomijalne. Pokazuje się raz,
//! a potem jest dostępny z Pomoc → „O programie”.

use super::*;

#[derive(Default)]
pub(super) struct IntroState {
    pub open: bool,
    pub seen: bool,
    pub page: usize,
}

pub(super) const PAGES: [(&str, &str); 3] = [
    (
        "Do czego służy program",
        "Nexora Scan inwentaryzuje sieć OT i IT, rozpoznaje urządzenia po ich odpowiedziach, porównuje kolejne przeglądy i zbiera dowody do oceny ryzyka (NIS2, ustawa o krajowym systemie cyberbezpieczeństwa). Program podaje dowody. O zgodności z przepisami decyduje człowiek.",
    ),
    (
        "Skanuj tylko za zgodą",
        "Skanuj wyłącznie sieci, do których masz zgodę właściciela. Profil OT ogranicza ruch do 20 pakietów na sekundę i nie wysyła zapytań do sterowników, dopóki ich nie włączysz. Program działa na koncie zwykłego użytkownika i nic nie instaluje w systemie.",
    ),
    (
        "Gdzie są Twoje dane",
        "Projekty (.nexora) zapisujesz sam w wybranym folderze, na przykład w Dokumentach. Można je zaszyfrować hasłem. Ustawienia są w %APPDATA%\\nexora-scan. Program nie ma telemetrii i nie łączy się z serwerami wydawcy. Test wyjścia do Internetu działa tylko wtedy, gdy go włączysz.",
    ),
];

impl IntroState {
    pub fn show(&mut self) {
        self.open = true;
        self.page = 0;
    }

    /// Zamknięcie ekranu zapamiętuje, że pokazano go raz.
    pub fn close(&mut self) {
        self.open = false;
        self.seen = true;
    }
}

impl App {
    pub(super) fn intro_window(&mut self, ctx: &egui::Context) {
        if !self.intro.open {
            return;
        }
        let p = self.p;
        let mut close = false;
        egui::Window::new(Text::new(crate::i18n::tr("Witaj w Nexora Scan")).font(bold(17.)))
            .collapsible(false)
            .resizable(false)
            .default_width(480.)
            .anchor(egui::Align2::CENTER_CENTER, vec2(0., 0.))
            .show(ctx, |ui| {
                let (title, text) = PAGES[self.intro.page.min(PAGES.len() - 1)];
                ui.label(
                    Text::new(format!("{} z {}", self.intro.page + 1, PAGES.len())).color(p.muted),
                );
                ui.add_space(4.);
                ui.label(Text::new(title).font(bold(16.)));
                ui.add_space(4.);
                ui.label(text);
                ui.add_space(10.);
                ui.horizontal(|ui| {
                    let last = self.intro.page + 1 >= PAGES.len();
                    if self.intro.page > 0 && ui.add(ghost(&p, "Wstecz")).clicked() {
                        self.intro.page -= 1;
                    }
                    if last {
                        if ui.add(primary(&p, "Zaczynamy")).clicked() {
                            close = true;
                        }
                    } else if ui.add(primary(&p, "Dalej")).clicked() {
                        self.intro.page += 1;
                    }
                    if !last && ui.add(ghost(&p, "Pomiń")).clicked() {
                        close = true;
                    }
                });
            });
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            close = true;
        }
        if close {
            self.intro.close();
        }
    }
}
