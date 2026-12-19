//! Język interfejsu PL/EN (F5). Kluczem jest tekst polski: nieprzetłumaczony tekst zostaje
//! po polsku. Tłumaczenia w `assets/locales/en.tsv` (kolumny `pl` i `en`).

use std::{
    collections::HashMap,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

static ENGLISH: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Pl,
    En,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Self::Pl => "pl",
            Self::En => "en",
        }
    }

    pub fn parse(code: &str) -> Option<Self> {
        match code {
            "pl" => Some(Self::Pl),
            "en" => Some(Self::En),
            _ => None,
        }
    }
}

pub fn set(lang: Lang) {
    ENGLISH.store(lang == Lang::En, Ordering::Relaxed);
}

pub fn current() -> Lang {
    if ENGLISH.load(Ordering::Relaxed) {
        Lang::En
    } else {
        Lang::Pl
    }
}

/// Język Windows użytkownika: polski dla polskiego, angielski dla pozostałych.
pub fn system() -> Lang {
    if crate::system::ui_language_is_polish() {
        Lang::Pl
    } else {
        Lang::En
    }
}

fn table() -> &'static HashMap<&'static str, &'static str> {
    static TABLE: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    TABLE.get_or_init(|| {
        include_str!("../assets/locales/en.tsv")
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once('\t'))
            .collect()
    })
}

/// Tekst w bieżącym języku. Brak tłumaczenia zostawia tekst polski.
pub fn tr(text: &str) -> &str {
    tr_in(current(), text)
}

pub fn tr_in(lang: Lang, text: &str) -> &str {
    if lang == Lang::Pl {
        return text;
    }
    table().get(text).copied().unwrap_or(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_key_has_one_english_text_without_polish_letters() {
        let raw = include_str!("../assets/locales/en.tsv");
        let mut seen = std::collections::BTreeSet::new();
        for (n, line) in raw.lines().enumerate().skip(1) {
            let (pl, en) = line.split_once('\t').expect("dwie kolumny");
            assert!(!pl.is_empty() && !en.is_empty(), "wiersz {n}");
            assert!(!en.contains('\t'), "wiersz {n}");
            assert!(seen.insert(pl), "powtórzony klucz {pl}");
            assert!(
                !en.chars().any(|c| "ąćęłńóśźżĄĆĘŁŃÓŚŹŻ".contains(c)),
                "polskie litery w tłumaczeniu: {en}"
            );
        }
        assert_eq!(table().len(), seen.len());
    }

    #[test]
    fn translation_follows_the_language_and_falls_back_to_polish() {
        // Testy UI działają równolegle po polsku, więc test nie zmienia języka globalnie.
        assert_eq!(tr_in(Lang::En, "Ustalenia"), "Findings");
        assert_eq!(
            tr_in(Lang::En, "Tekst bez tłumaczenia"),
            "Tekst bez tłumaczenia"
        );
        assert_eq!(tr_in(Lang::Pl, "Ustalenia"), "Ustalenia");
        assert_eq!(current(), Lang::Pl);
        assert_eq!(Lang::parse("en"), Some(Lang::En));
        assert_eq!(Lang::parse(Lang::Pl.code()), Some(Lang::Pl));
        assert_eq!(Lang::parse("de"), None);
    }
}
