//! The language of every text that a person reads.
//!
//! The source holds the English texts. Other languages are dictionaries with the English
//! text as the key, see [`ru`]. Config files, rules and state files never depend on this.

mod ru;

use std::fmt::Display;
use std::sync::atomic::{AtomicU8, Ordering};

use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Language {
    #[serde(rename = "en")]
    English,
    #[serde(rename = "ru")]
    Russian,
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

#[cfg(test)]
thread_local! {
    /// Tests run side by side, so each one has a language of its own.
    static OF_TEST: std::cell::Cell<Option<Language>> = const { std::cell::Cell::new(None) };
}

impl Language {
    pub const ALL: [Self; 2] = [Self::Russian, Self::English];

    /// What it calls itself.
    pub fn name(self) -> &'static str {
        match self {
            Self::English => "English",
            Self::Russian => "Русский",
        }
    }

    /// As in the config file.
    pub fn code(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::Russian => "ru",
        }
    }

    /// The one that the system talks to its user in, or English if we do not have it.
    pub fn of_system() -> Self {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;
            const PRIMARY: u16 = 0x3ff;
            const RUSSIAN: u16 = 0x19;
            // SAFETY: takes nothing and cannot fail.
            if unsafe { GetUserDefaultUILanguage() } & PRIMARY == RUSSIAN {
                return Self::Russian;
            }
        }
        #[cfg(not(windows))]
        if std::env::var("LANG").is_ok_and(|lang| lang.starts_with("ru")) {
            return Self::Russian;
        }
        Self::English
    }

    fn entry(self, text: &str) -> Option<&'static str> {
        match self {
            Self::English => None,
            Self::Russian => {
                let index = ru::TEXTS.binary_search_by(|(english, _)| (*english).cmp(text));
                index.ok().map(|index| ru::TEXTS[index].1)
            }
        }
    }
}

pub fn current() -> Language {
    #[cfg(test)]
    if let Some(language) = OF_TEST.get() {
        return language;
    }
    match CURRENT.load(Ordering::Relaxed) {
        1 => Language::Russian,
        _ => Language::English,
    }
}

/// Takes effect for every text from now on. Those already in the journal stay.
pub fn choose(language: Language) {
    #[cfg(test)]
    return OF_TEST.set(Some(language));
    #[cfg(not(test))]
    CURRENT.store((language == Language::Russian).into(), Ordering::Relaxed);
}

#[cfg(test)]
pub fn with<T>(language: Language, run: impl FnOnce() -> T) -> T {
    let before = OF_TEST.replace(Some(language));
    let result = run();
    OF_TEST.set(before);
    result
}

/// The text in the chosen language. [`t!`](crate::t) is the usual way to call it.
pub fn text(english: &'static str) -> &'static str {
    current().entry(english).unwrap_or(english)
}

/// The form of a word for a number, from `"rule|rules"`. Russian has three of them.
pub fn plural(number: usize, forms: &'static str) -> &'static str {
    let language = current();
    let index = match language {
        Language::English => usize::from(number != 1),
        Language::Russian => match (number % 10, number % 100) {
            (1, last_two) if last_two != 11 => 0,
            (2..=4, last_two) if !(12..=14).contains(&last_two) => 1,
            _ => 2,
        },
    };
    let mut words = text(forms).split('|');
    words.nth(index).unwrap_or(forms)
}

/// A number with the decimal mark of the language.
pub fn decimal(number: String) -> String {
    match current() {
        Language::English => number,
        Language::Russian => number.replace('.', ","),
    }
}

/// Puts the values into the places of a text: `{}` takes the next one, `{name}` the one
/// with this name.
pub fn fill(template: &str, values: &[(&str, &dyn Display)]) -> String {
    let mut filled = String::with_capacity(template.len() + 32);
    let mut rest = template;
    let mut next = 0;
    while let Some((before, after)) = rest.split_once('{') {
        let Some((name, after)) = after.split_once('}') else {
            break;
        };
        filled.push_str(before);
        let value = if name.is_empty() {
            next += 1;
            values.get(next - 1)
        } else {
            values.iter().find(|(known, _)| *known == name)
        };
        debug_assert!(value.is_some(), "no value for {{{name}}} in {template:?}");
        if let Some((_, value)) = value {
            filled.push_str(&value.to_string());
        }
        rest = after;
    }
    filled.push_str(rest);
    filled
}

/// A fixed text in the chosen language.
#[macro_export]
macro_rules! t {
    ($english:literal) => {
        $crate::lang::text($english)
    };
}

/// Like `format!`, in the chosen language. Values that the text names follow the others:
/// `tf!("{} of {total}", done, total)`.
#[macro_export]
macro_rules! tf {
    ($english:literal $(, $value:expr)* $(,)?) => {
        $crate::lang::fill(
            $crate::lang::text($english),
            &[$((stringify!($value), &$value as &dyn ::std::fmt::Display)),*],
        )
    };
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use super::*;

    fn places(text: &str) -> Vec<&str> {
        let mut found: Vec<_> = text
            .split('{')
            .skip(1)
            .filter_map(|rest| rest.split_once('}').map(|(name, _)| name))
            .collect();
        found.sort_unstable();
        found
    }

    #[test]
    fn the_dictionary_is_sorted_and_names_the_same_values() {
        for pair in ru::TEXTS.windows(2) {
            assert!(pair[0].0 < pair[1].0, "{:?}", pair[1].0);
        }
        for (english, russian) in ru::TEXTS {
            assert_eq!(places(english), places(russian), "{english:?}");
            assert!(!russian.is_empty(), "{english:?}");
            if english.contains('|') {
                assert_eq!(russian.split('|').count(), 3, "{english:?}");
            }
        }
    }

    fn sources(directory: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") && !path.ends_with("lang.rs") {
                found.push(std::fs::read_to_string(path).unwrap());
            }
        }
    }

    /// The literal at the start of the source text, as the compiler reads it.
    fn literal(source: &str) -> Option<String> {
        let mut letters = source.trim_start().strip_prefix('"')?.chars().peekable();
        let mut text = String::new();
        loop {
            match letters.next()? {
                '"' => return Some(text),
                '\\' => match letters.next()? {
                    'n' => text.push('\n'),
                    '\n' => while letters.next_if(|c| c.is_whitespace()).is_some() {},
                    other => text.push(other),
                },
                other => text.push(other),
            }
        }
    }

    #[test]
    fn every_text_has_a_translation() {
        let mut files = Vec::new();
        sources(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        let mut used = BTreeSet::new();
        for file in &files {
            for start in ["t!(", "tf!("] {
                let calls = file.match_indices(start).filter(|(at, _)| {
                    let before = file[..*at].chars().next_back();
                    !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                });
                used.extend(calls.filter_map(|(at, _)| literal(&file[at + start.len()..])));
            }
        }
        assert!(used.len() > 700, "only {} texts", used.len());
        let missing: Vec<_> = used
            .iter()
            .filter(|text| Language::Russian.entry(text).is_none())
            .collect();
        assert!(missing.is_empty(), "{missing:#?}");
    }

    #[test]
    fn numbers_take_the_right_form() {
        let forms = |language, numbers: &[usize]| -> Vec<&str> {
            with(language, || {
                numbers.iter().map(|n| plural(*n, "rule|rules")).collect()
            })
        };
        assert_eq!(
            forms(Language::English, &[0, 1, 2]),
            ["rules", "rule", "rules"]
        );
        let words = ru::TEXTS.iter().find(|(key, _)| *key == "rule|rules");
        let words: Vec<_> = words.unwrap().1.split('|').collect();
        for (form, numbers) in [
            (0, &[1, 21, 101][..]),
            (1, &[2, 4, 22]),
            (2, &[0, 5, 11, 12, 14, 100, 111]),
        ] {
            let found = forms(Language::Russian, numbers);
            assert!(found.iter().all(|word| *word == words[form]), "{found:?}");
        }
    }

    #[test]
    fn values_go_to_their_places() {
        let (done, total) = (2, 5);
        assert_eq!(tf!("{} of {total}", done, total), "2 of 5");
        let russian = with(Language::Russian, || tf!("{} of {total}", done, total));
        assert!(russian.starts_with('2') && russian.ends_with('5'));
        assert_ne!(russian, "2 of 5");
        // A value may well contain a place itself.
        assert_eq!(fill("{a}, {}", &[("", &"{a}"), ("a", &1)]), "1, {a}");
    }

    #[test]
    fn numbers_follow_the_language() {
        assert_eq!(decimal("3.4".into()), "3.4");
        assert_eq!(with(Language::Russian, || decimal("3.4".into())), "3,4");
    }
}
