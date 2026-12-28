// SPDX-License-Identifier: Apache-2.0

//! The locale a category of the C library's is in, named by the
//! environment as POSIX orders its variables (XBD 8.2, "Internationalization
//! Variables"): `LC_ALL` first, then the category's own variable, then
//! `LANG`, an empty value counting as unset; none where none is set, which
//! the C library takes as the C locale. The one resolver of the desktop: a
//! program that asks which locale one category is in asks it here.

/// A category of the locale, by the variable of its own that names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    /// `LC_CTYPE`: characters, their classes and the input composed of them.
    CharacterType,
    /// `LC_MESSAGES`: the language messages are said in.
    Messages,
    /// `LC_MEASUREMENT`: the system values are measured in, glibc's.
    Measurement,
}

impl Category {
    /// The variable that names the category's locale alone.
    #[must_use]
    pub const fn variable(self) -> &'static str {
        match self {
            Self::CharacterType => "LC_CTYPE",
            Self::Messages => "LC_MESSAGES",
            Self::Measurement => "LC_MEASUREMENT",
        }
    }
}

/// The name of the locale `category` is in, as `variable` gives the
/// environment's variables: the first of `LC_ALL`, the category's own
/// variable and `LANG` set to a value that is not empty; none where none
/// is.
#[must_use]
pub fn locale_of(category: Category, variable: impl Fn(&str) -> Option<String>) -> Option<String> {
    ["LC_ALL", category.variable(), "LANG"]
        .into_iter()
        .filter_map(variable)
        .find(|value| !value.is_empty())
}

/// [`locale_of`] in the process's environment.
#[must_use]
pub fn locale(category: Category) -> Option<String> {
    locale_of(category, |name| std::env::var(name).ok())
}

#[cfg(test)]
mod tests {
    use super::{Category, locale, locale_of};

    /// An environment of `set` alone.
    fn environment(set: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let set: Vec<(String, String)> = set
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        move |variable| {
            set.iter()
                .find(|(name, _)| name == variable)
                .map(|(_, value)| value.clone())
        }
    }

    #[test]
    fn each_category_is_named_by_its_own_variable() {
        assert_eq!(Category::CharacterType.variable(), "LC_CTYPE");
        assert_eq!(Category::Messages.variable(), "LC_MESSAGES");
        assert_eq!(Category::Measurement.variable(), "LC_MEASUREMENT");
    }

    /// The whole table: each of the three variables unset, empty or set,
    /// 27 environments, for each category; and another category's
    /// variable never counts.
    #[test]
    fn lc_all_then_the_category_s_variable_then_lang_each_set_and_not_empty() {
        const STATES: [Option<&str>; 3] = [None, Some(""), Some("set")];
        for category in [
            Category::CharacterType,
            Category::Messages,
            Category::Measurement,
        ] {
            for all in STATES {
                for own in STATES {
                    for lang in STATES {
                        let named = |state: Option<&str>, value: &'static str| {
                            state.map(|state| if state.is_empty() { "" } else { value })
                        };
                        let set: Vec<(&str, &str)> = [
                            ("LC_ALL", named(all, "all.UTF-8")),
                            (category.variable(), named(own, "own.UTF-8")),
                            ("LANG", named(lang, "lang.UTF-8")),
                        ]
                        .into_iter()
                        .filter_map(|(name, value)| value.map(|value| (name, value)))
                        .collect();
                        let expected =
                            [(all, "all.UTF-8"), (own, "own.UTF-8"), (lang, "lang.UTF-8")]
                                .into_iter()
                                .find(|(state, _)| state.is_some_and(|state| !state.is_empty()))
                                .map(|(_, value)| value.to_owned());
                        assert_eq!(
                            locale_of(category, environment(&set)),
                            expected,
                            "{category:?}: LC_ALL {all:?}, own {own:?}, LANG {lang:?}"
                        );
                    }
                }
            }
        }
        // Another category's variable is not this one's.
        let others = environment(&[("LC_MESSAGES", "de_DE.UTF-8"), ("LC_CTYPE", "fa_IR.UTF-8")]);
        assert_eq!(locale_of(Category::Measurement, others), None);
    }

    #[test]
    fn the_process_s_environment_is_read_as_any_other() {
        let read = |name: &str| std::env::var(name).ok();
        for category in [
            Category::CharacterType,
            Category::Messages,
            Category::Measurement,
        ] {
            assert_eq!(locale(category), locale_of(category, read));
        }
    }
}
