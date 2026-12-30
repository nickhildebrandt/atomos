// SPDX-License-Identifier: Apache-2.0

//! `modules.alias`: the names and devices each module answers to, as its
//! `.modinfo` declares them and `depmod` lists them (`modules.alias(5)`):
//! `alias <pattern> <module>` a line, the pattern a shell glob -- `*` any
//! run of characters, `?` any one, `[...]` one of a set or a range, `[!...]`
//! one not in it. A device is matched by its modalias, a soft dependency's
//! name by itself.
//!
//! Compared as kmod compares them (`alias_normalize`): each `-` outside a
//! set an `_`, on the pattern's side and the name's alike, so that
//! `crypto-crc32c` and `crypto_crc32c` are one name.

use std::collections::BTreeSet;

use crate::Name;

/// The file's name in the kernel's module directory.
pub const FILE: &str = "modules.alias";

/// The name of the file of the aliases of the modules built into the
/// kernel, of [`FILE`]'s form, in the kernel's module directory.
pub const BUILTIN_FILE: &str = "modules.builtin.alias";

/// One alias: a pattern, and the module it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alias {
    /// The pattern, as written.
    pub pattern: String,
    /// The module it names.
    pub module: Name,
}

/// A kernel's `modules.alias`, in the order of its lines.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Aliases {
    aliases: Vec<Alias>,
    /// Each alias's pattern as kmod compares it, in the same order.
    compared: Vec<String>,
}

/// Why a text is no `modules.alias`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line is neither a comment nor `alias <pattern> <module>`.
    #[error("line {line} of modules.alias is not \"alias <pattern> <module>\"")]
    Unformed {
        /// The line, from 1.
        line: usize,
    },
    /// A pattern opens a set it never closes, or closes one it never
    /// opened, which kmod cannot compare.
    #[error("line {line} of modules.alias has a pattern whose sets do not close: {pattern:?}")]
    Unbalanced {
        /// The line, from 1.
        line: usize,
        /// The pattern.
        pattern: String,
    },
}

/// Read a `modules.alias`. A line beginning with `#` and an empty line say
/// nothing.
///
/// # Errors
///
/// [`Error`] for a line of another form, and a pattern kmod cannot compare.
pub fn read(input: &str) -> Result<Aliases, Error> {
    let mut aliases = Aliases::default();
    for (at, line) in input.lines().enumerate() {
        let line_number = at + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut words = trimmed.split_whitespace();
        let (Some("alias"), Some(pattern), Some(module), None) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return Err(Error::Unformed { line: line_number });
        };
        let module = Name::new(module);
        let compared = normalised(pattern).ok_or_else(|| Error::Unbalanced {
            line: line_number,
            pattern: pattern.to_owned(),
        })?;
        if module.as_str().is_empty() {
            return Err(Error::Unformed { line: line_number });
        }
        aliases.aliases.push(Alias {
            pattern: pattern.to_owned(),
            module,
        });
        aliases.compared.push(compared);
    }
    Ok(aliases)
}

impl Aliases {
    /// Every alias, in the order of the file's lines.
    pub fn aliases(&self) -> impl Iterator<Item = &Alias> {
        self.aliases.iter()
    }

    /// The modules an alias of which matches `name` -- a modalias, or a
    /// name a soft dependency gives --, in the order of the file's lines,
    /// each once.
    #[must_use]
    pub fn modules(&self, name: &str) -> Vec<&Name> {
        let name = loosely_normalised(name);
        let mut found: Vec<&Name> = Vec::new();
        for (alias, pattern) in self.aliases.iter().zip(&self.compared) {
            if matches(pattern, &name) && !found.contains(&&alias.module) {
                found.push(&alias.module);
            }
        }
        found
    }

    /// Of these, the aliases of the modules `names` names, in their order.
    #[must_use]
    pub fn restricted(&self, names: &BTreeSet<Name>) -> Self {
        let mut restricted = Self::default();
        for (alias, compared) in self.aliases.iter().zip(&self.compared) {
            if names.contains(&alias.module) {
                restricted.aliases.push(alias.clone());
                restricted.compared.push(compared.clone());
            }
        }
        restricted
    }

    /// The file `depmod` writes for these aliases, as [`read`] reads it
    /// back.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = String::from("# Aliases extracted from modules themselves.\n");
        for alias in &self.aliases {
            text.push_str("alias ");
            text.push_str(&alias.pattern);
            text.push(' ');
            text.push_str(alias.module.as_str());
            text.push('\n');
        }
        text
    }
}

/// `written` as kmod compares an alias (`alias_normalize`): each `-`
/// outside a set an `_`, a set kept as written; nothing for one whose sets
/// do not close.
#[must_use]
pub fn normalised(written: &str) -> Option<String> {
    let mut out = String::with_capacity(written.len());
    let mut in_set = false;
    for character in written.chars() {
        match (character, in_set) {
            ('[', false) => in_set = true,
            (']', false) => return None,
            (']', true) => in_set = false,
            _ => {}
        }
        out.push(if character == '-' && !in_set {
            '_'
        } else {
            character
        });
    }
    (!in_set).then_some(out)
}

/// A name as kmod compares it, where one with an unclosed set -- which no
/// modalias and no module's name has -- is compared with each `-` an `_`.
fn loosely_normalised(name: &str) -> String {
    normalised(name).unwrap_or_else(|| name.replace('-', "_"))
}

/// Whether `text` matches `pattern`, a shell glob as `fnmatch(3)` reads one
/// without flags: `*` any run of characters, `?` any one, `[...]` one of a
/// set or range, `[!...]` (or `[^...]`) one not in it, and everything else
/// itself. A set that never closes matches nothing.
#[must_use]
pub fn matches(pattern: &str, text: &str) -> bool {
    let (pattern, text): (Vec<char>, Vec<char>) =
        (pattern.chars().collect(), text.chars().collect());
    // The classic two-pointer match, with the last star to go back to: no
    // recursion, so a pattern of many stars costs nothing extra.
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        let advanced = match pattern.get(p) {
            Some('*') => {
                star = Some((p, t));
                p += 1;
                continue;
            }
            Some('?') => Some(1),
            Some('[') => match set(&pattern[p..], text[t]) {
                Some((true, length)) => Some(length),
                _ => None,
            },
            Some(&literal) if literal == text[t] => Some(1),
            _ => None,
        };
        match (advanced, star) {
            (Some(length), _) => {
                p += length;
                t += 1;
            }
            (None, Some((at, from))) => {
                p = at + 1;
                t = from + 1;
                star = Some((at, from + 1));
            }
            (None, None) => return false,
        }
    }
    pattern[p..].iter().all(|character| *character == '*')
}

/// A bracketed set at the start of `pattern`: whether `character` is in it,
/// and how long the set is; nothing for a set that never closes.
fn set(pattern: &[char], character: char) -> Option<(bool, usize)> {
    let mut index = 1;
    let negated = matches!(pattern.get(index), Some('!' | '^'));
    if negated {
        index += 1;
    }
    let mut found = false;
    let mut first = true;
    loop {
        let current = *pattern.get(index)?;
        if current == ']' && !first {
            return Some((found != negated, index + 1));
        }
        first = false;
        if pattern.get(index + 1) == Some(&'-')
            && pattern.get(index + 2).is_some_and(|end| *end != ']')
        {
            let end = *pattern.get(index + 2)?;
            found |= (current..=end).contains(&character);
            index += 3;
        } else {
            found |= current == character;
            index += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Error, matches, normalised, read};
    use crate::Name;

    /// Lines of Linux 7.3's `modules.alias` as `depmod` writes them.
    const ALIASES: &str = "# Aliases extracted from modules themselves.\n\
        alias virtio:d00000002v* virtio_blk\n\
        alias pci:v*d*sv*sd*bc01sc08i02* nvme\n\
        alias crypto-crc32c crc32c_generic\n\
        alias crypto-crc32c crc32c_intel\n\
        alias crc32c crc32c_generic\n\
        alias usb:v0BC2p[2-3]* usb_storage\n";

    #[test]
    fn every_line_is_a_pattern_and_the_module_it_names() {
        let aliases = read(ALIASES).expect("read");
        let read_back: Vec<(&str, &str)> = aliases
            .aliases()
            .map(|alias| (alias.pattern.as_str(), alias.module.as_str()))
            .collect();
        assert_eq!(read_back.len(), 6);
        assert_eq!(read_back[0], ("virtio:d00000002v*", "virtio_blk"));
        assert_eq!(read_back[5], ("usb:v0BC2p[2-3]*", "usb_storage"));
        // Written again, it is read as the same aliases.
        assert_eq!(read(&aliases.written()).expect("read back"), aliases);
    }

    #[test]
    fn a_name_finds_every_module_one_of_whose_aliases_matches_it_in_the_file_s_order() {
        let aliases = read(ALIASES).expect("read");
        let names = |name: &str| -> Vec<String> {
            aliases
                .modules(name)
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(names("crypto-crc32c"), ["crc32c_generic", "crc32c_intel"]);
        // A dash and an underscore are one character, as kmod compares.
        assert_eq!(names("crypto_crc32c"), ["crc32c_generic", "crc32c_intel"]);
        assert_eq!(names("virtio:d00000002v00001AF4"), ["virtio_blk"]);
        assert_eq!(
            names("pci:v0000144Dd0000A808sv0000144Dsd0000A801bc01sc08i02"),
            ["nvme"]
        );
        assert_eq!(names("usb:v0BC2p2120"), ["usb_storage"]);
        assert_eq!(names("crc32"), Vec::<String>::new());
        assert_eq!(names("an[unclosed"), Vec::<String>::new());
    }

    #[test]
    fn a_set_keeps_its_dashes_and_a_set_that_does_not_close_is_refused() {
        assert_eq!(
            normalised("usb:v0BC2p[2-3]*-x").as_deref(),
            Some("usb:v0BC2p[2-3]*_x")
        );
        assert_eq!(
            normalised("crypto-crc32c").as_deref(),
            Some("crypto_crc32c")
        );
        assert_eq!(normalised("a[b"), None);
        assert_eq!(normalised("a]b"), None);
        assert_eq!(
            read("alias a[b x\n"),
            Err(Error::Unbalanced {
                line: 1,
                pattern: "a[b".to_owned()
            })
        );
    }

    #[test]
    fn a_line_of_another_form_is_refused_by_its_number() {
        for (text, line) in [
            ("alias a\n", 1),
            ("# a comment\n\nalias a b c\n", 3),
            ("options a b\n", 1),
            ("alias a .ko\n", 1),
        ] {
            assert_eq!(read(text), Err(Error::Unformed { line }), "{text:?}");
        }
        assert_eq!(read("").expect("empty"), read("# only\n").expect("comment"));
    }

    #[test]
    fn of_these_only_the_aliases_of_the_modules_kept_are_kept() {
        let aliases = read(ALIASES).expect("read");
        let kept = aliases.restricted(&BTreeSet::from([Name::new("crc32c-generic")]));
        let patterns: Vec<&str> = kept.aliases().map(|alias| alias.pattern.as_str()).collect();
        assert_eq!(patterns, ["crypto-crc32c", "crc32c"]);
        assert_eq!(
            kept.modules("crypto-crc32c")
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["crc32c_generic"]
        );
    }

    #[test]
    fn a_modalias_matches_the_patterns_its_drivers_declare() {
        let nvme = "pci:v0000144Dd0000A808sv0000144Dsd0000A801bc01sc08i02";
        assert!(matches("pci:v*d*sv*sd*bc01sc08i02*", nvme));
        assert!(!matches("pci:v*d*sv*sd*bc01sc06i01*", nvme));
        assert!(matches("virtio:d00000002v*", "virtio:d00000002v00001AF4"));
        assert!(!matches("virtio:d00000002v*", "virtio:d00000001v00001AF4"));
        assert!(matches(
            "usb:v*p*d*dc*dsc*dp*ic08isc06ip50in*",
            "usb:v0781p5567d0100dc00dsc00dp00ic08isc06ip50in00"
        ));
        assert!(matches("scsi:t-0x00*", "scsi:t-0x00"));
        assert!(matches(
            "pci:v00008086d00002922sv*sd*bc*sc*i*",
            "pci:v00008086d00002922sv00001AF4sd00001100bc01sc06i01"
        ));
        // Sets, ranges, and the one character a question mark stands for.
        assert!(matches("usb:v0BC2p[2-3]*", "usb:v0BC2p2120"));
        assert!(!matches("usb:v0BC2p[2-3]*", "usb:v0BC2p5120"));
        assert!(matches("usb:v0BC2p[!2-3]*", "usb:v0BC2p5120"));
        assert!(matches("usb:v0BC2p[^2-3]*", "usb:v0BC2p5120"));
        assert!(matches("a?c", "abc"));
        assert!(!matches("a?c", "ac"));
        assert!(matches("*", ""));
        assert!(
            !matches("a[", "a["),
            "a set that never closes matches nothing"
        );
        assert!(matches("***x", "aaax"));
        assert!(!matches("x", "xy"));
        // A set of single characters, and one that fails after a star: the
        // star takes one more and the set is tried again.
        assert!(matches("usb:v0BC2p[25]*", "usb:v0BC2p5120"));
        assert!(!matches("usb:v0BC2p[25]*", "usb:v0BC2p3120"));
        assert!(matches("*[0-9]x", "ab1x"));
        assert!(!matches("*[0-9]x", "abx"));
        // The mark that negates a set is not one of its members; a dash
        // before the set closes is one, and begins no range; a `]` first in
        // a set is one of it.
        assert!(matches("[!a]", "!"));
        assert!(matches("[a-]", "-"));
        assert!(matches("[]a]", "]"));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_text_without_wildcards_matches_itself_and_a_star_matches_anything(
            text in "[a-zA-Z0-9:-]{0,40}",
            other in "[a-zA-Z0-9:-]{0,40}",
        ) {
            proptest::prop_assert!(matches(&text, &text));
            proptest::prop_assert!(matches("*", &text));
            let (prefix, longer) = (format!("{text}*"), format!("{text}{other}"));
            proptest::prop_assert!(matches(&prefix, &longer));
            proptest::prop_assert_eq!(matches(&text, &other), text == other);
        }
    }
}
