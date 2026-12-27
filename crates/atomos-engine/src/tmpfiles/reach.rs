// SPDX-License-Identifier: Apache-2.0

//! Where a line of `tmpfiles.d`, or a path a command names, reaches: the
//! places of a machine whose contents outlive a start ([`Persistent`]), and
//! whether a path -- a pattern of `fnmatch(3)` for the kinds that glob, a
//! value only the machine knows anywhere a [`UNKNOWN`] -- stands at one of
//! them, below one, or, where it acts below itself, above one
//! ([`reaching`]).
//!
//! The root filesystem is a verified image with a writable layer in memory
//! over it (decision 0094): what is set there is lost at the next start, so
//! setting it at every start repairs nothing. What outlives a start is a
//! filesystem mounted over the layer: each dataset atomos makes on a pool --
//! the declared ones, the journal's, the cluster's, the state model's
//! places, the runtime vault's --, each filesystem `mounts` names, and the
//! ESP. A person's home is persistent where one of them holds it, and
//! nowhere else.

use atomos_config::schema::Config;
use atomos_modulekit::rootfs::{LastComponent, Rootfs};

use super::UNKNOWN;

/// A place of the machine whose contents outlive a start: a filesystem
/// mounted over the image's layer in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Persistent {
    /// Where it is mounted, absolute.
    pub path: String,
    /// What it is, as a refusal says it.
    pub what: String,
    /// The dataset it is, `<pool>/<name>`, where it is one.
    pub dataset: Option<String>,
}

/// Every persistent place of the machine `config` describes, each mounted
/// where `image` resolves its path through the image's links, as the
/// kernel resolves a mount point: the ESP, every dataset atomos makes and
/// every filesystem `mounts` names.
#[must_use]
pub fn persistent(config: &Config, image: &Rootfs) -> Vec<Persistent> {
    let mut places = vec![Persistent {
        path: atomos_init::esp::RUNNING_AT.to_owned(),
        what: "the ESP".to_owned(),
        dataset: None,
    }];
    places.extend(config.made().into_iter().map(|made| Persistent {
        path: made.path.to_owned(),
        what: format!("the dataset {}", made.name),
        dataset: Some(made.name),
    }));
    places.extend(config.mounts.iter().map(|mount| Persistent {
        path: mount.path.value.clone(),
        what: format!("the filesystem `mounts` mounts at {}", mount.path.value),
        dataset: None,
    }));
    for place in &mut places {
        place.path = canonical(image, &place.path, false, LastComponent::Follow);
    }
    places
}

/// How many paths a pattern's braces are read as at most: past it, the
/// pattern is read as everything below its part before the first brace,
/// which reaches every place the alternatives could and more.
const ALTERNATIVES: usize = 64;

/// Every one of `places` the path `path` reaches -- a pattern where `globs`
/// --, read through `image`'s links: at the place or below it, or, where
/// the line or the command acts `below` its path, above it. A pattern's
/// braces are its alternatives, as `GLOB_BRACE` reads them, and it reaches
/// a place where one of them does.
#[must_use]
pub fn reaching<'a>(
    image: &Rootfs,
    path: &str,
    (globs, below): (bool, bool),
    places: &'a [Persistent],
) -> Vec<&'a Persistent> {
    let (paths, below) = if globs {
        braced(path).map_or_else(|| (vec![before_braces(path)], true), |paths| (paths, below))
    } else {
        (vec![path.to_owned()], below)
    };
    let patterns: Vec<Vec<Vec<Element>>> = paths
        .iter()
        .map(|path| {
            components(&canonical(image, path, globs, LastComponent::Keep))
                .into_iter()
                .map(|component| pattern(component, globs))
                .collect()
        })
        .collect();
    places
        .iter()
        .filter(|place| {
            let place = components(&place.path);
            patterns.iter().any(|pattern| {
                let alike = pattern
                    .iter()
                    .zip(&place)
                    .all(|(pattern, name)| fits(pattern, &name.chars().collect::<Vec<_>>()));
                alike && (pattern.len() >= place.len() || below)
            })
        })
        .collect()
}

/// The paths `pattern`'s braces say, as `glob(3)` with `GLOB_BRACE` reads
/// them: the first `{` not escaped that is closed, its alternatives apart
/// at its commas not nested deeper, each brace of what results read the
/// same way. None past [`ALTERNATIVES`] paths.
fn braced(pattern: &str) -> Option<Vec<String>> {
    let mut done = Vec::new();
    let mut left = vec![pattern.to_owned()];
    while let Some(path) = left.pop() {
        match brace(&path) {
            None => done.push(path),
            Some((head, alternatives, tail)) => left.extend(
                alternatives
                    .into_iter()
                    .map(|alternative| format!("{head}{alternative}{tail}")),
            ),
        }
        if done.len() + left.len() > ALTERNATIVES {
            return None;
        }
    }
    Some(done)
}

/// The first brace of `pattern` glibc's `glob` expands: what is before it,
/// its alternatives, and what is after it. None where there is no `{` not
/// escaped, or where the first is never closed, which makes every brace of
/// the pattern a character of its own.
fn brace(pattern: &str) -> Option<(&str, Vec<&str>, &str)> {
    let bytes = pattern.as_bytes();
    let mut at = 0;
    while at < bytes.len() && bytes[at] != b'{' {
        at += if bytes[at] == b'\\' { 2 } else { 1 };
    }
    let open = (at < bytes.len()).then_some(at)?;
    let mut depth = 0_usize;
    let mut commas = Vec::new();
    let mut at = open + 1;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 1,
            b'{' => depth += 1,
            b'}' if depth == 0 => {
                let mut alternatives = Vec::new();
                let mut from = open + 1;
                for comma in commas.into_iter().chain([at]) {
                    alternatives.push(&pattern[from..comma]);
                    from = comma + 1;
                }
                return Some((&pattern[..open], alternatives, &pattern[at + 1..]));
            }
            b'}' => depth -= 1,
            b',' if depth == 0 => commas.push(at),
            _ => {}
        }
        at += 1;
    }
    None
}

/// The part of `pattern` before the component of its first brace.
fn before_braces(pattern: &str) -> String {
    let before: Vec<&str> = components(pattern)
        .into_iter()
        .take_while(|component| !component.contains('{'))
        .collect();
    format!("/{}", before.join("/"))
}

/// The components of the absolute `path`.
fn components(path: &str) -> Vec<&str> {
    path.split('/')
        .filter(|component| !component.is_empty())
        .collect()
}

/// Whether the component `pattern` may name `component`: where it globs,
/// as `fnmatch(3)` matches a component, `*` any run of characters, `?` one,
/// `[...]` one of a class, `\` the next character as it is; and a
/// [`UNKNOWN`], a value only the machine knows, as `*` in any path.
#[must_use]
pub fn matches(pattern: &str, component: &str, globs: bool) -> bool {
    fits(
        &self::pattern(pattern, globs),
        &component.chars().collect::<Vec<_>>(),
    )
}

/// Whether the elements `pattern` take every character of `name`: the walk
/// with one star to fall back to, at most the pattern's length times the
/// name's, whatever a file holds.
fn fits(pattern: &[Element], name: &[char]) -> bool {
    let (mut at, mut on) = (0, 0);
    let mut fallback: Option<(usize, usize)> = None;
    while on < name.len() {
        match pattern.get(at) {
            Some(Element::Any) => {
                fallback = Some((at + 1, on));
                at += 1;
                continue;
            }
            Some(element) if element.takes(name[on]) => {
                at += 1;
                on += 1;
                continue;
            }
            _ => {}
        }
        let Some((after, tried)) = fallback else {
            return false;
        };
        at = after;
        on = tried + 1;
        fallback = Some((after, tried + 1));
    }
    pattern[at..]
        .iter()
        .all(|element| matches!(element, Element::Any))
}

/// One element of a pattern.
#[derive(Debug, Clone)]
enum Element {
    /// Any run of characters.
    Any,
    /// Any one character.
    AnyOne,
    /// The character.
    Character(char),
    /// One character of a class, or, negated, not of it.
    Class {
        /// Whether it takes what is not of it.
        negated: bool,
        /// What is of it.
        members: Vec<Member>,
    },
}

impl Element {
    /// Whether it takes the one character `character`.
    fn takes(&self, character: char) -> bool {
        match self {
            Self::Any | Self::AnyOne => true,
            Self::Character(own) => *own == character,
            Self::Class { negated, members } => {
                members.iter().any(|member| match member {
                    Member::Range(low, high) => (*low..=*high).contains(&character),
                    Member::Named(of) => of(character),
                }) != *negated
            }
        }
    }
}

/// What is of a class.
#[derive(Debug, Clone)]
enum Member {
    /// The characters from the first to the second.
    Range(char, char),
    /// The characters of a named class, `[:name:]`.
    Named(fn(char) -> bool),
}

/// The elements of the component `pattern`; where it does not glob, each
/// character its own but a [`UNKNOWN`].
fn pattern(pattern: &str, globs: bool) -> Vec<Element> {
    let characters: Vec<char> = pattern.chars().collect();
    let mut elements = Vec::new();
    let mut at = 0;
    while let Some(&character) = characters.get(at) {
        let (element, width) = match character {
            UNKNOWN => (Element::Any, 1),
            '*' if globs => (Element::Any, 1),
            '?' if globs => (Element::AnyOne, 1),
            '\\' if globs && at + 1 < characters.len() => {
                (Element::Character(characters[at + 1]), 2)
            }
            '[' if globs => class(&characters, at).unwrap_or((Element::Character('['), 1)),
            _ => (Element::Character(character), 1),
        };
        elements.push(element);
        at += width;
    }
    elements
}

/// The class `[...]` that begins at `at` of `pattern`, as glibc's
/// `fnmatch` reads it, and how many characters it takes: `!` or `^` first
/// negating it, a `]` first a member, `\` the next character as it is,
/// `a-z` a range, `[:name:]` a named class. None where it is never closed,
/// which makes the `[` a character of its own. A class that holds a value
/// only the machine knows takes any character.
fn class(pattern: &[char], at: usize) -> Option<(Element, usize)> {
    let mut index = at + 1;
    let negated = matches!(pattern.get(index), Some('!' | '^'));
    if negated {
        index += 1;
    }
    let mut members = Vec::new();
    let mut unknown = false;
    let mut first = true;
    loop {
        let mut character = *pattern.get(index)?;
        if character == ']' && !first {
            break;
        }
        first = false;
        if character == '[' && pattern.get(index + 1) == Some(&':') {
            let name: String = pattern[index + 2..]
                .iter()
                .take_while(|character| **character != ':')
                .collect();
            let end = index + 2 + name.chars().count();
            if pattern.get(end + 1) == Some(&']') {
                members.push(Member::Named(named(&name)));
                index = end + 2;
                continue;
            }
        }
        if character == '\\' {
            index += 1;
            character = *pattern.get(index)?;
        }
        unknown |= character == UNKNOWN;
        index += 1;
        let mut high = character;
        if pattern.get(index) == Some(&'-') && pattern.get(index + 1).is_some_and(|end| *end != ']')
        {
            index += 1;
            if pattern[index] == '\\' {
                index += 1;
            }
            high = *pattern.get(index)?;
            unknown |= high == UNKNOWN;
            index += 1;
        }
        members.push(Member::Range(character, high));
    }
    let width = index + 1 - at;
    if unknown {
        return Some((Element::AnyOne, width));
    }
    Some((Element::Class { negated, members }, width))
}

/// The characters of the class `[:name:]`: none for a name `fnmatch` does
/// not know.
fn named(name: &str) -> fn(char) -> bool {
    match name {
        "alnum" => char::is_alphanumeric,
        "alpha" => char::is_alphabetic,
        "blank" => |character| matches!(character, ' ' | '\t'),
        "cntrl" => char::is_control,
        "digit" => |character| character.is_ascii_digit(),
        "graph" => |character| !character.is_control() && !character.is_whitespace(),
        "lower" => char::is_lowercase,
        "print" => |character| !character.is_control(),
        "punct" => |character| character.is_ascii_punctuation(),
        "space" => char::is_whitespace,
        "upper" => char::is_uppercase,
        "xdigit" => |character| character.is_ascii_hexdigit(),
        _ => |_| false,
    }
}

/// `path` as the kernel would reach it in `image`: the longest part of it
/// before a pattern -- where it `globs` -- or a value only the machine
/// knows, that the image resolves, read through the image's links, its
/// last component followed as `last` says where it is the whole path; what
/// is missing below it laid where it leads; and every `..` taken back.
#[must_use]
pub fn canonical(image: &Rootfs, path: &str, globs: bool, last: LastComponent) -> String {
    let parts = components(path);
    let literal = parts
        .iter()
        .take_while(|component| {
            !(component.contains(UNKNOWN) || globs && component.contains(['*', '?', '[', '\\']))
        })
        .count();
    // The root resolves to itself, whatever the image holds.
    let (mut resolved, mut from) = ("/".to_owned(), 0);
    for length in (1..=literal).rev() {
        let prefix = format!("/{}", parts[..length].join("/"));
        let last = if length == parts.len() {
            last
        } else {
            LastComponent::Follow
        };
        if let Ok(found) = image.resolve(&prefix, last) {
            (resolved, from) = (format!("/{}", found.key), length);
            break;
        }
    }
    let mut kept: Vec<&str> = Vec::new();
    for component in components(&resolved)
        .into_iter()
        .chain(parts[from..].iter().copied())
    {
        match component {
            ".." => {
                kept.pop();
            }
            "." => {}
            _ => kept.push(component),
        }
    }
    format!("/{}", kept.join("/"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_modulekit::rootfs::{Entry, LastComponent, Rootfs};
    use proptest::prelude::{Strategy, prop_assert, prop_assert_eq, proptest};

    use super::{Persistent, braced, canonical, matches, reaching};
    use crate::tmpfiles::UNKNOWN;

    /// A tree of `/srv` and `/var/lib`, `/var/run` a link to `/run`, and
    /// `/data` a link to `/srv`.
    fn image() -> Rootfs {
        let mut entries = BTreeMap::new();
        for directory in ["srv", "var", "var/lib", "run"] {
            entries.insert(directory.to_owned(), Entry::directory(0o755));
        }
        let mut image = Rootfs::seeded(entries).expect("a tree the image can hold");
        image.link("/var/run", "../run").expect("a link");
        image.link("/data", "srv").expect("a link");
        image
    }

    /// A persistent place at `path`.
    fn at(path: &str) -> Persistent {
        Persistent {
            path: path.to_owned(),
            what: format!("the place at {path}"),
            dataset: None,
        }
    }

    #[test]
    fn a_path_reaches_a_place_at_it_or_below_it_and_above_it_only_acting_below() {
        let image = image();
        let places = [at("/var/lib/kea"), at("/srv")];
        let reached = |path: &str, globs: bool, below: bool| {
            reaching(&image, path, (globs, below), &places)
                .first()
                .map(|place| place.path.clone())
        };
        assert_eq!(
            reached("/var/lib/kea", false, false).as_deref(),
            Some("/var/lib/kea")
        );
        assert_eq!(
            reached("/var/lib/kea/leases", false, false).as_deref(),
            Some("/var/lib/kea")
        );
        assert_eq!(reached("/srv", false, false).as_deref(), Some("/srv"));
        // Above it: only a line that acts below its path.
        assert_eq!(reached("/var/lib", false, false), None);
        assert_eq!(
            reached("/var/lib", false, true).as_deref(),
            Some("/var/lib/kea")
        );
        assert_eq!(reached("/", false, true).as_deref(), Some("/var/lib/kea"));
        assert_eq!(reached("/", false, false), None);
        // Beside it, never.
        assert_eq!(reached("/var/lib/keax", false, true), None);
        assert_eq!(reached("/run/kea", false, true), None);
    }

    #[test]
    fn a_pattern_or_a_machine_s_value_reaches_every_place_it_may_name() {
        let image = image();
        let places = [at("/var/log/journal"), at("/home/alice")];
        let reached =
            |path: &str, globs: bool| !reaching(&image, path, (globs, false), &places).is_empty();
        assert!(reached("/var/log/*", true));
        assert!(reached("/var/log/jour?al/x", true));
        assert!(reached("/var/log/[ij]ournal", true));
        assert!(reached("/home/[!b]*", true));
        assert!(!reached("/home/[!a]*", true));
        assert!(reached(&format!("/home/{UNKNOWN}/.config"), false));
        assert!(reached(&format!("/var/log/journal/{UNKNOWN}"), false));
        // A kind that does not glob names the path as it is written.
        assert!(!reached("/var/log/*", false));
    }

    #[test]
    fn links_and_parents_lead_where_the_kernel_leads() {
        let image = image();
        let places = [at("/srv"), at("/var/lib/kea")];
        let reached = |path: &str| {
            reaching(&image, path, (false, false), &places)
                .first()
                .map(|place| place.path.clone())
        };
        assert_eq!(reached("/data/x").as_deref(), Some("/srv"));
        assert_eq!(
            reached("/run/../var/lib/kea").as_deref(),
            Some("/var/lib/kea")
        );
        assert_eq!(reached("/var/run/kea"), None);
        let keep = LastComponent::Keep;
        assert_eq!(canonical(&image, "/var/run/x", false, keep), "/run/x");
        assert_eq!(canonical(&image, "/nowhere/../srv", false, keep), "/srv");
        assert_eq!(canonical(&image, "/run/*/../../srv", true, keep), "/srv");
        assert_eq!(canonical(&image, "/run/*/./x", true, keep), "/run/*/x");
        // A link as the last component is the line's own path, kept; a
        // mount point is where it leads.
        assert_eq!(canonical(&image, "/data", false, keep), "/data");
        assert_eq!(
            canonical(&image, "/data", false, LastComponent::Follow),
            "/srv"
        );
        // What is missing below a link is laid where the link leads.
        assert_eq!(canonical(&image, "/data/a/b/c", false, keep), "/srv/a/b/c");
        assert_eq!(reached("/data/missing/deeper").as_deref(), Some("/srv"));
    }

    #[test]
    fn a_path_reaching_more_than_one_place_names_each() {
        let image = image();
        let places = [at("/srv"), at("/srv/work"), at("/var/lib/kea")];
        let reached = |path: &str, globs: bool, below: bool| -> Vec<String> {
            reaching(&image, path, (globs, below), &places)
                .iter()
                .map(|place| place.path.clone())
                .collect()
        };
        assert_eq!(reached("/srv/work/x", false, false), ["/srv", "/srv/work"]);
        assert_eq!(
            reached("/", false, true),
            ["/srv", "/srv/work", "/var/lib/kea"]
        );
        assert_eq!(
            reached("/{srv,var/lib/kea}", true, false),
            ["/srv", "/var/lib/kea"]
        );
    }

    #[test]
    fn braces_are_alternatives_as_glob_brace_reads_them() {
        let image = image();
        let places = [at("/var/lib/kea"), at("/srv")];
        let reached = |path: &str| !reaching(&image, path, (true, false), &places).is_empty();
        assert!(reached("/var/lib/{dhcp,kea}"));
        assert!(reached("/{run,srv}/x"));
        assert!(reached("/var/lib/k{e{a,b},x}"));
        assert!(!reached("/var/lib/{dhcp,keax}"));
        // Escaped, never closed, or in a kind that does not glob: a
        // character of its own.
        assert!(!reached("/var/lib/\\{kea,x}"));
        assert!(!reached("/var/lib/{kea"));
        let unglobbed = reaching(&image, "/var/lib/{kea,x}", (false, false), &places);
        assert_eq!(unglobbed, Vec::<&Persistent>::new());
        let mut sorted = braced("/a{b,c{d,e}}f{}").expect("few");
        sorted.sort();
        assert_eq!(sorted, ["/abf", "/acdf", "/acef"]);
        assert_eq!(braced("/{a,b}/\\{c,d}").map(|paths| paths.len()), Some(2));
        // An escaped comma inside braces parts nothing.
        assert_eq!(braced("/{a\\,b,c}").map(|paths| paths.len()), Some(2));
        // Too many to read: everything below the part before them.
        let many = "/var/{a,b,c,d,e,f,g,h}{a,b,c,d,e,f,g,h}{a,b}";
        assert!(braced(many).is_none());
        assert!(reached(many));
        assert!(!reached("/run/{a,b,c,d,e,f,g,h}{a,b,c,d,e,f,g,h}{a,b}"));
    }

    #[test]
    fn a_class_never_closed_is_a_bracket_and_an_escape_a_character() {
        assert!(matches("[ab", "[ab", true));
        assert!(matches("a\\*", "a*", true));
        assert!(!matches("a\\*", "ab", true));
        assert!(matches("[]]x", "]x", true));
        assert!(matches("[a-c]", "b", true));
        assert!(!matches("[a-c]", "d", true));
        assert!(matches("[a-]", "-", true));
        assert!(matches("*.conf", "x.conf", true));
        assert!(!matches("*.conf", "x.con", true));
        assert!(matches("**", "", true));
        assert!(!matches("a", "", true));
        // Named classes, and an escape inside a class.
        assert!(matches("[[:lower:]]x", "ax", true));
        assert!(!matches("[[:lower:]]x", "Ax", true));
        assert!(matches("[[:digit:][:upper:]]", "7", true));
        assert!(matches("[![:digit:]]", "a", true));
        assert!(!matches("[[:nosuch:]]", "a", true));
        assert!(matches("[\\]]", "]", true));
        assert!(matches("[a\\-c]", "-", true));
        assert!(!matches("[a\\-c]", "b", true));
        assert!(!matches("[[:alpha:]]", "a", false));
        assert!(matches(&format!("[{UNKNOWN}]"), "q", true));
        // Every named class fnmatch knows, by a member and a stranger.
        for (class, member, stranger) in [
            ("alnum", "7", "-"),
            ("alpha", "a", "7"),
            ("blank", "\t", "a"),
            ("cntrl", "\u{1}", "a"),
            ("digit", "7", "a"),
            ("graph", "a", " "),
            ("lower", "a", "A"),
            ("print", " ", "\u{1}"),
            ("punct", "-", "a"),
            ("space", " ", "a"),
            ("upper", "A", "a"),
            ("xdigit", "f", "g"),
        ] {
            let pattern = format!("[[:{class}:]]");
            assert!(matches(&pattern, member, true), "{class}");
            assert!(!matches(&pattern, stranger, true), "{class}");
        }
        // `[:` never closed as a name: its characters are members.
        assert!(matches("[[:x]", ":", true));
        assert!(matches("[[:x]", "x", true));
        // A range's end escaped.
        assert!(matches("[a-\\c]", "b", true));
    }

    /// The machine `gw` of the text `source`, alone in its project.
    fn machine(source: &str) -> atomos_config::schema::Config {
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", source)
            .expect("the fixture reads")
    }

    #[test]
    fn a_machine_s_persistent_places_are_its_esp_its_datasets_and_its_mounts() {
        let image = image();
        let pooled = super::persistent(
            &machine(
                "target: vm\npools:\n  - name: data\n    capacity: 8GiB\n    disks: 1\n    \
                 mirrored: false\n    datasets: [{ name: work, path: /data/work }]\n",
            ),
            &image,
        );
        assert_eq!(pooled[0], at_named("/efi", "the ESP", None));
        // Mounted where the image's link leads: /data is /srv.
        assert!(
            pooled.contains(&at_named(
                "/srv/work",
                "the dataset data/work",
                Some("data/work")
            )),
            "{pooled:#?}"
        );
        assert!(pooled.iter().all(|place| place.path.starts_with('/')));
        let mounted = super::persistent(
            &machine("mounts:\n  - path: /scratch\n    label: scratch\n"),
            &image,
        );
        assert_eq!(
            mounted,
            [
                at_named("/efi", "the ESP", None),
                at_named(
                    "/scratch",
                    "the filesystem `mounts` mounts at /scratch",
                    None
                )
            ]
        );
    }

    /// The place at `path`, `what`, of `dataset`.
    fn at_named(path: &str, what: &str, dataset: Option<&str>) -> Persistent {
        Persistent {
            path: path.to_owned(),
            what: what.to_owned(),
            dataset: dataset.map(str::to_owned),
        }
    }

    /// A component of letters.
    fn name() -> impl Strategy<Value = String> {
        "[a-z]{1,6}"
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Metamorphic over the place: the same path reaches a place exactly
        /// where it is at or below it, wherever the place stands.
        #[test]
        fn a_path_reaches_a_place_exactly_where_it_lies_at_or_below_it(
            place in proptest::collection::vec(name(), 1..4),
            rest in proptest::collection::vec(name(), 0..3),
            beside in name(),
        ) {
            let image = Rootfs::seeded(BTreeMap::new()).expect("an empty tree");
            let places = [at(&format!("/{}", place.join("/")))];
            let below = format!("/{}", place.iter().chain(&rest).cloned().collect::<Vec<_>>().join("/"));
            prop_assert!(!reaching(&image, &below, (false, false), &places).is_empty());
            let mut apart = place.clone();
            let last = apart.len() - 1;
            apart[last] = format!("{}{beside}", apart[last]);
            let apart = format!("/{}", apart.join("/"));
            prop_assert!(reaching(&image, &apart, (false, false), &places).is_empty());
            // The same, said as a pattern that names it: a class of its
            // first letter, a star for the rest, or braces around it.
            let first = place[0].chars().next().unwrap_or('a');
            let mut classed = place.clone();
            classed[0] = format!("[{first}]{}", &place[0][1..]);
            let classed = format!("/{}", classed.iter().chain(&rest).cloned().collect::<Vec<_>>().join("/"));
            prop_assert!(!reaching(&image, &classed, (true, false), &places).is_empty());
            let starred = format!("/{}*", place.join("/"));
            prop_assert!(!reaching(&image, &starred, (true, false), &places).is_empty());
            let alternatives = format!("/{{{beside}x,{}}}", place.join("/"));
            prop_assert!(!reaching(&image, &alternatives, (true, false), &places).is_empty());
            // Above it, only where it acts below.
            if place.len() > 1 {
                let above = format!("/{}", place[..place.len() - 1].join("/"));
                prop_assert!(reaching(&image, &above, (false, false), &places).is_empty());
                prop_assert_eq!(reaching(&image, &above, (false, true), &places).len(), 1);
            }
        }
    }
}
