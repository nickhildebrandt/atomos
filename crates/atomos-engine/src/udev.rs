// SPDX-License-Identifier: Apache-2.0

//! udev's rules as a finished image holds them, read for what they start:
//! the programs each rule runs (`RUN`, `RUN{program}`, `PROGRAM`,
//! `IMPORT{program}`) and the units it
//! asks systemd to start with a device (`ENV{SYSTEMD_WANTS}`), as udev(7)
//! and systemd.device(5) say -- read by the audit ([`crate::audit`]).
//!
//! The files are udev's, in its order: of each name, the first along its
//! directories, a link there to `/dev/null` masking the name. A line is
//! read as udev's `rule_line_parse` reads it -- continued past a
//! backslash at its end, a comment from a `#` at its beginning, its pairs
//! a key, an attribute in braces, an operator and a value in double
//! quotes, apart by commas and blanks or by nothing -- and a line udev would not
//! read whole it skips with a warning, so nothing of it runs: skipped here
//! the same. A value's words are split as udev splits a command, at blanks
//! outside quotes; a program named without a path is one of udev's own
//! directory, where udev runs it from.

use atomos_modulekit::rootfs::Rootfs;

use crate::units::started::{Command, followed};

/// Where udev reads its rules, in its order: a file in an earlier one
/// hides one of the same name in a later (udev(7), "Rules Files"); `/run`
/// is no image's.
pub(crate) const DIRECTORIES: [&str; 4] = [
    "etc/udev/rules.d/",
    "usr/local/lib/udev/rules.d/",
    "usr/lib/udev/rules.d/",
    "lib/udev/rules.d/",
];

/// Where udev finds a program a rule names without a path.
const OWN_PROGRAMS: &str = "/usr/lib/udev/";

/// What a file of rules starts.
#[derive(Debug, PartialEq, Eq, Default)]
pub(crate) struct Starts {
    /// The file, as the image keys it with a leading slash.
    pub(crate) path: String,
    /// Each command a rule runs.
    pub(crate) runs: Vec<Command>,
    /// Each unit a rule asks systemd to start with its device.
    pub(crate) wants: Vec<String>,
}

/// What every file of rules in `image` starts ([`Starts`]), in the order of
/// their names.
pub(crate) fn rules(image: &Rootfs) -> Vec<Starts> {
    let mut files: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for directory in DIRECTORIES {
        for (path, _) in image.under(directory) {
            let name = path.get(directory.len()..).unwrap_or_default();
            if name.contains('/')
                || std::path::Path::new(name)
                    .extension()
                    .is_none_or(|extension| extension != "rules")
            {
                continue;
            }
            files.entry(name).or_insert(path);
        }
    }
    files
        .into_values()
        .filter_map(|path| {
            let mut read = read(&String::from_utf8_lossy(followed(image, path)?));
            read.path = format!("/{path}");
            Some(read)
        })
        .collect()
}

/// What the rules of `text` start, as udev reads them ([`self`]); its
/// path left empty.
pub(crate) fn read(text: &str) -> Starts {
    let mut out = Starts::default();
    for line in lines(text) {
        let Some(pairs) = pairs(&line) else {
            continue;
        };
        for Pair {
            key,
            attribute,
            operator,
            value,
        } in pairs
        {
            let assigns = !matches!(operator, "==" | "!=" | "-=");
            match (key.as_str(), attribute.as_deref()) {
                // What a rule runs: after the event (`RUN`), or as it
                // matches and to import what it prints, whatever the
                // operator (`PROGRAM`, `IMPORT{program}`).
                ("RUN", None | Some("program")) if assigns => {
                    out.runs
                        .push(command(&key, attribute.as_deref(), operator, &value));
                }
                ("PROGRAM", None) | ("IMPORT", Some("program")) => {
                    out.runs
                        .push(command(&key, attribute.as_deref(), operator, &value));
                }
                ("ENV", Some("SYSTEMD_WANTS")) if assigns => {
                    out.wants
                        .extend(value.split_whitespace().map(str::to_owned));
                }
                _ => {}
            }
        }
    }
    out.runs.retain(|command| !command.words.is_empty());
    out
}

/// The command the pair `key{attribute}operator"value"` runs, as udev
/// runs it: its words ([`words`]), a program named without a path one of
/// udev's own directory.
fn command(key: &str, attribute: Option<&str>, operator: &str, value: &str) -> Command {
    let mut words = words(value);
    if let Some(program) = words.first_mut()
        && !program.contains('/')
    {
        *program = format!("{OWN_PROGRAMS}{program}");
    }
    let attribute = attribute.map_or_else(String::new, |attribute| format!("{{{attribute}}}"));
    Command {
        said: format!("{key}{attribute}{operator}\"{value}\""),
        words,
    }
}

/// The lines of rules `text` holds, each whole, as udev's
/// `udev_rules_parse_file` reads them: a line that ends in a backslash
/// goes on in the next, its blanks at the front taken off; a comment is
/// none, within a continued line too; a blank line ends one; and one still
/// continued at the file's end is skipped.
fn lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut continued: Option<String> = None;
    for line in crate::units::reader::read_lines(text) {
        let line = line.trim_start();
        if line.starts_with('#') {
            continue;
        }
        let mut whole = continued.take().unwrap_or_default();
        whole.push_str(line);
        if let Some(rest) = whole.strip_suffix('\\') {
            continued = Some(rest.to_owned());
        } else if !whole.is_empty() {
            out.push(whole);
        }
    }
    out
}

/// One pair of a rule: `KEY{attribute}operator"value"`.
struct Pair {
    key: String,
    attribute: Option<String>,
    operator: &'static str,
    value: String,
}

/// The operators udev knows, the longer first.
const OPERATORS: [&str; 6] = ["==", "!=", "+=", "-=", ":=", "="];

/// The pairs of `line`, or none where udev would not read it whole.
fn pairs(line: &str) -> Option<Vec<Pair>> {
    let mut out = Vec::new();
    let mut rest =
        line.trim_start_matches(|character: char| character == ',' || character.is_whitespace());
    while !rest.is_empty() {
        let key_end =
            rest.find(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))?;
        if key_end == 0 {
            return None;
        }
        let key = rest[..key_end].to_owned();
        rest = &rest[key_end..];
        let attribute = match rest.strip_prefix('{') {
            Some(inside) => {
                let end = inside.find('}')?;
                rest = &inside[end + 1..];
                Some(inside[..end].to_owned())
            }
            None => None,
        };
        rest = rest.trim_start();
        let operator = OPERATORS
            .into_iter()
            .find(|operator| rest.starts_with(operator))?;
        rest = rest[operator.len()..].trim_start();
        // `e"..."` takes C's escapes in the value; `i"..."` matches it
        // whatever its case (udev 254), its value read as the plain form's.
        let escaped = rest.starts_with("e\"");
        if let Some(after) = rest.strip_prefix(['e', 'i'])
            && after.starts_with('"')
        {
            rest = after;
        }
        let inside = rest.strip_prefix('"')?;
        let (end, value) = if escaped {
            unescaped_value(inside)?
        } else {
            plain_value(inside)?
        };
        // What comes between two pairs is any run of commas and blanks,
        // none too: udev only warns of it as style (`udevadm verify`).
        rest = inside[end + 1..]
            .trim_start_matches(|character: char| character == ',' || character.is_whitespace());
        out.push(Pair {
            key,
            attribute,
            operator,
            value,
        });
    }
    Some(out)
}

/// The plain value that begins `inside`, after its opening quote, as udev
/// reads it: up to the first quote a backslash does not stand before, a
/// backslash before a quote taken off and every other one kept as it is.
/// Where its closing quote is in `inside`, and the value; none where the
/// line ends first.
fn plain_value(inside: &str) -> Option<(usize, String)> {
    let mut value = String::new();
    let mut characters = inside.char_indices().peekable();
    while let Some((at, character)) = characters.next() {
        match character {
            '"' => return Some((at, value)),
            '\\' if characters.peek().is_some_and(|(_, next)| *next == '"') => {
                characters.next();
                value.push('"');
            }
            _ => value.push(character),
        }
    }
    None
}

/// The value of `e"..."` that begins `inside`, after its opening quote, as
/// udev reads it: up to the first quote no backslash escapes, every escape
/// a pair, then C's escapes decoded as systemd's `cunescape` decodes them
/// ([`atomos_composition::escaping::unescaped`]). Where its closing quote is in
/// `inside`, and the value; none where the line ends first, or an escape
/// is none of C's -- udev skips such a line.
fn unescaped_value(inside: &str) -> Option<(usize, String)> {
    let mut characters = inside.char_indices();
    let end = loop {
        match characters.next()? {
            (at, '"') => break at,
            (_, '\\') => {
                characters.next()?;
            }
            _ => {}
        }
    };
    let mut bytes = Vec::new();
    let mut characters = inside.get(..end).unwrap_or_default().chars();
    while let Some(character) = characters.next() {
        if character == '\\' {
            bytes.extend(atomos_composition::escaping::unescaped(&mut characters).ok()?);
        } else {
            let mut buffer = [0; 4];
            bytes.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
        }
    }
    Some((end, String::from_utf8_lossy(&bytes).into_owned()))
}

/// The words of a command a rule runs, as udev splits it
/// (`strv_split_full`, unquoting and keeping escapes): at blanks, a
/// stretch in single or double quotes one word, a backslash outside
/// single quotes keeping the character after it.
fn words(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        match (quote, character) {
            // A backslash outside single quotes keeps the character after
            // it as it is, a quote or a blank too, and is kept itself.
            (None | Some('"'), '\\') => {
                word.push(character);
                word.extend(characters.next());
                started = true;
            }
            (Some(open), _) if character == open => quote = None,
            (None, '\'' | '"') => {
                quote = Some(character);
                started = true;
            }
            (None, _) if character.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            _ => {
                word.push(character);
                started = true;
            }
        }
    }
    if started {
        out.push(word);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Starts, read};

    /// The commands of `text`, each as its file says it and as its words.
    fn runs(text: &str) -> Vec<(String, Vec<String>)> {
        read(text)
            .runs
            .into_iter()
            .map(|command| (command.said, command.words))
            .collect()
    }

    /// Verifies: REQ-FIREWALL-216. A line is read as udev's
    /// `rule_line_parse` reads it.
    /// Technique: partition over the pairs' parts -- the key, the
    /// attribute, the operator, the value's prefix, quotes and escapes, the
    /// separators -- each part read whole and each broken. Oracle: udev(7)
    /// and systemd 257's `udev-rules.c`, a line it does not read whole
    /// skipped and nothing of it run.
    #[test]
    fn a_line_is_read_whole_as_udev_reads_it_or_not_at_all() {
        let ran = |line: &str| {
            runs(line)
                .into_iter()
                .map(|(_, words)| words)
                .collect::<Vec<_>>()
        };
        let words = |list: &[&str]| {
            vec![
                list.iter()
                    .map(|word| (*word).to_owned())
                    .collect::<Vec<_>>(),
            ]
        };
        // Read whole: separators of any run of commas and blanks, before a
        // pair too, or none; the prefixes `e` and `i`; an escaped quote; a quoted
        // word of the command; a backslash before anything else kept.
        for (line, expected) in [
            ("RUN+=\"/bin/x a\"", words(&["/bin/x", "a"])),
            (" ,, KERNEL==\"lan\" ,RUN+=\"/bin/x\"", words(&["/bin/x"])),
            ("KERNEL==\"lan\"\tRUN+=\"/bin/x\"", words(&["/bin/x"])),
            ("RUN += e\"/bin/x\"", words(&["/bin/x"])),
            ("NAME==i\"LAN\", RUN+=\"/bin/x\"", words(&["/bin/x"])),
            ("RUN+=\"/bin/x \\\"a b\\\"\"", words(&["/bin/x", "a b"])),
            ("KERNEL==\"lan\"RUN+=\"/bin/x\"", words(&["/bin/x"])),
            ("RUN+=\"/bin/x 'a  b' c\"", words(&["/bin/x", "a  b", "c"])),
            // Blanks before the first word and a run of them between two.
            ("RUN+=\" /bin/x  a\"", words(&["/bin/x", "a"])),
            ("RUN+=\"/bin/x a\\\\b\"", words(&["/bin/x", "a\\\\b"])),
            ("RUN+=\"x\"", words(&["/usr/lib/udev/x"])),
            // Plain, a backslash before a backslash is kept and the second
            // still escapes the quote after it: the value goes on.
            (
                "RUN+=\"/usr/sbin/ip link set lan up \\\\\" x\"",
                words(&["/usr/sbin/ip", "link", "set", "lan", "up", "\\\"", "x"]),
            ),
            // A backslash before a quote in a command keeps it from
            // opening one.
            (
                "RUN+=\"/usr/sbin/ip link set %k alias \\' up\"",
                words(&["/usr/sbin/ip", "link", "set", "%k", "alias", "\\'", "up"]),
            ),
            // `e`: C's escapes decoded, a backslash's pair whatever it is.
            (
                "RUN+=e\"/usr/sbin/ip\\x20link\\sset\\040lan\\u0020up\"",
                words(&["/usr/sbin/ip", "link", "set", "lan", "up"]),
            ),
            ("RUN+=e\"/bin/x\\\\\", KERNEL==\"a\"", words(&["/bin/x\\"])),
            ("RUN+=e\"/bin/x \\\"a b\\\"\"", words(&["/bin/x", "a b"])),
        ] {
            assert_eq!(ran(line), expected, "{line}");
        }
        // Not read whole: no key, no operator, an attribute or a value
        // never closed, no quote, a key after a value with no operator, a
        // backslash at the end, an escape that is none of C's.
        for line in [
            "=\"x\", RUN+=\"/bin/x\"",
            "RUN",
            "RUN{program+=\"/bin/x\"",
            "RUN~\"/bin/x\"",
            "RUN+=/bin/x",
            "RUN+=\"/bin/x",
            "RUN+=\"/bin/x\"a",
            "RUN+=\"/bin/x\\",
            "RUN+=\"/bin/x\", KERNEL",
            "RUN+=e\"/bin/\\q\"",
            "RUN+=e\"/bin/x\\\"",
            "RUN+=e\"/bin/x\\",
        ] {
            assert!(ran(line).is_empty(), "{line}");
        }
        // How a pair is said again, beside its words.
        assert_eq!(
            runs("RUN{program}+=\"x \\\"y\\\"\"")[0].0,
            "RUN{program}+=\"x \"y\"\""
        );
    }

    /// Verifies: REQ-FIREWALL-216. A file is read as udev reads its lines.
    /// Technique: example-based. Oracle: udev(7), "Rules Files", and
    /// systemd 257's `udev_rules_parse_file` -- a comment, within a
    /// continued line too; a blank line, which ends one; a line continued
    /// past a backslash, its blanks at the front taken off; one continued
    /// at the file's end, skipped; the units a rule wants.
    #[test]
    fn the_lines_of_a_file_are_udev_s() {
        let read = read(
            "# RUN+=\"/bin/not\"\n\n   \nKERNEL==\"lan\", \\\n  RUN+=\"/bin/x\"\n\
             ENV{SYSTEMD_WANTS}+=\"a.service b@%k\", ENV{SYSTEMD_WANTS}==\"c\"\n\
             RUN+=\"/usr/sbin/ip link \\\n# a comment\nset lan up\"\n\
             RUN+=\"/bin/ended\", \\\n\nRUN+=\"/bin/last\" \\",
        );
        let Starts { path, runs, wants } = read;
        assert_eq!(path, "");
        assert_eq!(wants, ["a.service", "b@%k"]);
        let words: Vec<Vec<String>> = runs.into_iter().map(|run| run.words).collect();
        assert_eq!(
            words,
            [
                vec!["/bin/x".to_owned()],
                ["/usr/sbin/ip", "link", "set", "lan", "up"]
                    .map(str::to_owned)
                    .to_vec(),
                vec!["/bin/ended".to_owned()],
            ]
        );
    }

    /// Verifies: REQ-FIREWALL-216. What the reader reads whole is what udev
    /// reads whole. Technique: partition over the parts udev's reading
    /// turns on -- a value's end and what follows it, its escapes plain and
    /// `e`, a key's characters, a comment or a blank line in a continued
    /// line, a line continued at the file's end -- each a file of one rule
    /// that runs a program and nothing else that could be refused. Oracle:
    /// systemd 257's `udevadm verify`, which reads a file as udev does and
    /// fails where it skips a line; the reader runs the program where udev
    /// reads it whole.
    #[test]
    #[ignore = "an oracle: needs the pinned udevadm, and the mechanism stage runs it"]
    fn udevadm_verify_reads_a_line_whole_where_the_reader_does() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut differing = Vec::new();
        for (case, (text, whole)) in [
            ("RUN+=\"/bin/x\"\n", true),
            (" ,, KERNEL==\"a\" ,RUN+=\"/bin/x\"\n", true),
            ("KERNEL==\"a\"\tRUN += \"/bin/x\"\n", true),
            ("RUN{program}+=\"/bin/x\"\n", true),
            ("RUN+=\"/bin/x \\\\\" y\"\n", true),
            ("RUN+=e\"/bin/x\\\\\", KERNEL==\"a\"\n", true),
            ("RUN+=e\"/bin/x\\x20y\"\n", true),
            ("KERNEL==\"a\", \\\n# a comment\nRUN+=\"/bin/x\"\n", true),
            ("RUN+=\"/bin/x\", \\\n\n", true),
            ("RUN+=\"/bin/x\"a\n", false),
            ("RUN+=\"/bin/x\"KERNEL==\"a\"\n", true),
            ("RUN+=\"/bin/x\n", false),
            ("RUN+=e\"/bin/\\q\"\n", false),
            ("RUN.x+=\"/bin/x\"\n", false),
            ("RUN+=/bin/x\n", false),
            ("RUN+=\"/bin/x\" \\\n", false),
        ]
        .into_iter()
        .enumerate()
        {
            let path = directory.path().join(format!("{case}.rules"));
            std::fs::write(&path, text).expect("written");
            let out = atomos_testkit::run::pinned("udevadm")
                .args(["verify", "--no-style", "--no-summary"])
                .arg(&path)
                .output()
                .expect("udevadm runs");
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            let read_whole = !read(text).runs.is_empty();
            if out.status.success() != whole || read_whole != whole {
                differing.push(format!(
                    "{text:?}: expected {whole}, udevadm {}, the reader {read_whole}: {said}",
                    out.status.success()
                ));
            }
        }
        assert!(differing.is_empty(), "{}", differing.join("\n"));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever a file says, it is read, never with a panic; every
        /// command read runs a program by its path, as udev runs it; and
        /// the same lines made comments start nothing.
        #[test]
        fn any_rules_are_read_and_their_programs_have_paths(
            text in "(\\PC|\n|\\\\|\"|,|=|\\{|\\}|RUN\\+=|PROGRAM==|ENV\\{SYSTEMD_WANTS\\}=){0,60}",
        ) {
            let said = read(&text);
            for command in &said.runs {
                proptest::prop_assert!(
                    command.words.first().is_some_and(|program| program.contains('/')),
                    "{command:?}"
                );
            }
            let commented = text.split('\n').fold(String::new(), |mut out, line| {
                out.push('#');
                out.push_str(&line.replace('\\', "/"));
                out.push('\n');
                out
            });
            proptest::prop_assert_eq!(read(&commented), Starts::default());
        }
    }
}
