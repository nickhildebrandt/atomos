// SPDX-License-Identifier: Apache-2.0

//! The units a finished image starts, as far as its files say: what
//! systemd may start on any boot of it, and what that starts in turn
//! (systemd.unit(5), systemd.special(7)).
//!
//! A unit is started where a link in a unit's `.wants`, `.requires` or
//! `.upholds` directory names it -- of either directory, the image's
//! presets' links and a package's own alike, whatever the unit the
//! directory is of -- and where a link of another name stands for it, an
//! alias: `default.target`, the name a bus starts a service by. What it
//! names in `Wants=`, `Requires=`, `BindsTo=`, `Upholds=`, `OnFailure=` or
//! `OnSuccess=` is started with it, a drop-in's over a device as the
//! device appears; a socket starts its service, a timer
//! and a path unit theirs; a command of it that asks `systemctl` to start
//! a unit starts that one; and a bus starts the service a file of its
//! system services names, or runs that file's program itself. Beside them,
//! whoever reads the image -- udev's rules ([`crate::udev`]) -- hands in
//! the units it starts and the commands it runs.
//!
//! Over-approximated on purpose: a link in the directory of a target no
//! boot reaches is read as starting what it names, and an alias as asked
//! for. A unit is started by what its files say, never by an
//! administrator's hand.

use std::collections::{BTreeMap, BTreeSet};

use atomos_modulekit::preset::split_instance;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_unit_file::BLANKS;
use atomos_unit_file::specifier::{UNKNOWN, Unit};

use super::reader::file_name;
use super::{Loaded, SHIPPED, STARTS, WRITTEN, loaded, yes};

/// The settings of a unit's `[Unit]` section that start the units they
/// name with it (systemd.unit(5)). `Requisite=` starts none, and ordering
/// starts nothing.
const STARTING: [&str; 6] = [
    "Wants",
    "Requires",
    "BindsTo",
    "Upholds",
    "OnFailure",
    "OnSuccess",
];

/// The directories of a unit whose links start what they name with it.
const STARTING_DIRECTORIES: [&str; 3] = [".wants/", ".requires/", ".upholds/"];

/// The kinds of unit read, each with its own section: a target has none.
const KINDS: [(&str, &str); 5] = [
    ("service", "Service"),
    ("socket", "Socket"),
    ("target", "Target"),
    ("timer", "Timer"),
    ("path", "Path"),
];

/// Where the system bus finds the services it starts on demand, its
/// standard directories (the D-Bus specification, "Message Bus Starting
/// Services", `<standard_system_servicedirs/>`); `/run` is no image's.
const BUS_SERVICES: [&str; 3] = [
    "usr/local/share/dbus-1/system-services/",
    "usr/share/dbus-1/system-services/",
    "lib/dbus-1/system-services/",
];

/// How many links an alias is followed through to its unit, as systemd's
/// own bound on a chain of aliases.
const LINKS_FOLLOWED: usize = 8;

/// The verbs of `systemctl` that start the units they name (systemctl(1));
/// `enable` and `reenable` only with `--now`.
const STARTING_VERBS: [&str; 6] = [
    "start",
    "restart",
    "try-restart",
    "reload-or-restart",
    "try-reload-or-restart",
    "isolate",
];

/// The kinds of unit systemd knows (systemd.unit(5)): a name that ends in
/// none is a service's to `systemctl` and udev.
const UNIT_KINDS: [&str; 11] = [
    "service",
    "socket",
    "target",
    "timer",
    "path",
    "mount",
    "automount",
    "swap",
    "device",
    "slice",
    "scope",
];

/// A command something runs: as its file says it, and its words, its
/// program first.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Command {
    /// The setting that runs it, as its file says it: `ExecStart=...`,
    /// `RUN+="..."`, `Exec=...`.
    pub(crate) said: String,
    /// Its words, as the program is handed them.
    pub(crate) words: Vec<String>,
}

/// The words that part a shell's simple commands.
const SHELL_SEPARATORS: [&str; 5] = [";", "&&", "||", "|", "&"];

/// What a started unit runs.
pub(crate) struct Runs {
    /// Its name as it is started: an instance's own, or its template's
    /// where only the machine names the instance ([`normal`]).
    pub(crate) name: String,
    /// Its file as systemd loads it, an instance's its template's.
    pub(crate) file: Loaded,
    /// Each command its `Exec*` settings run ([`commands`]).
    pub(crate) commands: Vec<Command>,
}

/// The units of an image, by name, each kind's loaded once.
struct Units {
    /// Each unit's file as systemd loads it, by its file's name.
    loaded: BTreeMap<String, (Loaded, &'static str)>,
}

impl Units {
    fn of(image: &Rootfs) -> Self {
        let mut out = BTreeMap::new();
        for (kind, section) in KINDS {
            for unit in loaded(image, kind, section) {
                let name = file_name(&unit.path).to_owned();
                out.insert(name, (unit, kind));
            }
        }
        Self { loaded: out }
    }

    /// The unit `name` is loaded from: its own file, or its template's.
    fn get(&self, name: &str) -> Option<&(Loaded, &'static str)> {
        self.loaded.get(name).or_else(|| {
            let (template, _) = split_instance(name)?;
            self.loaded.get(&template)
        })
    }
}

/// Every service and socket `image` starts ([`self`]), each with the
/// commands it runs, in the order of their names; `starting` the units
/// something else that reads the image starts.
pub(crate) fn started(image: &Rootfs, starting: &[String]) -> Vec<Runs> {
    let units = Units::of(image);
    let mut asked: Vec<String> = roots(image);
    asked.extend(starting.iter().cloned());
    let mut seen: BTreeSet<String> = BTreeSet::new();
    // The files whose dependencies are asked already: an instance's are
    // its template's, words with a specifier read as the template they
    // name ([`normal`]), so a template's thousand instances ask them once.
    let mut depended: BTreeSet<String> = BTreeSet::new();
    let mut out: BTreeMap<String, Runs> = BTreeMap::new();
    while let Some(name) = asked.pop() {
        let Some(name) = resolved(image, &name) else {
            continue;
        };
        if !seen.insert(name.clone()) {
            continue;
        }
        let Some((unit, kind)) = units.get(&name) else {
            continue;
        };
        if depended.insert(unit.path.clone()) {
            for key in STARTING {
                asked.extend(
                    unit.unit
                        .dependencies(key)
                        .into_iter()
                        .map(|word| normal(&word))
                        .filter(|name| !seen.contains(name)),
                );
            }
        }
        let stem = name
            .rsplit_once('.')
            .map_or(name.as_str(), |(stem, _)| stem);
        match *kind {
            // A socket that accepts starts its template's instances, of
            // the name before the socket's own instance (systemd.socket(5)).
            "socket" => asked.push(
                unit.service
                    .last("Service")
                    .filter(|service| !service.is_empty())
                    .map_or_else(
                        || {
                            if unit.service.last("Accept").is_some_and(yes) {
                                let prefix =
                                    stem.split_once('@').map_or(stem, |(prefix, _)| prefix);
                                format!("{prefix}@.service")
                            } else {
                                format!("{stem}.service")
                            }
                        },
                        str::to_owned,
                    ),
            ),
            "timer" | "path" => asked.push(
                unit.service
                    .last("Unit")
                    .filter(|started| !started.is_empty())
                    .map_or_else(|| format!("{stem}.service"), str::to_owned),
            ),
            _ => {}
        }
        if matches!(*kind, "service" | "socket") {
            let commands = commands(unit, &name);
            let instance = split_instance(&name).and_then(|(_, instance)| instance);
            asked.extend(
                commands
                    .iter()
                    .flat_map(|command| asks_to_start(&command.words))
                    .map(|asked| of_its_own(asked, instance)),
            );
            out.insert(
                name.clone(),
                Runs {
                    name,
                    file: unit.clone(),
                    commands,
                },
            );
        }
    }
    out.into_values().collect()
}

/// The unit `asked` as an instance's command asks for it, the instance
/// `instance`: an instance of another name read as its template. A
/// command's words are the instance's, its specifiers filled in, so a
/// template whose command starts an instance named after its own --
/// `x@%i0` -- would name a new instance each time; an instance's name is
/// kept only as the image says it -- a link, a unit not an instance -- or
/// as the instance itself is named, and so the units read are finite.
fn of_its_own(asked: String, instance: Option<&str>) -> String {
    match (instance, split_instance(&asked)) {
        (Some(own), Some((template, Some(other)))) if other != own => template,
        _ => asked,
    }
}

/// The units the links of `image` start: every link in a starting
/// directory of a unit, by its name, and every alias, by the name it
/// stands for.
fn roots(image: &Rootfs) -> Vec<String> {
    let mut out = Vec::new();
    for directory in [WRITTEN, SHIPPED] {
        for (path, entry) in image.under(directory) {
            let rest = path.get(directory.len()..).unwrap_or_default();
            match rest.split_once('/') {
                Some((owner, name)) if !name.contains('/') => {
                    if STARTING_DIRECTORIES
                        .iter()
                        .any(|suffix| format!("{owner}/").ends_with(suffix))
                    {
                        out.push(name.to_owned());
                    }
                }
                None => {
                    if let Content::Symlink(target) = &entry.content
                        && file_name(target) != rest
                    {
                        out.push(rest.to_owned());
                    }
                }
                Some(_) => {}
            }
        }
    }
    out.extend(
        bus_services(image)
            .into_iter()
            .filter_map(|(_, started, _)| started),
    );
    out.extend(by_devices(image));
    out
}

/// The units a device starts as it appears: what a drop-in over a
/// device's unit -- which has no file of its own -- names in its
/// [`STARTING`] settings, `Upholds=` the update receiver's socket on its
/// card among them. Every device read as one that may appear.
fn by_devices(image: &Rootfs) -> Vec<String> {
    let mut out = Vec::new();
    for directory in [WRITTEN, SHIPPED] {
        for (path, _) in image.under(directory) {
            let rest = path.get(directory.len()..).unwrap_or_default();
            let Some((device, file)) = rest.split_once('/') else {
                continue;
            };
            if !device.ends_with(".device.d")
                || file.contains('/')
                || std::path::Path::new(file)
                    .extension()
                    .is_none_or(|extension| extension != "conf")
            {
                continue;
            }
            // A drop-in that is a link is read where it leads; one masked
            // (to `/dev/null`) starts nothing.
            let Some(contents) = followed(image, path) else {
                continue;
            };
            let contents = String::from_utf8_lossy(contents);
            out.extend(
                super::lines_of(path, &contents, "Unit", super::Read::After)
                    .into_iter()
                    .filter(|line| STARTING.contains(&line.key.as_str()))
                    .flat_map(|line| super::unit_names(&line.value))
                    .map(|word| normal(&word)),
            );
        }
    }
    out
}

/// Each file of a bus's system services in `image`: its path, as the
/// image keys it with a leading slash; the service it has systemd start
/// (`SystemdService=`), where it names one; and the command it runs
/// itself where it names none (`Exec=`), its words split as a shell
/// splits them, as the bus does (`_dbus_shell_parse_argv`), each simple
/// command of it ([`simple_commands`]). Every directory the bus reads
/// ([`BUS_SERVICES`]), every file of each; a file that is a link is read
/// where it leads ([`followed`]).
pub(crate) fn bus_services(image: &Rootfs) -> Vec<(String, Option<String>, Vec<Command>)> {
    let mut out = Vec::new();
    for (path, _) in BUS_SERVICES
        .into_iter()
        .flat_map(|directory| image.under(directory))
    {
        let Some(contents) = followed(image, path) else {
            continue;
        };
        let text = String::from_utf8_lossy(contents);
        // A key's value, blanks around the `=` taken off as the bus's
        // reader of desktop-entry files takes them; the last that says
        // anything.
        let said = |key: &str| {
            text.lines()
                .filter_map(|line| line.split_once('='))
                .filter(|(name, _)| name.trim() == key)
                .map(|(_, value)| value.trim())
                .rfind(|value| !value.is_empty())
        };
        let started = said("SystemdService").map(normal);
        let runs = match (&started, said("Exec")) {
            (None, Some(line)) => simple_commands(line)
                .into_iter()
                .map(|words| Command {
                    said: format!("Exec={line}"),
                    words,
                })
                .collect(),
            _ => Vec::new(),
        };
        out.push((format!("/{path}"), started, runs));
    }
    out
}

/// The contents of the file at `path` in `image`, as the image keys it,
/// a link followed where it leads -- to an absolute path, or one beside
/// it, `..` and `.` read as the kernel reads them -- through at most
/// [`LINKS_FOLLOWED`] links, and a hard link to its file: none where it is
/// a link to `/dev/null`, which masks it, leads nowhere the image has a
/// file, or is no file.
pub(crate) fn followed<'a>(image: &'a Rootfs, path: &str) -> Option<&'a [u8]> {
    let mut path = path.to_owned();
    for _ in 0..=LINKS_FOLLOWED {
        let joined = match &image.entries().get(&path)?.content {
            Content::File(contents) => return Some(contents),
            Content::HardLink(file) => file.clone(),
            Content::Symlink(target) if target != "/dev/null" => {
                let beside = path.rsplit_once('/').map_or("", |(directory, _)| directory);
                target
                    .strip_prefix('/')
                    .map_or_else(|| format!("{beside}/{target}"), str::to_owned)
            }
            Content::Symlink(_) | Content::Directory => return None,
        };
        let mut parts: Vec<&str> = Vec::new();
        for part in joined.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                _ => parts.push(part),
            }
        }
        path = parts.join("/");
    }
    None
}

/// The name systemd loads the unit `name` by, its aliases followed in
/// both unit directories; none where it is masked, or a link leads
/// nowhere the image has a unit.
fn resolved(image: &Rootfs, name: &str) -> Option<String> {
    let mut name = name.to_owned();
    for _ in 0..LINKS_FOLLOWED {
        let found = [WRITTEN, SHIPPED].into_iter().find_map(|directory| {
            image
                .entries()
                .get(&format!("{directory}{name}"))
                .map(|entry| &entry.content)
        });
        match found {
            Some(Content::Symlink(target)) if target == "/dev/null" => return None,
            Some(Content::Symlink(target)) if file_name(target) != name => {
                file_name(target).clone_into(&mut name);
            }
            _ => return Some(name),
        }
    }
    None
}

/// A unit's name as systemd completes it: a name without a kind a
/// service's (`systemctl`, `SYSTEMD_WANTS`), and one an instance only the
/// machine names -- a variable, udev's `%k` -- its template's.
pub(crate) fn normal(word: &str) -> String {
    let named = if UNIT_KINDS.iter().any(|kind| {
        word.strip_suffix(kind)
            .is_some_and(|stem| stem.ends_with('.'))
    }) {
        word.to_owned()
    } else {
        format!("{word}.service")
    };
    match named.split_once('@') {
        Some((prefix, rest)) if rest.contains(['%', '$', UNKNOWN]) => {
            let kind = rest.rsplit_once('.').map_or("service", |(_, kind)| kind);
            format!("{prefix}@.{kind}")
        }
        _ => named,
    }
}

/// Every command the `Exec*` settings of `unit`, started as `name`, run,
/// as systemd reads them: an empty assignment takes back every one before
/// it, a line systemd does not read as written runs nothing, and a line a
/// shell runs (`|`) is each of its simple commands, split at the words
/// `;`, `&&`, `||`, `|` and `&`.
pub(crate) fn commands(unit: &Loaded, name: &str) -> Vec<Command> {
    let named = Unit {
        name: Some(name.to_owned()),
        system: true,
    };
    let mut out = Vec::new();
    for key in STARTS {
        let mut values: Vec<&str> = Vec::new();
        for value in unit.service.assigned(key) {
            if value.trim_matches(BLANKS).is_empty() {
                values.clear();
            } else {
                values.push(value);
            }
        }
        for value in values {
            let Ok(read) = atomos_unit_file::command::commands(value, &named) else {
                continue;
            };
            for command in read {
                let simple: Vec<Vec<String>> = if command.prefixes.contains('|') {
                    command
                        .words
                        .split(|word| SHELL_SEPARATORS.contains(&word.as_str()))
                        .filter(|words| !words.is_empty())
                        .map(<[String]>::to_vec)
                        .collect()
                } else {
                    vec![command.words]
                };
                out.extend(simple.into_iter().map(|words| Command {
                    said: format!("{key}={value}"),
                    words,
                }));
            }
        }
    }
    out
}

/// The units a command asks `systemctl` to start, as `systemctl` names
/// them: in each of its simple commands -- parted at the words `;`, `&&`,
/// `||`, `|` and `&` -- wherever `systemctl` is among its words, up to the
/// command's end; and in a word that holds a script -- a shell's `-c`,
/// `env -S` -- each of the script's simple commands ([`simple_commands`]).
pub(crate) fn asks_to_start(words: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for command in words.split(|word| SHELL_SEPARATORS.contains(&word.as_str())) {
        if let Some(at) = command
            .iter()
            .position(|word| file_name(word) == "systemctl")
        {
            out.extend(asked_of_systemctl(
                command.get(at + 1..).unwrap_or_default(),
            ));
        }
        // A word a script is read for its commands: each of its words is
        // shorter than the word, so the reading ends.
        for word in command {
            if word.contains(|character: char| {
                character.is_whitespace() || SCRIPT_SEPARATORS.contains(character)
            }) {
                for inner in simple_commands(word) {
                    out.extend(asks_to_start(&inner));
                }
            }
        }
    }
    out
}

/// The characters that part a shell's simple commands outside quotes:
/// `;`, `&`, `|`, a line's end, and the parentheses and backquotes of a
/// subshell or a command's substitution (`$(...)`).
const SCRIPT_SEPARATORS: &str = ";&|\n()`";

/// The simple commands of a shell's `script`, each its words, as sh(1)
/// splits them: at the characters of [`SCRIPT_SEPARATORS`] and at blanks,
/// none of them within quotes; the quotes taken off; a backslash outside
/// single quotes keeping the character after it as it is and taken off
/// itself -- within double quotes only before `$`, `` ` ``, `"`, `\` or a
/// line's end, and before a line's end taking both off. What a shell
/// expands is read as written. The one splitter of a script here: the
/// audit's judge of commands and [`asks_to_start`] read a script alike,
/// and a bus's `Exec=` (`_dbus_shell_parse_argv`, which parts no commands
/// at `;`, `&` or `|`) is read so too, as more commands to judge, never
/// fewer.
pub(crate) fn simple_commands(script: &str) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    let end_word = |word: &mut String, words: &mut Vec<String>, started: &mut bool| {
        if *started {
            words.push(std::mem::take(word));
            *started = false;
        }
    };
    let mut characters = script.chars();
    while let Some(character) = characters.next() {
        match (quote, character) {
            (Some(open), _) if character == open => quote = None,
            (None | Some('"'), '\\') => {
                match characters.next() {
                    Some('\n') => {}
                    Some(next) if quote.is_none() || "$`\"\\".contains(next) => word.push(next),
                    Some(next) => {
                        word.push('\\');
                        word.push(next);
                    }
                    None => word.push('\\'),
                }
                started = true;
            }
            (None, '\'' | '"') => {
                quote = Some(character);
                started = true;
            }
            (None, _) if SCRIPT_SEPARATORS.contains(character) => {
                end_word(&mut word, &mut words, &mut started);
                if !words.is_empty() {
                    out.push(std::mem::take(&mut words));
                }
            }
            (None, _) if character.is_whitespace() => {
                end_word(&mut word, &mut words, &mut started);
            }
            _ => {
                word.push(character);
                started = true;
            }
        }
    }
    end_word(&mut word, &mut words, &mut started);
    if !words.is_empty() {
        out.push(words);
    }
    out
}

/// The units `systemctl`'s `arguments` start.
fn asked_of_systemctl(arguments: &[String]) -> Vec<String> {
    let now = arguments.iter().any(|word| word == "--now");
    let mut operands = arguments.iter().filter(|word| !word.starts_with('-'));
    let Some(verb) = operands.next() else {
        return Vec::new();
    };
    let starts = STARTING_VERBS.contains(&verb.as_str())
        || (now && matches!(verb.as_str(), "enable" | "reenable"));
    if !starts {
        return Vec::new();
    }
    operands.map(|unit| normal(unit)).collect()
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::{Entry, Rootfs};

    use super::{by_devices, simple_commands};
    use crate::units::tests::packaged;

    /// Verifies: REQ-FIREWALL-216, a script read as sh(1) reads it.
    /// Technique: partition over a backslash -- before a line's end, inside
    /// double quotes before a character it does not escape there and one it
    /// does, and at the script's end. Oracle: POSIX's Shell Command
    /// Language, 2.2.1 and 2.2.3.
    #[test]
    fn a_backslash_in_a_script_is_read_as_sh_reads_it() {
        let words =
            |list: &[&str]| -> Vec<String> { list.iter().map(|word| (*word).to_owned()).collect() };
        assert_eq!(
            simple_commands("ip li\\\nnk set wlan0 up"),
            [words(&["ip", "link", "set", "wlan0", "up"])]
        );
        assert_eq!(
            simple_commands("ip link set wlan0 \"u\\p\" \"\\$x\""),
            [words(&["ip", "link", "set", "wlan0", "u\\p", "$x"])]
        );
        assert_eq!(
            simple_commands("ip link set wlan0 up \\"),
            [words(&["ip", "link", "set", "wlan0", "up", "\\"])]
        );
    }

    /// Verifies: decision 0086, what a device starts as it appears.
    /// Technique: a drop-in over a device's unit as a file, as a link to
    /// one, masked by a link to `/dev/null`, and a file beside it that is
    /// no drop-in. Oracle: systemd.unit(5), drop-ins and masking.
    #[test]
    fn a_device_starts_what_its_drop_ins_name_as_it_appears() {
        let device = "etc/systemd/system/sys-subsystem-net-devices-lan.device.d";
        let mut image = Rootfs::new();
        image
            .put(
                "/usr/lib/atomos/b.conf",
                Entry::file("[Unit]\nWants=b\n", 0o644),
            )
            .expect("written");
        // The drop-ins as a package lays them: systemd's directories are
        // the unit builder's to every other writer.
        for (name, entry) in [
            (
                "10-a.conf",
                Entry::file("[Unit]\nUpholds=a.socket\nAfter=b.service\n", 0o644),
            ),
            ("20-b.conf", Entry::symlink("/usr/lib/atomos/b.conf")),
            ("30-c.conf", Entry::symlink("/dev/null")),
            ("40-d.txt", Entry::file("[Unit]\nWants=d.service\n", 0o644)),
        ] {
            packaged(&mut image, &format!("/{device}/{name}"), entry);
        }
        assert_eq!(by_devices(&image), ["a.socket", "b.service"]);
    }
}
