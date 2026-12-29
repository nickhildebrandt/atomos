// SPDX-License-Identifier: Apache-2.0

//! The rows of lifting's table (the study's §5.4, decision 0326 point 14):
//! what an action laid where a typed kind lives, read as that kind -- a
//! unit, a drop-in, a kernel parameter, a kernel module's setting, a
//! directory systemd-tmpfiles makes --, so that atomos renders it again
//! through the kind's own writer and policy, as it renders a person's
//! declaration (point 13), and the action's bytes never reach the tree.
//! Each reads its format as the program that reads it does, by its manual
//! page; a file that does not read as its kind is refused, since a typed
//! place holds only what its writer renders.
//!
//! Accounts and groups are read whole, the tree's databases after the
//! action against before it: each account or group the action made or
//! changed a contribution to the accounts' aggregate, its identifier the
//! accounts' owner's to give; each it took away a claim on it.

use std::collections::{BTreeMap, BTreeSet};

use atomos_accounts::{group, passwd};
use atomos_composition::Resource;
use atomos_composition::resource::{
    Account, Class, Directives, DropIn, Group, Identifier, KernelModule, Mode, Owner, Sections,
    Setting, Sysctl, Tmpfiles, Unit, Value,
};
use atomos_objects::{
    DirectiveName, DropInTarget, Line, ModuleName, Name, NormalPath, Object, SectionName,
    SysctlKey, UnitName,
};
use atomos_unit_file::{Assignment, Statement, UnitFile};

use super::places::{Point, UNIT_TYPES, within, writable};

/// Why a file in a typed kind's place, or the accounts' databases after an
/// action, are not in their form.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file is not UTF-8.
    #[error("it is not UTF-8")]
    NotText,
    /// A line, or a name, that is not of its kind's form.
    #[error("{why}")]
    Unformed {
        /// What is not, and what the form is.
        why: String,
    },
    /// A name, a key or a value that is none of the vocabulary's.
    #[error("it names what the vocabulary has no word for")]
    Invalid(#[from] atomos_objects::Invalid),
    /// A path that is none in its one spelling.
    #[error("it names a path that is none in its one spelling")]
    Unspelled(#[from] atomos_objects::Unspelled),
    /// A database that is not the accounts' form.
    #[error("it is not the accounts' form")]
    Malformed(#[from] atomos_accounts::Malformed),
    /// A unit or a drop-in systemd refuses to load: where, and why, said
    /// once, as the message's end.
    #[error("systemd refuses it at {0}")]
    Unloaded(atomos_unit_file::Refused),
}

/// What a file in a typed kind's place is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Resources of the kind, rendered again by its writer.
    Resources(Vec<Resource>),
    /// An activation point by what it says.
    Point(Point),
    /// Not the kind's form: why.
    Unreadable(String),
    /// A program it runs, from a place a booted machine writes (D-30).
    Writable(String),
}

/// The directories of the system's units an image keeps (systemd.unit(5),
/// "System Unit Search Path"): the administrator's, the local packages'
/// and the packages', and the two `systemctl` keeps its drop-ins in.
const UNITS: [&str; 5] = [
    "etc/systemd/system",
    "etc/systemd/system.control",
    "etc/systemd/system.attached",
    "usr/local/lib/systemd/system",
    "usr/lib/systemd/system",
];

/// The directories of the users' units the image can hold (systemd.unit(5),
/// "User Unit Search Path", `/etc/xdg` the configuration's directory of
/// XDG): no kind of the image's, laid as files, their programs held to D-30
/// all the same.
const USER_UNITS: [&str; 6] = [
    "etc/systemd/user",
    "etc/xdg/systemd/user",
    "usr/local/share/systemd/user",
    "usr/share/systemd/user",
    "usr/local/lib/systemd/user",
    "usr/lib/systemd/user",
];

/// The directories of `environment.d` the image can hold (environment.d(5)).
const ENVIRONMENTS: [&str; 3] = [
    "etc/environment.d",
    "usr/local/lib/environment.d",
    "usr/lib/environment.d",
];

/// The places of each kind's configuration files: the administrator's
/// directory and the packages', each of files named `*.conf`.
const SYSCTL: [&str; 3] = ["etc/sysctl.d", "usr/local/lib/sysctl.d", "usr/lib/sysctl.d"];
/// See [`SYSCTL`].
const MODULES_LOAD: [&str; 3] = [
    "etc/modules-load.d",
    "usr/local/lib/modules-load.d",
    "usr/lib/modules-load.d",
];
/// See [`SYSCTL`].
const MODPROBE: [&str; 3] = [
    "etc/modprobe.d",
    "usr/local/lib/modprobe.d",
    "usr/lib/modprobe.d",
];
/// See [`SYSCTL`].
const TMPFILES: [&str; 3] = [
    "etc/tmpfiles.d",
    "usr/local/lib/tmpfiles.d",
    "usr/lib/tmpfiles.d",
];
/// udev's rules, each named `*.rules` (udev(7)).
const UDEV_RULES: [&str; 3] = [
    "etc/udev/rules.d",
    "usr/local/lib/udev/rules.d",
    "usr/lib/udev/rules.d",
];

/// The accounts' databases and what their tools leave beside them -- the
/// backups `useradd` writes, the subordinate ranges, the lock --: the
/// accounts' owner writes every one of them (decision 0026), so none is
/// kept as the action laid it.
pub const ACCOUNTS: [&str; 13] = [
    "etc/passwd",
    "etc/group",
    "etc/shadow",
    "etc/gshadow",
    "etc/passwd-",
    "etc/group-",
    "etc/shadow-",
    "etc/gshadow-",
    "etc/subuid",
    "etc/subgid",
    "etc/subuid-",
    "etc/subgid-",
    "etc/.pwd.lock",
];

/// The name of a file directly in one of `directories` with `suffix`, if
/// `key` is one.
fn named_in<'a>(key: &'a str, directories: &[&str], suffix: &str) -> Option<&'a str> {
    directories.iter().find_map(|directory| {
        key.strip_prefix(directory)?
            .strip_prefix('/')
            .filter(|name| !name.contains('/'))
            .filter(|name| name.ends_with(suffix))
    })
}

/// What the file `bytes` at `key` is, where `key` is a typed kind's place;
/// none where it is not.
#[must_use]
pub fn typed(key: &str, bytes: &[u8], pools: &[NormalPath]) -> Option<Verdict> {
    let text = || std::str::from_utf8(bytes).map_err(|_| Error::NotText);
    let unreadable = |error: Error| Verdict::Unreadable(atomos_error::said(&error));
    let read = |reader: fn(&str) -> Result<Verdict, Error>| {
        Some(text().and_then(reader).unwrap_or_else(unreadable))
    };
    if named_in(key, &SYSCTL, ".conf").is_some() || key == "etc/sysctl.conf" {
        return read(sysctl);
    }
    if named_in(key, &MODULES_LOAD, ".conf").is_some() || key == "etc/modules" {
        return read(modules_load);
    }
    if named_in(key, &MODPROBE, ".conf").is_some() {
        return read(modprobe);
    }
    if named_in(key, &TMPFILES, ".conf").is_some() {
        return read(tmpfiles);
    }
    if named_in(key, &UDEV_RULES, ".rules").is_some() {
        return text().map_or_else(
            |error| Some(unreadable(error)),
            |text| udev_runs_a_program(text).then_some(Verdict::Point(Point::UdevProgram)),
        );
    }
    if let Some(target) = drop_in_target(key) {
        let name = key
            .rsplit_once('/')
            .and_then(|(_, file)| file.strip_suffix(".conf"))
            .unwrap_or_default();
        return Some(
            text()
                .and_then(|text| {
                    Ok(match sections(text, pools)? {
                        Read::Sections(sections) => {
                            Verdict::Resources(vec![Resource::DropIn(DropIn {
                                target,
                                name: Name::read(name)?,
                                sections,
                            })])
                        }
                        Read::Reaches(program) => Verdict::Writable(program),
                    })
                })
                .unwrap_or_else(unreadable),
        );
    }
    let unit = named_in(key, &UNITS, "")?;
    Some(
        text()
            .and_then(|text| {
                if !named_unit(unit) {
                    return Err(Error::Unformed {
                        why: format!("{unit} names no unit: a unit's name ends in its type"),
                    });
                }
                let name = UnitName::read(unit)?;
                Ok(match sections(text, pools)? {
                    Read::Sections(sections) => {
                        Verdict::Resources(vec![Resource::Unit(Unit { name, sections })])
                    }
                    Read::Reaches(program) => Verdict::Writable(program),
                })
            })
            .unwrap_or_else(unreadable),
    )
}

/// What a drop-in at `key` changes, if `key` is a drop-in: a unit's, in
/// `<unit>.d/` beside the units; a systemd daemon's configuration's, in
/// `<daemon>.conf.d/`; a udev link file's, in `network/<name>.link.d/`.
/// A directory for every unit of a type is an activation point
/// ([`Point::TopLevelDropIn`]), found before this.
#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "systemd reads a drop-in's and a link file's suffixes as written: `.conf` is one, `.CONF` none (systemd.unit(5))"
)]
fn drop_in_target(key: &str) -> Option<DropInTarget> {
    let (directory, file) = key.rsplit_once('/')?;
    if !file.ends_with(".conf") {
        return None;
    }
    let (parent, named) = directory.rsplit_once('/')?;
    let target = named.strip_suffix(".d")?;
    let fits = match parent {
        "etc/systemd" | "usr/local/lib/systemd" | "usr/lib/systemd" => target.ends_with(".conf"),
        "etc/systemd/network" | "usr/local/lib/systemd/network" | "usr/lib/systemd/network" => {
            target.ends_with(".link")
        }
        units => UNITS.contains(&units) && !target.ends_with(".conf") && !target.ends_with(".link"),
    };
    fits.then(|| DropInTarget::read(target).ok()).flatten()
}

/// What a unit's or a drop-in's text is: its sections, or a place one of
/// its directives reaches that a booted machine writes.
enum Read {
    /// Its sections, each directive's value as written.
    Sections(Sections),
    /// The place a directive runs, searches or loads from (D-30).
    Reaches(String),
}

/// A unit's or a drop-in's sections, each directive's value as written; or
/// the program a directive runs from a place a booted machine writes.
fn sections(text: &str, pools: &[NormalPath]) -> Result<Read, Error> {
    let mut out = Sections::new();
    for section in UnitFile::read(text).map_err(Error::Unloaded)?.sections() {
        let name = SectionName::read(&section.name)?;
        let directives: &mut Directives = out.entry(name).or_default();
        for Assignment { key, value, .. } in &section.assignments {
            if let Some(place) = reaches(key, value, pools) {
                return Ok(Read::Reaches(place.to_owned()));
            }
            directives.push((DirectiveName::read(key)?, Value::text(Line::read(value)?)));
        }
    }
    Ok(Read::Sections(out))
}

/// The program an `Exec*=` value runs: its first word, past the prefixes
/// systemd.service(5) gives it (`@`, `-`, `:`, `+`, `!`, `|`) and the
/// quotes systemd takes off it.
fn executed(value: &str) -> Option<&str> {
    const PREFIXES: [char; 6] = ['@', '-', ':', '+', '!', '|'];
    value
        .split_whitespace()
        .next()
        .map(|word| {
            word.trim_start_matches(PREFIXES)
                .trim_matches(['"', '\''])
                .trim_start_matches(PREFIXES)
        })
        .filter(|program| program.starts_with(['/', '%', '\\']))
}

/// The place a directive of a unit, or of the service manager's own
/// configuration, reaches into a place a booted machine writes, if it does:
/// the program an `Exec*=` runs, a directory of `ExecSearchPath=`, the file
/// `EnvironmentFile=` reads, or a directory or a library `PATH`,
/// `LD_LIBRARY_PATH`, `LD_PRELOAD` or `LD_AUDIT` names in `Environment=`,
/// `DefaultEnvironment=` or `ManagerEnvironment=` (D-30).
fn reaches<'v>(directive: &str, value: &'v str, pools: &[NormalPath]) -> Option<&'v str> {
    if directive == "ExecSearchPath" {
        return value.split(':').find(|place| writable(place.trim(), pools));
    }
    if directive == "EnvironmentFile" {
        let file = value.trim().trim_start_matches('-');
        return writable(file, pools).then_some(file);
    }
    if directive.starts_with("Exec") {
        return executed(value).filter(|program| writable(program, pools));
    }
    if matches!(
        directive,
        "Environment" | "DefaultEnvironment" | "ManagerEnvironment"
    ) {
        return assignments(value).find_map(|(variable, places)| {
            matches!(
                variable,
                "PATH" | "LD_LIBRARY_PATH" | "LD_PRELOAD" | "LD_AUDIT"
            )
            .then(|| {
                places
                    .split([':', ' '])
                    .find(|place| writable(place, pools))
            })
            .flatten()
        });
    }
    None
}

/// The assignments of an `Environment=` value: words parted by white space
/// outside quotes, each `variable=value`, the quotes taken off.
fn assignments(value: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut quoted = None;
    value
        .split(move |character: char| {
            if matches!(character, '"' | '\'') {
                quoted = match quoted {
                    Some(open) if open == character => None,
                    None => Some(character),
                    other => other,
                };
            }
            character.is_whitespace() && quoted.is_none()
        })
        .filter_map(|word| word.trim_matches(['"', '\'']).split_once('='))
}

/// The lines of a configuration file that say something: trimmed, neither
/// empty nor a comment, `#` or `;`.
fn said_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with(['#', ';']))
}

/// The kernel parameters that name a program the kernel runs as root
/// ([`Point::KernelProgram`]).
const KERNEL_PROGRAMS: [&str; 4] = [
    "kernel.core_pattern",
    "kernel.modprobe",
    "kernel.poweroff_cmd",
    "kernel.hotplug",
];

/// A sysctl.d(5) file: `key = value` lines, a key `-`-prefixed where an
/// error setting it is ignored.
fn sysctl(text: &str) -> Result<Verdict, Error> {
    let mut resources = Vec::new();
    for line in said_lines(text) {
        let (key, value) = line.split_once('=').ok_or_else(|| Error::Unformed {
            why: format!("\"{line}\" is no key = value"),
        })?;
        let key = SysctlKey::read(key.trim().trim_start_matches('-'))?;
        let pattern = key.to_string().replace('/', ".");
        if KERNEL_PROGRAMS.iter().any(|name| glob(&pattern, name)) {
            return Ok(Verdict::Point(Point::KernelProgram));
        }
        resources.push(Resource::Sysctl(Sysctl {
            key,
            value: Line::read(value.trim())?,
        }));
    }
    Ok(Verdict::Resources(resources))
}

/// Whether `pattern`, a key of sysctl.d(5) with the glob it expands,
/// matches `name`: `*` any run of characters -- the one glob a key of the
/// vocabulary holds (`SysctlKey`). Each star moves on from where the last
/// one matched, never back, so that no pattern costs more than its length
/// times the name's.
fn glob(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.as_bytes(), name.as_bytes());
    let (mut at, mut against) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while against < name.len() {
        if pattern.get(at) == Some(&b'*') {
            star = Some((at, against));
            at += 1;
        } else if pattern.get(at) == name.get(against) {
            at += 1;
            against += 1;
        } else if let Some((star_at, matched)) = star {
            at = star_at + 1;
            against = matched + 1;
            star = Some((star_at, matched + 1));
        } else {
            return false;
        }
    }
    pattern
        .get(at..)
        .is_some_and(|rest| rest.iter().all(|byte| *byte == b'*'))
}

/// A modules-load.d(5) file: a module's name a line.
fn modules_load(text: &str) -> Result<Verdict, Error> {
    said_lines(text)
        .map(|name| {
            Ok(Resource::KernelModule(KernelModule {
                name: ModuleName::read(name)?,
                setting: Setting::Load,
            }))
        })
        .collect::<Result<_, Error>>()
        .map(Verdict::Resources)
}

/// A modprobe.d(5) file: `options` and `blacklist` lines are their kind's;
/// `install` and `remove` run a command, an activation point; any other
/// command has no typed form. A line ending in a backslash continues on
/// the next.
fn modprobe(text: &str) -> Result<Verdict, Error> {
    let joined = text.replace("\\\n", " ");
    let mut resources = Vec::new();
    for line in said_lines(&joined) {
        let mut words = line.split_whitespace();
        let command = words.next().unwrap_or_default();
        if matches!(command, "install" | "remove") {
            return Ok(Verdict::Point(Point::ModprobeCommand));
        }
        if !matches!(command, "blacklist" | "options") {
            return Err(Error::Unformed {
                why: format!(
                    "modprobe's \"{command}\" has no typed form: only options and blacklist do"
                ),
            });
        }
        let name = ModuleName::read(words.next().ok_or_else(|| Error::Unformed {
            why: format!("\"{line}\" names no module"),
        })?)?;
        let setting = if command == "blacklist" {
            (name, Setting::Block)
        } else {
            let options: Vec<&str> = words.collect();
            (name, Setting::Options(Line::read(&options.join(" "))?))
        };
        resources.push(Resource::KernelModule(KernelModule {
            name: setting.0,
            setting: setting.1,
        }));
    }
    Ok(Verdict::Resources(resources))
}

/// A tmpfiles.d(5) file. A `d` line -- a directory made with a mode and an
/// owner, nothing aged and no argument -- is the `Tmpfiles` kind; any other
/// line writes, links, changes or removes at every boot, an activation
/// point.
fn tmpfiles(text: &str) -> Result<Verdict, Error> {
    let mut resources = Vec::new();
    for line in said_lines(text) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let field = |at: usize| fields.get(at).copied().unwrap_or("-");
        if field(0) != "d" || field(5) != "-" || field(6) != "-" || fields.len() > 7 {
            return Ok(Verdict::Point(Point::Tmpfiles));
        }
        let path = NormalPath::read(field(1))?;
        let mode = match field(2) {
            "-" => 0o755,
            digits
                if digits.len() <= 4
                    && digits.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) =>
            {
                digits
                    .bytes()
                    .fold(0, |mode, digit| mode * 8 + u32::from(digit - b'0'))
            }
            // `~`, `:` and the like make it conditional: no typed form.
            _ => return Ok(Verdict::Point(Point::Tmpfiles)),
        };
        if [field(3), field(4)]
            .iter()
            .any(|owner| owner.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(Error::Unformed {
                why: format!(
                    "\"{line}\" names its owner by a number, which only the accounts' owner \
                     gives (decision 0326 point 18)"
                ),
            });
        }
        let owner = |at: usize| match field(at) {
            "-" => Name::read("root"),
            name => Name::read(name),
        };
        resources.push(Resource::Tmpfiles(Tmpfiles {
            path,
            mode: Mode::permissions(mode),
            owner: Owner {
                user: owner(3)?,
                group: owner(4)?,
            },
        }));
    }
    Ok(Verdict::Resources(resources))
}

/// Whether a udev rules file runs a program or starts a unit: a key `RUN`,
/// `PROGRAM` or `IMPORT{program}`, a unit wanted by `SYSTEMD_WANTS` or
/// `SYSTEMD_USER_WANTS` (udev(7), systemd.device(5)), or `IMPORT{file}`,
/// whose file may set either -- each rule read as udev reads it
/// ([`udev_rules`], [`udev_keys`]).
fn udev_runs_a_program(text: &str) -> bool {
    udev_rules(text).iter().any(|rule| {
        udev_keys(rule).into_iter().any(|key| {
            matches!(
                key,
                ("RUN" | "PROGRAM", _)
                    | ("IMPORT", Some("program" | "file"))
                    | ("ENV", Some("SYSTEMD_WANTS" | "SYSTEMD_USER_WANTS"))
            )
        })
    })
}

/// What udev takes for white space before a line, a key, an operator and
/// a value (`skip_leading_chars` of udev-rules.c).
const UDEV_BLANKS: [char; 4] = [' ', '\t', '\n', '\r'];

/// A udev rules file's rules, as udev's `rules_parse_file` reads them: its
/// lines ended as systemd ends them ([`atomos_unit_file::lines`]), each
/// without its leading white space; a line that then begins with `#`
/// passed over, inside a continued rule too; and a rule that ends in a
/// backslash once its line is joined to it continued on the next line,
/// without the backslash and with no blank between them.
fn udev_rules(text: &str) -> Vec<String> {
    let mut rules = Vec::new();
    let mut continued = String::new();
    for line in atomos_unit_file::lines(text) {
        let line = line.trim_start_matches(UDEV_BLANKS);
        if line.starts_with('#') {
            continue;
        }
        // udev asks whether the line joined so far ends in a backslash,
        // not the line read last: an empty line continues one that does.
        continued.push_str(line);
        if continued.ends_with('\\') {
            continued.pop();
            continue;
        }
        rules.push(std::mem::take(&mut continued));
    }
    // A rule continued past the file's end, read all the same.
    rules.push(continued);
    rules.retain(|rule| !rule.trim_matches(UDEV_BLANKS).is_empty());
    rules
}

/// A udev rule's keys, each with its attribute, as udev's `parse_line`
/// reads them, parted by white space and commas ([`udev_key`]) -- up to
/// one udev cannot read, where udev leaves the whole rule out: the keys
/// before it are held all the same.
fn udev_keys(rule: &str) -> Vec<(&str, Option<&str>)> {
    let mut keys = Vec::new();
    let mut rest = rule;
    while let Some((key, after)) = udev_key(rest) {
        keys.push(key);
        rest = after;
    }
    keys
}

/// The first key of `rule`, with its attribute, and what follows it: a key
/// up to white space, `=`, `{` or an operator, its attribute up to the
/// first `}`, an operator, and a value in quotes -- `"..."`, where a
/// backslash takes only a quote after it into the value, `i"..."` alike,
/// and `e"..."`, where a backslash takes any character (`parse_value` of
/// udev-rules.c). None at the rule's end, or where udev cannot read it.
fn udev_key(rule: &str) -> Option<((&str, Option<&str>), &str)> {
    let rest =
        rule.trim_start_matches(|character| UDEV_BLANKS.contains(&character) || character == ',');
    let (end, _) = rest.char_indices().find(|&(at, character)| {
        UDEV_BLANKS.contains(&character)
            || matches!(character, '=' | '{')
            || matches!(character, '+' | '-' | '!' | ':') && rest[at + 1..].starts_with('=')
    })?;
    let (attribute, after) = match rest[end..].strip_prefix('{') {
        Some(inner) => {
            let close = inner.find('}')?;
            (Some(&inner[..close]), &inner[close + 1..])
        }
        None => (None, &rest[end..]),
    };
    let value = ["==", "!=", "+=", "-=", ":=", "="]
        .into_iter()
        .find_map(|operator| after.trim_start_matches(UDEV_BLANKS).strip_prefix(operator))?
        .trim_start_matches(UDEV_BLANKS);
    let (takes_any, value) = match value.strip_prefix('e') {
        Some(value) => (true, value),
        None => (false, value.strip_prefix('i').unwrap_or(value)),
    };
    let body = value.strip_prefix('"')?;
    let mut characters = body.char_indices();
    while let Some((at, character)) = characters.next() {
        match character {
            '\\' if takes_any => {
                characters.next()?;
            }
            '\\' if body[at + 1..].starts_with('"') => {
                characters.next();
            }
            '"' => return Some(((&rest[..end], attribute), &body[at + 1..])),
            _ => {}
        }
    }
    None
}

/// The unit a link at `key` starts, masks or names again, if it is one: a
/// link beside the system's units named as a unit is -- an alias, or a
/// mask to `/dev/null` -- or one in a unit's `.wants`, `.requires` or
/// `.upholds` directory (systemd.unit(5)). Enablement atomos takes back:
/// a service runs only as its module enables it (Q-398).
#[must_use]
pub fn enablement(key: &str) -> Option<UnitName> {
    let rest = UNITS.iter().find_map(|directory| {
        key.strip_prefix(directory)
            .and_then(|rest| rest.strip_prefix('/'))
    })?;
    let (directory, name) = rest.rsplit_once('/').unwrap_or(("", rest));
    let placed = directory.is_empty()
        || (!directory.contains('/')
            && [".wants", ".requires", ".upholds"]
                .into_iter()
                .any(|suffix| directory.ends_with(suffix)));
    placed.then(|| UnitName::read(name).ok()).flatten()
}

/// What the action made of the accounts and groups: each account or group
/// it made or changed, a contribution to the accounts' aggregate with the
/// groups it is a member of, its identifier the owner's to give; and a
/// claim on each it took away.
///
/// # Errors
///
/// Why a database after the action is not one: a line that is no entry,
/// or a name, a shell or a home that is none of the vocabulary's.
pub fn accounts(
    before: (&str, &str),
    after: (&str, &str),
) -> Result<(Vec<Resource>, BTreeSet<Object>), Error> {
    let (passwd_before, group_before) = before;
    let (passwd_after, group_after) = after;
    for (database, text) in [
        (atomos_accounts::Database::Passwd, passwd_after),
        (atomos_accounts::Database::Group, group_after),
    ] {
        database.check(text)?;
    }
    let lines = |text| -> BTreeMap<&str, &str> {
        text_lines(text)
            .filter_map(|line| line.split_once(':').map(|(name, _)| (name, line)))
            .collect()
    };
    let (user_lines_before, user_lines_after) = (lines(passwd_before), lines(passwd_after));
    let (group_lines_before, group_lines_after) = (lines(group_before), lines(group_after));
    let memberships: BTreeMap<&str, BTreeSet<&str>> = group::entries(group_after)
        .flat_map(|entry| entry.members().map(move |member| (member, entry.name)))
        .fold(BTreeMap::new(), |mut memberships, (member, group)| {
            memberships
                .entry(member)
                .or_insert_with(BTreeSet::new)
                .insert(group);
            memberships
        });
    let memberships_before: BTreeSet<(&str, &str)> = group::entries(group_before)
        .flat_map(|entry| entry.members().map(move |member| (member, entry.name)))
        .collect();
    let joined: BTreeSet<&str> = memberships
        .iter()
        .flat_map(|(member, groups)| groups.iter().map(move |group| (*member, *group)))
        .filter(|pair| !memberships_before.contains(pair))
        .map(|(member, _)| member)
        .collect();

    let name = Name::read;
    let mut resources = Vec::new();
    for entry in passwd::entries(passwd_after) {
        let changed = user_lines_before.get(entry.name) != user_lines_after.get(entry.name);
        if !changed && !joined.contains(entry.name) {
            continue;
        }
        resources.push(Resource::Account(Account {
            name: name(entry.name)?,
            class: if entry.uid < FIRST_PERSON {
                Class::System
            } else {
                Class::Person
            },
            uid: Identifier::Allocated,
            groups: memberships
                .get(entry.name)
                .into_iter()
                .flatten()
                .map(|group| name(group))
                .collect::<Result<_, _>>()?,
            shell: NormalPath::read(entry.shell)?,
            home: Some(NormalPath::read(entry.home)?),
        }));
    }
    for entry in group::entries(group_after) {
        if group_lines_before.get(entry.name) != group_lines_after.get(entry.name) {
            resources.push(Resource::Group(Group {
                name: name(entry.name)?,
                gid: Identifier::Allocated,
            }));
        }
    }
    let mut claims = BTreeSet::new();
    for gone in user_lines_before
        .keys()
        .filter(|user| !user_lines_after.contains_key(*user))
    {
        claims.insert(Object::Account(name(gone)?));
    }
    for gone in group_lines_before
        .keys()
        .filter(|group| !group_lines_after.contains_key(*group))
    {
        claims.insert(Object::Group(name(gone)?));
    }
    Ok((resources, claims))
}

/// The first user identifier of a person's account, below which an
/// account is a service's: Debian's `FIRST_UID` (adduser.conf(5)).
const FIRST_PERSON: u32 = 1000;

/// A database's lines that are not empty.
fn text_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|line| !line.is_empty())
}

/// Whether a path is one of the accounts' files ([`ACCOUNTS`]).
#[must_use]
pub fn of_the_accounts(key: &str) -> bool {
    ACCOUNTS.contains(&key)
}

/// Where a file outside the typed kinds reaches into a place a booted
/// machine writes, said as the refusal says it, if it does (D-30): a
/// directory or a library `PATH`, `LD_LIBRARY_PATH`, `LD_PRELOAD` or
/// `LD_AUDIT` names in `/etc/environment` (`pam_env(8)`) or an
/// `environment.d` file (environment.d(5)); a directory the dynamic loader
/// searches, or a file it includes, by `ld.so.conf` (ldconfig(8)); a
/// program, a directory or a library a user's unit or a drop-in for every
/// unit of a type runs or searches.
/// The first, if any.
#[must_use]
pub fn writable_reach(key: &str, bytes: &[u8], pools: &[NormalPath]) -> Option<String> {
    let searches = |place: &str| {
        format!(
            "it searches {place} for programs or libraries, a place a booted machine writes (D-30)"
        )
    };
    let text = String::from_utf8_lossy(bytes);
    match reach_read(key)? {
        Reach::Environment => said_lines(&text).find_map(|line| {
            let line = line.strip_prefix("export ").unwrap_or(line);
            let (variable, value) = line.split_once('=')?;
            if !matches!(
                variable.trim(),
                "PATH" | "LD_LIBRARY_PATH" | "LD_PRELOAD" | "LD_AUDIT"
            ) {
                return None;
            }
            value
                .trim_matches('"')
                .split(':')
                .find(|place| writable(place, pools))
                .map(searches)
        }),
        Reach::Loader => said_lines(&text)
            .filter(|line| !line.starts_with("hwcap "))
            .flat_map(|line| {
                line.trim_start_matches("include ")
                    .split([':', ',', ' ', '\t', '='])
            })
            .find(|place| writable(place, pools))
            .map(searches),
        // Every assignment systemd reads: of a drop-in it applies those
        // before a line it refuses; a unit file it refuses runs nothing, and
        // is held to them all the same.
        Reach::UserUnit => atomos_unit_file::statements(&text)
            .into_iter()
            .find_map(|statement| match statement {
                Statement::Assigned(Assignment { key, value, .. }) => {
                    reaches(&key, &value, pools).map(str::to_owned)
                }
                _ => None,
            })
            .map(|place| {
                format!("it runs or searches {place}, a place a booted machine writes (D-30)")
            }),
    }
}

/// What a file outside the typed kinds is read for, where its reach into
/// a place a booted machine writes is checked ([`writable_reach`]).
enum Reach {
    /// `/etc/environment` or an `environment.d` file.
    Environment,
    /// `ld.so.conf` or a file it includes.
    Loader,
    /// A user's unit, or a drop-in for every unit of a type.
    UserUnit,
}

/// What a file at `key` is read for, if its reach is checked.
#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "systemd reads a drop-in's suffix as written: `.conf` is one, `.CONF` none (systemd.unit(5))"
)]
fn reach_read(key: &str) -> Option<Reach> {
    if key == "etc/environment" || ENVIRONMENTS.iter().any(|directory| within(key, directory)) {
        return Some(Reach::Environment);
    }
    if key == "etc/ld.so.conf" || within(key, "etc/ld.so.conf.d") {
        return Some(Reach::Loader);
    }
    let user_unit = USER_UNITS.iter().any(|directory| within(key, directory))
        && (key.ends_with(".conf") || named_unit(key.rsplit('/').next().unwrap_or_default()))
        || Point::at(key) == Some(Point::TopLevelDropIn);
    user_unit.then_some(Reach::UserUnit)
}

/// Whether a link at `key` would lead the reading of the files read for
/// where they reach ([`writable_reach`]) past them: at or above one of
/// their directories, or within one where no such file is -- a directory
/// of drop-ins, say.
#[must_use]
pub fn leads_past_a_reach(key: &str) -> bool {
    ENVIRONMENTS
        .into_iter()
        .chain(USER_UNITS)
        .any(|directory| within(directory, key) || within(key, directory) && !reads_a_reach(key))
}

/// Whether a file at `key` is read for where it reaches, so that a link
/// there is read as the file it leads to ([`writable_reach`]).
#[must_use]
pub fn reads_a_reach(key: &str) -> bool {
    reach_read(key).is_some()
}

/// Whether a file name names a unit: a stem, then one of the types.
fn named_unit(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(stem, kind)| !stem.is_empty() && UNIT_TYPES.contains(&kind))
}

/// Whether `key` lies where a typed kind lives: a file a kind reads, or a
/// directory of such files or one above it -- where a link would lead a
/// kind's reader to a file no lifting read.
#[must_use]
pub fn typed_place(key: &str) -> bool {
    let directories = [
        &SYSCTL[..],
        &MODULES_LOAD,
        &MODPROBE,
        &TMPFILES,
        &UDEV_RULES,
        &UNITS,
    ];
    directories
        .iter()
        .flat_map(|places| places.iter())
        .any(|directory| within(directory, key) || within(key, directory))
        || ["etc/sysctl.conf", "etc/modules"].contains(&key)
        || drop_in_target(key).is_some()
}
