// SPDX-License-Identifier: Apache-2.0

//! Which of an image's units start, said in one place: systemd's presets
//! (systemd.preset(5)), read as systemd reads them, and the links
//! `systemctl preset` makes of them (Q-398).
//!
//! A preset file says, a line each, whether a unit is enabled -- `enable
//! ssh.service`, `disable *` -- and of all the preset files an image holds,
//! the first line whose pattern names a unit decides it: the files in the
//! order of their names, the directories' own order deciding between two of
//! one name, and a unit no line names enabled ([`Presets::verdict`]).
//!
//! What a decision does to the image is what `systemctl preset` does with
//! it ([`apply`]): a unit the presets disable loses every link under
//! `/etc/systemd/system` that starts it, by the link's name or by what it
//! points at -- in a target's `.wants`, `.requires` or `.upholds` directory,
//! or as an alias -- and so do the units its `[Install]` section names in
//! `Also=` that the presets do not enable; then a unit they enable gets
//! the links its `[Install]` section asks for ([`Install`]), each pointing
//! at the unit's file by its absolute
//! path, and the units it names in `Also=` are enabled with it. A template
//! is enabled by the instances its line names, or else by its
//! `DefaultInstance=`, and into a template target as itself. A masked unit
//! -- a link to `/dev/null` in its name -- is left as it is. That is
//! systemd 257's `preset-all` to the link: the oracle test asks `systemctl
//! --root` the same of trees made for it.
//!
//! The reading is strict where systemd's is lenient: a line systemd would
//! skip with a warning, and what systemd reads that this reader does not --
//! a quoted word, a character class, a specifier in an `[Install]` value of
//! a unit it enables -- is refused with its file and line, never guessed
//! at. A preset nobody can read the same way twice is no declaration.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_fnmatch::Flags;

use crate::rootfs::{Content, Entry, LastComponent, Rootfs, UnitGrant};

/// Where systemd reads a system's presets, in the order a file of one name
/// in an earlier directory hides one of the same name in a later.
pub const DIRECTORIES: [&str; 4] = [
    "/etc/systemd/system-preset",
    "/run/systemd/system-preset",
    "/usr/local/lib/systemd/system-preset",
    "/usr/lib/systemd/system-preset",
];

/// Where systemd looks a unit's file up, in its order, on a merged `/usr`:
/// the machine's own before a package's.
pub const UNIT_DIRECTORIES: [&str; 3] = [
    "/etc/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
];

/// Where `systemctl enable` makes its links, and `disable` takes them.
pub const LINKS: &str = "/etc/systemd/system";

/// Where a masking link points.
const MASKED: &str = "/dev/null";

/// What a line of a preset file does with the units its pattern names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verb {
    /// `enable`: the unit starts as its `[Install]` section says.
    Enable,
    /// `disable`: nothing links the unit in.
    Disable,
    /// `ignore`: the presets leave the unit as it is.
    Ignore,
}

impl Verb {
    /// The word a preset file says it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Enable => "enable",
            Self::Disable => "disable",
            Self::Ignore => "ignore",
        }
    }
}

/// One line of a preset file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// What it does.
    pub verb: Verb,
    /// The units it names: a unit's name, or a shell pattern of names
    /// (fnmatch(3), without escapes).
    pub pattern: String,
    /// For a template's `enable`, the instances it enables; empty
    /// otherwise.
    pub instances: Vec<String>,
}

impl Rule {
    /// The line, as a preset file says it.
    #[must_use]
    pub fn line(&self) -> String {
        let mut line = format!("{} {}", self.verb.word(), self.pattern);
        for instance in &self.instances {
            let _ = write!(line, " {instance}");
        }
        line
    }

    /// Whether this line names `unit`, and with which instances where it
    /// names a template by them: systemd's `query_presets`, its line
    /// matching first by its instances and then by its pattern.
    fn names<'a>(&'a self, unit: &str) -> Option<&'a [String]> {
        if !self.instances.is_empty()
            && let Some((template, instance)) = split_instance(unit)
            && template == self.pattern
        {
            return match instance {
                None => Some(&self.instances),
                Some(instance) => self
                    .instances
                    .iter()
                    .any(|own| own == instance)
                    .then_some(&[]),
            };
        }
        atomos_fnmatch::matches(&self.pattern, unit, Flags::NOESCAPE).then_some(&[])
    }
}

/// Whether every backslash in `line` begins a `\xNN` escape, as a unit's
/// name holds one (systemd-escape(1)): systemd keeps such an escape as it
/// stands, and matches it as the characters it is (`FNM_NOESCAPE`).
fn escapes_are_unit_names(line: &str) -> bool {
    line.split('\\').skip(1).all(|after| {
        let mut chars = after.chars();
        chars.next() == Some('x') && chars.take(2).filter(char::is_ascii_hexdigit).count() == 2
    })
}

atomos_error::error! {
    /// What a line of a preset file could not be read as.
    #[error("line {line}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unread {
        /// The line, counted from one.
        pub line: usize,
        /// What is wrong with it.
        pub why: String,
    }
}

/// Read one preset file's rules, in their order.
///
/// # Errors
///
/// [`Unread`] for the first line that is no rule this reader reads as
/// systemd does.
pub fn read(text: &str) -> Result<Vec<Rule>, Unread> {
    let mut rules = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        let unread = |why: &str| Unread {
            line: index + 1,
            why: format!("{why}: {line:?}"),
        };
        if line.contains(['"', '\'']) || !escapes_are_unit_names(line) {
            return Err(unread(
                "a quote or an escape, which this reader does not take as systemd unquotes it",
            ));
        }
        if line.contains("[:") {
            return Err(unread("a character class, which this reader does not read"));
        }
        let (word, rest) = line
            .split_once(char::is_whitespace)
            .map_or((line, ""), |(word, rest)| (word, rest.trim()));
        let verb = match word {
            "enable" => Verb::Enable,
            "disable" => Verb::Disable,
            "ignore" => Verb::Ignore,
            _ => return Err(unread("neither enable, disable nor ignore")),
        };
        if rest.is_empty() {
            return Err(unread("a rule that names no unit"));
        }
        let rule = match verb {
            Verb::Enable => {
                let mut words = rest.split_whitespace();
                let pattern = words.next().unwrap_or(rest).to_owned();
                let instances: Vec<String> = words.map(str::to_owned).collect();
                if !instances.is_empty()
                    && split_instance(&pattern).is_none_or(|(_, instance)| instance.is_some())
                {
                    return Err(unread("instances named for what is not a template"));
                }
                Rule {
                    verb,
                    pattern,
                    instances,
                }
            }
            // The rest of the line, spaces and all, as systemd takes it.
            Verb::Disable | Verb::Ignore => Rule {
                verb,
                pattern: rest.to_owned(),
                instances: Vec::new(),
            },
        };
        rules.push(rule);
    }
    Ok(rules)
}

/// What the presets of an image decide for a unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Enabled; a template by these instances, or by its own default where
    /// there are none.
    Enable(Vec<String>),
    /// Disabled.
    Disable,
    /// Left as it is.
    Ignore,
}

/// Every rule of an image's preset files, in the order systemd consults
/// them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Presets {
    /// The rules, each with the file it is in.
    rules: Vec<(String, Rule)>,
    /// Every file in effect, in the order systemd reads them: a mask among
    /// them, which holds no rule and hides the files of its name.
    files: Vec<String>,
}

atomos_error::error! {
    /// What reading an image's presets, or applying them, could not do.
    #[derive(Debug)]
    pub enum Error {
        /// A preset file this reader cannot read as systemd does.
        #[error("{file}")]
        Unread {
            /// The file, as the image has it.
            file: String,
            /// The line, and why.
            #[source]
            source: Unread,
        },
        /// A unit file systemd loads nothing of, whose `[Install]` it cannot
        /// read.
        #[error("{file}")]
        Unit {
            /// The unit's file, as the image has it.
            file: String,
            /// Where in it, and why.
            #[source]
            source: atomos_unit_file::Refused,
        },
        /// A unit enabled whose links this reader cannot make as systemd
        /// would.
        #[error("{unit}: {why}")]
        Unlinkable {
            /// The unit.
            unit: String,
            /// Why.
            why: String,
        },
        /// A preset that is a link to another file, which systemd would follow
        /// and this reader does not: a mask is the one link a preset may be.
        #[error("{file} is a link to {target}: a preset is a file, or a mask of one")]
        Linked {
            /// The link, as the image has it.
            file: String,
            /// What it points at.
            target: String,
        },
        /// The image refused a link.
        #[error("{doing}")]
        Tree {
            /// What was being done, naming the link.
            doing: String,
            /// The image's refusal.
            #[source]
            source: crate::rootfs::Error,
        },
    }
}

impl Presets {
    /// The rules of `files` -- each a file's name and text -- in the order
    /// given.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`] naming the file and line.
    pub fn of_files<'a>(
        files: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, Error> {
        let mut rules = Vec::new();
        let mut names = Vec::new();
        for (file, text) in files {
            let read = read(text).map_err(|source| Error::Unread {
                file: file.to_owned(),
                source,
            })?;
            rules.extend(read.into_iter().map(|rule| (file.to_owned(), rule)));
            names.push(file.to_owned());
        }
        Ok(Self {
            rules,
            files: names,
        })
    }

    /// Every file in effect, in the order systemd reads them -- a mask
    /// among them, which hides the files of its name and holds no rule.
    #[must_use]
    pub fn files(&self) -> &[String] {
        &self.files
    }

    /// The presets `image` holds, as systemd reads them: every `.preset`
    /// file of [`DIRECTORIES`] in the order of its name, of two of one name
    /// the one in the earlier directory -- a mask (a link to `/dev/null`)
    /// among them, which hides the files of its name.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`] naming the file and line, and [`Error::Linked`]
    /// for a preset that is a link to anything but `/dev/null`.
    pub fn of_image(image: &Rootfs) -> Result<Self, Error> {
        let mut by_name: BTreeMap<&str, (&str, Option<&[u8]>)> = BTreeMap::new();
        for directory in DIRECTORIES.iter().rev() {
            for (path, content) in files_in(image, directory)? {
                if let Some(name) = path
                    .rsplit('/')
                    .next()
                    .filter(|name| name.ends_with(".preset"))
                {
                    by_name.insert(name, (path, content));
                }
            }
        }
        let texts: Vec<(String, Option<String>)> = by_name
            .values()
            .map(|(path, content)| {
                (
                    format!("/{path}"),
                    content.map(|bytes| String::from_utf8_lossy(bytes).into_owned()),
                )
            })
            .collect();
        let mut presets =
            Self::of_files(texts.iter().filter_map(|(path, text)| {
                text.as_ref().map(|text| (path.as_str(), text.as_str()))
            }))?;
        presets.files = texts.into_iter().map(|(path, _)| path).collect();
        Ok(presets)
    }

    /// What the presets decide for `unit`, a unit's name -- a template's
    /// own, an instance's, or a plain unit's: the first rule that names it,
    /// and enabled where none does.
    #[must_use]
    pub fn verdict(&self, unit: &str) -> Verdict {
        for (_, rule) in &self.rules {
            if let Some(instances) = rule.names(unit) {
                return match rule.verb {
                    Verb::Enable => Verdict::Enable(instances.to_vec()),
                    Verb::Disable => Verdict::Disable,
                    Verb::Ignore => Verdict::Ignore,
                };
            }
        }
        Verdict::Enable(Vec::new())
    }
}

/// A unit's `[Install]` section: what `systemctl enable` links it into.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Install {
    /// `WantedBy=`: the units whose `.wants` directory links it.
    pub wanted_by: Vec<String>,
    /// `RequiredBy=`: whose `.requires`.
    pub required_by: Vec<String>,
    /// `UpheldBy=`: whose `.upholds`.
    pub upheld_by: Vec<String>,
    /// `Alias=`: the other names it is linked under.
    pub alias: Vec<String>,
    /// `Also=`: the units enabled and disabled with it.
    pub also: Vec<String>,
    /// `DefaultInstance=`: a template's instance where none is named.
    pub default_instance: Option<String>,
}

impl Install {
    /// The `[Install]` section of the unit file `text`, as systemd reads
    /// one ([`atomos_unit_file::UnitFile`]): each list's words added and an
    /// empty assignment emptying it.
    ///
    /// # Errors
    ///
    /// [`atomos_unit_file::Refused`] for a unit file systemd loads nothing
    /// of.
    pub fn read(text: &str) -> Result<Self, atomos_unit_file::Refused> {
        let mut install = Self::default();
        for assignment in atomos_unit_file::UnitFile::read(text)?.assigned("Install") {
            let value = assignment.value.clone();
            let list = match assignment.key.as_str() {
                "WantedBy" => &mut install.wanted_by,
                "RequiredBy" => &mut install.required_by,
                "UpheldBy" => &mut install.upheld_by,
                "Alias" => &mut install.alias,
                "Also" => &mut install.also,
                "DefaultInstance" => {
                    install.default_instance = (!value.is_empty()).then_some(value);
                    continue;
                }
                _ => continue,
            };
            if value.is_empty() {
                list.clear();
            } else {
                list.extend(value.split_whitespace().map(str::to_owned));
            }
        }
        Ok(install)
    }

    /// Whether `systemctl enable` makes any link of it: a unit that says
    /// none is static, started only by what names it.
    #[must_use]
    pub fn links(&self) -> bool {
        !(self.wanted_by.is_empty()
            && self.required_by.is_empty()
            && self.upheld_by.is_empty()
            && self.alias.is_empty())
    }
}

/// A unit's file in `image`: its path, as systemd finds it along
/// [`UNIT_DIRECTORIES`] ([`found_in`]), and its text. `unit` is the file's
/// own name -- a template's, never an instance's. The first entry of the
/// name decides: a link there is followed to the file it reaches, and a
/// mask is none, though a package's file lies below it.
#[must_use]
pub fn unit_file(image: &Rootfs, unit: &str) -> Option<(String, String)> {
    let Lookup::File(path) = found_in(image, &UNIT_DIRECTORIES, unit) else {
        return None;
    };
    let text = String::from_utf8_lossy(image.read(&path)?).into_owned();
    Some((path, text))
}

/// What systemd finds of a unit in an image as it loads it
/// ([`found_in`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// A file, or a link that reaches one through the image's links: the
    /// path the file is at.
    File(String),
    /// A mask: a link to `/dev/null`, or an empty file, which systemd
    /// takes for one as it loads the unit.
    Masked,
    /// Nothing of the name, or a link that reaches no file.
    Nothing,
}

/// What systemd finds of the unit `unit` -- a file's name, an instance's or
/// a template's -- along `directories` of `image`, a manager's, each a path
/// from the root without a `/` at its end, the one that takes precedence
/// first: the first entry of that name decides (systemd.unit(5), "Unit
/// File Load Path") -- a mask in a directory before a file masks the unit,
/// and a link is followed as the kernel follows it, a relative target
/// against the link's own directory. A file found empty is a mask, as
/// systemd reads it (its loader marks a unit masked whose file is empty or
/// `/dev/null`, `null_or_empty`).
#[must_use]
pub fn found_in(image: &Rootfs, directories: &[&str], unit: &str) -> Lookup {
    for directory in directories {
        let path = format!("{directory}/{unit}");
        match image.entry(&path).map(|entry| &entry.content) {
            None => {}
            Some(Content::Symlink(target)) if target == MASKED => return Lookup::Masked,
            Some(_) => {
                let Ok(resolved) = image.resolve(&path, LastComponent::Follow) else {
                    return Lookup::Nothing;
                };
                let file = format!("/{}", resolved.key);
                // A read of that entry alone: a step that looks a unit up
                // declares no more.
                return match image.entry(&file).map(|entry| &entry.content) {
                    Some(Content::File(text)) if text.is_empty() => Lookup::Masked,
                    Some(Content::File(_)) => Lookup::File(file),
                    _ => Lookup::Nothing,
                };
            }
        }
    }
    Lookup::Nothing
}

/// What [`apply`] did: each link it made and each it took, as the image
/// has them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Applied {
    /// The links made, each `(path, target)`.
    pub made: Vec<(String, String)>,
    /// The links taken.
    pub taken: Vec<String>,
}

/// Apply `presets` to `units` of `image` as `systemctl preset` does: every
/// unit the presets disable, and the units it names in `Also=`, lose every
/// link that starts them, then every unit they enable gets the links its
/// `[Install]` section asks for, with the units it names in `Also=`. Each
/// unit is named as its file is -- a template by its own name; one systemd
/// loads no file of ([`unit_file`]), a mask among them, is left as it is.
///
/// # Errors
///
/// [`Error::Unit`] for a unit systemd loads nothing of, its place named,
/// [`Error::Unlinkable`] for an enabled unit whose links this reader cannot
/// make as systemd would, and [`Error::Tree`] for a link the image refuses.
///
/// What `systemctl preset` makes and takes lies in systemd's directories,
/// which the unit builder alone writes: `grant` is its ([`UnitGrant`]),
/// every link made noted in the tree's record of units
/// ([`Rootfs::placed_units`]).
pub fn apply(
    image: &mut Rootfs,
    presets: &Presets,
    units: &BTreeSet<String>,
    grant: UnitGrant,
) -> Result<Applied, Error> {
    let mut applied = Applied::default();
    let mut disabled: BTreeSet<String> = BTreeSet::new();
    let mut enabled: Vec<(String, Vec<String>)> = Vec::new();
    for unit in units {
        // One systemd loads no file of, a mask among them, is left as it is.
        let Some((path, text)) = unit_file(image, unit) else {
            continue;
        };
        match presets.verdict(unit) {
            Verdict::Disable => {
                disabled.insert(unit.clone());
                // Its `Also=` with it, but one the presets enable: `preset-all`
                // takes that one's links and makes them again.
                disabled.extend(
                    Install::read(&text)
                        .map_err(unreadable(&path))?
                        .also
                        .into_iter()
                        .filter(|also| !matches!(presets.verdict(also), Verdict::Enable(_))),
                );
            }
            Verdict::Enable(instances) => enabled.push((unit.clone(), instances)),
            Verdict::Ignore => {}
        }
    }
    applied.taken = unlink(image, &disabled, grant)?;
    let mut done: BTreeSet<String> = BTreeSet::new();
    while let Some((unit, instances)) = enabled.pop() {
        if !done.insert(unit.clone()) {
            continue;
        }
        let Some((path, text)) = unit_file(image, &unit) else {
            continue;
        };
        let install = Install::read(&text).map_err(unreadable(&path))?;
        for (link, target) in links_of(&unit, &path, &install, &instances)? {
            image
                .place_unit(&link, Entry::symlink(target.clone()), grant)
                .map_err(refused(format!(
                    "linking {link} to {target}, as the presets enable {unit}"
                )))?;
            applied.made.push((link, target));
        }
        enabled.extend(install.also.iter().map(|also| (also.clone(), Vec::new())));
    }
    applied.made.sort();
    applied.made.dedup();
    Ok(applied)
}

/// What a unit file systemd loads nothing of is said as: its `path`, and
/// where in it.
fn unreadable(path: &str) -> impl FnOnce(atomos_unit_file::Refused) -> Error {
    move |source| Error::Unit {
        file: path.to_owned(),
        source,
    }
}

/// What the image refusing a change is said as: `doing`, naming the link.
fn refused(doing: String) -> impl FnOnce(crate::rootfs::Error) -> Error {
    move |source| Error::Tree { doing, source }
}

/// Take every link under [`LINKS`] that starts one of `units`: one named as
/// one of them is, or pointing at one's file; a mask is no such link.
/// Answers the links taken, in the order of their paths.
fn unlink(
    image: &mut Rootfs,
    units: &BTreeSet<String>,
    grant: UnitGrant,
) -> Result<Vec<String>, Error> {
    if units.is_empty() {
        return Ok(Vec::new());
    }
    let doomed: Vec<String> = image
        .under(LINKS)
        .into_iter()
        .filter_map(|(path, entry)| {
            let Content::Symlink(target) = &entry.content else {
                return None;
            };
            let name = path.rsplit('/').next().unwrap_or(path);
            let pointed = target.rsplit('/').next().unwrap_or(target);
            // An instance's link points at its template's file.
            let starts = units.contains(name) || units.contains(pointed);
            (target != MASKED && starts).then(|| format!("/{path}"))
        })
        .collect();
    for link in &doomed {
        image.remove_unit(link, grant).map_err(refused(format!(
            "taking {link}, as the presets disable what it starts"
        )))?;
    }
    Ok(doomed)
}

/// The links `systemctl enable` makes for `unit`, whose file is at `path`
/// and says `install`, enabled by `instances`: each `(link, target)`.
fn links_of(
    unit: &str,
    path: &str,
    install: &Install,
    instances: &[String],
) -> Result<Vec<(String, String)>, Error> {
    let unlinkable = |why: String| Error::Unlinkable {
        unit: unit.to_owned(),
        why,
    };
    let every = install
        .wanted_by
        .iter()
        .chain(&install.required_by)
        .chain(&install.upheld_by)
        .chain(&install.alias)
        .chain(install.default_instance.iter());
    if let Some(value) = every.into_iter().find(|value| value.contains('%')) {
        return Err(unlinkable(format!(
            "its Install section says {value:?}, a specifier this reader does not expand"
        )));
    }
    let by_default = instances.is_empty()
        && install.default_instance.is_some()
        && split_instance(unit).is_some_and(|(_, instance)| instance.is_none());
    let names: Vec<String> = match split_instance(unit) {
        Some((template, None)) => {
            let chosen: Vec<&String> = if instances.is_empty() {
                install.default_instance.iter().collect()
            } else {
                instances.iter().collect()
            };
            if chosen.is_empty() {
                vec![unit.to_owned()]
            } else {
                chosen
                    .into_iter()
                    .map(|instance| instantiate(&template, instance))
                    .collect()
            }
        }
        _ => vec![unit.to_owned()],
    };
    let mut links = Vec::new();
    for name in &names {
        let a_template = name == unit && split_instance(unit).is_some();
        let into = [
            (&install.wanted_by, "wants"),
            (&install.required_by, "requires"),
            (&install.upheld_by, "upholds"),
        ];
        for (targets, kind) in into {
            for target in targets {
                // A template with no instance goes into a template target
                // alone, as itself.
                let template_target = split_instance(target).is_some_and(|(_, i)| i.is_none());
                if a_template && !template_target {
                    continue;
                }
                links.push((format!("{LINKS}/{target}.{kind}/{name}"), path.to_owned()));
            }
        }
        // An alias of the instance the presets name; of the template
        // itself where the instance is its default one, as systemd links it.
        let aliased_as = if by_default { unit } else { name.as_str() };
        for alias in &install.alias {
            let aliased = match (split_instance(aliased_as), split_instance(alias)) {
                (Some((_, Some(instance))), Some((template, None))) => {
                    instantiate(&template, instance)
                }
                _ => alias.clone(),
            };
            links.push((format!("{LINKS}/{aliased}"), path.to_owned()));
        }
    }
    Ok(links)
}

/// A unit's name as `(template, instance)` where it is a template's
/// (`getty@.service`: `("getty@.service", None)`) or an instance's
/// (`getty@tty1.service`: `("getty@.service", Some("tty1"))`); `None` for a
/// plain unit's.
#[must_use]
pub fn split_instance(unit: &str) -> Option<(String, Option<&str>)> {
    let (prefix, rest) = unit.split_once('@')?;
    let (instance, kind) = rest.rsplit_once('.')?;
    let template = format!("{prefix}@.{kind}");
    Some((template, (!instance.is_empty()).then_some(instance)))
}

/// The instance `instance` of `template`: `getty@.service` and `tty1`,
/// `getty@tty1.service`.
fn instantiate(template: &str, instance: &str) -> String {
    match template.split_once("@.") {
        Some((prefix, kind)) => format!("{prefix}@{instance}.{kind}"),
        None => template.to_owned(),
    }
}

/// A preset file as [`files_in`] finds it: its path as the image keys it,
/// and its bytes -- none for a mask.
type Found<'a> = (&'a str, Option<&'a [u8]>);

/// Every file directly in `directory` of `image`: its path as the image
/// keys it, and its bytes -- none for a mask.
///
/// # Errors
///
/// [`Error::Linked`] for any other link.
fn files_in<'a>(image: &'a Rootfs, directory: &str) -> Result<Vec<Found<'a>>, Error> {
    let prefix = format!("{}/", directory.trim_start_matches('/'));
    image
        .under(directory)
        .into_iter()
        .filter(|(path, _)| !path[prefix.len()..].contains('/'))
        .filter_map(|(path, entry)| match &entry.content {
            Content::File(bytes) => Some(Ok((path, Some(bytes.as_slice())))),
            Content::Symlink(target) if target == MASKED => Some(Ok((path, None))),
            Content::Symlink(target) | Content::HardLink(target) => Some(Err(Error::Linked {
                file: format!("/{path}"),
                target: target.clone(),
            })),
            Content::Directory => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::{Just, Strategy, prop, prop_assert_eq, prop_oneof, proptest};

    use super::{Error, Install, Presets, Rule, Verb, Verdict, apply, read, split_instance};
    use crate::rootfs::{Rootfs, UnitGrant};

    /// A tree open to systemd's directories, as a package's is: what these
    /// tests lay a package's units, its links and its presets in.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays a tree as a package's, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn packaged_tree() -> Rootfs {
        Rootfs::payload()
    }

    /// The unit builder's grant, which [`apply`] takes.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test applies presets as the unit builder does, holding its grant (ci/owners.tsv)"
    )]
    const fn granted() -> UnitGrant {
        UnitGrant::issue()
    }

    /// `rules` as a preset file says them, a line each.
    fn said(rules: &[Rule]) -> String {
        use std::fmt::Write as _;
        rules.iter().fold(String::new(), |mut text, rule| {
            let _ = writeln!(text, "{}", rule.line());
            text
        })
    }

    /// The file whose rule decides `unit`; `None` where no rule does.
    fn decided_in<'a>(presets: &'a Presets, unit: &str) -> Option<&'a str> {
        presets
            .rules
            .iter()
            .find(|(_, rule)| rule.names(unit).is_some())
            .map(|(file, _)| file.as_str())
    }

    /// Presets of one file, `text`.
    fn presets(text: &str) -> Presets {
        Presets::of_files([("/usr/lib/systemd/system-preset/00-test.preset", text)])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// An image with each `(unit, [Install] lines)` as a package's unit.
    fn image(units: &[(&str, &str)]) -> Rootfs {
        let mut image = packaged_tree();
        for (unit, install) in units {
            image
                .write(
                    &format!("/usr/lib/systemd/system/{unit}"),
                    format!("[Unit]\nDescription={unit}\n\n[Service]\nExecStart=/bin/true\n\n[Install]\n{install}\n")
                        .as_bytes(),
                    0o644,
                )
                .expect("written");
        }
        image
    }

    /// Every link under /etc/systemd/system: `(path, target)`.
    fn links(image: &Rootfs) -> Vec<(String, String)> {
        image
            .entries()
            .iter()
            .filter(|(path, _)| path.starts_with("etc/systemd/system/"))
            .filter_map(|(path, entry)| match &entry.content {
                crate::rootfs::Content::Symlink(target) => {
                    Some((format!("/{path}"), target.clone()))
                }
                _ => None,
            })
            .collect()
    }

    fn names(units: &[&str]) -> BTreeSet<String> {
        units.iter().map(|unit| (*unit).to_owned()).collect()
    }

    /// A file in `/etc` above a package's mask is what systemd loads: the
    /// unit is no masked one, and its presets link it; a mask above a file
    /// masks it. Technique: partition -- the mask below the file and above
    /// it. Oracle: specification (systemd.unit(5), "Unit File Load Path":
    /// the first entry of a name decides).
    #[test]
    fn a_mask_masks_a_unit_only_where_it_is_the_first_entry_of_its_name() {
        let mut image = image(&[("masked-over.service", "WantedBy=a.target")]);
        image
            .link("/usr/lib/systemd/system/over.service", "/dev/null")
            .expect("masked");
        image
            .write(
                "/etc/systemd/system/over.service",
                b"[Install]\nWantedBy=a.target\n",
                0o644,
            )
            .expect("written");
        image
            .link("/etc/systemd/system/masked-over.service", "/dev/null")
            .expect("masked");
        assert_eq!(
            super::found_in(&image, &super::UNIT_DIRECTORIES, "over.service"),
            super::Lookup::File("/etc/systemd/system/over.service".to_owned())
        );
        assert_eq!(
            super::found_in(&image, &super::UNIT_DIRECTORIES, "masked-over.service"),
            super::Lookup::Masked
        );
        let applied = apply(
            &mut image,
            &presets("enable *\n"),
            &names(&["over.service", "masked-over.service"]),
            granted(),
        )
        .expect("applied");
        assert_eq!(
            applied.made,
            [(
                "/etc/systemd/system/a.target.wants/over.service".to_owned(),
                "/etc/systemd/system/over.service".to_owned()
            )]
        );
    }

    #[test]
    fn a_preset_file_is_read_a_rule_a_line_and_said_back_as_written() {
        let rules = read(
            "# a comment\n; another\n\n  enable ssh.service\nenable getty@.service tty1 tty2\n\
             disable systemd-*\nignore keep me.service\ndisable *\n",
        )
        .expect("read");
        assert_eq!(
            rules.iter().map(Rule::line).collect::<Vec<_>>(),
            [
                "enable ssh.service",
                "enable getty@.service tty1 tty2",
                "disable systemd-*",
                "ignore keep me.service",
                "disable *",
            ]
        );
        assert_eq!(rules[1].instances, ["tty1", "tty2"]);
        assert_eq!(rules[3].verb, Verb::Ignore);
        assert_eq!(
            rules[3].pattern, "keep me.service",
            "the rest of the line, as systemd takes it"
        );
    }

    #[test]
    fn a_line_systemd_would_skip_or_read_otherwise_is_refused_with_its_number() {
        for (text, said) in [
            (
                "enable a.service\nstart b.service\n",
                "line 2: neither enable, disable nor ignore",
            ),
            ("disable\n", "line 1: a rule that names no unit"),
            (
                "enable a.service tty1\n",
                "line 1: instances named for what is not a template",
            ),
            (
                "enable getty@tty1.service tty2\n",
                "line 1: instances named for what is not a template",
            ),
            ("enable \"a b.service\"\n", "line 1: a quote or an escape"),
            ("disable a\\-b.service\n", "line 1: a quote or an escape"),
            ("disable a\\x2\n", "line 1: a quote or an escape"),
            ("disable [[:alpha:]]*\n", "line 1: a character class"),
        ] {
            let why = atomos_error::said(&read(text).expect_err(text));
            assert!(why.starts_with(said), "{text:?}: {why}");
        }
        let error = Presets::of_files([("/x.preset", "nonsense\n")]).expect_err("refused");
        assert!(matches!(error, Error::Unread { .. }));
        let why = atomos_error::said(&error);
        assert!(why.starts_with("/x.preset: line 1: "), "{why}");
    }

    #[test]
    fn a_unit_name_s_escape_is_read_and_matched_as_the_characters_it_is() {
        let presets = presets("enable run-a\\x2db.mount\ndisable *\n");
        assert_eq!(
            presets.verdict("run-a\\x2db.mount"),
            Verdict::Enable(Vec::new())
        );
        assert_eq!(presets.verdict("run-a-b.mount"), Verdict::Disable);
    }

    #[test]
    fn the_first_rule_that_names_a_unit_decides_it_and_none_enables_it() {
        let presets = presets(
            "enable getty@.service tty1\nenable ssh.service\ndisable ssh*\nignore kept.service\n\
             disable *.timer\n",
        );
        assert_eq!(presets.verdict("ssh.service"), Verdict::Enable(Vec::new()));
        assert_eq!(presets.verdict("ssh.socket"), Verdict::Disable);
        assert_eq!(presets.verdict("kept.service"), Verdict::Ignore);
        assert_eq!(presets.verdict("fstrim.timer"), Verdict::Disable);
        assert_eq!(
            presets.verdict("other.service"),
            Verdict::Enable(Vec::new())
        );
        assert_eq!(
            presets.verdict("getty@.service"),
            Verdict::Enable(vec!["tty1".to_owned()])
        );
        assert_eq!(
            presets.verdict("getty@tty1.service"),
            Verdict::Enable(Vec::new())
        );
        // Not among its instances, and named by no other rule.
        assert_eq!(
            presets.verdict("getty@tty2.service"),
            Verdict::Enable(Vec::new())
        );
        assert_eq!(
            decided_in(&presets, "ssh.socket"),
            Some("/usr/lib/systemd/system-preset/00-test.preset")
        );
        assert_eq!(decided_in(&presets, "other.service"), None);
    }

    #[test]
    fn an_image_s_presets_are_read_in_the_order_of_their_names_the_earlier_directory_hiding() {
        let mut image = packaged_tree();
        for (path, text) in [
            (
                "/usr/lib/systemd/system-preset/90-systemd.preset",
                "enable a.service\n",
            ),
            (
                "/usr/lib/systemd/system-preset/50-zfs.preset",
                "enable b.service\n",
            ),
            (
                "/usr/lib/systemd/system-preset/00-atomos.preset",
                "enable c.service\ndisable *\n",
            ),
            // Hidden by the one of its name in /etc, and not a preset.
            (
                "/usr/lib/systemd/system-preset/10-x.preset",
                "enable d.service\n",
            ),
            (
                "/etc/systemd/system-preset/10-x.preset",
                "disable d.service\n",
            ),
            (
                "/usr/lib/systemd/system-preset/README",
                "enable e.service\n",
            ),
            (
                "/usr/lib/systemd/system-preset/sub/01-x.preset",
                "enable f.service\n",
            ),
        ] {
            image.write(path, text.as_bytes(), 0o644).expect("written");
        }
        let presets = Presets::of_image(&image).expect("read");
        assert_eq!(
            presets.files().first().map(String::as_str),
            Some("/usr/lib/systemd/system-preset/00-atomos.preset")
        );
        for (unit, verdict) in [
            ("a.service", Verdict::Disable),
            ("b.service", Verdict::Disable),
            ("c.service", Verdict::Enable(Vec::new())),
            ("e.service", Verdict::Disable),
            ("f.service", Verdict::Disable),
        ] {
            assert_eq!(presets.verdict(unit), verdict, "{unit}");
        }
        assert_eq!(
            decided_in(&presets, "d.service"),
            Some("/usr/lib/systemd/system-preset/00-atomos.preset")
        );
        let mut first = packaged_tree();
        first
            .write(
                "/etc/systemd/system-preset/00-a.preset",
                b"disable d.service\n",
                0o644,
            )
            .expect("written");
        first
            .write(
                "/usr/lib/systemd/system-preset/00-b.preset",
                b"enable d.service\n",
                0o644,
            )
            .expect("written");
        assert_eq!(
            Presets::of_image(&first)
                .expect("read")
                .verdict("d.service"),
            Verdict::Disable
        );
        assert_eq!(
            Presets::of_image(&packaged_tree()).expect("read"),
            Presets::default()
        );
        // A mask in /etc hides the file of its name and holds no rule; it
        // is among the files in effect, in its place.
        let mut masked = packaged_tree();
        masked
            .write(
                "/usr/lib/systemd/system-preset/00-b.preset",
                b"disable d.service\n",
                0o644,
            )
            .expect("written");
        masked
            .link("/etc/systemd/system-preset/00-b.preset", "/dev/null")
            .expect("masked");
        let presets = Presets::of_image(&masked).expect("read");
        assert_eq!(presets.verdict("d.service"), Verdict::Enable(Vec::new()));
        assert_eq!(presets.files(), ["/etc/systemd/system-preset/00-b.preset"]);
        // Any other link is refused, naming it.
        masked
            .link("/etc/systemd/system-preset/01-c.preset", "00-b.preset")
            .expect("linked");
        let why = atomos_error::said(&Presets::of_image(&masked).expect_err("refused"));
        assert!(
            why.starts_with("/etc/systemd/system-preset/01-c.preset is a link to 00-b.preset"),
            "{why}"
        );
    }

    #[test]
    fn an_install_section_is_read_as_systemd_reads_it() {
        let install = Install::read(
            "[Unit]\nWantedBy=not-here.target\n\n[Install]\n# a comment\nWantedBy=a.target \\\n  b.target\n\
             RequiredBy=c.target\nUpheldBy=d.target\nAlias=e.service\nAlso=f.service\nAlso=\n\
             Also=g.service\nDefaultInstance=tty1\nUnknown=x\n[Service]\nWantedBy=nor-here.target\n",
        )
        .expect("systemd loads it");
        assert_eq!(
            install,
            Install {
                wanted_by: vec!["a.target".to_owned(), "b.target".to_owned()],
                required_by: vec!["c.target".to_owned()],
                upheld_by: vec!["d.target".to_owned()],
                alias: vec!["e.service".to_owned()],
                also: vec!["g.service".to_owned()],
                default_instance: Some("tty1".to_owned()),
            }
        );
        assert!(install.links());
        assert!(
            !Install::read("[Install]\nAlso=x.service\nDefaultInstance=\n")
                .expect("systemd loads it")
                .links()
        );
        assert_eq!(
            Install::read("[Install]\nDefaultInstance=\n")
                .expect("systemd loads it")
                .default_instance,
            None
        );
        // A comment inside a continued line is no part of it, and one that
        // ends in a backslash continues nothing (systemd.syntax(7)).
        assert_eq!(
            Install::read(
                "[Service]\n# the last \\\n[Install]\nWantedBy=a.target \\\n# a note\n  b.target\n"
            )
            .expect("systemd loads it")
            .wanted_by,
            ["a.target", "b.target"]
        );
        // A unit systemd loads nothing of is refused at its place.
        assert_eq!(
            Install::read("[Install\nWantedBy=a.target\n").map_err(|refused| refused.to_string()),
            Err("1:1: the section header \"[Install\" does not end in `]`".to_owned())
        );
    }

    /// A tree of every kind of unit and link `apply` meets: an alias, `Also=`
    /// both ways, a unit wanted by template units and required and upheld,
    /// templates with instances, with none and with a default one, a mask, a
    /// static unit; links a maintainer script made, one by another name and
    /// one nested deeper.
    fn of_every_kind() -> Rootfs {
        let mut image = image(&[
            (
                "pk.service",
                "WantedBy=multi-user.target\nAlias=pk-alias.service",
            ),
            (
                "off.service",
                "WantedBy=multi-user.target\nAlso=main.service",
            ),
            (
                "main.service",
                "WantedBy=multi-user.target\nAlso=also.service",
            ),
            ("also.service", "WantedBy=multi-user.target"),
            (
                "keygen.service",
                "WantedBy=ssh.service sshd@.service\nRequiredBy=x.target\nUpheldBy=y.target",
            ),
            (
                "inst@.service",
                "WantedBy=multi-user.target tpl@.target\nAlias=ali@.service",
            ),
            ("nodef@.service", "WantedBy=multi-user.target tpl@.target"),
            (
                "def@.service",
                "WantedBy=multi-user.target\nDefaultInstance=dflt\nAlias=dali@.service",
            ),
            ("masked.service", "WantedBy=multi-user.target"),
            ("static.service", ""),
        ]);
        for (link, target) in [
            (
                "/etc/systemd/system/multi-user.target.wants/off.service",
                "/usr/lib/systemd/system/off.service",
            ),
            (
                "/etc/systemd/system/off-alias.service",
                "/usr/lib/systemd/system/off.service",
            ),
            (
                "/etc/systemd/system/getty.target.wants/old@tty1.service",
                "/usr/lib/systemd/system/old@.service",
            ),
            ("/etc/systemd/system/masked.service", "/dev/null"),
            ("/etc/systemd/system/a/b/off.service", "../off.service"),
        ] {
            image.link(link, target).expect("linked");
        }
        image
            .write(
                "/usr/lib/systemd/system/old@.service",
                b"[Install]\nWantedBy=getty.target\n",
                0o644,
            )
            .expect("written");
        image
    }

    #[test]
    fn a_disabled_unit_loses_every_link_that_starts_it_and_an_enabled_one_gets_its_install_s() {
        let mut image = of_every_kind();
        let presets = presets(
            "enable pk.service\nenable main.service\nenable keygen.service\nenable inst@.service a b\n\
             enable nodef@.service\nenable def@.service\nenable masked.service\nenable static.service\n\
             disable *\n",
        );
        let applied = apply(
            &mut image,
            &presets,
            &names(&[
                "pk.service",
                "off.service",
                "main.service",
                "keygen.service",
                "inst@.service",
                "nodef@.service",
                "def@.service",
                "masked.service",
                "static.service",
                "old@.service",
                "gone.service",
            ]),
            granted(),
        )
        .expect("applied");
        assert_eq!(
            applied.taken,
            [
                "/etc/systemd/system/a/b/off.service",
                "/etc/systemd/system/getty.target.wants/old@tty1.service",
                "/etc/systemd/system/multi-user.target.wants/off.service",
                "/etc/systemd/system/off-alias.service",
            ]
        );
        let unit = |name: &str| format!("/usr/lib/systemd/system/{name}");
        let wanted: Vec<(String, String)> = [
            ("ali@a.service", "inst@.service"),
            ("ali@b.service", "inst@.service"),
            ("dali@.service", "def@.service"),
            ("masked.service", ""),
            ("multi-user.target.wants/also.service", "also.service"),
            ("multi-user.target.wants/def@dflt.service", "def@.service"),
            ("multi-user.target.wants/inst@a.service", "inst@.service"),
            ("multi-user.target.wants/inst@b.service", "inst@.service"),
            ("multi-user.target.wants/main.service", "main.service"),
            ("multi-user.target.wants/pk.service", "pk.service"),
            ("pk-alias.service", "pk.service"),
            ("ssh.service.wants/keygen.service", "keygen.service"),
            ("sshd@.service.wants/keygen.service", "keygen.service"),
            ("tpl@.target.wants/inst@a.service", "inst@.service"),
            ("tpl@.target.wants/inst@b.service", "inst@.service"),
            ("tpl@.target.wants/nodef@.service", "nodef@.service"),
            ("x.target.requires/keygen.service", "keygen.service"),
            ("y.target.upholds/keygen.service", "keygen.service"),
        ]
        .iter()
        .map(|(link, target)| {
            let target = if target.is_empty() {
                "/dev/null".to_owned()
            } else {
                unit(target)
            };
            (format!("/etc/systemd/system/{link}"), target)
        })
        .collect();
        assert_eq!(links(&image), wanted);
        assert_eq!(
            applied.made.len(),
            wanted.len() - 1,
            "all but the mask, which stays"
        );
        // Applied again, it changes nothing.
        let again = apply(
            &mut image,
            &presets,
            &names(&["pk.service", "off.service"]),
            granted(),
        )
        .expect("applied");
        assert_eq!(again.taken, Vec::<String>::new());
        assert_eq!(links(&image), wanted);
    }

    #[test]
    fn an_ignored_unit_keeps_its_links_and_also_reaches_each_unit_once() {
        // `ignore` leaves a unit as it is; `Also=` naming a unit enabled
        // already, one masked, or one with no file links nothing more.
        let mut image = image(&[
            ("ig.service", "WantedBy=multi-user.target"),
            (
                "a.service",
                "WantedBy=multi-user.target\nAlso=b.service gone.service masked.service",
            ),
            ("b.service", "WantedBy=multi-user.target\nAlso=a.service"),
            ("masked.service", "WantedBy=multi-user.target"),
        ]);
        for (link, target) in [
            (
                "/etc/systemd/system/multi-user.target.wants/ig.service",
                "/usr/lib/systemd/system/ig.service",
            ),
            ("/etc/systemd/system/masked.service", "/dev/null"),
        ] {
            image.link(link, target).expect("linked");
        }
        let presets = presets("ignore ig.service\nenable a.service\ndisable *\n");
        let applied = apply(
            &mut image,
            &presets,
            &names(&["ig.service", "a.service"]),
            granted(),
        )
        .expect("applied");
        assert_eq!(applied.taken, Vec::<String>::new());
        let wants = |unit: &str| {
            (
                format!("/etc/systemd/system/multi-user.target.wants/{unit}"),
                format!("/usr/lib/systemd/system/{unit}"),
            )
        };
        assert_eq!(
            links(&image),
            [
                (
                    "/etc/systemd/system/masked.service".to_owned(),
                    "/dev/null".to_owned()
                ),
                wants("a.service"),
                wants("b.service"),
                wants("ig.service"),
            ]
        );
    }

    #[test]
    fn an_enabled_unit_whose_install_needs_a_specifier_or_whose_link_is_refused_is_said() {
        let mut specified = image(&[(
            "spec@.service",
            "WantedBy=multi-user.target\nDefaultInstance=%H",
        )]);
        let error = apply(
            &mut specified,
            &presets("enable *\n"),
            &names(&["spec@.service"]),
            granted(),
        )
        .expect_err("refused");
        assert!(matches!(error, Error::Unlinkable { .. }));
        assert_eq!(
            error.to_string(),
            "spec@.service: its Install section says \"%H\", a specifier this reader does not expand"
        );
        let mut image = image(&[("pk.service", "WantedBy=multi-user.target")]);
        image
            .write(
                "/etc/systemd/system/multi-user.target.wants",
                b"a file",
                0o644,
            )
            .expect("written");
        let error = apply(
            &mut image,
            &presets("enable *\n"),
            &names(&["pk.service"]),
            granted(),
        )
        .expect_err("refused");
        let why = atomos_error::said(&error);
        assert!(
            why.starts_with(
                "linking /etc/systemd/system/multi-user.target.wants/pk.service to \
                 /usr/lib/systemd/system/pk.service, as the presets enable pk.service"
            ),
            "{why}"
        );
    }

    #[test]
    fn a_unit_systemd_loads_nothing_of_is_refused_whether_enabled_or_disabled() {
        for verb in ["enable", "disable"] {
            let mut image = image(&[("bad.service", "WantedBy=multi-user.target\n[Broken")]);
            let error = apply(
                &mut image,
                &presets(&format!("{verb} *\n")),
                &names(&["bad.service"]),
                granted(),
            )
            .expect_err("refused");
            assert!(matches!(error, Error::Unit { .. }), "{verb}");
            let said = atomos_error::said(&error);
            assert!(
                said.ends_with(
                    "bad.service: 9:1: the section header \"[Broken\" does not end in `]`"
                ),
                "{verb}: {said}"
            );
        }
    }

    /// Verifies: REQ-BUILD-794. Requirement: a unit is found as systemd
    /// loads it, the first entry of its name along the directories
    /// deciding. Technique: partition -- a file, a mask in a directory
    /// before the file, a link with an absolute and one with a relative
    /// target, a link that reaches nothing, and no entry. Oracle:
    /// specification (systemd.unit(5), "Unit File Load Path"; a mask is a
    /// link to `/dev/null`).
    #[test]
    fn a_unit_is_found_as_systemd_loads_it_the_first_entry_of_its_name_deciding() {
        use super::{Lookup, found_in};
        let mut image = image(&[("pk.service", ""), ("masked.service", "")]);
        image
            .write("/usr/lib/systemd/system/empty.service", b"", 0o644)
            .expect("written");
        for (link, target) in [
            ("/etc/systemd/system/masked.service", "/dev/null"),
            (
                "/etc/systemd/system/absolute.service",
                "/usr/lib/systemd/system/pk.service",
            ),
            ("/usr/lib/systemd/system/relative.service", "pk.service"),
            (
                "/etc/systemd/system/dangling.service",
                "/usr/lib/systemd/system/none.service",
            ),
            (
                "/etc/systemd/system/to-empty.service",
                "/usr/lib/systemd/system/empty.service",
            ),
            // A link to itself, which no lookup resolves (ELOOP).
            ("/etc/systemd/system/looping.service", "looping.service"),
        ] {
            image.link(link, target).expect("linked");
        }
        let directories = ["/etc/systemd/system", "/usr/lib/systemd/system"];
        let found = |unit: &str| found_in(&image, &directories, unit);
        let pk = Lookup::File("/usr/lib/systemd/system/pk.service".to_owned());
        assert_eq!(found("pk.service"), pk);
        assert_eq!(found("absolute.service"), pk);
        assert_eq!(found("relative.service"), pk);
        assert_eq!(found("masked.service"), Lookup::Masked);
        assert_eq!(found("dangling.service"), Lookup::Nothing);
        assert_eq!(found("none.service"), Lookup::Nothing);
        assert_eq!(found("looping.service"), Lookup::Nothing);
        // An empty file masks the unit as `/dev/null` does, found itself or
        // through a link.
        assert_eq!(found("empty.service"), Lookup::Masked);
        assert_eq!(found("to-empty.service"), Lookup::Masked);
        assert_eq!(super::unit_file(&image, "empty.service"), None);
        // Along the directories given alone.
        assert_eq!(
            found_in(&image, &["/etc/systemd/system"], "pk.service"),
            Lookup::Nothing
        );
    }

    #[test]
    fn a_unit_s_file_is_found_along_systemd_s_path_and_through_a_link() {
        let mut image = image(&[("pk.service", "WantedBy=multi-user.target")]);
        image
            .write(
                "/etc/systemd/system/own.service",
                b"[Install]\nWantedBy=a.target\n",
                0o644,
            )
            .expect("written");
        image
            .link(
                "/etc/systemd/system/linked.service",
                "/usr/lib/systemd/system/pk.service",
            )
            .expect("linked");
        assert_eq!(
            super::unit_file(&image, "own.service").map(|(path, _)| path),
            Some("/etc/systemd/system/own.service".to_owned())
        );
        assert_eq!(
            super::unit_file(&image, "linked.service").map(|(path, _)| path),
            Some("/usr/lib/systemd/system/pk.service".to_owned())
        );
        assert_eq!(super::unit_file(&image, "none.service"), None);
        assert_eq!(
            super::unit_file(&image, "pk.service").map(|(path, _)| path),
            Some("/usr/lib/systemd/system/pk.service".to_owned())
        );
        let applied = apply(
            &mut image,
            &presets("enable *\n"),
            &names(&["own.service"]),
            granted(),
        )
        .expect("applied");
        assert_eq!(
            applied.made,
            [(
                "/etc/systemd/system/a.target.wants/own.service".to_owned(),
                "/etc/systemd/system/own.service".to_owned()
            )]
        );
        // Masked before the package's file below it: no file systemd loads.
        image
            .link("/etc/systemd/system/pk.service", "/dev/null")
            .expect("masked");
        assert_eq!(super::unit_file(&image, "pk.service"), None);
    }

    #[test]
    fn a_name_is_split_into_its_template_and_instance() {
        assert_eq!(
            split_instance("getty@tty1.service"),
            Some(("getty@.service".to_owned(), Some("tty1")))
        );
        assert_eq!(
            split_instance("getty@.service"),
            Some(("getty@.service".to_owned(), None))
        );
        assert_eq!(split_instance("ssh.service"), None);
        assert_eq!(split_instance("odd@"), None);
        assert_eq!(
            super::instantiate("getty@.service", "tty3"),
            "getty@tty3.service"
        );
        assert_eq!(super::instantiate("plain.service", "tty3"), "plain.service");
    }

    /// A rule's pattern names units as systemd's `query_presets` matches
    /// it: by `fnmatch(3)` with `FNM_NOESCAPE`, a `\` a character of a
    /// unit's name's escape, `x\y`.
    #[test]
    fn a_pattern_names_units_as_fnmatch_does_without_escapes() {
        for (pattern, name, matched) in [
            ("*", "anything.service", true),
            ("*", "", true),
            ("", "", true),
            ("", "a", false),
            ("ssh*", "ssh.service", true),
            ("ssh*", "sshd.service", true),
            ("*.timer", "fstrim.timer", true),
            ("*.timer", "fstrim.timers", false),
            ("a*b*c", "aXbYbZc", true),
            ("a*b*c", "aXbYbZ", false),
            ("?.service", "a.service", true),
            ("?.service", ".service", false),
            ("[abc].service", "b.service", true),
            ("[!abc].service", "b.service", false),
            ("[^abc].service", "d.service", true),
            ("[a-c]x", "bx", true),
            ("[a-c]x", "dx", false),
            ("[]a]x", "]x", true),
            ("[a-]x", "-x", true),
            ("[ab", "[ab", true),
            ("[ab", "a", false),
            ("x\\y", "x\\y", true),
            ("**a", "ba", true),
        ] {
            let rule = Rule {
                verb: Verb::Enable,
                pattern: pattern.to_owned(),
                instances: Vec::new(),
            };
            assert_eq!(
                rule.names(name).is_some(),
                matched,
                "{pattern:?} against {name:?}"
            );
        }
    }

    /// A rule of a preset: an exact name, a glob, or a template's instances.
    fn rule() -> impl Strategy<Value = Rule> {
        let verb = prop_oneof![Just(Verb::Enable), Just(Verb::Disable), Just(Verb::Ignore)];
        let pattern = prop_oneof![
            "[ab]{1,2}\\.(service|timer)",
            "[ab]?\\*(\\.service|\\.timer)?",
            Just("*".to_owned()),
            Just("t@.service".to_owned()),
            "[\\[\\]!ab?*-]{1,4}",
        ];
        (verb, pattern, prop::collection::vec("[xy]", 0..3)).prop_map(
            |(verb, pattern, instances)| {
                let instances = if verb == Verb::Enable && pattern == "t@.service" {
                    instances
                } else {
                    Vec::new()
                };
                Rule {
                    verb,
                    pattern,
                    instances,
                }
            },
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_verdict_is_the_first_rule_that_names_the_unit_and_enable_where_none_does(
            rules in prop::collection::vec(rule(), 0..6),
            unit in prop_oneof![
                "[ab]{1,2}\\.(service|timer)",
                Just("t@.service".to_owned()),
                "t@[xyz]\\.service",
            ],
        ) {
            let text = said(&rules);
            let presets = presets(&text);
            // systemd.preset(5): the first line that names the unit decides,
            // a template's line by its instances first; none, and it is enabled.
            let named = rules.iter().find(|rule| {
                let by_instances = !rule.instances.is_empty()
                    && split_instance(&unit).is_some_and(|(template, instance)| {
                        template == rule.pattern
                            && instance.is_none_or(|instance| rule.instances.iter().any(|own| own == instance))
                    });
                // The one matcher, held to glibc's fnmatch(3) by its own
                // oracle test, without escapes as systemd matches.
                let by_pattern = atomos_fnmatch::matches(
                    &rule.pattern,
                    &unit,
                    atomos_fnmatch::Flags::NOESCAPE,
                );
                by_instances || by_pattern
            });
            let expected = match named {
                None => Verdict::Enable(Vec::new()),
                Some(rule) => match rule.verb {
                    Verb::Enable if unit == rule.pattern => Verdict::Enable(rule.instances.clone()),
                    Verb::Enable => Verdict::Enable(Vec::new()),
                    Verb::Disable => Verdict::Disable,
                    Verb::Ignore => Verdict::Ignore,
                },
            };
            prop_assert_eq!(presets.verdict(&unit), expected);
        }

        #[test]
        fn what_starts_after_the_presets_are_applied_is_what_they_enable(
            rules in prop::collection::vec(rule(), 0..6),
            linked in prop::collection::btree_set("[ab]{1,2}\\.(service|timer)", 0..6),
        ) {
            let units = ["a.service", "b.service", "aa.timer", "ab.service", "ba.timer", "bb.service"];
            let mut image = image(&units.map(|unit| (unit, "WantedBy=multi-user.target")));
            for unit in &linked {
                image
                    .link(
                        &format!("/etc/systemd/system/multi-user.target.wants/{unit}"),
                        &format!("/usr/lib/systemd/system/{unit}"),
                    )
                    .expect("linked");
            }
            let text = said(&rules);
            let presets = presets(&text);
            apply(&mut image, &presets, &names(&units), granted()).expect("applied");
            for unit in units {
                let there = image.exists(&format!("/etc/systemd/system/multi-user.target.wants/{unit}"));
                let wanted = match presets.verdict(unit) {
                    Verdict::Enable(_) => true,
                    Verdict::Disable => false,
                    Verdict::Ignore => linked.contains(unit),
                };
                prop_assert_eq!(there, wanted, "{}", unit);
            }
        }
    }
}
