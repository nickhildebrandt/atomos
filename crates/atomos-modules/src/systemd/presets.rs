// SPDX-License-Identifier: Apache-2.0

//! The image's preset: which units start, and which module decided each
//! (Q-398).
//!
//! A plain package brings programs, and a service runs only through a
//! module. That is said where systemd itself reads it, in one preset file
//! ([`PRESET`], systemd.preset(5)): an `enable` line for each unit a module
//! runs, under the module's name, and `disable *` last. The file is named to
//! sort before every other preset, so its last line decides every unit no
//! line above it names -- the presets a package ships, OpenZFS's
//! `50-zfs.preset` and systemd's own `90-systemd.preset`, are never reached.
//!
//! The links that start a unit are the preset evaluated, as `systemctl
//! preset` evaluates it ([`atomos_modulekit::preset`]), by this module and
//! nothing else:
//!
//! - the unit builder decides every unit of the machine's own as it links
//!   it -- a service, its socket, a timer, a mount, a boot's check -- under
//!   the module that asked for it (`decide`);
//! - a module that runs a unit a package ships decides it here and enables
//!   it in one call ([`enable`]), with why it starts without being asked
//!   (STD-PERF-13), which the package's unit cannot say: the reason's line
//!   above its own, then the links the unit's own `[Install]` section asks
//!   for;
//! - the package facility, after every run of dpkg, applies the preset to
//!   the units the packages of that run ship ([`apply`]), as Fedora's
//!   `%systemd_post` does at an install: whatever a maintainer script
//!   enabled that no line enables loses its links, and what a line enables
//!   has them.
//!
//! The root's own decisions are the package facility's and this module's,
//! written before the root's packages are installed ([`decide_shipped`]),
//! each with its reason.
//!
//! The preset is a registry every module that runs a package's unit adds
//! its line to, as the account files are one every module that makes an
//! account adds to: the unit builder declares it replaceable
//! (`Module::replaceable`), and the file says the same whatever order the
//! lines were added in -- modules by name, units by name under each.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_journal::entry::FieldName;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::preset::{self, Presets, Rule, Verb};
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::step::Step;

use super::ID;
use crate::systemfile::SystemFile;

/// The preset file: named to sort before every other one, in the directory
/// a vendor's presets are in.
pub const PRESET: &str = "/usr/lib/systemd/system-preset/00-atomos.preset";

/// What it says at debug of each link the preset takes, as it disables what
/// the link starts (Q-398), the link in its [`LINK`] field.
const PRESET_LINK_TAKEN: &str = "a link taken by the preset";

/// What it says at debug of each link a package's script made for everybody
/// that it takes back (Q-398), the link in its [`LINK`] field.
const SCRIPT_LINK_TAKEN: &str = "a link of a package's script taken back";

/// The link taken, by its path in the image.
const LINK: FieldName = FieldName::new("ATOMOS_LINK");

/// `step`, which links units of the machine's own and so decides them
/// (`decide`), declared to read and write the preset: what it adds its
/// lines to is the preset as the steps before it left it (Q-106). A step
/// that says nothing of what it reads reads the preset already.
#[must_use]
pub fn deciding(step: Step) -> Step {
    step.reads(Place::path(PRESET)).writes(Place::path(PRESET))
}

/// What the file is, in the header every file atomos writes starts with.
const BECAUSE: &str = "the units this image starts, each under the module that runs it, and no \
                       other (Q-398)";

/// What a module's group of lines starts with, before the module's name.
const GROUP: &str = "# The units the ";

/// And ends with, after it.
const GROUP_END: &str = " module runs:";

/// What a step that enables `unit` reads, besides what it writes: the
/// presets' directories, and the unit's file where systemd looks it up --
/// for a step that declares its reads rather than reading the whole image.
#[must_use]
pub fn read_to_enable(unit: &str) -> Vec<Place> {
    preset::DIRECTORIES
        .iter()
        .map(Place::under)
        .chain(
            preset::UNIT_DIRECTORIES
                .iter()
                .map(|directory| Place::path(format!("{directory}/{unit}"))),
        )
        .collect()
}

/// What a reason's line says between a unit's name and its reason, after
/// the comment's `# `: `# sshd-keygen.service starts because ...`.
const STARTS_BECAUSE: &str = " starts because ";

/// The decisions of the preset: each module's units, by the module, each
/// with why it starts without being asked where the module enabled a
/// package's unit ([`enable`]).
type Decisions = BTreeMap<String, BTreeMap<String, Option<String>>>;

/// Decide that `module` runs `unit`, a unit of the machine's own the
/// builder links -- an instance's name for a template's instance,
/// `getty@tty1.service`: its line in [`PRESET`], and nothing linked yet.
/// The unit's own file says why it starts (`X-AtomosStartedBecause=`); a
/// unit a package ships is decided with its reason, by [`decide_shipped`]
/// before its install and by [`enable`] after it, and by nothing else, so
/// that no such unit starts without one (STD-PERF-13).
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit -- or another instance of its
/// template -- another module decided already, or a preset not as this
/// module writes it; [`Error::Tree`] naming the file.
pub(super) fn decide(image: &mut Rootfs, module: ModuleId, unit: &str) -> Result<(), Error> {
    decided(image, module, unit, None)
}

/// `decide` `unit` for `module`, with why it starts where `because` says
/// one: a decision of the module's own keeps the reason it was given.
fn decided(
    image: &mut Rootfs,
    module: ModuleId,
    unit: &str,
    because: Option<&str>,
) -> Result<(), Error> {
    let mut decisions = read(image)?;
    // A template's instances are one line, its first: the template is one
    // module's, whichever of its instances another would run.
    let file = |name: &str| {
        preset::split_instance(name).map_or_else(|| name.to_owned(), |(template, _)| template)
    };
    if let Some((other, _)) = decisions.iter().find(|(other, units)| {
        other.as_str() != module.word() && units.keys().any(|own| file(own) == file(unit))
    }) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{unit} is decided by the {other} module already, and the {module} module \
                 decides it too: a unit is run by one module (Q-398)"
            ),
        });
    }
    let reason = decisions
        .entry(module.word().to_owned())
        .or_default()
        .entry(unit.to_owned())
        .or_default();
    if let Some(because) = because {
        *reason = Some(because.to_owned());
    }
    super::write_presets(
        image,
        &SystemFile {
            path: PRESET.to_owned(),
            contents: render(&decisions),
            because: BECAUSE.to_owned(),
        },
    )
}

/// A unit a package ships that a module decides before the package is
/// installed, and why it starts without being asked (STD-PERF-13), which
/// the package's unit cannot say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shipped {
    /// The unit's name.
    pub unit: &'static str,
    /// Why it starts without being asked, one line as it stands.
    pub because: &'static str,
}

/// The units of `shipped`, in order: what a module says its package units
/// are (`Module::package_units`).
#[must_use]
pub const fn units_of<const N: usize>(shipped: &[Shipped; N]) -> [&'static str; N] {
    let mut units = [""; N];
    let mut index = 0;
    while index < N {
        units[index] = shipped[index].unit;
        index += 1;
    }
    units
}

/// `decide` `shipped` for `module`, before its package is installed,
/// with its reason on the line above its own.
///
/// # Errors
///
/// As `decide`; [`Error::Unsupported`] for a reason that is not one line
/// as it stands.
pub fn decide_shipped(
    image: &mut Rootfs,
    module: ModuleId,
    shipped: &Shipped,
) -> Result<(), Error> {
    reasoned(module, shipped.unit, shipped.because)?;
    decided(image, module, shipped.unit, Some(shipped.because))
}

/// `because`, as `module` says why it runs `unit` at every start: one line
/// as it stands.
fn reasoned(module: ModuleId, unit: &str, because: &str) -> Result<(), Error> {
    if super::is_reason(because) {
        return Ok(());
    }
    Err(Error::Unsupported {
        module: ID,
        problem: format!(
            "the {module} module runs {unit} at every start because {because:?}, which is not \
             one line that says why as it stands (STD-PERF-13)"
        ),
    })
}

/// Run `unit`, a unit a package ships, for `module`, because `because`:
/// `decide` it, say why it starts without being asked on a line of its
/// own above its line (STD-PERF-13), and make the links its `[Install]`
/// section asks for, as `systemctl preset` makes them.
///
/// For the services that come with a package: the unit is the package's
/// and nothing here writes it, but whether it starts is this project's,
/// decided where systemd reads it, with the reason the unit's own
/// `X-AtomosStartedBecause=` would say.
///
/// # Errors
///
/// As `decide`; [`Error::Unsupported`] for a reason that is not one line
/// as it stands, a unit the image has no file of, and one whose links
/// cannot be made as systemd would.
pub fn enable(
    image: &mut Rootfs,
    module: ModuleId,
    unit: &str,
    because: &str,
) -> Result<(), Error> {
    reasoned(module, unit, because)?;
    decided(image, module, unit, Some(because))?;
    let file =
        preset::split_instance(unit).map_or_else(|| unit.to_owned(), |(template, _)| template);
    if preset::unit_file(image, &file).is_none() {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the {module} module runs {unit}, and the image has no unit file {file} that \
                 systemd loads: its package did not install it, or it is masked"
            ),
        });
    }
    apply(image, &BTreeSet::from([file])).map(|_| ())
}

/// Apply the image's presets to `units`, each named as its file is: what a
/// line enables gets its links, and what none does loses them, through the
/// unit builder's grant: every link made is noted in the tree's record of
/// units ([`Rootfs::placed_units`]). Answers the links taken, for the
/// build's log.
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit to decide where the image has no
/// [`PRESET`] yet -- with none, systemd enables every unit no other preset
/// names --, for a preset read before [`PRESET`] or in its place, for presets
/// this reader cannot read as systemd does, or a unit enabled whose links
/// cannot be made as systemd would; [`Error::Tree`] for a link the image
/// refuses.
pub fn apply(image: &mut Rootfs, units: &BTreeSet<String>) -> Result<Vec<String>, Error> {
    if !units.is_empty() && !image.exists(PRESET) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{} would be decided with no {PRESET}: with none, systemd enables every unit no \
                 other preset names. The root's own lines are written before its packages are \
                 installed",
                units.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        });
    }
    let unsupported = |error: preset::Error| match error {
        preset::Error::Tree { doing, source } => Error::tree(ID, doing, source),
        other => Error::Unsupported {
            module: ID,
            problem: atomos_error::said(&other),
        },
    };
    let presets = Presets::of_image(image).map_err(unsupported)?;
    // The image's preset decides first: a file that sorts before it, or of
    // its name in a directory systemd reads before it, or a mask of it,
    // would decide in its place. A generator is no unit and no preset: the
    // generators the hardening step masks (`MASKED_GENERATORS`, decision
    // 0337) are outside this rule, as is a unit masked because something
    // the preset does not decide would start it (`MASKED_UNITS`: udev's
    // `SYSTEMD_WANTS` for the debug shell).
    if let Some(first) = presets
        .files()
        .first()
        .filter(|first| first.as_str() != PRESET)
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{first} is read before {PRESET}, and would decide what starts in its place: \
                 the image's preset is the first, and no package or file may come before it"
            ),
        });
    }
    let applied = preset::apply(image, &presets, units, super::Builder::issued().grant())
        .map_err(unsupported)?;
    for link in &applied.taken {
        atomos_journal::event!(Debug, fields = &[(LINK, link.as_str())], PRESET_LINK_TAKEN);
    }
    Ok(applied.taken)
}

/// Every person's service manager has no preset of the image's: a unit of a
/// package's runs in people's sessions only where a module enables it
/// beside the unit (`super::enable_for_people`). So each link under
/// [`FOR_EVERY_PERSON`] that a run of dpkg made -- `changed`, as the image
/// keys its paths -- and that starts a unit, as a package's script makes one
/// for everybody (`deb-systemd-helper --user enable`, `systemctl --global
/// enable`), is taken back through the unit builder's grant (Q-398):
/// `ssh-agent.socket` where OpenSSH's client is, PipeWire's filter chain
/// where PipeWire is. Answers the links taken, for the build's log.
///
/// # Errors
///
/// [`Error::Tree`] naming the link the image refuses to give up.
pub fn take_back_for_people(
    image: &mut Rootfs,
    changed: &BTreeSet<String>,
) -> Result<Vec<String>, Error> {
    let below = format!("{}/", FOR_EVERY_PERSON.trim_start_matches('/'));
    let made: Vec<String> = changed
        .iter()
        .filter(|path| {
            path.strip_prefix(&below)
                .is_some_and(|rest| starts_a_unit(image, path, rest))
        })
        .map(|path| format!("/{path}"))
        .collect();
    for link in &made {
        atomos_journal::event!(Debug, fields = &[(LINK, link.as_str())], SCRIPT_LINK_TAKEN);
        image
            .remove_unit(link, super::Builder::issued().grant())
            .map_err(|source| Error::tree(ID, format!("taking back {link}"), source))?;
    }
    Ok(made)
}

/// Where every person's service manager reads the links that enable a unit
/// for everybody, which a package's script makes there.
pub const FOR_EVERY_PERSON: &str = "/etc/systemd/user";

/// What a unit's name ends in, by its kind: what a link is named for when it
/// starts something.
const UNIT_KINDS: &[&str] = &[
    ".service",
    ".socket",
    ".timer",
    ".path",
    ".target",
    ".mount",
    ".automount",
    ".swap",
    ".slice",
];

/// Whether the entry at `path`, `rest` below [`FOR_EVERY_PERSON`], is a link
/// that starts a unit: in a `.wants`, `.requires` or `.upholds` directory, or
/// an alias beside the units, named as a unit is, and no mask.
fn starts_a_unit(image: &Rootfs, path: &str, rest: &str) -> bool {
    let linked = image.entries().get(path).is_some_and(
        |entry| matches!(&entry.content, Content::Symlink(target) if target != "/dev/null"),
    );
    let (directory, name) = rest.rsplit_once('/').unwrap_or(("", rest));
    let placed = directory.is_empty()
        || (!directory.contains('/')
            && directory
                .rsplit_once('.')
                .is_some_and(|(_, kind)| ["wants", "requires", "upholds"].contains(&kind)));
    linked && placed && UNIT_KINDS.iter().any(|kind| name.ends_with(kind))
}

/// The preset's text: each module's group, its units' lines under it, and
/// `disable *` last.
fn render(decisions: &Decisions) -> String {
    let mut out = String::from(
        "# A plain package brings programs, and a service runs only through a module.\n\
         # This file sorts before every other preset, so the last line decides every\n\
         # unit no line above names: `systemctl preset` changes nothing a package\n\
         # ships.\n",
    );
    for (module, units) in decisions {
        let _ = writeln!(out, "\n{GROUP}{module}{GROUP_END}");
        // A template's instances on one line, as the template's, each
        // reason on a line of its own above it.
        let mut lines: BTreeMap<String, (Vec<&str>, Vec<String>)> = BTreeMap::new();
        for (unit, because) in units {
            let (pattern, instance) = match preset::split_instance(unit) {
                Some((template, Some(instance))) => (template, Some(instance)),
                _ => (unit.clone(), None),
            };
            let (instances, reasons) = lines.entry(pattern).or_default();
            instances.extend(instance);
            reasons.extend(
                because
                    .iter()
                    .map(|because| format!("# {unit}{STARTS_BECAUSE}{because}\n")),
            );
        }
        for (pattern, (instances, reasons)) in lines {
            let rule = Rule {
                verb: Verb::Enable,
                pattern,
                instances: instances.into_iter().map(str::to_owned).collect(),
            };
            let _ = writeln!(out, "{}{}", reasons.concat(), rule.line());
        }
    }
    out.push_str("\ndisable *\n");
    out
}

/// The decisions [`PRESET`] holds, none where there is none yet.
fn read(image: &Rootfs) -> Result<Decisions, Error> {
    let mut decisions = Decisions::new();
    let Some(bytes) = image.read(PRESET) else {
        return Ok(decisions);
    };
    let unwritten = |why: String| Error::Unsupported {
        module: ID,
        problem: format!("{PRESET} is not as the unit builder writes it: {why}"),
    };
    let text = String::from_utf8_lossy(bytes);
    let mut module: Option<String> = None;
    let mut reasons: Vec<(String, String, String)> = Vec::new();
    for line in text.lines() {
        if let Some(name) = line
            .strip_prefix(GROUP)
            .and_then(|rest| rest.strip_suffix(GROUP_END))
        {
            module = Some(name.to_owned());
            continue;
        }
        if let (Some(owner), Some((unit, because))) = (
            &module,
            line.strip_prefix("# ")
                .and_then(|rest| rest.split_once(STARTS_BECAUSE)),
        ) {
            reasons.push((owner.clone(), unit.to_owned(), because.to_owned()));
            continue;
        }
        if line.is_empty() || line.starts_with('#') || line == "disable *" {
            continue;
        }
        let rules = preset::read(line).map_err(|error| unwritten(atomos_error::said(&error)))?;
        let (Some(owner), [rule]) = (&module, rules.as_slice()) else {
            return Err(unwritten(format!("{line:?} is under no module's name")));
        };
        if rule.verb != Verb::Enable {
            return Err(unwritten(format!("{line:?} is no module's enable")));
        }
        let units = decisions.entry(owner.clone()).or_default();
        if rule.instances.is_empty() {
            units.insert(rule.pattern.clone(), None);
        }
        for instance in &rule.instances {
            units.insert(
                rule.pattern.replacen("@.", &format!("@{instance}."), 1),
                None,
            );
        }
    }
    for (owner, unit, because) in reasons {
        let Some(reason) = decisions
            .get_mut(&owner)
            .and_then(|units| units.get_mut(&unit))
        else {
            return Err(unwritten(format!(
                "{unit} starts because {because:?}, and the {owner} module runs no {unit}"
            )));
        };
        *reason = Some(because);
    }
    Ok(decisions)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_modulekit::module::ModuleId;
    use atomos_modulekit::rootfs::Rootfs;

    use super::{
        PRESET, Shipped, apply, decide, decide_shipped, enable, read, take_back_for_people,
        units_of,
    };

    /// A tree open to systemd's directories, as a package's is: what these
    /// tests lay a package's units, links and presets in, beside what the
    /// unit builder places.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays a tree as a package's, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn packaged_tree() -> Rootfs {
        Rootfs::payload()
    }

    /// The preset's text.
    fn text(image: &Rootfs) -> String {
        String::from_utf8(image.read(PRESET).expect("written").to_vec()).expect("text")
    }

    #[test]
    fn each_module_s_units_are_under_its_name_whatever_order_they_were_decided_in() {
        let decided = [
            (ModuleId::new("systemd-unit"), "getty@tty1.service"),
            (ModuleId::new("ssh"), "ssh.service"),
            (ModuleId::new("apt"), "fstrim.timer"),
            (ModuleId::new("systemd-unit"), "remote-fs.target"),
            (ModuleId::new("ssh"), "sshd-keygen.service"),
            (ModuleId::new("systemd-unit"), "getty@tty2.service"),
        ];
        let mut forwards = packaged_tree();
        for (module, unit) in decided {
            decide(&mut forwards, module, unit).expect("decided");
        }
        let mut backwards = packaged_tree();
        for (module, unit) in decided.iter().rev() {
            decide(&mut backwards, *module, unit).expect("decided");
        }
        assert_eq!(text(&forwards), text(&backwards));
        assert!(
            text(&forwards).ends_with(
                "# The units the apt module runs:\nenable fstrim.timer\n\n\
                 # The units the ssh module runs:\nenable ssh.service\nenable sshd-keygen.service\n\n\
                 # The units the systemd-unit module runs:\nenable getty@.service tty1 tty2\n\
                 enable remote-fs.target\n\ndisable *\n"
            ),
            "{}",
            text(&forwards)
        );
        assert!(text(&forwards).starts_with("# Written by atomos: the units this image starts"));
        // Decided again by the same module, it says the same.
        let before = text(&forwards);
        decide(&mut forwards, ModuleId::new("ssh"), "ssh.service").expect("decided");
        assert_eq!(text(&forwards), before);
        assert_eq!(read(&forwards).expect("read")["systemd-unit"].len(), 3);
    }

    #[test]
    fn a_unit_another_module_decides_is_refused_naming_both() {
        let mut image = packaged_tree();
        decide(&mut image, ModuleId::new("ssh"), "ssh.service").expect("decided");
        let said = decide(&mut image, ModuleId::new("networks"), "ssh.service")
            .expect_err("refused")
            .to_string();
        assert!(
            said.contains(
                "ssh.service is decided by the ssh module already, and the networks module \
                 decides it too"
            ),
            "{said}"
        );
        // Another instance of a template one module decides: one line, the
        // first, would hold both, and the second's would never start.
        decide(
            &mut image,
            ModuleId::new("systemd-unit"),
            "getty@tty1.service",
        )
        .expect("decided");
        decide(
            &mut image,
            ModuleId::new("systemd-unit"),
            "getty@tty2.service",
        )
        .expect("its own");
        let said = decide(&mut image, ModuleId::new("kiosk"), "getty@tty3.service")
            .expect_err("refused")
            .to_string();
        assert!(
            said.contains("decided by the systemd-unit module already"),
            "{said}"
        );
    }

    #[test]
    fn a_preset_not_as_the_builder_writes_it_is_refused() {
        for written in [
            "enable a.service\n",
            "# The units the x module runs:\ndisable a.service\n",
            "# The units the x module runs:\nstart a.service\n",
            "# The units the x module runs:\n# c.service starts because it must\nenable a.service\n",
        ] {
            let mut image = packaged_tree();
            image
                .write(PRESET, written.as_bytes(), 0o644)
                .expect("written");
            let said = decide(&mut image, ModuleId::new("x"), "b.service")
                .expect_err(written)
                .to_string();
            assert!(
                said.contains("is not as the unit builder writes it"),
                "{said}"
            );
        }
    }

    /// Requirement: STD-PERF-13 -- a package's unit a module starts says why
    /// on the line above its own, and keeps it as the preset is written
    /// again. Technique: equivalence partitioning -- a reason, the unit
    /// decided again, another unit decided after it, a reason that is no
    /// line as it stands. Oracle: `systemd.preset(5)`, a `#` line is a
    /// comment.
    #[test]
    fn a_package_s_unit_a_module_enables_says_why_above_its_line() {
        let mut image = packaged_tree();
        image
            .write(
                "/usr/lib/systemd/system/zed.service",
                b"[Install]\nWantedBy=zfs.target\n",
                0o644,
            )
            .expect("written");
        enable(
            &mut image,
            ModuleId::new("storage"),
            "zed.service",
            "it says a pool's faults",
        )
        .expect("enabled");
        decide(&mut image, ModuleId::new("storage"), "zed.service").expect("again");
        decide(&mut image, ModuleId::new("storage"), "a.service").expect("another");
        assert!(
            text(&image).ends_with(
                "# The units the storage module runs:\nenable a.service\n\
                 # zed.service starts because it says a pool's faults\nenable zed.service\n\n\
                 disable *\n"
            ),
            "{}",
            text(&image)
        );
        assert_eq!(
            read(&image).expect("read")["storage"]["zed.service"].as_deref(),
            Some("it says a pool's faults")
        );
        for because in ["", " it", "it\nmust", "100%"] {
            let said = enable(&mut image, ModuleId::new("storage"), "zed.service", because)
                .expect_err(because)
                .to_string();
            assert!(
                said.contains("which is not one line that says why"),
                "{said}"
            );
        }
    }

    /// Requirement: STD-PERF-13 -- a unit a module decides before its
    /// package is installed says why it starts, as one it enables does, and
    /// the module's package units are its units, in order. Technique:
    /// equivalence partitioning -- a reason, and one that is no line.
    /// Oracle: `systemd.preset(5)`, a `#` line is a comment.
    #[test]
    fn a_unit_decided_before_its_package_says_why_above_its_line() {
        let shipped = [
            Shipped {
                unit: "fstrim.timer",
                because: "it trims",
            },
            Shipped {
                unit: "b.service",
                because: "it must",
            },
        ];
        assert_eq!(units_of(&shipped), ["fstrim.timer", "b.service"]);
        let mut image = Rootfs::new();
        decide_shipped(&mut image, ModuleId::new("apt"), &shipped[0]).expect("decided");
        assert!(
            text(&image).ends_with(
                "# The units the apt module runs:\n# fstrim.timer starts because it trims\n\
                 enable fstrim.timer\n\ndisable *\n"
            ),
            "{}",
            text(&image)
        );
        let said = decide_shipped(
            &mut image,
            ModuleId::new("apt"),
            &Shipped {
                unit: "c.service",
                because: "it\tmust",
            },
        )
        .expect_err("refused")
        .to_string();
        assert!(
            said.contains("the apt module runs c.service at every start because \"it\\tmust\""),
            "{said}"
        );
    }

    #[test]
    fn a_module_s_unit_is_enabled_as_its_install_section_says_and_noted_as_the_builder_s() {
        let mut image = packaged_tree();
        image
            .write(
                "/usr/lib/systemd/system/ssh.service",
                b"[Service]\nExecStart=/usr/sbin/sshd -D\n\n[Install]\nWantedBy=multi-user.target\nAlias=sshd.service\n",
                0o644,
            )
            .expect("written");
        enable(
            &mut image,
            ModuleId::new("ssh"),
            "ssh.service",
            "it is asked",
        )
        .expect("enabled");
        for link in [
            "/etc/systemd/system/multi-user.target.wants/ssh.service",
            "/etc/systemd/system/sshd.service",
        ] {
            let entry = image.entry(link).expect("linked");
            assert_eq!(
                image.placed_units().get(link.trim_start_matches('/')),
                Some(entry),
                "{link}"
            );
        }
        let said = enable(
            &mut image,
            ModuleId::new("health"),
            "smartmontools.service",
            "it watches",
        )
        .expect_err("refused")
        .to_string();
        assert!(
            said.contains(
                "the health module runs smartmontools.service, and the image has no unit file \
                 smartmontools.service"
            ),
            "{said}"
        );
        // Masked before the package's file: systemd loads no file of it.
        image
            .write(
                "/usr/lib/systemd/system/chrony.service",
                b"[Service]\nExecStart=/usr/sbin/chronyd\n\n[Install]\nWantedBy=multi-user.target\n",
                0o644,
            )
            .expect("written");
        image
            .link("/etc/systemd/system/chrony.service", "/dev/null")
            .expect("masked");
        let said = enable(
            &mut image,
            ModuleId::new("time"),
            "chrony.service",
            "it keeps the clock",
        )
        .expect_err("refused")
        .to_string();
        assert!(
            said.contains("has no unit file chrony.service that systemd loads"),
            "{said}"
        );
        assert!(
            image
                .entry("/etc/systemd/system/multi-user.target.wants/chrony.service")
                .is_none()
        );
    }

    #[test]
    fn what_a_package_s_script_enabled_and_no_line_enables_loses_its_links() {
        let mut image = packaged_tree();
        decide(
            &mut image,
            ModuleId::new("systemd-unit"),
            "getty@tty1.service",
        )
        .expect("decided");
        for (unit, install) in [
            (
                "getty@.service",
                "WantedBy=getty.target\nDefaultInstance=tty1",
            ),
            ("e2scrub_reap.service", "WantedBy=multi-user.target"),
        ] {
            image
                .write(
                    &format!("/usr/lib/systemd/system/{unit}"),
                    format!("[Install]\n{install}\n").as_bytes(),
                    0o644,
                )
                .expect("written");
        }
        for (link, target) in [
            ("getty.target.wants/getty@tty1.service", "getty@.service"),
            (
                "multi-user.target.wants/e2scrub_reap.service",
                "e2scrub_reap.service",
            ),
        ] {
            image
                .link(
                    &format!("/etc/systemd/system/{link}"),
                    &format!("/usr/lib/systemd/system/{target}"),
                )
                .expect("linked");
        }
        let taken = apply(
            &mut image,
            &BTreeSet::from([
                "getty@.service".to_owned(),
                "e2scrub_reap.service".to_owned(),
            ]),
        )
        .expect("applied");
        assert_eq!(
            taken,
            ["/etc/systemd/system/multi-user.target.wants/e2scrub_reap.service"]
        );
        assert!(image.exists("/etc/systemd/system/getty.target.wants/getty@tty1.service"));
        image
            .write(
                "/usr/lib/systemd/system-preset/50-bad.preset",
                b"start x\n",
                0o644,
            )
            .expect("written");
        let said = apply(&mut image, &BTreeSet::new())
            .expect_err("refused")
            .to_string();
        assert!(
            said.contains("50-bad.preset: line 1: neither enable"),
            "{said}"
        );
    }

    #[test]
    fn a_preset_read_before_the_image_s_own_is_refused_naming_it() {
        for (path, masks) in [
            ("/usr/lib/systemd/system-preset/00-agent.preset", false),
            ("/etc/systemd/system-preset/00-atomos.preset", false),
            ("/etc/systemd/system-preset/00-atomos.preset", true),
        ] {
            let mut image = packaged_tree();
            decide(&mut image, ModuleId::new("ssh"), "ssh.service").expect("decided");
            if masks {
                image.link(path, "/dev/null").expect("masked");
            } else {
                image.write(path, b"enable *\n", 0o644).expect("written");
            }
            let said = apply(&mut image, &BTreeSet::new())
                .expect_err("refused")
                .to_string();
            assert!(
                said.contains(&format!("{path} is read before {PRESET}")),
                "{said}"
            );
        }
    }

    #[test]
    fn a_unit_is_not_decided_before_the_image_has_its_preset() {
        let mut image = packaged_tree();
        image
            .write(
                "/usr/lib/systemd/system/nginx.service",
                b"[Install]\nWantedBy=multi-user.target\n",
                0o644,
            )
            .expect("written");
        let said = apply(&mut image, &BTreeSet::from(["nginx.service".to_owned()]))
            .expect_err("refused")
            .to_string();
        assert!(
            said.contains("nginx.service would be decided with no"),
            "{said}"
        );
        assert!(!image.exists("/etc/systemd/system/multi-user.target.wants/nginx.service"));
        // Nothing to decide needs none.
        assert_eq!(
            apply(&mut image, &BTreeSet::new()).expect("nothing"),
            Vec::<String>::new()
        );
    }

    /// Requirement: Q-398 for every person's service manager (archreview-r16
    /// R16-5, its review's fix round) -- a link a package's script made for
    /// everybody under `/etc/systemd/user` is taken back, and nothing else:
    /// a mask, a unit, a link that was there before, one in a directory that
    /// starts nothing. Technique: equivalence partitioning over what a script
    /// leaves there. Oracle: systemd.unit(5)'s `.wants`/`.requires`/`.upholds`
    /// and aliases.
    #[test]
    fn a_link_a_script_made_for_every_person_is_taken_back_and_nothing_else() {
        let mut image = packaged_tree();
        let before = image.mark();
        for (path, target) in [
            (
                "etc/systemd/user/sockets.target.wants/ssh-agent.socket",
                "/usr/lib/systemd/user/ssh-agent.socket",
            ),
            (
                "etc/systemd/user/default.target.wants/filter-chain.service",
                "/usr/lib/systemd/user/filter-chain.service",
            ),
            (
                "etc/systemd/user/dbus-org.example.service",
                "/usr/lib/systemd/user/example.service",
            ),
            ("etc/systemd/user/masked.service", "/dev/null"),
            (
                "etc/systemd/user/a/b.target.wants/deep.service",
                "/usr/lib/systemd/user/deep.service",
            ),
            (
                "etc/systemd/user/default.target.wants/README",
                "/usr/share/doc/README",
            ),
            (
                "etc/systemd/system/multi-user.target.wants/ssh.service",
                "/usr/lib/systemd/system/ssh.service",
            ),
        ] {
            image
                .link(&format!("/{path}"), target)
                .expect("laid as a package lays it");
        }
        let changed = image.since(before).expect("this tree");
        let taken = take_back_for_people(&mut image, &changed).expect("taken back");
        assert_eq!(
            taken,
            [
                "/etc/systemd/user/dbus-org.example.service",
                "/etc/systemd/user/default.target.wants/filter-chain.service",
                "/etc/systemd/user/sockets.target.wants/ssh-agent.socket",
            ]
        );
        for kept in [
            "/etc/systemd/user/masked.service",
            "/etc/systemd/user/a/b.target.wants/deep.service",
            "/etc/systemd/user/default.target.wants/README",
            "/etc/systemd/system/multi-user.target.wants/ssh.service",
        ] {
            assert!(image.exists(kept), "{kept}");
        }
        // A link there before the run is no run's to take back.
        let later = image.mark();
        let unchanged = image.since(later).expect("this tree");
        image
            .link(
                "/etc/systemd/user/sockets.target.wants/before.socket",
                "/usr/lib/systemd/user/before.socket",
            )
            .expect("laid before");
        assert_eq!(
            take_back_for_people(&mut image, &unchanged).expect("nothing"),
            Vec::<String>::new()
        );
        assert!(image.exists("/etc/systemd/user/sockets.target.wants/before.socket"));
    }
}
