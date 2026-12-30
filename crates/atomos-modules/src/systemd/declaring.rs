// SPDX-License-Identifier: Apache-2.0

//! A service's own unit, declared (decision 0275 point 3; roadmap M3.325,
//! its first part): [`service`], the constructor a module declares a
//! service's unit through, and [`laid`], how this module lays what is
//! realised of its kinds.
//!
//! **One compiler, one writer.** The unit is the one [`super::install`]
//! writes: compiled from the program's manifest by the same rendering
//! (its walls by `atomos_program_manifest::Walls`, the baseline and the
//! unit's own directives), every value already systemd's text -- a meant
//! `%` said `%%` by the one quoting (`atomos_unit_file::written`) -- and
//! declared as a resource of the kind unit through this module's frame,
//! its enablements beside it. Composition's realiser says it typed and
//! renders nothing; this module renders it and places it as it places every
//! unit, through [`super::write_unit`] and the tree's grant, when the
//! engine lays what was realised ([`laid`], registered with this module's
//! framing). No source but this module renders a unit (M3.340).
//!
//! **An enforced profile is loaded by the one loader alone** (the
//! coordinator's ruling of 2026-12-31 on the authority): a declared service
//! whose `AppArmor` profile is enforced is declared with its profile as a
//! system file beside it, its unit naming that profile by `AppArmorProfile=`
//! and wanting and ordered after the one loader of every enforced profile
//! ([`PROFILES_LOADER`]), which the hardening module lays; a declared unit
//! is never a loader itself, the one among them.
//!
//! **What waits for M3.325's second part** is refused, never declared
//! otherwise: a socket's unit, a console's holder, the agents' keymap
//! drop-in, and a service run as root, whose reason its unit carries for
//! the build's audit as a comment. A declared unit carries
//! no comment: its sections are directives alone, and what a comment of the
//! rendering explains -- the baseline decided by atomos -- is said where the
//! rendering is.

use atomos_composition::Resource;
use atomos_composition::realise::{Body, Entry};
use atomos_composition::resource::{Content, Enablement, Mode, Sections, Start, Unit, Value};
use atomos_modulekit::declare::Declarations;
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::rootfs::Rootfs;
use atomos_objects::{DirectiveName, Name, NormalPath, SectionName, UnitName};
use atomos_program_manifest::facts::PROFILES_LOADER;
use atomos_program_manifest::{Class, User};
use atomos_unit_file::written::Line;

use super::{
    BASE, Service, asking, console, doing, enable_own, file_of, link_unit, online, profile, render,
    sayable, serving, text_or_refusal, unit_of, write_unit,
};
use crate::systemfile::{self, SystemFile};

/// The handle of a service's unit declared through [`service`]: proof that
/// the unit was declared, through this module's frame, and its name -- what
/// a bus's file names in `SystemdService=`. Only [`service`] makes one.
///
/// ```compile_fail
/// # fn forged(name: atomos_objects::UnitName) -> atomos_modules::systemd::UnitRef {
/// atomos_modules::systemd::UnitRef { name }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitRef {
    /// The unit's name.
    name: UnitName,
}

impl UnitRef {
    /// The unit's name.
    #[must_use]
    pub fn name(&self) -> &UnitName {
        &self.name
    }
}

/// Declare `service`'s unit for the module whose declarations `out`
/// gathers: the unit, compiled from its program's manifest as
/// [`super::install`] compiles it, and an enablement for each target that
/// wants it, through this module's frame as the instance of its program's
/// name; and a system service's `AppArmor` profile, compiled from the same
/// manifest, as a system file beside it.
///
/// # Errors
///
/// [`Error::Unsupported`] for what [`super::install`] refuses of a service
/// that leaves nothing in the tree before it -- what a unit cannot say, a
/// boot held on the network, a user of the moment that would leave
/// something behind --, for what waits for M3.325's second part (a socket,
/// a console's holder, the agents' keymap, root), for a loader of profiles
/// and an enforced profile loaded otherwise than by the one loader
/// ([`loaded_otherwise`]), and where the vocabulary refuses a name, a
/// directive or a line.
pub fn service(out: &mut Declarations<'_>, service: &Service) -> Result<UnitRef, Error> {
    let named = format!("the {} service", service.program.name);
    if let Some(problem) = undeclarable(service)
        .or_else(|| sayable::unsayable(service))
        .or_else(|| serving::unsayable_serving(service))
        .or_else(|| online::holds_the_boot_on_the_network(service))
        // A declared service's module writes nothing of its own beside it:
        // the tree it would read a script of is empty.
        .or_else(|| sayable::left_behind(&Rootfs::new(), service))
    {
        return Err(Error::Unsupported {
            module: super::ID,
            problem: format!("{named}: {problem}"),
        });
    }
    let profile = profile::compiled(service)?;
    let unit = render(service);
    // Refused as its text would be, before anything is declared.
    text_or_refusal(&unit, &named)?;
    if let Some(problem) = loaded_otherwise(service, unit.sections(), profile.is_some()) {
        return Err(Error::Unsupported {
            module: super::ID,
            problem: format!("{named}: {problem}"),
        });
    }
    let sections = sections_of(unit.sections())?;
    let name =
        UnitName::read(&file_of(service)).map_err(Error::vocabulary(super::ID, "the unit"))?;
    let wanted = service
        .activation
        .wanted_by()
        .into_iter()
        .map(|target| {
            UnitName::read(target)
                .map(Start::WantedBy)
                .map_err(Error::vocabulary(super::ID, "the target that wants it"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let instance = Name::read(&service.program.name)
        .map_err(Error::vocabulary(super::ID, "the service's name"))?;
    out.within(&BASE, Some(instance), |out| {
        out.declare(Resource::Unit(Unit {
            name: name.clone(),
            sections,
        }));
        for start in wanted {
            out.declare(Resource::Enablement(Enablement {
                unit: name.clone(),
                start,
            }));
        }
        if let Some(profile) = &profile {
            declare_file(out, profile)?;
        }
        Ok(UnitRef { name })
    })
}

/// What of `service` a declared unit cannot carry until M3.325's second
/// part, said, if anything; and a loader of profiles, which a declared unit
/// never is -- the one loader is the hardening module's, laid as a unit of
/// its own, and a second is refused by the unit module wherever it is
/// written.
fn undeclarable(service: &Service) -> Option<String> {
    let waits = |what: &str| {
        Some(format!(
            "{what}, which a declared unit carries once roadmap M3.325's second part lands: \
             install it as a unit written for the module until then"
        ))
    };
    if !service.socket_units().is_empty() {
        return waits("its socket's unit");
    }
    if console::console_holder(service).is_some() {
        return waits("its console's holder");
    }
    if asking::asks_the_agents(&service.program) {
        return waits("the agents' drop-in after the keymap");
    }
    // Refused, and waiting for nothing: before root's reason, which a
    // loader -- root's -- would otherwise be refused by.
    if service.program.class() == Class::PolicyLoader {
        return Some(format!(
            "it is a loader of profiles, which a declared unit never is: every enforced profile \
             is loaded by the one loader, {PROFILES_LOADER}, which the hardening module lays"
        ));
    }
    if matches!(service.program.user, User::Root(_)) {
        return waits("root's reason, which its unit carries as a comment for the build's audit");
    }
    None
}

/// Why `service`, its unit rendered as `parts` and its profile compiled
/// beside it or not (`profiled`), is loaded otherwise than a declared unit
/// is, if it is: an enforced profile not compiled beside it, not named by
/// its unit's `AppArmorProfile=`, or not loaded by the one loader of every
/// enforced profile ([`PROFILES_LOADER`]), which its unit wants and is
/// ordered after, and requires never -- a restart of the loader restarts
/// none of the units it loads for --; and a unit whose profile is not
/// enforced naming the loader at all. (A loader itself is refused before:
/// [`undeclarable`].)
fn loaded_otherwise(
    service: &Service,
    parts: &[atomos_unit_file::written::Part],
    profiled: bool,
) -> Option<String> {
    let loader = format!("{PROFILES_LOADER}.service");
    let naming = |directive: &str| {
        parts
            .iter()
            .flat_map(atomos_unit_file::written::Part::lines)
            .any(|line| {
                matches!(line, Line::Directive { name, value }
                    if name == directive && value.split_whitespace().any(|unit| unit == loader))
            })
    };
    let requiring = ["Requires", "Requisite", "BindsTo", "Upholds"]
        .into_iter()
        .find(|directive| naming(directive));
    if !service.program.enforced() {
        return (naming("Wants") || naming("After") || requiring.is_some()).then(|| {
            format!("its profile is not enforced, and its unit names the one loader, {loader}")
        });
    }
    let attached = parts
        .iter()
        .flat_map(atomos_unit_file::written::Part::lines)
        .any(|line| {
            matches!(line, Line::Directive { name, value }
            if name == "AppArmorProfile" && *value == service.program.name)
        });
    if let Some(directive) = requiring {
        Some(format!(
            "its unit says {directive}={loader}: the one loader is wanted and ordered before \
             the units it loads for, never required"
        ))
    } else if !(profiled && attached && naming("Wants") && naming("After")) {
        Some(format!(
            "its AppArmor profile is enforced, and is declared beside its unit, named by \
             AppArmorProfile= and loaded by the one loader, {loader}, which its unit wants and \
             is ordered after, or not at all"
        ))
    } else {
        None
    }
}

/// The sections of `parts`, a rendered unit's, as a unit is declared: each
/// directive its name and its value, said as the rendering said it; a
/// comment and a blank line, which a declared unit carries none of, left
/// out.
///
/// # Errors
///
/// [`Error::Unsupported`] where the vocabulary refuses a section's or a
/// directive's name or a value.
fn sections_of(parts: &[atomos_unit_file::written::Part]) -> Result<Sections, Error> {
    let mut sections = Sections::new();
    for part in parts {
        let section = SectionName::read(part.name())
            .map_err(Error::vocabulary(super::ID, "a section's name"))?;
        let directives = sections.entry(section).or_default();
        for line in part.lines() {
            let Line::Directive { name, value } = line else {
                continue;
            };
            directives.push((
                DirectiveName::read(name)
                    .map_err(Error::vocabulary(super::ID, "a directive's name"))?,
                Value::text(
                    atomos_objects::Line::read(value)
                        .map_err(Error::vocabulary(super::ID, "a directive's value"))?,
                ),
            ));
        }
    }
    Ok(sections)
}

/// Declare `file`, rendered here, as a system file: its header and its
/// lines, the bytes [`systemfile::install`] writes.
fn declare_file(out: &mut Declarations<'_>, file: &SystemFile) -> Result<(), Error> {
    let path = NormalPath::read(&file.path).map_err(Error::vocabulary(super::ID, "the path"))?;
    let text = format!(
        "{}{}",
        atomos_composition::header(&file.because),
        file.contents
    );
    let lines = text
        .lines()
        .map(|line| atomos_objects::Line::read(line).map(Value::text))
        .collect::<Result<Vec<_>, _>>()
        .map_err(Error::vocabulary(super::ID, "a line of the file"))?;
    systemfile::system_file(out, path, Content::Lines(lines)).map(|_| ())
}

/// `target`, which the realiser names by its absolute path, as this module
/// links to it from `link` -- the one form of every link it makes, a
/// declared one and [`super::install`]'s alike (the coordinator's ruling of
/// 2026-12-30 on M3.325a): from a directory beside the target's, a `.wants`
/// or `.requires` one, `../` and its name, and from the target's own
/// directory its name alone, so that a link still points at its unit when
/// the tree is mounted somewhere other than `/`, as during a build it always
/// is; any other target -- `/dev/null`, a package's unit linked from `/etc`
/// -- by its absolute path.
fn linked_as(link: &str, target: &str) -> String {
    let directory = link.rsplit_once('/').map_or("", |(directory, _)| directory);
    let Some((home, file)) = target.rsplit_once('/') else {
        return target.to_owned();
    };
    if home == directory {
        file.to_owned()
    } else if directory
        .rsplit_once('/')
        .is_some_and(|(above, _)| above == home)
    {
        format!("../{file}")
    } else {
        target.to_owned()
    }
}

/// Lay `entry`, realised of a kind this module owns, at `path` as
/// `module`'s write (`atomos_modulekit::declare::Framing::laid_by`): a unit
/// rendered here and written as every unit is ([`write_unit`]: refused
/// where systemd would read it otherwise, headed, placed by the tree's
/// grant and noted in its record of units); a link that enables a unit
/// made as this module makes one, its line in the image's preset with it
/// ([`enable_own`]), and any other link of systemd's directories by
/// [`link_unit`].
///
/// # Errors
///
/// [`Error::Unsupported`] for an entry that is neither a unit nor a link,
/// or one not `root`'s, or a unit's not `0644`; what its rendering and its
/// writing refuse; [`Error::Tree`], naming the path.
pub(super) fn laid(
    rootfs: &mut Rootfs,
    module: ModuleId,
    path: &NormalPath,
    entry: &Entry,
) -> Result<(), Error> {
    let at = path.text();
    let unlaid = |why: &str| Error::Unsupported {
        module: super::ID,
        problem: format!("{at}: {why}, which the unit module does not lay"),
    };
    if (entry.uid, entry.gid) != (0, 0) {
        return Err(unlaid("an entry not root's"));
    }
    match &entry.body {
        Body::Unit(parts) => {
            if entry.mode != Mode::READ_BY_ALL {
                return Err(unlaid("a unit of another mode than 0644"));
            }
            let file = at.rsplit('/').next().unwrap_or(at);
            let because = file.strip_suffix(".service").map_or_else(
                || format!("the unit {file}"),
                |name| format!("the {name} service"),
            );
            let contents = text_or_refusal(&unit_of(parts.iter().cloned()), &because)?;
            write_unit(
                rootfs,
                &SystemFile {
                    path: at.to_owned(),
                    contents,
                    because,
                },
            )
        }
        Body::Link(target) => {
            let target = linked_as(at, target.text());
            let what = format!("linking {at} to {target}");
            let enables = at
                .rsplit('/')
                .nth(1)
                .and_then(|by| by.rsplit_once('.'))
                .is_some_and(|(_, how)| matches!(how, "wants" | "requires"));
            if enables {
                enable_own(rootfs, module, (at, &target), what)
            } else {
                link_unit(rootfs, at, &target).map_err(doing(what))
            }
        }
        Body::File(_) | Body::Directory => Err(unlaid("neither a unit nor a link")),
    }
}

#[cfg(test)]
mod tests {
    use super::linked_as;

    #[test]
    fn a_link_names_its_unit_as_install_links_one_and_anything_else_absolute() {
        for (link, target, linked) in [
            (
                "/etc/systemd/system/multi-user.target.wants/thing.service",
                "/etc/systemd/system/thing.service",
                "../thing.service",
            ),
            (
                "/etc/systemd/system/other.service",
                "/etc/systemd/system/thing.service",
                "thing.service",
            ),
            (
                "/etc/systemd/system/thing.service",
                "/dev/null",
                "/dev/null",
            ),
            (
                "/etc/systemd/system/multi-user.target.wants/thing.service",
                "/usr/lib/systemd/system/thing.service",
                "/usr/lib/systemd/system/thing.service",
            ),
            ("/etc/systemd/system/x.service", "nothing", "nothing"),
        ] {
            assert_eq!(linked_as(link, target), linked, "{link} -> {target}");
        }
    }
}
