// SPDX-License-Identifier: Apache-2.0

//! What keeps its state on a dataset a key opens starts only where that
//! dataset is mounted (Q-499; D-20261225-0413-3; the coordinator's ruling of
//! 2026-12-30 22:13 on the review of block unsealeddegraded). A dataset whose
//! key was not loaded at a start -- the vault or the early key shut -- has
//! its mount skipped, which satisfies what requires it (`Requires=`,
//! `RequiresMountsFor=`, and the mount a `StateDirectory=` brings, which
//! systemd requires as it does one named in `RequiresMountsFor=`,
//! systemd.exec(5), "Implicit Dependencies"): without more, a service would
//! start on the empty directory beneath, on the root's writable layer, in
//! place of a person's or a service's data -- a login's home, a share, a
//! project service's state -- and what it wrote there would vanish at the
//! next start whose key opens.
//!
//! So the one rule: a unit that cannot run without a path on such a dataset
//! asks whether the dataset's mount point is mounted
//! (`ConditionPathIsMountPoint=`), beside every path it requires -- skipped,
//! never failed, so that no unit fails for a key the machine's measured
//! state keeps shut (decision 0152 §7), and said by systemd as a condition
//! unmet. A unit atomos writes asks it of every path it names
//! ([`super::Service::mounts`], [`Keyed`]); a unit that keeps a state
//! place by `StateDirectory=` -- the image's own or a package's -- asks it
//! in a drop-in of its own ([`on_its_dataset`]). The exceptions are the
//! services Q-399 and Q-499 keep running on memory for the start, listed by
//! name here alone ([`IN_MEMORY`]).

use atomos_config::schema::Config;
use atomos_config::state::{self, Place, Reach};
use atomos_modulekit::effects::Place as Written;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_unit_file::written::{Part, Unit};

use super::{DIRECTORY, ID, text_or_refusal};
use crate::systemfile::SystemFile;

/// The condition the rule asks.
pub(super) const ASKED: &str = "ConditionPathIsMountPoint";

/// The services Q-399 and Q-499 keep running where the dataset of their
/// state is not mounted, their state in memory for that start -- by the
/// places they keep it in, whose units these are: Kea's leases, so that the
/// router hands out addresses; the threat feeds' zones, so that the
/// firewall keeps refusing what it refused. The clock's place and the
/// timers' records are reached by no unit's requirement
/// ([`Reach::Optional`]; systemd's own, for the timers), and the journal is
/// kept in `/run` by journald, which needs no mount: none of them is asked.
pub const IN_MEMORY: [&Place; 2] = [&state::LEASES, &state::FEEDS];

/// Whether the unit `name` -- a service's, without `.service`, an
/// instance's with its instance -- is one of [`IN_MEMORY`]'s.
#[must_use]
pub fn kept_in_memory(name: &str) -> bool {
    IN_MEMORY
        .iter()
        .filter_map(|place| place.unit)
        .any(|unit| match unit.strip_suffix('@') {
            Some(template) => name
                .strip_prefix(template)
                .is_some_and(|instance| instance.starts_with('@')),
            None => unit.strip_suffix(".service").unwrap_or(unit) == name,
        })
}

/// The input of a step that writes a unit asking
/// `ConditionPathIsMountPoint=`: the mount points of the datasets a key
/// opens, one a line.
const KEYED: &str = "the mount points of the datasets a key opens";

/// The mount points of the datasets a key opens on a machine: every dataset
/// of an encrypted pool, the early key's and the vault's alike.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Keyed(Vec<String>);

impl Keyed {
    /// Those of a machine of `config`, in order, once each.
    #[must_use]
    pub fn of(config: &Config) -> Self {
        let mut points: Vec<String> = config
            .datasets()
            .into_iter()
            .filter(|one| one.encrypted.is_some())
            .map(|one| one.path.into_owned())
            .collect();
        points.sort();
        points.dedup();
        Self(points)
    }

    /// `step`, carrying those of a machine of `config`.
    #[must_use]
    pub fn carried(step: Step, config: &Config) -> Step {
        Self::of(config).carry(step)
    }

    /// `step`, carrying these: what [`Self::carried`] gives a step once the
    /// configuration has said which.
    #[must_use]
    pub fn carry(&self, step: Step) -> Step {
        step.with(KEYED, self.0.join("\n"))
    }

    /// What `step` carries.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a step that carries none, or a mount point
    /// that is no absolute path.
    pub fn declared(step: &Step) -> Result<Self, Error> {
        let refused = |what: String| Error::Unsupported {
            module: ID,
            problem: format!(
                "a step that writes a unit carries {what} for the mount points of the datasets \
                 a key opens, which the planner does not write"
            ),
        };
        let carried = step
            .inputs
            .get(KEYED)
            .ok_or_else(|| refused("nothing".to_owned()))?;
        let points: Vec<String> = carried
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect();
        match points.iter().find(|point| !point.starts_with('/')) {
            Some(point) => Err(refused(format!("{point:?}"))),
            None => Ok(Self(points)),
        }
    }

    /// The mount point of the dataset a key opens that holds `path` -- the
    /// path itself, or the deepest above it --, if any.
    fn holding(&self, path: &str) -> Option<&str> {
        self.0
            .iter()
            .filter(|point| {
                path == point.as_str()
                    || path
                        .strip_prefix(point.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
            .max_by_key(|point| point.len())
            .map(String::as_str)
    }

    /// What the unit `name`, which cannot run without each of `paths`,
    /// asks (`ConditionPathIsMountPoint=`): the mount point of each dataset
    /// a key opens that holds one of them, in order and once each; nothing
    /// for one of [`IN_MEMORY`].
    #[must_use]
    pub fn asked<'a, 'p>(
        &'a self,
        name: &str,
        paths: impl IntoIterator<Item = &'p str>,
    ) -> Vec<&'a str> {
        if kept_in_memory(name) {
            return Vec::new();
        }
        let mut points: Vec<&str> = paths
            .into_iter()
            .filter_map(|path| self.holding(path))
            .collect();
        points.sort_unstable();
        points.dedup();
        points
    }
}

/// The rule written into the `[Unit]` part of `service`'s own unit: what
/// it asks ([`Keyed::asked`]) beside every path it requires.
pub(super) fn asked_in(part: &mut Part, service: &super::Service) {
    let mounts = service.mounts.iter().map(String::as_str);
    for point in service.keyed.asked(&service.program.name, mounts) {
        part.directive(ASKED, atomos_unit_file::written::literal(point));
    }
}

/// The drop-in [`on_its_dataset`] writes.
const DROP_IN: &str = "10-atomos-on-its-dataset.conf";

/// The unit file of a place's unit: its own name, or a template's.
fn unit_file(unit: &str) -> String {
    if unit.ends_with('@') {
        format!("{unit}.service")
    } else {
        unit.to_owned()
    }
}

/// The state places of a machine of `config` whose unit asks
/// `ConditionPathIsMountPoint=` in a drop-in of its own
/// ([`on_its_dataset`]): each a dataset a key opens,
/// reached by its unit's `StateDirectory=` ([`Reach::Required`]), and none
/// of [`IN_MEMORY`].
#[must_use]
pub fn asking_places(config: &Config) -> Vec<&'static Place> {
    let keyed = Keyed::of(config);
    config
        .state_places()
        .into_iter()
        .filter(|place| {
            place.reach == Reach::Required
                && place.unit.is_some()
                && !IN_MEMORY.iter().any(|kept| kept.path == place.path)
                && keyed.holding(place.path).is_some()
        })
        .collect()
}

/// What [`on_its_dataset`] writes for `place`: what a step that has it
/// written says it writes.
#[must_use]
pub fn asking_written(place: &Place) -> Option<Written> {
    let unit = place.unit?;
    Some(Written::path(format!(
        "{DIRECTORY}/{}.d/{DROP_IN}",
        unit_file(unit)
    )))
}

/// The rule laid over the unit of `place`, one of [`asking_places`]: a
/// drop-in of its own, beside the unit's files and every other drop-in of
/// it, that asks whether the place's dataset is mounted
/// (`ConditionPathIsMountPoint=`) -- one condition more among the unit's,
/// which it does not reset.
///
/// # Errors
///
/// [`Error::Unsupported`] for a place without a unit; [`Error::Tree`],
/// naming the drop-in.
pub fn on_its_dataset(rootfs: &mut Rootfs, place: &Place) -> Result<(), Error> {
    let Some(unit) = place.unit else {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("{} is kept by no unit, which nothing could ask", place.path),
        });
    };
    let file = unit_file(unit);
    let mut part = Part::new("Unit");
    part.comment(format!(
        "{} is kept on a dataset a key opens: where its key was not loaded at",
        place.holds
    ))
    .comment("this start, its mount is skipped, and this unit does not start on the")
    .comment("empty directory beneath it (Q-499).")
    .directive(ASKED, place.path);
    let mut drop_in = Unit::new();
    drop_in.push(part);
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{file}.d/{DROP_IN}"),
            contents: text_or_refusal(&drop_in, &format!("asking {file} for its dataset"))?,
            because: format!("Q-499: {file} starts only where {} is mounted", place.path),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{IN_MEMORY, Keyed, kept_in_memory};

    /// Verifies: M7.34. Technique: decision table, over (a path that is a
    /// mount point a key opens, below one, below two nested, beside one
    /// under a name it begins, or on none) x (one of [`IN_MEMORY`]'s units,
    /// an instance of a template among them, or another). Oracle:
    /// specification (the coordinator's ruling of 2026-12-30 22:13: the
    /// condition beside every path required on a keyed dataset, the
    /// services kept in memory excepted by name).
    #[test]
    fn a_unit_asks_for_each_dataset_a_key_opens_that_holds_what_it_needs() {
        let keyed = Keyed(vec![
            "/home/ada".to_owned(),
            "/srv".to_owned(),
            "/srv/home".to_owned(),
            "/var/lib/kea".to_owned(),
        ]);
        for (path, asked) in [
            ("/srv", Some("/srv")),
            ("/srv/share", Some("/srv")),
            ("/srv/home", Some("/srv/home")),
            ("/srv/home/ada/notes", Some("/srv/home")),
            ("/srvx", None),
            ("/home/ada", Some("/home/ada")),
            ("/home", None),
            ("/run/atomos-ingress/bpf", None),
        ] {
            assert_eq!(
                keyed.asked("echo", [path]),
                asked.into_iter().collect::<Vec<_>>(),
                "{path}"
            );
        }
        // Once each, in order, whatever order and repetition they came in.
        assert_eq!(
            keyed.asked("echo", ["/srv/home/a", "/srv/b", "/srv/home/c"]),
            ["/srv", "/srv/home"]
        );
        // Kea's instances and the feeds' fetcher run on memory.
        for name in ["atomos-kea@office", "atomos-feeds"] {
            assert!(kept_in_memory(name), "{name}");
            assert_eq!(
                keyed.asked(name, ["/var/lib/kea"]),
                Vec::<&str>::new(),
                "{name}"
            );
        }
        for name in ["atomos-kea", "atomos-keax@office", "echo", "atomos-feedsx"] {
            assert!(!kept_in_memory(name), "{name}");
        }
        assert_eq!(
            keyed.asked("atomos-keax@office", ["/var/lib/kea"]),
            ["/var/lib/kea"]
        );
        assert_eq!(IN_MEMORY.len(), 2);
        // A machine without a key asks nothing.
        assert_eq!(Keyed::default().asked("echo", ["/srv"]), Vec::<&str>::new());
    }

    /// Verifies: M7.34. Technique: equivalence partitioning of what a step
    /// carries -- what the planner writes, nothing, a mount point that is no
    /// absolute path. Oracle: specification (`Keyed::declared`'s errors):
    /// read back as carried, or refused naming what it carries.
    #[test]
    fn a_step_carries_the_mount_points_as_the_planner_writes_them_and_nothing_else() {
        use atomos_modulekit::limit::Limit;

        let step = || super::Step::new(super::ID, "Write a unit", Limit::seconds(1));
        let keyed = Keyed(vec!["/srv".to_owned(), "/srv/home".to_owned()]);
        assert_eq!(Keyed::declared(&keyed.carry(step())).ok(), Some(keyed));
        assert_eq!(
            Keyed::declared(&Keyed::default().carry(step())).ok(),
            Some(Keyed::default())
        );
        for (carried, why) in [
            (None, "carries nothing for the mount points"),
            (
                Some("/srv\nsrv/home"),
                "carries \"srv/home\" for the mount points",
            ),
        ] {
            let step = match carried {
                Some(points) => step().with(super::KEYED, points),
                None => step(),
            };
            let refused = atomos_error::said(&Keyed::declared(&step).expect_err("refused"));
            assert!(refused.contains(why), "{refused}");
        }
    }

    /// Verifies: M7.34. Technique: example, a template's place and a place
    /// kept by no unit. Oracle: systemd.unit(5) -- a template's drop-ins are
    /// read from `<name>@.service.d/`.
    #[test]
    fn a_place_s_drop_in_is_named_by_its_unit_s_file() {
        use atomos_config::state::{LEASES, TIMERS};

        assert_eq!(
            super::asking_written(&LEASES),
            Some(super::Written::path(
                "/etc/systemd/system/atomos-kea@.service.d/10-atomos-on-its-dataset.conf"
            ))
        );
        assert_eq!(super::asking_written(&TIMERS), None);
    }

    /// Verifies: M7.34. Technique: scenario, over a unit atomos writes and
    /// a place's unit, each beside a key's dataset or not. Oracle:
    /// specification (the ruling's `ConditionPathIsMountPoint=` beside the
    /// path required, never resetting the unit's own conditions): the
    /// condition written where the dataset is a key's, and nowhere else; a
    /// place's drop-in one condition more, its own file.
    #[test]
    fn the_rule_is_written_into_the_unit_and_over_a_place_s_unit() {
        use atomos_modulekit::rootfs::Rootfs;
        use atomos_program_manifest::ProgramManifest;

        use super::super::{Service, render};
        use super::{ASKED, on_its_dataset};

        let mut service = Service::declared(
            ProgramManifest::new("echo", "Echo what it is sent").running(&["/usr/bin/echo"]),
        );
        service.mounts = vec!["/srv/home/share".to_owned(), "/run/x".to_owned()];
        service.conditions = vec![("ConditionPathExists".to_owned(), "/etc/x".to_owned())];
        let text = |service: &Service| render(service).text().expect("a unit");
        let plain = text(&service);
        assert!(!plain.contains(ASKED), "{plain}");
        service.keyed = Keyed(vec!["/srv/home".to_owned()]);
        let keyed = text(&service);
        assert!(
            keyed.contains("ConditionPathExists=/etc/x\nConditionPathIsMountPoint=/srv/home\n"),
            "{keyed}"
        );
        assert_eq!(keyed.matches(ASKED).count(), 1, "{keyed}");

        let mut rootfs = Rootfs::new();
        on_its_dataset(&mut rootfs, &atomos_config::state::SCANNER_KEYS).expect("written");
        let unit = atomos_config::state::SCANNER_KEYS.unit.expect("a unit");
        let path = format!("/etc/systemd/system/{unit}.d/10-atomos-on-its-dataset.conf");
        let written =
            String::from_utf8(rootfs.read(&path).expect("written").to_vec()).expect("text");
        assert!(
            written.ends_with("\nConditionPathIsMountPoint=/var/lib/atomos-scand\n"),
            "{written}"
        );
        assert!(!written.contains("ConditionPathExists="), "{written}");
        // A place kept by no unit is refused.
        assert!(on_its_dataset(&mut rootfs, &atomos_config::state::TIMERS).is_err());
    }
}
