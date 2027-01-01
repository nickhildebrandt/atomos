// SPDX-License-Identifier: Apache-2.0

//! A unit's own break (row d5f9030a48; the coordinator's ruling of
//! 2027-01-01): a refusal by a unit's process between that unit's own break
//! and its mend belongs to the breaking round, and is counted there by
//! name -- the unit and its window, the program and the call --; every
//! refusal outside such a window stays one, and nothing is passed over by
//! its program or its call alone.
//!
//! A breaker that lays its drop-in over a unit
//! ([`atomos_test_world::BROKEN_DROP_IN`]) holds the unit broken from the
//! moment it breaks to the moment it is mended, and may run it as its walls
//! never would: `backup:endpoint`'s gives the backup's endpoint back to
//! root, whose OpenSSH then changes its root under a filter that refuses
//! it, so that a client meeting it then -- the hub, pulling on its own
//! schedule -- is refused in the unit's name (QA's C7m-hubmend on
//! 530af43f048). The kernel's record names the process, its command and its
//! executable, never its unit, and the process may have ended saying
//! nothing (OpenSSH's sshd-auth, whose lines its sshd-session says), so a
//! record is the unit's own where all three hold:
//!
//! - it was made in the window, by the kernel's clock, which stamps the
//!   record, read by the daemon as it broke the unit and once it was
//!   mended;
//! - its executable is one the unit runs: its command's, or one that
//!   program starts of its own ([`atomos_program_manifest::RUNS`]);
//! - its call is one the unit's filter refuses, as the unit stood broken;
//!
//! and no other unit of the image runs that program under a filter that
//! refuses the call: beside an administrators' OpenSSH, whose refusals are
//! real, the record stays red. The image's units are read as systemd shows
//! them -- each unit file's, a template's by an instance of its own --
//! while the unit is broken; of them, those that run a program of the broken
//! unit's are kept with its window and no other, since a record the unit
//! could own names one of its programs ([`Held::of`]).

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_test_world::refusal::{Enforcer, Refusal, Seen};

/// Where the units are read of, and the breaker's drop-ins found.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Places<'a> {
    /// The directory of the units' runtime drop-ins, each under
    /// `<unit>.d/`.
    pub(crate) runtime: &'a str,
    /// `systemctl`.
    pub(crate) systemctl: &'a str,
}

/// The machine's own.
pub(crate) const MACHINE: Places<'static> = Places {
    runtime: "/run/systemd/system",
    systemctl: "systemctl",
};

/// How long systemd may take to list or show the image's units.
const PATIENCE: Duration = Duration::from_secs(30);

/// The instance a template is shown by: a name no unit of the image takes.
const INSTANCE: &str = "atomos-breaking-window";

/// What systemd is asked of each unit.
const SHOWN: &str = "--property=Id,ExecStart,SystemCallFilter,RestrictAddressFamilies";

/// A unit's filter as systemd shows it: the calls it allows -- every other
/// refused -- or those it refuses, and whether it restricts the families
/// of the sockets a process may make, which a refused `socket` is.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Filter {
    /// The calls allowed, where it allows a list.
    allowed: Option<BTreeSet<String>>,
    /// The calls refused, where it refuses a list.
    denied: BTreeSet<String>,
    /// Whether it restricts the sockets' families.
    families: bool,
}

impl Filter {
    /// The filter of `filter`, `SystemCallFilter=` as systemd shows it --
    /// the calls allowed, or `~` and the calls refused, empty for none --,
    /// and `families`, `RestrictAddressFamilies=`: empty or `none` where it
    /// restricts none.
    pub(crate) fn of(filter: &str, families: &str) -> Self {
        let filter = filter.trim();
        let families = !matches!(families.trim(), "" | "none");
        let names = |list: &str| -> BTreeSet<String> {
            list.split_whitespace().map(str::to_owned).collect()
        };
        match filter.strip_prefix('~') {
            Some(refused) => Self {
                allowed: None,
                denied: names(refused),
                families,
            },
            None => Self {
                allowed: (!filter.is_empty()).then(|| names(filter)),
                denied: BTreeSet::new(),
                families,
            },
        }
    }

    /// Whether it refuses `call`, by its name.
    pub(crate) fn refuses(&self, call: &str) -> bool {
        self.allowed
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(call))
            || self.denied.contains(call)
            || (self.families && matches!(call, "socket" | "socketpair"))
    }
}

/// A unit of the image: its name, the programs it runs, its filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unit {
    /// Its name.
    pub(crate) name: String,
    /// Its commands' programs and what they start of their own.
    pub(crate) runs: BTreeSet<String>,
    /// Its filter.
    pub(crate) filter: Filter,
}

/// The programs of `commands`, `ExecStart=` as systemd shows it: the path
/// of each command, after its `path=`.
fn programs(commands: &str) -> impl Iterator<Item = &str> {
    commands.split("path=").skip(1).filter_map(|command| {
        command
            .split([' ', ';'])
            .next()
            .filter(|path| path.starts_with('/'))
    })
}

/// Each unit of `shown`, `systemctl show`'s answer of [`SHOWN`]: a block
/// of `<property>=<value>` lines each, an empty line between them.
pub(crate) fn units(shown: &str) -> Vec<Unit> {
    shown
        .split("\n\n")
        .filter_map(|block| {
            let value = |name: &str| {
                block.lines().find_map(|line| {
                    line.strip_prefix(name)
                        .and_then(|rest| rest.strip_prefix('='))
                })
            };
            let name = value("Id").filter(|name| !name.is_empty())?;
            let runs = programs(value("ExecStart").unwrap_or_default())
                .flat_map(atomos_program_manifest::run_by)
                .map(str::to_owned)
                .collect();
            Some(Unit {
                name: name.to_owned(),
                runs,
                filter: Filter::of(
                    value("SystemCallFilter").unwrap_or_default(),
                    value("RestrictAddressFamilies").unwrap_or_default(),
                ),
            })
        })
        .collect()
}

/// The units a breaker's drop-in is laid over now, under `runtime`: each
/// `<unit>.d/` that holds it.
pub(crate) fn broken_over(runtime: &Path) -> BTreeSet<String> {
    let file = format!("{}.conf", atomos_test_world::BROKEN_DROP_IN);
    let Ok(entries) = std::fs::read_dir(runtime) else {
        return BTreeSet::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let unit = name.strip_suffix(".d")?;
            entry.path().join(&file).is_file().then(|| unit.to_owned())
        })
        .collect()
}

/// The image's units as systemd shows them now, by the `systemctl` at
/// `systemctl`: each unit file's, a template's by [`INSTANCE`].
fn of_the_image(systemctl: &str) -> Result<Vec<Unit>, String> {
    let listed = crate::answer::output_within(
        &[
            systemctl,
            "list-unit-files",
            "--type=service",
            "--no-legend",
            "--plain",
        ],
        PATIENCE,
    )?;
    if !listed.worked {
        return Err(format!("the units were not listed: {}", listed.said.trim()));
    }
    let names: Vec<String> = listed
        .printed
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(|name| {
            name.strip_suffix("@.service").map_or_else(
                || name.to_owned(),
                |template| format!("{template}@{INSTANCE}.service"),
            )
        })
        .collect();
    let mut argv = vec![systemctl, "show", SHOWN];
    argv.extend(names.iter().map(String::as_str));
    let shown = crate::answer::output_within(&argv, PATIENCE)?;
    if !shown.worked {
        return Err(format!("the units were not shown: {}", shown.said.trim()));
    }
    Ok(units(&shown.printed))
}

/// A unit a break holds broken, as it stood then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    /// The unit.
    pub(crate) unit: Unit,
    /// The other units of the image that run one of its programs.
    pub(crate) beside: Vec<Unit>,
}

impl Held {
    /// `unit` and, of the units of `image`, the others that run one of its
    /// programs: all [`Window::owns`] asks after, which judges only a
    /// record that names a program of the unit's. Kept for every break of
    /// a boot, each unit with its filter's some hundreds of names, the whole
    /// image took the memory the claims attack (row d16b2c2768).
    fn of(unit: &Unit, image: &[Unit]) -> Self {
        Self {
            unit: unit.clone(),
            beside: image
                .iter()
                .filter(|other| other.name != unit.name && !other.runs.is_disjoint(&unit.runs))
                .cloned()
                .collect(),
        }
    }
}

/// What a break holds broken now, read of `places`: none where it laid no
/// drop-in over a unit, or the units could not be read -- no window
/// opened, and every refusal of the time stays one.
pub(crate) fn holding(places: Places<'_>) -> Option<Vec<Held>> {
    let over = broken_over(Path::new(places.runtime));
    if over.is_empty() {
        return None;
    }
    let image = of_the_image(places.systemctl).ok()?;
    let broken: Vec<Held> = image
        .iter()
        .filter(|unit| over.contains(&unit.name))
        .map(|unit| Held::of(unit, &image))
        .collect();
    (!broken.is_empty()).then_some(broken)
}

/// The kernel's clock now, in milliseconds since the epoch, as it stamps
/// its records.
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// A unit's own break: the claim whose breaker held it, the unit as it
/// stood broken, the units beside it, and when, in milliseconds since the
/// epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Window {
    /// The claim whose breaker held it broken.
    pub(crate) claim: String,
    /// The unit, and those that run a program of its.
    pub(crate) held: Held,
    /// As it broke.
    pub(crate) from: u64,
    /// Once it was mended.
    pub(crate) to: u64,
}

impl Window {
    /// Whether `refusal` is the unit's own, made while it was broken: the
    /// three conditions of the module, and no other unit of the image
    /// running its program under a filter that refuses its call.
    pub(crate) fn owns(&self, refusal: &Refusal) -> bool {
        let Seen::Audit(stamp) = refusal.seen else {
            return false;
        };
        let at = stamp
            .seconds
            .saturating_mul(1000)
            .saturating_add(u64::from(stamp.millis));
        let refuses = |unit: &Unit| {
            unit.runs.contains(&refusal.program) && unit.filter.refuses(&refusal.object)
        };
        refusal.enforcer == Enforcer::Seccomp
            && (self.from..=self.to).contains(&at)
            && refuses(&self.held.unit)
            && !self.held.beside.iter().any(refuses)
    }

    /// `refusal`, its own, said by the unit and the window, the program and
    /// the call.
    pub(crate) fn said(&self, refusal: &Refusal) -> String {
        format!(
            "{} by {}{} in {}, broken by {}'s breaker from {} to {} (milliseconds since the \
             epoch)",
            refusal.object,
            refusal.program,
            refusal
                .pid
                .map_or_else(String::new, |pid| format!(" ({pid})")),
            self.held.unit.name,
            self.claim,
            self.from,
            self.to
        )
    }
}

/// Every window of this boot's breaking runs, each shared with whoever
/// reads them.
static WINDOWS: Mutex<Vec<Arc<Window>>> = Mutex::new(Vec::new());

/// The windows of `holding`, broken by `claim`'s breaker `from` then and
/// mended now, kept for the boot.
pub(crate) fn closed(claim: &str, from: u64, holding: Vec<Held>) {
    let to = now();
    let mut windows = WINDOWS.lock().unwrap_or_else(PoisonError::into_inner);
    windows.extend(holding.into_iter().map(|held| {
        Arc::new(Window {
            claim: claim.to_owned(),
            held,
            from,
            to,
        })
    }));
}

/// Every window kept so far.
pub(crate) fn kept() -> Vec<Arc<Window>> {
    WINDOWS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use atomos_test_world::refusal::{Enforcer, Refusal, Seen, Stamp};

    use super::{Filter, Held, Places, Unit, Window, broken_over, closed, holding, kept, units};

    /// What systemd shows of the backup's endpoint and of a unit that runs
    /// no OpenSSH, filtered as atomos's units are.
    const SHOWN: &str = "Id=atomos-backup-endpoint.service\n\
                         ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D -f /x ; \
                         ignore_errors=no ; start_time=[n/a] }\n\
                         SystemCallFilter=accept accept4 socket read write\n\
                         RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n\
                         \n\
                         Id=atomos-other.service\n\
                         ExecStart={ path=/usr/bin/other ; argv[]=/usr/bin/other }\n\
                         SystemCallFilter=~chroot mount\n\
                         RestrictAddressFamilies=\n";

    /// An administrators' OpenSSH beside it, filtered as `filter` says.
    pub(crate) fn administrators(filter: &str) -> Unit {
        Unit {
            name: "ssh.service".to_owned(),
            runs: [
                "/usr/sbin/sshd",
                "/usr/lib/openssh/sshd-session",
                "/usr/lib/openssh/sshd-auth",
            ]
            .map(str::to_owned)
            .into(),
            filter: Filter::of(filter, ""),
        }
    }

    /// A filter's refusal of `call` to `program` at `seconds` and
    /// `millis`, as the kernel recorded it.
    pub(crate) fn refused(program: &str, call: &str, (seconds, millis): (u64, u16)) -> Refusal {
        Refusal {
            seen: Seen::Audit(Stamp {
                seconds,
                millis,
                serial: 356,
            }),
            enforcer: Enforcer::Seccomp,
            wall: "errno".to_owned(),
            object: call.to_owned(),
            program: program.to_owned(),
            pid: Some(97711),
            unit: None,
            detail: String::new(),
        }
    }

    /// The endpoint's window as QA's keeper broke it: from the break, 254.75
    /// s into the boot, to the mend's end, 255.43 s, by the kernel's clock
    /// -- whose records stand 151.53 s after the boot's time there.
    pub(crate) fn window(image: &[Unit]) -> Window {
        let endpoint = units(SHOWN).remove(0);
        Window {
            claim: "backup:endpoint".to_owned(),
            held: Held::of(&endpoint, image),
            from: 1_798_763_406_280,
            to: 1_798_763_406_960,
        }
    }

    /// Verifies: row d5f9030a48 (what systemd shows of a unit is read).
    /// Technique: partition -- an allowed list with the families
    /// restricted, a refused list with none, none at all. Oracle:
    /// systemd.exec(5)'s `SystemCallFilter=` and `RestrictAddressFamilies=`.
    #[test]
    fn a_unit_s_programs_and_filter_are_read_as_systemd_shows_them() {
        let read = units(SHOWN);
        assert_eq!(read.len(), 2);
        let endpoint = &read[0];
        assert_eq!(endpoint.name, "atomos-backup-endpoint.service");
        assert_eq!(
            endpoint.runs,
            BTreeSet::from([
                "/usr/sbin/sshd".to_owned(),
                "/usr/lib/openssh/sshd-session".to_owned(),
                "/usr/lib/openssh/sshd-auth".to_owned(),
            ])
        );
        assert!(endpoint.filter.refuses("chroot"));
        assert!(endpoint.filter.refuses("socket"));
        assert!(!endpoint.filter.refuses("accept4"));
        let other = &read[1];
        assert_eq!(other.runs, BTreeSet::from(["/usr/bin/other".to_owned()]));
        assert!(other.filter.refuses("chroot") && !other.filter.refuses("socket"));
        assert!(!Filter::of("", "none").refuses("chroot"));
    }

    /// Verifies: row d5f9030a48 (a refusal by a unit's process between its
    /// own break and its mend is counted in the round, and no other).
    /// Technique: partition over the three conditions and the other units
    /// -- inside the window, its program, its filter's call: counted; a
    /// moment before the break, another program, a call its filter allows:
    /// red; the same record beside an administrators' OpenSSH whose filter
    /// refuses the call: red, and beside one whose filter allows it:
    /// counted. Oracle: the coordinator's ruling of 2027-01-01.
    #[test]
    fn a_unit_s_own_refusal_in_its_window_is_counted_and_another_s_stays_red() {
        let beside_nothing = window(&[]);
        let auth = "/usr/lib/openssh/sshd-auth";
        let inside = refused(auth, "chroot", (1_798_763_406, 765));
        assert!(beside_nothing.owns(&inside));
        assert!(
            beside_nothing
                .said(&inside)
                .starts_with("chroot by /usr/lib/openssh/sshd-auth (97711) in atomos-backup-endpoint.service, broken by backup:endpoint's breaker from ")
        );
        assert!(!beside_nothing.owns(&refused(auth, "chroot", (1_798_763_405, 700))));
        assert!(!beside_nothing.owns(&refused("/usr/bin/other", "chroot", (1_798_763_406, 765))));
        assert!(!beside_nothing.owns(&refused(auth, "accept4", (1_798_763_406, 765))));
        let not_a_filter_s = Refusal {
            enforcer: Enforcer::AppArmor,
            ..inside.clone()
        };
        assert!(!beside_nothing.owns(&not_a_filter_s));
        // A second filtered unit running the program, refusing the call:
        // the record may be its, and stays red.
        let beside_the_administrators =
            window(&[units(SHOWN).remove(0), administrators("~chroot")]);
        assert!(!beside_the_administrators.owns(&inside));
        // One whose filter lets the call through could not have been
        // refused it.
        assert!(window(&[administrators("chroot socket")]).owns(&inside));
    }

    /// Verifies: row d16b2c2768 (a window keeps the units that can take a
    /// record from its own, and no other of the image). Technique: counting
    /// -- a `systemctl` that shows an image of 200 units beside the
    /// endpoint, of which one runs its OpenSSH, and 50 breaks over it.
    /// Oracle: two units kept a window, and the windows shared with their
    /// reader, never copied.
    #[test]
    fn a_window_keeps_the_units_that_run_its_unit_s_programs_and_no_other() {
        const BREAKS: usize = 50;
        let at = tempfile::tempdir().expect("a directory");
        let mut shown = SHOWN.to_owned();
        shown.push_str(
            "\nId=ssh.service\nExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D }\n\
             SystemCallFilter=~chroot\n",
        );
        for number in 1..200 {
            use std::fmt::Write as _;
            write!(
                shown,
                "\nId=other-{number}.service\nExecStart={{ path=/usr/bin/other-{number} ; }}\n\
                 SystemCallFilter=~chroot\n"
            )
            .expect("a string takes every write");
        }
        std::fs::write(at.path().join("shown"), shown).expect("written");
        let systemctl = at.path().join("systemctl");
        atomos_testkit::executable::write(
            &systemctl,
            format!(
                "#!/bin/sh\n[ \"$1\" = show ] || exit 0\ncat {}\n",
                at.path().join("shown").display()
            ),
            0o755,
        );
        let drop_ins = at.path().join("atomos-backup-endpoint.service.d");
        std::fs::create_dir(&drop_ins).expect("made");
        std::fs::write(drop_ins.join("atomos-broken.conf"), "[Service]\n").expect("written");
        let places = Places {
            runtime: at.path().to_str().expect("a path in UTF-8"),
            systemctl: systemctl.to_str().expect("a path in UTF-8"),
        };
        let claim = "a window keeps no other unit";
        for _ in 0..BREAKS {
            closed(claim, 0, holding(places).expect("the endpoint held"));
        }
        let own = || {
            kept()
                .into_iter()
                .filter(|window| window.claim == claim)
                .collect::<Vec<_>>()
        };
        let (windows, again) = (own(), own());
        assert_eq!(windows.len(), BREAKS);
        for (window, same) in windows.iter().zip(&again) {
            assert_eq!(window.held.unit.name, "atomos-backup-endpoint.service");
            let beside: Vec<&str> = window.held.beside.iter().map(|unit| &*unit.name).collect();
            assert_eq!(beside, ["ssh.service"]);
            assert!(std::sync::Arc::ptr_eq(window, same));
        }
    }

    /// Verifies: row d5f9030a48 (the unit a break holds is the one its
    /// drop-in is laid over). Technique: scenario -- a runtime directory
    /// with the breaker's drop-in over one unit, another drop-in over a
    /// second, and a stray file. Oracle: `/run/systemd/system/<unit>.d/`,
    /// systemd.unit(5).
    #[test]
    fn the_units_held_broken_are_those_the_breaker_s_drop_in_is_laid_over() {
        let runtime = tempfile::tempdir().expect("a directory");
        let laid = |unit: &str, file: &str| {
            let directory = runtime.path().join(format!("{unit}.d"));
            std::fs::create_dir_all(&directory).expect("made");
            std::fs::write(directory.join(file), "[Service]\nUser=root\n").expect("written");
        };
        laid("atomos-backup-endpoint.service", "atomos-broken.conf");
        laid("other.service", "50-other.conf");
        std::fs::write(runtime.path().join("stray.service"), "").expect("written");
        assert_eq!(
            broken_over(runtime.path()),
            BTreeSet::from(["atomos-backup-endpoint.service".to_owned()])
        );
        assert!(broken_over(&runtime.path().join("none")).is_empty());
    }
}
