// SPDX-License-Identifier: Apache-2.0

//! The program's parts, and which of them runs: its first argument says
//! (decision 0067). What each says goes to the journal, a line with its
//! priority on standard error (§5d rule 27); what a part says for its
//! caller -- the report, the brake, a device's link for udev -- goes to its
//! standard output.
//!
//! | Started as | By | It |
//! | --- | --- | --- |
//! | `atomos-update floor held` | `atomos-update-floor.service`, before `boot-complete.target`, once `tpm2-tools` read the TPM's counter and the kernel was asked whether the clock is set -- and `atomos-update-raise.service` once it raised it | says the minimum version the TPM holds, 0; 0 too where it is ahead of a clock its keeper set, said at the highest priority and not enforced; 1 where the TPM refused the unit -- the cause named: not reached, an owner authorization, NV memory full, busy -- the counter is not atomos's, the manifest beside the UKI of the version that runs refuses it -- or none is there and the minimum is anchored, a proven version having raised it -- or the version is of an earlier day: a version on trial then falls back, and one marked good is said, a unit failed. Of an earlier day and the clock's keeper did not set the clock: 1, said at the highest priority. No manifest there and the minimum not anchored -- taken away before the first boot was marked good --: its name held to the minimum instead, said at the highest priority (decision 0078) |
//! | `atomos-update floor raise` | `atomos-update-raise.service`, once the version that runs is marked good and the clock set | says on its standard output the count the counter is raised to, the day of the version that runs as the manifest beside its UKI proves it, 0 -- the count it has where no manifest is there and the minimum is not anchored, said at the highest priority; 1 where it is raised to none: for a version the manifest refuses, or none proves once the minimum is anchored, of no day, one built after tomorrow, or a minimum ahead of the clock -- said at the highest priority, the unit failed on every start |
//! | `atomos-update trial` | `atomos-update-fallback.service`, confined, started by its timer the trial window after the vault is open and by a check of the boot's assessment that failed for good | takes away the reason to start the machine again an earlier run of its own left ([`Machine::restart_cleared_of`]) -- 1 where it cannot; a version a push wrote keeps its own, its restart waiting for its moment -- then leaves the reason to start the machine again in `/run/atomos-update-restart` ([`Restart::Trial`]) where the boot that runs is counted, its file not renamed since, and a version's UKI on the ESP keeps a try -- the unit that starts the machine again is started on it once this ends -- 0; 0 where it is not counted, or renamed since; 1 where no version keeps one -- said at the highest priority: the machine stays where it is rather than start again into what has no try left -- and 1 where the ESP or the firmware's variable does not read, or the reason could not be left |
//! | `atomos-update marked-good` | `atomos-update-raise.service`, confined, as its first `ExecCondition=` | exits 0 where the version that runs is marked good, as the Boot Loader Interface's assessment says it -- on this boot (`good`) or before it (`clean`); 1 where it is on trial or marked bad (`indeterminate`, `bad`); 255 where that cannot be said -- the firmware's variable or the ESP unread, the file counted in under none of the names its assessment gives it -- said at an alert's priority |
//! | `atomos-update take <slot>` | the writer of a push, systemd's instance for each connection accepted on `<slot>`'s socket, the connection its standard input and output (decision 0098) | writes into `<slot>`, which has to be the free one, what the administrator's command hands over as it asks -- the manifest first, an approval of it where the velocity brake blocks it, then each file, as it asks the administrator's command -- taking away every reason to start the machine again earlier runs left ([`Machine::restart_cleared`]) as it first changes the free slot, and no sooner, so that a push refused leaves a version written before and its restart alone (decision 0067, amended 2026-12-26) -- 1 where they cannot be, nothing changed -- and says its verdict on the connection last: 0 where it wrote -- said as a warning where its acts reach half a limit -- the reason to start the machine again into it left in `/run/atomos-update-restart` ([`Restart::Written`]), which the unit its success starts is started on; 3 where it took nothing and nothing is wrong with the machine -- a manifest it refuses, one the velocity brake blocks, said at the highest priority with how to release it, a version on trial, nothing newer, a connection cut and what was written of it cleared -- which its unit counts as a success, so that a push a machine refuses fails no unit, and no trial, and takes no reason to start the machine again away; 1 where writing failed, or the reason could not be left |
//! | `atomos-update restart` | `atomos-update-reboot.service`, confined, the `OnSuccess=` of each writer and of the fallback, started on systemd's condition that a reason is left in `/run/atomos-update-restart` | decides when the machine starts again, never whether: 0 at that moment, as its unit starts the machine again as it succeeds -- at once for a version on trial ([`Restart::Trial`]), and for a version written ([`Restart::Written`]) at the moment its maintenance windows, its deadline, a person's session and logind's block inhibitors decide ([`crate::restart`], M9.63), waiting on logind's changes, the wall clock and the reasons -- decided anew where they change, by the deadline of the oldest version not yet run and the warning already said, and waited for where a later push's writer took them away -- its reason still left; 1, said, where the reasons, the settings, the version written, its manifest or the zone do not read, or logind fails it: a failure starts nothing, and systemd starts the unit again while a reason is left |
//! | `atomos-update report` | the report's unit, for each connection accepted on its socket, the connection its standard output | says what the machine is ([`crate::report`]) on its standard output, 0; 1 where it could not be read, said |
//! | `atomos-update receive` | the receiver, systemd's instance for each connection accepted on its port, the connection its standard input (decision 0098) | completes mutual TLS on the connection under the key its credential holds, admitting an administrator's certificate for the machine's `update:` or `report:` principal alone, and hands it to the free slot's push socket or to the report's ([`crate::receive`]): 0 however the connection ended for its client -- refused, cut, or the version refused by the writer --, said; 1 where the machine's settings, administrators or key could not be read, or its writer or report could not be reached |
//! | `atomos-update hardware` | `atomos-update-hardware.service`, at every start and again before each of the writer's instances, which want and start after it, where the machine's network interfaces can be seen (decision 0099) | reads the hardware the machine has -- its processor's answer to CPUID, its kernel's files -- and records it for the writer, the last record taken away first; then holds it to what the version that runs needs, as the manifest that proves it signs it: 0 where it holds; 1, each cause said at the highest priority, where it could not be read or recorded -- the writer then holds each version to what the version that runs needs alone -- where Secure Boot is off or in setup mode, or where the machine was read to lack what the version that runs needs: a reader misread it, or the machine changed, and no update is refused for it |
//! | `atomos-update slot-of <device>` | udev, for each disk and partition the machine could start from | says `ATOMOS_SLOT=<link>` where the device is one of the slots' partitions of the disk the machine started from ([`Machine::linked`]), nothing for any other; 0 always |
//! | `atomos-update brake` | a person, or a test, on the machine | says on its standard output what the velocity brake counts (decision 0097): an epoch and the publishes still blocked first, as alerts, then each class's limits -- one administrator's and all together -- and the counts in both windows, then the plans and releases, from the ledger on the ESP, which it reads and never writes; 0, 1 where the ledger or what the image carries do not read |
//! | `atomos-update brake metrics` | monitoring, on the machine | the same, in the OpenMetrics text exposition ([`atomos_brake::metrics`]), every class, scope, window and administrator at every reading; 0, 1 where the ledger or what the image carries do not read |
//! | `atomos-update clock` | a person, or a test, on the machine -- the claim `updates:writer_clock` in the writer's sandbox | says on its standard output whether the kernel says the clock is set, as every judgement of the program reads it: `set` and 0, `not set` and 3; 1 where the kernel would not say, as a sandbox that refuses the reading makes it |
//! | `atomos-update brake anchor` | the brake's unit, before each writer's pass, once it read the anchor | says what the unit does to the ledger's anchor in the TPM ([`atomos_image::floor::LEDGER_ANCHOR`]): `begin` -- reset the record beside it, define and count it once, and write its count into the record ([`atomos_image::floor::first`]) -- where the ledger asks for it and the TPM holds none, the count to raise it to where the ledger's last anchor is the one above the counter's, which the pass before asked for, and `none` otherwise; 0, 1 where the ledger or what the image carries do not read, which the unit takes as `none` |

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_journal::Priority;
use atomos_ledger::anchor::{self, Anchor as _};
use atomos_vault::administrator::Day;

use crate::braked::Clocks;
use crate::floor::{Ahead, Clock, Lost, Minimum, Proven};
use crate::machine::{Machine, Restart, Runs, Sensing, SlotName};
use crate::proof::Unproven;
use crate::push::{Pushed, Verdict};
use crate::source;
use crate::written;

/// What `take` exits with where it took nothing and nothing is wrong with
/// the machine: what its unit counts as a success (`SuccessExitStatus=`),
/// `atomos_config::schema::update::TAKE_REFUSED`.
pub const REFUSED: u8 = 3;

/// Where systemd listens for a push into a slot, under the machine's root:
/// this followed by the slot's name.
pub const PUSHED_AT: &str = "run/atomos-update/push-";

/// Where systemd listens for the report's connections, under the machine's
/// root.
pub const REPORTED_AT: &str = "run/atomos-update/report";

/// What a run is given beside its arguments: on a machine, its root,
/// today, how long an administrator's command may be silent and where
/// systemd put the unit's credentials; in a test, what the test stands in
/// for.
#[derive(Debug, Clone)]
pub struct Context {
    /// The machine's root: `/`.
    pub root: PathBuf,
    /// The day a signature is judged on.
    pub today: Day,
    /// How long the writer waits on an administrator's command that says
    /// nothing.
    pub idle: Duration,
    /// The unit's credentials, where systemd gave it any
    /// (`$CREDENTIALS_DIRECTORY`): the receiver's key.
    pub credentials: Option<PathBuf>,
    /// How the clocks are read, and whether the kernel says the wall clock
    /// is set: [`Clocks::read`] on a machine.
    pub clocks: fn() -> Result<Clocks, atomos_syscall_process::Errno>,
}

/// The name the receiver's key is given under, among its credentials:
/// `atomos_config::schema::update::RECEIVER_KEY`.
pub const RECEIVER_KEY: &str = "receiver.key";

/// The program's run with `arguments`, its first the name it was started
/// under, on the machine whose root is `root`: its exit status.
#[expect(
    clippy::disallowed_methods,
    reason = "the updater inside an image answers the unit that runs it on its standard output (CONTRIBUTING.md §6b)"
)]
pub fn run(arguments: impl IntoIterator<Item = OsString>, root: &Path) -> u8 {
    let context = Context {
        root: root.to_path_buf(),
        today: Day::of(std::time::SystemTime::now()),
        idle: source::IDLE,
        credentials: atomos_secret::credential::directory(),
        clocks: Clocks::read,
    };
    run_with(arguments, &context, &mut std::io::stdout().lock())
}

/// Who starts the program in a mode ([`MODES`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Starter {
    /// A unit the updates module writes.
    Unit,
    /// The udev rule the updates module writes.
    Udev,
    /// A person, a test or monitoring, on the machine.
    Person,
}

/// A mode the program runs in: the words that start it in it -- one in
/// angle brackets a word its starter gives -- who starts it, and what it
/// runs, handed the words given.
#[derive(Debug, Clone, Copy)]
pub struct Mode {
    /// The words, as the module's table says them: `take <slot>`.
    words: &'static [&'static str],
    /// Who starts it.
    starter: Starter,
    /// What it runs, on the machine, in its context, with the words given
    /// and its standard output.
    run: fn(&Machine, &Context, &[&str], &mut dyn Write) -> u8,
}

impl Mode {
    /// The words that start the program in it, as the module's table says
    /// them: `take <slot>`.
    #[must_use]
    pub const fn words(&self) -> &'static [&'static str] {
        self.words
    }

    /// Who starts it.
    #[must_use]
    pub const fn starter(&self) -> Starter {
        self.starter
    }

    /// The words `arguments` give where they start the program in this
    /// mode: none where they do not.
    fn given<'a>(&self, arguments: &[&'a str]) -> Option<Vec<&'a str>> {
        if arguments.len() != self.words.len() {
            return None;
        }
        let mut given = Vec::new();
        for (word, argument) in self.words.iter().zip(arguments) {
            if word.starts_with('<') {
                given.push(*argument);
            } else if word != argument {
                return None;
            }
        }
        Some(given)
    }
}

/// Every mode the program runs in, and the one list it is started by: a
/// mode is one only where it is here (the module's table says what each
/// does).
pub const MODES: &[Mode] = &[
    Mode {
        words: &["take", "<slot>"],
        starter: Starter::Unit,
        run: |machine, context, given, _| {
            connection().map_or_else(unconnected, |stream| {
                take(machine, context, given[0], stream)
            })
        },
    },
    Mode {
        words: &["report"],
        starter: Starter::Unit,
        run: |machine, _, _, output| report(machine, output),
    },
    Mode {
        words: &["receive"],
        starter: Starter::Unit,
        run: |machine, context, _, _| receive(machine, context),
    },
    Mode {
        words: &["floor", "held"],
        starter: Starter::Unit,
        run: |machine, context, _, _| floor_held(machine, context),
    },
    Mode {
        words: &["floor", "record"],
        starter: Starter::Unit,
        run: |machine, context, _, _| floor_record(machine, context.today),
    },
    Mode {
        words: &["floor", "raise"],
        starter: Starter::Unit,
        run: |machine, context, _, output| floor_raise(machine, context.today, output),
    },
    Mode {
        words: &["hardware"],
        starter: Starter::Unit,
        run: |machine, _, _, _| hardware(machine),
    },
    Mode {
        words: &["trial"],
        starter: Starter::Unit,
        run: |machine, _, _, _| trial(machine),
    },
    Mode {
        words: &["restart"],
        starter: Starter::Unit,
        run: |machine, _, _, _| restart(machine, atomos_dbus::address::SYSTEM_BUS),
    },
    Mode {
        words: &["marked-good"],
        starter: Starter::Unit,
        run: |machine, _, _, _| marked_good(machine),
    },
    Mode {
        words: &["brake", "anchor"],
        starter: Starter::Unit,
        run: |machine, context, _, output| brake(machine, context, Shown::Anchor, output),
    },
    Mode {
        words: &["slot-of", "<device>"],
        starter: Starter::Udev,
        run: |machine, _, given, output| slot_of(machine, given[0], output),
    },
    Mode {
        words: &["brake"],
        starter: Starter::Person,
        run: |machine, context, _, output| brake(machine, context, Shown::Plainly, output),
    },
    Mode {
        words: &["brake", "metrics"],
        starter: Starter::Person,
        run: |machine, context, _, output| brake(machine, context, Shown::AsMetrics, output),
    },
    Mode {
        words: &["clock"],
        starter: Starter::Person,
        run: |_, _, _, output| {
            clock(
                atomos_syscall::time::clock_adjtime(&atomos_syscall::time::Timex::READ)
                    .map(|(_, read)| read.synchronised()),
                output,
            )
        },
    },
];

/// [`run`], given its context and its standard output: the mode of
/// [`MODES`] its arguments start it in run, and 2 where they start it in
/// none, said with the modes it has.
pub fn run_with(
    arguments: impl IntoIterator<Item = OsString>,
    context: &Context,
    output: &mut dyn Write,
) -> u8 {
    let rest: Vec<OsString> = arguments.into_iter().skip(1).collect();
    let machine = Machine::under(&context.root);
    let words: Option<Vec<&str>> = rest.iter().map(|argument| argument.to_str()).collect();
    let started = words.as_deref().and_then(|words| {
        MODES
            .iter()
            .find_map(|mode| mode.given(words).map(|given| (mode, given)))
    });
    if let Some((mode, given)) = started {
        return (mode.run)(&machine, context, &given, output);
    }
    say(
        Priority::Error,
        format_args!(
            "asked {rest:?}: atomos-update is started as {} by its units, as {} by udev, and \
             as {} by a person or monitoring",
            started_by(Starter::Unit),
            started_by(Starter::Udev),
            started_by(Starter::Person)
        ),
    );
    2
}

/// The modes `starter` starts the program in, said: `` `take <slot>`,
/// `report` ``.
fn started_by(starter: Starter) -> String {
    MODES
        .iter()
        .filter(|mode| mode.starter == starter)
        .map(|mode| format!("`{}`", mode.words.join(" ")))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Says `text` to the journal at `priority`, through the process's
/// journal (decision 0256), from the line that calls it: the one place the
/// program writes a line (§5d rule 27).
#[track_caller]
pub(crate) fn say(priority: Priority, text: impl std::fmt::Display) {
    atomos_journal::say(priority, &format!("atomos-update: {text}"));
}

/// What the machine's hardware says of `version` as it is written
/// (decision 0099): why its record was not read, and each thing it was
/// read to lack of what the version that runs needs as well, at the
/// highest priority -- a reader of atomos's that misread it, or a platform
/// changed under it, which refusing would leave unpatched for good -- and
/// each dimension in which it falls short of what `version` recommends, a
/// warning.
fn said_hardware(version: &str, hardware: &written::Hardware) {
    let held = &hardware.held;
    match &hardware.unread {
        Some(unread) => say(
            Priority::Critical,
            format_args!(
                "the machine's hardware was not read -- {unread} -- and {version} is held to \
                 what the version that runs needs alone, which it is written past: see the unit \
                 atomos-update-hardware.service and `atomos doctor`"
            ),
        ),
        None => {
            for contradicted in &held.contradicted {
                say(
                    Priority::Critical,
                    format_args!(
                        "{version} is written, and the machine was read to lack what the \
                         version that runs needs as well -- {contradicted} -- so a reader of \
                         atomos's misread it, or the machine changed under it: see `atomos \
                         doctor`"
                    ),
                );
            }
        }
    }
    for shortfall in &held.judgement.shortfalls {
        say(
            Priority::Warning,
            format_args!(
                "{version} recommends more of this machine than it has -- {shortfall} -- and is \
                 written all the same: it runs, as the minimum is met"
            ),
        );
    }
}

/// `hardware`: the hardware the machine has, read where it can be seen --
/// the processor's answer to CPUID, the kernel's files -- recorded for the
/// writer, which holds a version to it, and held itself to what the
/// version that runs needs, as the manifest that proves it signs it
/// (decision 0099): 0 where it holds; 1 where it was not read, where
/// Secure Boot is off on the machine, or where the machine was read to lack
/// what the version that runs needs -- each said at the highest priority,
/// as no update is refused for it.
fn hardware(machine: &Machine) -> u8 {
    let read = match machine.record_hardware(atomos_hardware::cpuid::capabilities()) {
        Ok(read) => read,
        Err(error) => {
            say(
                Priority::Critical,
                format_args!(
                    "{}: nothing is recorded for the writer, which holds each version to what \
                     the version that runs needs alone",
                    atomos_error::said(&error)
                ),
            );
            return 1;
        }
    };
    say(
        Priority::Info,
        format_args!(
            "the machine has {} MiB of memory, {} processors, {} disks and {} wired ports, \
             recorded for the writer",
            read.memory >> 20,
            read.cores,
            read.disks.len(),
            read.ports.len()
        ),
    );
    let mut held = true;
    if matches!(
        read.secure_boot,
        atomos_hardware::sysfs::SecureBoot::Off | atomos_hardware::sysfs::SecureBoot::SetupMode
    ) {
        held = false;
        say(
            Priority::Critical,
            format_args!(
                "Secure Boot is {} in this machine's firmware: nothing it starts is held to the \
                 project's signature, and a boot entry may hand the kernel a command line of its \
                 own, which atomos-init refuses only while the image is the project's own. Its \
                 updates are written all the same, as refusing them \
                 would leave it unpatched -- turn Secure Boot on in the firmware's setup",
                read.secure_boot
            ),
        );
    }
    match machine.runs() {
        Ok(runs) => match runs.proof {
            Ok(proof) => {
                let needs = atomos_hardware::requirements::Requirements::new(
                    &proof.minimum,
                    &proof.minimum,
                );
                let judgement = atomos_hardware::judged::judged(&needs, &read);
                for shortfall in judgement.below(atomos_hardware::requirements::Bound::Minimum) {
                    held = false;
                    say(
                        Priority::Critical,
                        format_args!(
                            "the machine was read to lack what {}, which runs here, needs -- \
                             {shortfall} -- so a reader of atomos's misread it, or the machine \
                             changed under it: updates are written all the same, each held to \
                             what it needs beyond {}",
                            runs.version, runs.version
                        ),
                    );
                }
            }
            Err(unproven) => say(
                Priority::Notice,
                format_args!(
                    "{}: what it needs of the machine is not known, and not compared",
                    atomos_error::said(&unproven)
                ),
            ),
        },
        Err(error) => {
            held = false;
            say(
                Priority::Critical,
                format_args!(
                    "{}: what the version that runs needs of the machine is not compared",
                    atomos_error::said(&error)
                ),
            );
        }
    }
    u8::from(!held)
}

/// `restart`, which the unit that starts the machine again runs, started
/// on systemd's condition that a reason is left in
/// `/run/atomos-update-restart` (decisions 0067 and 0098, M9.63): it
/// decides when, never whether, and ends in success at that moment alone,
/// as its unit starts the machine again as it succeeds
/// (`SuccessAction=reboot`). A version on trial ([`Restart::Trial`]): at
/// once, 0. A version a push wrote ([`Restart::Written`]): at the moment
/// [`crate::restart`] decides, reading logind on the bus at `address` -- the
/// system bus -- and the wall clock until then; 0 there, where a reason is
/// still left. Where the reasons change while it waits -- a later push's
/// writer took them away as it began to overwrite the version, or left one
/// -- it decides anew by what they are then: the version then written, by
/// the deadline of the oldest version not yet run and the warning already
/// said ([`crate::restart::logind::Kept`], decision 0067 as amended
/// 2026-12-26). Where none is left it waits for the one that writer leaves,
/// keeping both. 1, said, where the reasons or what the restart is decided
/// by do not read, or logind fails the run: a failure, which starts
/// nothing, and after which systemd starts the unit again while a reason is
/// left.
fn restart(machine: &Machine, address: &str) -> u8 {
    restarted(machine, address).unwrap_or_else(|status| status)
}

/// [`restart`]'s loop: its status, or the status it fails with, said
/// ([`unrestarted`]).
fn restarted(machine: &Machine, address: &str) -> Result<u8, u8> {
    use crate::restart::logind::{Kept, Logind, Ran, Reasons};

    let failed = |failed: crate::restart::logind::Error| unrestarted(&failed);
    // Whether the run decided the moment: the reasons are read once more
    // then, and the run ends in success only where one is still left.
    let mut decided = false;
    let mut kept = Kept::default();
    loop {
        // The reasons watched before they are read, so that no change
        // after the read goes unseen while the run waits.
        let watched = Reasons::watched(&machine.path(crate::machine::RESTART)).map_err(failed)?;
        let reasons = machine
            .restart_reasons()
            .map_err(|unread| unrestarted(&unread))?;
        if reasons.contains(&Restart::Trial) {
            say(
                Priority::Warning,
                "the version that runs is on trial and its boot did not complete: this machine \
                 starts again at once",
            );
            return Ok(0);
        }
        if reasons.is_empty() {
            say(
                Priority::Notice,
                "no reason to start the machine again is left: a later push's writer took it \
                 away as it began to overwrite the version, and this waits for the reason it \
                 leaves",
            );
            decided = false;
            watched.changed().map_err(failed)?;
            continue;
        }
        if decided {
            return Ok(0);
        }
        let restarting = restarting(machine).map_err(|unread| unrestarted(&unread))?;
        let ran = Logind::open(address, watched)
            .and_then(|mut logind| crate::restart::logind::run(&mut logind, &restarting, &mut kept))
            .map_err(failed)?;
        match ran {
            Ran::Restarts(_) => decided = true,
            Ran::Reasons => say(
                Priority::Notice,
                "the reasons to start the machine again changed while this waited: decided anew \
                 by what they are now",
            ),
        }
    }
}

/// What `restart` ends with where what it decides by does not read, or
/// logind fails its run: 1, said, the machine not started again -- and the
/// run started again by systemd (the unit's `Restart=`), which reads anew.
fn unrestarted(unread: &dyn std::error::Error) -> u8 {
    say(
        Priority::Error,
        format_args!(
            "the machine is not started again yet: {}",
            atomos_error::said(unread)
        ),
    );
    1
}

/// What the machine restarts by: its settings' policy and zone, and the
/// deadline the manifest of the version written signs ([`written_version`]).
fn restarting(
    machine: &Machine,
) -> Result<crate::restart::logind::Restarting, crate::restart::Error> {
    let (policy, zone) = restarted_by(machine)?;
    let running = machine.version().map_err(crate::restart::Error::Running)?;
    let (_, deadline) = written_version(machine, &running)?;
    Ok(crate::restart::logind::Restarting {
        policy,
        zone,
        // No machine has a PIN yet (Q-585's PIN is not built): M9.65 says
        // which does, through the settings, where it lands.
        unlock: crate::restart::Unlock::Unattended,
        deadline,
    })
}

/// The settings' policy of the restart, and the zone of its windows.
fn restarted_by(
    machine: &Machine,
) -> Result<(crate::restart::Policy, jiff::tz::TimeZone), crate::restart::Error> {
    use crate::restart::Error;
    let settings = machine.settings().map_err(Error::Settings)?;
    let policy = settings.restart.ok_or(Error::NoPolicy)?;
    let zone = settings.timezone.ok_or(Error::NoZone)?;
    let zone = jiff::tz::TimeZone::get(&zone).map_err(|_| Error::Zone(zone.clone()))?;
    Ok((policy, zone))
}

/// The version written and not yet run -- the newest on the ESP newer than
/// `running` whose UKI keeps a try, so never one the machine fell back from
/// -- and the deadline its manifest signs.
fn written_version(
    machine: &Machine,
    running: &str,
) -> Result<(String, crate::deadline::Deadline), crate::restart::Error> {
    use crate::restart::Error;
    let esp = crate::esp::Esp::at(&machine.path(crate::machine::ESP));
    let mut newer: Vec<String> = esp
        .images_of_versions()
        .map_err(Error::Esp)?
        .into_iter()
        .map(|(version, _)| version)
        .filter(|version| version.as_str() > running)
        .collect();
    newer.dedup();
    let mut written = None;
    while let Some(version) = newer.pop() {
        if !esp.failed(&version).map_err(Error::Esp)? {
            written = Some(version);
            break;
        }
    }
    let written = written.ok_or_else(|| Error::Unwritten(running.to_owned()))?;
    let at = machine
        .path(crate::machine::ESP)
        .join(atomos_image::disk::boot_manifest(&written));
    let bytes = match std::fs::read(&at) {
        Ok(bytes) => bytes,
        Err(cause) => return Err(Error::Read { at, cause }),
    };
    let signed = match crate::manifest::read(&bytes) {
        Ok(signed) => signed,
        Err(cause) => return Err(Error::Manifest { at, cause }),
    };
    let crate::manifest::Purpose::Update(deadline) = signed.manifest.purpose else {
        return Err(Error::Proof(at));
    };
    Ok((written, deadline))
}

/// What the report says is pending: the version written and not yet run,
/// its deadline and when the machine restarts into it from `now` on; none
/// where nothing is written.
fn pending(
    machine: &Machine,
    running: &str,
    now: jiff::Timestamp,
) -> Result<Option<crate::report::Pending>, crate::restart::Error> {
    let (version, deadline) = match written_version(machine, running) {
        Ok(written) => written,
        Err(crate::restart::Error::Unwritten(_)) => return Ok(None),
        Err(other) => return Err(other),
    };
    let (policy, zone) = restarted_by(machine)?;
    Ok(Some(crate::report::Pending {
        version,
        deadline,
        restarts: crate::restart::restarts(&policy, &zone, deadline, now),
    }))
}

/// `trial`: whether the machine is to start again, the boot that runs on
/// trial and its boot not complete -- what the unit that starts it again
/// runs (decision 0067), confined, reading the firmware's variable and the
/// ESP itself: where a version's UKI keeps a try -- so that a start again
/// starts this version's next try or the version before -- the reason left
/// for the unit that starts the machine again ([`Restart::Trial`]), 0;
/// where the boot is not counted, or its file renamed since, nothing, 0;
/// where no version keeps a try -- a start again would start this one
/// again, or one no better, for ever -- said at the highest priority, the
/// machine left where it is and the unit failed, 1: a person decides. 1 as
/// well where the ESP, the firmware's variable or the reason's file does
/// not read or write, said. The reason an earlier run of its own left is
/// taken away first ([`Machine::restart_cleared_of`]), and where it cannot
/// be, nothing is decided, 1; a version a push wrote keeps its reason, its
/// restart waiting for its moment (M9.63).
fn trial(machine: &Machine) -> u8 {
    use atomos_init::esp::trial::Trial;

    use crate::esp::Esp;
    if let Err(error) = machine.restart_cleared_of(Restart::Trial) {
        say(Priority::Error, uncleared(&error));
        return 1;
    }
    let esp = Esp::at(&machine.path(crate::machine::ESP));
    let trial = machine
        .counted()
        .map_err(|error| atomos_error::said(&error))
        .and_then(|counted| {
            esp.trial(counted.as_ref())
                .map_err(|error| atomos_error::said(&error))
        });
    match trial {
        Ok(Trial::Restarted) => {
            const SAID: &str = "the version that runs is on trial, and its boot did not \
                                complete: the machine starts again, a try counted off";
            if let Err(error) = machine.restart_for(Restart::Trial, SAID) {
                say(
                    Priority::Error,
                    format_args!(
                        "{}, so the machine is not started again",
                        atomos_error::said(&error)
                    ),
                );
                return 1;
            }
            say(Priority::Warning, SAID);
            0
        }
        Ok(Trial::Uncounted | Trial::Good | Trial::Bad | Trial::Renamed) => 0,
        Ok(Trial::Exhausted) => {
            say(
                Priority::Critical,
                "the version that runs is on trial, its boot did not complete, and no version \
                 on the ESP has a try left: starting the machine again would start this one \
                 again, or one no better, so it stays where it is, a unit failed -- a person \
                 decides",
            );
            1
        }
        Err(why) => {
            say(
                Priority::Error,
                format_args!("{why}, so the machine is not started again"),
            );
            1
        }
    }
}

/// `marked-good`: whether the version that runs is marked good -- on this
/// boot, or before it, so that the boot counts no try -- as the Boot Loader
/// Interface's assessment says it, read by the one reader of the boot's
/// state on trial ([`crate::esp::Esp::trial`]): the condition the minimum is
/// raised on (decision 0078), read confined. 0 where it is (`good`,
/// `clean`); 1 where it is on trial or marked bad (`indeterminate`, `bad`),
/// which skips the raise; 255 where it cannot be said -- the variable or the
/// ESP unread, the file under none of its names -- at an alert's priority,
/// which fails the raise's unit rather than skip it: a minimum never raised
/// and nobody told would be no minimum.
fn marked_good(machine: &Machine) -> u8 {
    let esp = crate::esp::Esp::at(&machine.path(crate::machine::ESP));
    let read = machine
        .counted()
        .map_err(|error| atomos_error::said(&error))
        .and_then(|counted| {
            esp.trial(counted.as_ref())
                .map(|trial| (trial, counted))
                .map_err(|error| atomos_error::said(&error))
        });
    let (status, said) = marked_good_judged(read);
    if let Some((priority, line)) = said {
        say(priority, line);
    }
    status
}

/// What [`marked_good`] ends with where the boot's state on trial read as
/// `read` -- the state and the file counted in, or why it was not read --
/// and what it says, at which priority.
fn marked_good_judged(
    read: Result<
        (
            atomos_init::esp::trial::Trial,
            Option<atomos_init::slot::CountedFile>,
        ),
        String,
    >,
) -> (u8, Option<(Priority, String)>) {
    use atomos_init::esp::trial::Trial;
    let why = match read {
        Ok((Trial::Good | Trial::Uncounted, _)) => return (0, None),
        Ok((Trial::Restarted | Trial::Exhausted | Trial::Bad, _)) => return (1, None),
        Ok((Trial::Renamed, counted)) => format!(
            "the boot loader counted this boot's try in {}, which the ESP holds under none of \
             the names its assessment gives it",
            counted.map_or_else(String::new, |counted| counted.to_string())
        ),
        Err(why) => why,
    };
    (
        255,
        Some((
            Priority::Alert,
            format!(
                "{why}: whether the version that runs is marked good is not known, so the \
                 minimum is not raised"
            ),
        )),
    )
}

/// What is said where the boot's clock, which the velocity brake counts
/// by, did not read: `error`, the kernel's answer.
fn unclocked(error: atomos_syscall_process::Errno) -> String {
    format!(
        "reading the boot's clock (CLOCK_BOOTTIME), which the velocity brake counts by: {}",
        atomos_error::said(&error)
    )
}

/// What is said where the boot's identifier and the TPM's clock were not
/// read, `why`.
struct Unsensed<'a>(&'a str);

impl std::fmt::Display for Unsensed<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: without the boot's identifier and the TPM's clock, the velocity brake holds \
             every act of an earlier boot in its windows",
            self.0
        )
    }
}

/// What a writer says of the brake's passing `version`: an epoch begun, at
/// the highest priority; an approval that let it pass; every act past a
/// limit by an owner, whom no count blocks, at the highest priority, open
/// until acknowledged; and every act at half a limit or more, a warning --
/// what every administrator reading the machine sees.
fn passed_the_brake(version: &str, braked: &crate::braked::Passed) {
    for (priority, line) in passed_said(version, braked) {
        say(priority, line);
    }
}

/// What a pass says of the ledger and the clocks, whatever was decided.
fn kept_said(kept: &crate::braked::Kept) -> Vec<(Priority, String)> {
    let mut said = Vec::new();
    if let Some(why) = &kept.unread {
        said.push((Priority::Critical, Unread(why).to_string()));
    }
    for cause in &kept.epochs {
        said.push((
            Priority::Critical,
            format!(
                "the velocity brake begins an epoch: {} -- for a day no count is known, every \
                 act counted is taken as past its limit, and the ledger is never taken for one \
                 with nothing in it (decision 0097)",
                cause.said()
            ),
        ));
    }
    for (statement, by) in &kept.acknowledged {
        said.push((
            Priority::Notice,
            format!(
                "{} acknowledged {}, which passed the velocity brake past a limit: its alert is \
                 closed",
                atomos_brake::ledger::signers_said(by),
                hex::encode(statement)
            ),
        ));
    }
    for (statement, why) in &kept.unacknowledged {
        said.push((
            Priority::Warning,
            format!(
                "the approval handed over for {}, which passed the velocity brake past a limit, \
                 does not acknowledge it, and its alert stays open: {why}",
                hex::encode(statement)
            ),
        ));
    }
    if let Some(why) = &kept.unsensed {
        said.push((Priority::Warning, Unsensed(why).to_string()));
    }
    if let Some(why) = &kept.unanchored {
        said.push((
            Priority::Warning,
            format!(
                "{why}: the velocity brake's ledger is not held to its anchor in the TPM at \
                 this pass, only to the machine's history"
            ),
        ));
    }
    said
}

/// The lines [`passed_the_brake`] says, each with its priority.
fn passed_said(version: &str, braked: &crate::braked::Passed) -> Vec<(Priority, String)> {
    let mut said = kept_said(&braked.kept);
    if let Some(by) = &braked.approvers {
        said.push((
            Priority::Warning,
            format!(
                "{version} passes the velocity brake approved by {}: its acts are recorded as \
                 approved, and counted",
                atomos_brake::ledger::signers_said(&by.recorded())
            ),
        ));
        if by.recovery {
            said.push((
                Priority::Critical,
                format!(
                    "the recovery key approved {version}: every use of it is said, as it gives \
                     every consent alone (Q-384)"
                ),
            ));
        }
    }
    for judgement in &braked.judgements {
        if judgement.stage == atomos_brake::decision::Stage::Exceeded && braked.approvers.is_none()
        {
            said.push((
                Priority::Critical,
                format!(
                    "{version} passes the velocity brake past a limit -- {judgement}: it is \
                     written, as no count blocks an owner (the owner, 2026-12-24 14:52), and \
                     every administrator is alerted until a second acknowledges it with `atomos \
                     approve {}`",
                    hex::encode(braked.statement)
                ),
            ));
        }
        if judgement.stage == atomos_brake::decision::Stage::Alerted {
            said.push((
                Priority::Warning,
                format!(
                    "{version} reaches half a limit of the velocity brake -- {judgement}: it is \
                     written, and every administrator is told; the next past the limit is \
                     alerted until a second administrator acknowledges it"
                ),
            ));
        }
    }
    if let Some(why) = &braked.unapproved {
        said.push((
            Priority::Warning,
            format!("the approval offered for {version} does not acknowledge it: {why}"),
        ));
    }
    said
}

/// What a writer says of the brake's blocking `version`, signed by
/// `signer`: which acts past which limit or wanting which consent, and how
/// it is released -- at every push of it, until an approval names it.
fn blocked_by_the_brake(version: &str, signer: &str, blocked: &crate::braked::Blocked) {
    for (priority, line) in blocked_said(version, signer, blocked) {
        say(priority, line);
    }
}

/// The lines [`blocked_by_the_brake`] says, each with its priority.
fn blocked_said(
    version: &str,
    signer: &str,
    blocked: &crate::braked::Blocked,
) -> Vec<(Priority, String)> {
    let mut said = kept_said(&blocked.kept);
    let statement = hex::encode(blocked.statement);
    let counts: Vec<String> = blocked.judgements.iter().map(ToString::to_string).collect();
    let since = if blocked.before {
        "it was blocked at an earlier pass and stays blocked until approved, as waiting is no \
         release"
    } else {
        "it is blocked"
    };
    let by = match blocked.wants {
        atomos_brake::decision::Consent::Recovery => "signed with the recovery key",
        _ => {
            "signed by two administrators where the project has several -- one of them neither \
             the signer nor one the signer added in the last day -- or with the recovery key"
        }
    };
    said.push((
        Priority::Critical,
        format!(
            "{version}, signed by {signer}, is not written: the velocity brake holds its acts -- \
             {} -- and {since}. The machine keeps the version it runs. Release it with `atomos \
             approve {statement}`, {by}; or revoke {signer}'s key where it was not theirs",
            counts.join("; ")
        ),
    ));
    if let Some(why) = &blocked.unapproved {
        said.push((
            Priority::Warning,
            format!("the approval offered for {version} does not release it: {why}"),
        ));
    }
    said
}

/// A ledger that did not read, put aside and begun anew.
struct Unread<'a>(&'a str);

impl std::fmt::Display for Unread<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the velocity brake's ledger on the ESP did not read ({}): it is put aside, a new one \
             begun, and for a day every act counted is taken as past its limit, as no count is \
             known",
            self.0
        )
    }
}

/// How `brake` shows what the brake counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shown {
    /// For a person.
    Plainly,
    /// For monitoring.
    AsMetrics,
    /// The count the units raise the ledger's anchor in the TPM to.
    Anchor,
}

/// `clock`: whether the kernel says the clock is set, as `asked` says --
/// the reading every judgement of the program's makes ([`Clocks::read`]),
/// in the sandbox the program runs in -- onto `output`: `set` and 0, `not
/// set` and 3 (the status `atomos-time wait` ends with where the clock is
/// not set), and 1 where the kernel would not say, said.
fn clock(asked: Result<bool, atomos_syscall_process::Errno>, output: &mut dyn Write) -> u8 {
    let (said, status) = match asked {
        Ok(true) => ("set", 0),
        Ok(false) => ("not set", 3),
        Err(error) => {
            say(
                Priority::Error,
                format_args!(
                    "the kernel would not say whether the clock is set: {}",
                    atomos_error::said(&error)
                ),
            );
            return 1;
        }
    };
    match writeln!(output, "{said}") {
        Ok(()) => status,
        Err(error) => {
            say(Priority::Error, atomos_error::said(&error));
            1
        }
    }
}

/// `brake`, `brake metrics` and `brake anchor`: what the velocity brake
/// counts on this machine, onto `output` -- read, never written: a ledger
/// that does not read is said, and put aside only by the writer.
fn brake(machine: &Machine, context: &Context, shown: Shown, output: &mut dyn Write) -> u8 {
    let esp = crate::esp::Esp::at(&machine.path(crate::machine::ESP));
    let sensing = (context.clocks)().map(|clocks| machine.reading(clocks));
    if let (
        Ok(Sensing {
            unsensed: Some(why),
            ..
        }),
        false,
    ) = (&sensing, shown == Shown::Anchor)
    {
        say(Priority::Warning, Unsensed(why));
    }
    let read = sensing
        .map_err(unclocked)
        .and_then(|sensing| {
            esp.read_ledger()
                .map_err(|error| atomos_error::said(&error))
                .map(|read| (read, sensing))
        })
        .and_then(|(read, sensing)| {
            read.map(|ledger| (ledger, sensing))
                .map_err(|error| atomos_error::said(&error))
        })
        .and_then(|(ledger, sensing)| {
            machine
                .declared()
                .map(|declared| (ledger, declared, sensing))
                .map_err(|error| atomos_error::said(&error))
        });
    let (ledger, declared, sensing) = match read {
        Ok(read) => read,
        Err(why) => {
            say(Priority::Error, why);
            return 1;
        }
    };
    let names: Vec<String> = declared
        .administrators
        .iter()
        .map(|administrator| administrator.name.clone())
        .collect();
    let text = match shown {
        Shown::AsMetrics => {
            atomos_brake::metrics::exposition(&ledger, &declared.limits, &sensing.now, &names)
        }
        Shown::Plainly => format!(
            "The velocity brake on this machine (decision 0097): {} entries in its ledger, {}.\n{}",
            ledger.length(),
            match ledger.anchor() {
                Some(count) => format!("anchored at {count} in the TPM"),
                None => "never anchored in the TPM".to_owned(),
            },
            crate::braked::overview(&ledger, &declared.limits, &sensing.now)
        ),
        Shown::Anchor => format!("{}\n", anchor::asked(ledger.anchor(), machine.held().ok())),
    };
    match output.write_all(text.as_bytes()) {
        Ok(()) => 0,
        Err(error) => {
            say(Priority::Error, atomos_error::said(&error));
            1
        }
    }
}

/// `slot-of <device>`: what udev links the device the kernel names `device`
/// by, said on `output` as udev imports it -- nothing for a device that is
/// neither the disk the machine started from nor one of its slots'.
fn slot_of(machine: &Machine, device: &str, output: &mut dyn Write) -> u8 {
    match machine.linked(device) {
        Ok(Some(link)) => {
            if let Err(error) = writeln!(output, "ATOMOS_SLOT={link}") {
                say(
                    Priority::Error,
                    format_args!("saying {device}'s link: {error}"),
                );
            }
        }
        Ok(None) => {}
        Err(error) => say(Priority::Info, atomos_error::said(&error)),
    }
    0
}

/// The clock a version is held to the minimum by: `context`'s day, where
/// the kernel says the clock is set as the clocks are read now; not set
/// where it does not, or where the clocks would not read, said.
fn clock_of(context: &Context) -> Clock {
    match (context.clocks)() {
        Ok(Clocks {
            synchronised: true, ..
        }) => Clock::Synchronised(context.today),
        Ok(_) => Clock::Unsynchronised,
        Err(error) => {
            say(
                Priority::Warning,
                format_args!("{}, and the clock is taken as not set", unclocked(error)),
            );
            Clock::Unsynchronised
        }
    }
}

/// `floor held`: the minimum version the TPM holds, said, and the version
/// that runs held to it -- the check `boot-complete.target` waits for
/// (decision 0078) -- by the clock, `context`'s day, where the kernel says
/// it is set ([`Clocks::synchronised`]), as the unit's wait before asked it
/// two minutes at most. A minimum ahead of the clock is said at the
/// highest priority, and never fails the check; a version below the
/// minimum with no clock its keeper set fails it, said at the highest priority.
/// The version that runs is the one the manifest beside its UKI proves
/// ([`Machine::runs`]): one the manifest refuses, or none there once the
/// minimum is anchored, fails the check -- on trial the machine falls back;
/// where none is there and the minimum is not anchored -- a disk an older
/// build laid -- the name it was started under is held to the minimum
/// instead, said at the highest priority.
fn floor_held(machine: &Machine, context: &Context) -> u8 {
    let held = || -> Result<(atomos_image::floor::Floor, Runs), crate::machine::Error> {
        Ok((machine.floor()?, machine.runs()?))
    };
    let (floor, runs) = match held() {
        Ok(held) => held,
        Err(error) => {
            say(Priority::Error, atomos_error::said(&error));
            return 1;
        }
    };
    let (running, proven, taken) = match runs.proof {
        Ok(proof) => (
            runs.version,
            "as the manifest signed for it proves",
            admitting(&proof),
        ),
        Err(unproven) if unproven.absent() => {
            say(Priority::Critical, Unanchored(&unproven));
            (runs.version, "as its name says, which nothing proves", None)
        }
        Err(unproven) => {
            say(
                Priority::Error,
                format_args!(
                    "{}: {} is not the version a manifest proves, and the check of this start \
                     fails -- a version on trial is not kept, and the version before starts",
                    atomos_error::said(&unproven),
                    runs.version
                ),
            );
            return 1;
        }
    };
    let clock = clock_of(context);
    // What a version is held to beside the minimum, and in its place while
    // it is ahead of the clock: a record not read is no record, and never
    // taken for one taken away.
    let record = machine.proven();
    let recorded = record
        .as_ref()
        .map_or(Proven::Lost(Lost::Unread), |proven| *proven);
    let taken_until = taken.map(|(expires, _)| expires);
    match crate::floor::held(floor, &running, clock, recorded, taken_until) {
        Ok(Minimum::InForce(floor)) => {
            if let Err(unread) = &record {
                say(
                    Priority::Warning,
                    format_args!(
                        "{}: {running} is held to the minimum alone on this start",
                        atomos_error::said(unread)
                    ),
                );
            }
            say(
                Priority::Info,
                format_args!(
                    "the minimum version this machine's TPM holds is of {floor}, and {running} \
                     runs, {proven}"
                ),
            );
            0
        }
        Ok(Minimum::Ahead { day, tomorrow }) => {
            say(Priority::Critical, Ahead { day, tomorrow });
            if let (Proven::Lost(lost), Some((expires, signed))) = (recorded, taken) {
                if let Err(unread) = &record {
                    say(Priority::Critical, atomos_error::said(unread));
                }
                say(
                    Priority::Critical,
                    format_args!(
                        "no record of the last version proven and marked good holds {running} \
                         in the minimum's place: {lost}. It passes as {signed} for this machine \
                         and taken until {expires}, proves it, and records itself once it is \
                         marked good (decision 0094)"
                    ),
                );
            }
            0
        }
        Err(
            error @ (crate::floor::Error::Unsynchronised { .. }
            | crate::floor::Error::BelowProven { .. }
            | crate::floor::Error::Unrecorded { .. }),
        ) => {
            if let Err(unread) = &record {
                say(Priority::Critical, atomos_error::said(unread));
            }
            say(Priority::Critical, error);
            1
        }
        Err(error) => {
            say(Priority::Error, error);
            1
        }
    }
}

/// What admits the version `proof` proves where the TPM holds no record of
/// the last version proven and the minimum is ahead of the clock (decision
/// 0094): the last day the manifest is taken on
/// ([`crate::proof::Proof::taken_until`]), and what it is, as a sentence
/// names it.
fn admitting(proof: &crate::proof::Proof) -> Option<(Day, &'static str)> {
    let signed = match proof.purpose {
        crate::manifest::Purpose::Update(_) => "an update an administrator signed",
        crate::manifest::Purpose::Proof => {
            "the proof of its build, which an administrator signed on the day it was built,"
        }
    };
    proof.taken_until().map(|expires| (expires, signed))
}

/// What is said of the version that runs where no manifest beside its UKI
/// proves it and the minimum is not anchored ([`Unproven::Absent`]): held
/// to the minimum by its name alone, raising none, and an update held to
/// the minimum and that name -- the one state in which a name nothing signs
/// is believed, so said at the highest priority.
struct Unanchored<'a>(&'a Unproven);

impl std::fmt::Display for Unanchored<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: the version that runs is held to the minimum by the name it was started \
             under alone -- an older UKI renamed newer would pass -- raises none, and an \
             update is held to the minimum and that name, until an update brings a version \
             with its manifest; installing the machine again from a build of this atomos \
             lays the manifest at once (decision 0078)",
            atomos_error::said(self.0)
        )
    }
}

/// `floor record`: the record of the last version proven and marked good
/// beside the minimum raised to the day of the version that runs, marked
/// good and proven by the manifest beside its UKI -- where it is of a later
/// day than the record, or the record is none or lost as the TPM said it,
/// and not of a day after tomorrow by the clock its keeper set -- left for the
/// unit's commands to write into the TPM
/// ([`atomos_image::floor::proven::record_commands`]), whatever the counter
/// does: what holds a version beside the minimum and in its place while it
/// is ahead of the clock (decision 0094). Nothing left where it is not to be
/// raised, nor where the record was not read or is another program's index.
/// Ends well where nothing is to be recorded, so that the raise goes on; a
/// record not left is said as a warning.
fn floor_record(machine: &Machine, today: Day) -> u8 {
    let running = match machine.runs() {
        Ok(Runs {
            proof: Ok(_),
            version,
        }) => version,
        Ok(_) => return 0,
        Err(error) => {
            say(Priority::Warning, atomos_error::said(&error));
            return 0;
        }
    };
    let Some(built) = crate::floor::day_of(&running).filter(|built| *built <= today.days_later(1))
    else {
        say(
            Priority::Warning,
            format_args!(
                "{running} is of no day, or of one after tomorrow, {}: it is not recorded as \
                 the last version proven, as the minimum is raised to no such version",
                today.days_later(1)
            ),
        );
        return 0;
    };
    // A record not read, or another program's index, is never written: it
    // may hold a later day than the version that runs (the review of
    // 2026-12-16, finding 3).
    let recorded = match machine.proven() {
        Ok(recorded) => recorded,
        Err(error) => {
            say(
                Priority::Warning,
                format_args!(
                    "{}: {running} is not recorded as the last version proven",
                    atomos_error::said(&error)
                ),
            );
            return 0;
        }
    };
    match machine.record_next(built, recorded) {
        Ok(true) => say(
            Priority::Info,
            format_args!(
                "{running} is recorded as the last version proven and marked good in this \
                 machine's TPM, which a version is held to while the minimum is ahead of the \
                 clock"
            ),
        ),
        Ok(false) => {}
        Err(error) => say(
            Priority::Warning,
            format_args!(
                "{}: a version is held to an earlier record while the minimum is ahead of the \
                 clock",
                atomos_error::said(&error)
            ),
        ),
    }
    0
}

/// `floor raise`: the count the TPM's counter is raised to so that the
/// minimum version is the day of the version that runs, marked good --
/// said on `output`, for the unit's commands to count it up to.
fn floor_raise(machine: &Machine, today: Day, output: &mut dyn Write) -> u8 {
    let read = || -> Result<(atomos_image::floor::Floor, Runs), crate::machine::Error> {
        Ok((machine.floor()?, machine.runs()?))
    };
    let (floor, runs) = match read() {
        Ok(read) => read,
        Err(error) => {
            say(Priority::Error, atomos_error::said(&error));
            return 1;
        }
    };
    // Raised to a version the manifest beside its UKI proves alone: with
    // none there and the minimum not anchored, to the count it has; with
    // one refused, or none once anchored, to none.
    let running = match runs.proof {
        Ok(_) => runs.version,
        Err(unproven) if unproven.absent() => {
            say(Priority::Critical, Unanchored(&unproven));
            return said_count(floor.count, output);
        }
        Err(unproven) => {
            say(
                Priority::Error,
                format_args!(
                    "{}: the minimum version is raised to no version that is not proven",
                    atomos_error::said(&unproven)
                ),
            );
            return 1;
        }
    };
    let target = match crate::floor::target(floor, &running, today) {
        Ok(target) => target,
        Err(error @ crate::floor::Error::Ahead(_)) => {
            say(Priority::Critical, error);
            return 1;
        }
        Err(error) => {
            say(Priority::Error, error);
            return 1;
        }
    };
    if target > floor.count {
        say(
            Priority::Notice,
            format_args!(
                "{running} is marked good: the minimum version this machine's TPM holds is \
                 raised from {} by {} day(s), and no version of an earlier day is taken again",
                crate::floor::day(floor),
                target - floor.count
            ),
        );
    }
    said_count(target, output)
}

/// `count` said on `output`, the count the unit's commands raise the
/// counter to: 0, and 1 where it could not be said.
fn said_count(count: u64, output: &mut dyn Write) -> u8 {
    if let Err(error) = writeln!(output, "{count}") {
        say(
            Priority::Error,
            format_args!("saying the count the minimum is raised to: {error}"),
        );
        return 1;
    }
    0
}

/// The process's standard input as the connection it is: a socket systemd
/// accepted.
fn connection() -> Result<std::os::unix::net::UnixStream, std::io::Error> {
    use std::os::fd::AsFd as _;
    Ok(std::io::stdin().as_fd().try_clone_to_owned()?.into())
}

/// What a writer said once it wrote: what the machine's hardware and the
/// velocity brake said of the version, what it left untidy, and the
/// version it wrote and where.
fn said_written(written: &written::Written) {
    said_hardware(&written.version, &written.hardware);
    for untidy in &written.untidy {
        say(Priority::Warning, untidy);
    }
    passed_the_brake(&written.version, &written.braked);
    say(
        Priority::Notice,
        format_args!(
            "{}, pushed and signed by {}, is written into {} and {}: the machine starts it next, \
             and keeps it once it starts with no unit failed",
            written.version,
            written.signer,
            written.system.display(),
            written.uki.display()
        ),
    );
}

/// What `take` and `receive` end with where their standard input is no
/// connection they can hold: said, 1.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the error arm of a `map_or_else`, which hands the error over by value"
)]
fn unconnected(error: std::io::Error) -> u8 {
    say(
        Priority::Error,
        format_args!("the connection, its standard input: {error}"),
    );
    1
}

/// `take <slot>`: what an administrator pushes over `stream`, written into
/// `slot`, the free one, and the verdict said on it last (decision 0098):
/// 0 where it wrote, [`REFUSED`] where it took nothing and nothing is
/// wrong with the machine, 1 where writing failed -- or where the reasons
/// to start the machine again earlier runs left, taken away as it first
/// changes the free slot ([`written::Error::Uncleared`]), could not be.
#[must_use]
pub fn take(
    machine: &Machine,
    context: &Context,
    slot: &str,
    stream: std::os::unix::net::UnixStream,
) -> u8 {
    let pushed = Pushed::over(stream, context.idle);
    let (verdict, status) = taken(machine, context, slot, &pushed);
    if let Err(error) = pushed.told(&verdict) {
        say(
            Priority::Warning,
            format_args!("telling the administrator's command what was done: {error}"),
        );
    }
    status
}

/// What the fallback says where its own reason an earlier run of it left
/// could not be taken away ([`Machine::restart_cleared_of`]): it decides
/// nothing, and fails.
fn uncleared(error: &crate::machine::Error) -> String {
    format!(
        "{}: a reason to start the machine again an earlier run left is not taken away, so \
         this run decides nothing and fails",
        atomos_error::said(error)
    )
}

/// `take <slot>`'s verdict and status ([`take`]).
fn taken(machine: &Machine, context: &Context, slot: &str, pushed: &Pushed) -> (Verdict, u8) {
    // Read as the push arrives: today's word on the clock, however long
    // after the boot.
    let clocks = (context.clocks)();
    match SlotName::read(slot) {
        None => (
            Verdict::Failed {
                said: format!("asked to write into {slot:?}, which is no slot"),
            },
            1,
        ),
        // Nothing judged by a clock nobody set: the manifest's thirty days
        // and the administrator's key's are days of the clock.
        Some(_) if clocks.as_ref().is_ok_and(|clocks| !clocks.synchronised) => {
            let said = UNSET_CLOCK.to_owned();
            say(Priority::Notice, &said);
            (Verdict::Refused { said }, REFUSED)
        }
        Some(slot) => {
            let written = clocks.map_err(written::Error::from).and_then(|now| {
                let pass = written::Pass {
                    today: context.today,
                    now,
                };
                written::written(machine, pushed, pass, slot)
            });
            match written {
                Ok(written) => {
                    said_written(&written);
                    restarted_into(machine, written.version)
                }
                // Blocked by the velocity brake: said at the highest
                // priority with how it is released, and refused -- nothing
                // is wrong with the machine.
                Err(
                    ref error @ written::Error::Blocked {
                        ref version,
                        ref signer,
                        ref blocked,
                    },
                ) => {
                    blocked_by_the_brake(version, signer, blocked);
                    (
                        Verdict::Refused {
                            said: atomos_error::said(error),
                        },
                        REFUSED,
                    )
                }
                Err(error) if refused(&error) => {
                    let said = atomos_error::said(&error);
                    say(Priority::Notice, &said);
                    (Verdict::Refused { said }, REFUSED)
                }
                Err(error) => {
                    let said = atomos_error::said(&error);
                    say(Priority::Error, &said);
                    (Verdict::Failed { said }, 1)
                }
            }
        }
    }
}

/// The verdict on `version`, written: the reason the machine starts again
/// into it left for the unit that does once the writer ended
/// ([`Restart::Written`]), 0 -- and where it could not be left, a failure
/// said, 1: the version is in place, and the machine starts it at its next
/// start alone.
fn restarted_into(machine: &Machine, version: String) -> (Verdict, u8) {
    let reason = format!("{version} is written: the machine starts again into it, on trial");
    match machine.restart_for(Restart::Written, &reason) {
        Ok(()) => (Verdict::Written { version }, 0),
        Err(error) => {
            let said = format!(
                "{version} is written and in place, and the machine is not started again into \
                 it -- {} -- so it starts {version} at its next start alone",
                atomos_error::said(&error)
            );
            say(Priority::Error, &said);
            (Verdict::Failed { said }, 1)
        }
    }
}

/// What a push is refused with where the kernel does not say the clock is
/// set as the push arrives ([`Clocks::synchronised`], decision 0098).
pub const UNSET_CLOCK: &str = "the clock is not set by a source that proved who it is, and a \
                               version's days and its signer's are judged by it: nothing is \
                               judged before it is -- `atomos-time status` says why";

/// Whether `error` is a refusal of what was pushed -- nothing written, and
/// nothing wrong with the machine: what was pushed is not taken, or the
/// connection it came over was cut, and what was written in part cleared --
/// rather than a failure of the machine's.
fn refused(error: &written::Error) -> bool {
    matches!(
        error,
        written::Error::Refused(_)
            | written::Error::Asked { .. }
            | written::Error::OnTrial { .. }
            | written::Error::Nothing { .. }
            | written::Error::Pinned { .. }
            | written::Error::Running { .. }
            | written::Error::Manifest(_)
    )
}

/// `report`: what the machine is, said on `output` ([`crate::report`]).
fn report(machine: &Machine, output: &mut dyn Write) -> u8 {
    let read = || -> Result<crate::report::Report, Box<dyn std::error::Error + Send + Sync>> {
        let settings = machine.settings()?;
        // The report all the same where the minimum was not read -- a TPM
        // out of reach, or one whose owner another system set: `minimum
        // unread`, which the administrator is shown.
        let stated = machine.stated()?;
        let esp = crate::esp::Esp::at(&machine.path(crate::machine::ESP));
        let boot = if esp.on_trial(&stated.version)? {
            crate::report::Boot::OnTrial
        } else {
            crate::report::Boot::Good
        };
        let pending = pending(machine, &stated.version, jiff::Timestamp::now())?;
        Ok(crate::report::Report {
            project: settings.project,
            machine: settings.machine,
            proven: stated.proven,
            version: stated.version,
            root_hash: machine.root_hash()?,
            boot,
            minimum: machine.floor().ok().map(crate::floor::day),
            pending,
        })
    };
    match read() {
        Ok(report) => match output.write_all(report.text().as_bytes()) {
            Ok(()) => 0,
            Err(error) => {
                say(
                    Priority::Warning,
                    format_args!("saying the report: {error}"),
                );
                1
            }
        },
        Err(error) => {
            say(Priority::Error, atomos_error::said(error.as_ref()));
            1
        }
    }
}

/// `receive`: the connection systemd accepted, its standard input, served
/// by the receiver under the key among the unit's credentials
/// ([`crate::receive`]).
fn receive(machine: &Machine, context: &Context) -> u8 {
    let Some(credentials) = &context.credentials else {
        say(
            Priority::Error,
            "the receiver was given no credentials, and its key is one: it is started by its \
             unit alone",
        );
        return 1;
    };
    crate::receive::connection().map_or_else(unconnected, |(stream, peer)| {
        crate::receive::served(machine, credentials, (stream, &peer))
    })
}

#[cfg(test)]
mod tests {
    use atomos_brake::approval::Approvers;
    use atomos_brake::class::Class;
    use atomos_brake::decision::{Act, Authority, Consent, Count, Judgement, Stage};
    use atomos_brake::ledger::Cause;
    use atomos_brake::limits::{Scope, Window};
    use atomos_journal::Priority;

    use super::{
        MODES, Mode, Starter, blocked_said, clock, marked_good_judged, passed_said, started_by,
        unclocked, unconnected,
    };
    use crate::braked::{Blocked, Kept, Passed};

    #[test]
    fn a_boot_clock_that_did_not_read_is_said_with_the_kernel_s_answer() {
        assert_eq!(
            unclocked(atomos_syscall_process::Errno::INVAL),
            format!(
                "reading the boot's clock (CLOCK_BOOTTIME), which the velocity brake counts by: {}",
                atomos_syscall_process::Errno::INVAL
            )
        );
    }

    /// Two grants by nick, judged at `stage` with `with` of a limit of 5.
    fn judgement(stage: Stage, with: u64) -> Judgement {
        let count = |scope, window| Count {
            scope,
            window,
            before: with - 2,
            with,
            limit: 5,
        };
        Judgement {
            act: Act {
                class: Class::AdministratorGrants,
                actor: "nick".to_owned(),
                authority: Authority::Full,
                weight: 2,
                objects: vec!["anna".to_owned(), "ben".to_owned()],
                consent: Consent::Counted,
            },
            counts: [
                count(Scope::Actor, Window::Hour),
                count(Scope::Actor, Window::Day),
                count(Scope::Project, Window::Hour),
                count(Scope::Project, Window::Day),
            ],
            unsound: None,
            since: Some(30 * 60_000),
            stage,
        }
    }

    /// Requirement: the owner, 2026-12-24 14:52 -- an owner's act past a
    /// limit is written, said at the highest priority with what, how many
    /// and since when, and open until a second administrator acknowledges
    /// it; an acknowledgement is said; a plan signed before it says no
    /// alert. Technique: equivalence partitioning of a pass's outcomes.
    /// Oracle: the owner's rule.
    #[test]
    fn a_pass_past_a_limit_is_said_at_the_highest_priority_until_acknowledged() {
        let exceeded = Passed {
            statement: [0xcd; 32],
            judgements: vec![judgement(Stage::Exceeded, 6)],
            unapproved: Some("signed by a stranger".to_owned()),
            kept: Kept {
                acknowledged: vec![([0xef; 32], vec!["anna".to_owned()])],
                unacknowledged: vec![([0xab; 32], "signed by nick alone".to_owned())],
                ..Kept::default()
            },
            ..Passed::default()
        };
        let mut said = passed_said("20261216T0100Z", &exceeded);
        assert_eq!(
            said.remove(1),
            (
                Priority::Warning,
                format!(
                    "the approval handed over for {}, which passed the velocity brake past a \
                     limit, does not acknowledge it, and its alert stays open: signed by nick \
                     alone",
                    "ab".repeat(32)
                )
            )
        );
        assert_eq!(
            said.iter()
                .map(|(priority, _)| *priority)
                .collect::<Vec<_>>(),
            [Priority::Notice, Priority::Critical, Priority::Warning],
            "{said:?}"
        );
        assert_eq!(
            said[0].1,
            format!(
                "anna acknowledged {}, which passed the velocity brake past a limit: its alert \
                 is closed",
                "ef".repeat(32)
            )
        );
        assert!(
            said[1].1.starts_with(
                "20261216T0100Z passes the velocity brake past a limit -- 2 administrator \
                 grants by nick (anna, ben): the actor's 6 in the last hour of a limit of 5"
            ),
            "{said:?}"
        );
        assert!(
            said[1]
                .1
                .contains("the first of them in the last day 30 minute(s) ago"),
            "{said:?}"
        );
        assert!(
            said[1]
                .1
                .ends_with(&format!("`atomos approve {}`", "cd".repeat(32))),
            "{said:?}"
        );
        assert!(
            said[2]
                .1
                .ends_with("does not acknowledge it: signed by a stranger")
        );
        // Planned by a second administrator before it: no alert to close.
        let planned = Passed {
            approvers: Some(Approvers {
                names: vec!["nick".to_owned(), "anna".to_owned()],
                recovery: false,
                passed_over: Vec::new(),
            }),
            unapproved: None,
            kept: Kept::default(),
            ..exceeded
        };
        let said = passed_said("20261216T0100Z", &planned);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].1.contains("approved by nick and anna:"), "{said:?}");
    }

    #[test]
    fn a_pass_below_half_a_limit_says_nothing_and_one_at_half_says_so() {
        let quiet = Passed {
            judgements: vec![judgement(Stage::Passed, 2)],
            ..Passed::default()
        };
        assert_eq!(passed_said("20261216T0100Z", &quiet), []);
        let alerted = Passed {
            judgements: vec![judgement(Stage::Passed, 2), judgement(Stage::Alerted, 3)],
            kept: Kept {
                unsensed: Some("no clock".to_owned()),
                unanchored: Some("no anchor".to_owned()),
                ..Kept::default()
            },
            ..Passed::default()
        };
        let said = passed_said("20261216T0100Z", &alerted);
        assert_eq!(
            said.iter()
                .map(|(priority, _)| *priority)
                .collect::<Vec<_>>(),
            [Priority::Warning, Priority::Warning, Priority::Warning]
        );
        assert!(said[1].1.starts_with("no anchor: "), "{said:?}");
        assert!(
            said[2].1.starts_with("20261216T0100Z reaches half a limit"),
            "{said:?}"
        );
        // Approved by the recovery key: said at the highest priority.
        let recovered = Passed {
            approvers: Some(Approvers {
                names: Vec::new(),
                recovery: true,
                passed_over: Vec::new(),
            }),
            ..Passed::default()
        };
        let said = passed_said("20261216T0100Z", &recovered);
        assert_eq!(said[0].0, Priority::Warning);
        assert!(
            said[0].1.contains("approved by the recovery key:"),
            "{said:?}"
        );
        assert_eq!(said[1].0, Priority::Critical);
        // By four eyes: one line, no use of the recovery key to say.
        let approved = Passed {
            approvers: Some(Approvers {
                names: vec!["nick".to_owned(), "anna".to_owned()],
                recovery: false,
                passed_over: Vec::new(),
            }),
            ..Passed::default()
        };
        let said = passed_said("20261216T0100Z", &approved);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].1.contains("approved by nick and anna:"), "{said:?}");
    }

    #[test]
    fn a_block_says_how_it_is_released_and_only_what_else_there_is() {
        let blocked = Blocked {
            statement: [0xab; 32],
            judgements: vec![judgement(Stage::Blocked, 6)],
            wants: Consent::FourEyes,
            before: false,
            unapproved: None,
            kept: Kept::default(),
        };
        let said = blocked_said("20261216T0100Z", "nick", &blocked);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, Priority::Critical);
        assert!(
            said[0]
                .1
                .contains(&format!("`atomos approve {}`", "ab".repeat(32))),
            "{said:?}"
        );
        assert!(said[0].1.contains("and it is blocked."), "{said:?}");
        assert!(said[0].1.contains("neither the signer nor one"), "{said:?}");
        let again = Blocked {
            before: true,
            wants: Consent::Recovery,
            unapproved: Some("signed by a stranger".to_owned()),
            kept: Kept {
                unread: Some("not a ledger".to_owned()),
                epochs: vec![Cause::Lost],
                ..Kept::default()
            },
            ..blocked
        };
        let said = blocked_said("20261216T0100Z", "nick", &again);
        assert!(said[0].1.contains("did not read"), "{said:?}");
        assert!(
            said[1].1.starts_with("the velocity brake begins an epoch"),
            "{said:?}"
        );
        assert!(
            said[2].1.contains("stays blocked until approved"),
            "{said:?}"
        );
        assert!(
            said[2].1.contains("signed with the recovery key;"),
            "{said:?}"
        );
        assert_eq!(
            said[3],
            (
                Priority::Warning,
                "the approval offered for 20261216T0100Z does not release it: signed by a \
                 stranger"
                    .to_owned()
            )
        );
    }

    /// Requirement: decisions 0098 and 0207 -- `clock` says the kernel's
    /// word on the clock as the program's judgements read it, telling a
    /// clock not set apart from a reading the kernel refused, as the claim
    /// `updates:writer_clock` asks it in the writer's sandbox. Technique:
    /// equivalence partitioning over the kernel's three answers. Oracle:
    /// the statuses `atomos-time wait` ends with (0, 3) and the program's
    /// failure (1).
    #[test]
    fn the_clock_is_said_set_not_set_or_unread() {
        for (asked, said, status) in [
            (Ok(true), "set\n", 0),
            (Ok(false), "not set\n", 3),
            (Err(atomos_syscall_process::Errno::PERM), "", 1),
        ] {
            let mut output = Vec::new();
            assert_eq!(clock(asked, &mut output), status);
            assert_eq!(String::from_utf8_lossy(&output), said);
        }
    }

    /// Requirement: decision 0067 -- the program is started in a mode by
    /// its words alone, each mode by words no other takes, each word its
    /// starter gives handed to it. Technique: each mode's words, those it
    /// names given as a starter gives them, and each one short. Oracle: the
    /// list itself, which no two modes may share an argument list of.
    #[test]
    fn each_mode_is_started_by_its_own_words_and_hands_on_what_is_given() {
        for mode in MODES {
            let arguments: Vec<&str> = mode
                .words()
                .iter()
                .map(|word| if word.starts_with('<') { "given" } else { word })
                .collect();
            let taking: Vec<&[&str]> = MODES
                .iter()
                .filter(|other| other.given(&arguments).is_some())
                .map(Mode::words)
                .collect();
            assert_eq!(taking, [mode.words()], "{arguments:?}");
            let named = mode
                .words()
                .iter()
                .filter(|word| word.starts_with('<'))
                .count();
            assert_eq!(
                mode.given(&arguments),
                Some(vec!["given"; named]),
                "{arguments:?}"
            );
            assert_eq!(mode.given(&arguments[1..]), None, "{arguments:?}");
        }
        let udev: Vec<&[&str]> = MODES
            .iter()
            .filter(|mode| mode.starter() == Starter::Udev)
            .map(Mode::words)
            .collect();
        assert_eq!(udev, [["slot-of", "<device>"]]);
        assert_eq!(started_by(Starter::Udev), "`slot-of <device>`");
        assert_eq!(
            started_by(Starter::Person),
            "`brake`, `brake metrics`, `clock`"
        );
    }

    /// Requirement: decision 0078 -- where whether the version that runs
    /// is marked good cannot be said, the raise's unit fails, said at an
    /// alert's priority, and the minimum is not raised; marked good or not
    /// counted, it is; on trial -- a try left or none -- or marked bad, it
    /// skips, unsaid. Technique: equivalence partitioning over every state
    /// of the boot on trial and its two faults. Oracle: systemd.service(5)
    /// (`ExecCondition=`: 1 to 254 skip, 255 fails) and sd-daemon(3)
    /// (`<1>`, `SD_ALERT`).
    #[test]
    fn a_boot_s_assessment_unknown_fails_the_raise_at_an_alert_s_priority() {
        use atomos_init::esp::trial::Trial;
        let counted = atomos_init::slot::CountedFile {
            directory: "/EFI/Linux".to_owned(),
            name: "atomos_2+2-1.efi".to_owned(),
        };
        for (trial, status) in [
            (Trial::Good, 0),
            (Trial::Uncounted, 0),
            (Trial::Restarted, 1),
            (Trial::Exhausted, 1),
            (Trial::Bad, 1),
        ] {
            assert_eq!(
                marked_good_judged(Ok((trial, Some(counted.clone())))),
                (status, None)
            );
        }
        let unknown = " whether the version that runs is marked good is not known, so the \
                       minimum is not raised";
        assert_eq!(
            marked_good_judged(Ok((Trial::Renamed, Some(counted)))),
            (
                255,
                Some((
                    Priority::Alert,
                    format!(
                        "the boot loader counted this boot's try in /EFI/Linux/atomos_2+2-1.efi, \
                         which the ESP holds under none of the names its assessment gives \
                         it:{unknown}"
                    )
                ))
            )
        );
        assert_eq!(
            marked_good_judged(Err("reading the variable".to_owned())),
            (
                255,
                Some((Priority::Alert, format!("reading the variable:{unknown}")))
            )
        );
        assert_eq!(Priority::Alert.to_string(), "<1>");
    }

    #[test]
    fn a_push_whose_stream_cannot_be_held_ends_one() {
        // A process with too many files open: what dup(2) says of the
        // descriptor it cannot copy.
        assert_eq!(unconnected(std::io::Error::from_raw_os_error(24)), 1);
    }

    /// `restart` and what it reads (M9.63).
    mod restarted {
        use atomos_vault::administrator::PrivateKey;

        use super::super::{pending, restart, restarting};
        use crate::machine::{Machine, Restart};

        /// A machine in `root` that runs `20261201T0000Z`, with the settings'
        /// `lines`, the reasons to start it again `reasons` left and, where
        /// `written` says, a newer version on its ESP with its manifest, of
        /// `purpose`.
        fn machine(
            root: &std::path::Path,
            lines: &str,
            reasons: &[Restart],
            written: Option<crate::manifest::Purpose>,
        ) -> Machine {
            let at = |relative: &str| {
                let path = root.join(relative);
                std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
                path
            };
            std::fs::write(
                at(crate::settings::FILE),
                format!("project office\nmachine gw\n{lines}"),
            )
            .expect("written");
            std::fs::write(at("etc/os-release"), "IMAGE_VERSION=20261201T0000Z\n")
                .expect("written");
            std::fs::create_dir_all(root.join(crate::machine::RESTART)).expect("made");
            let machine = Machine::under(root);
            for reason in reasons {
                machine.restart_for(*reason, "left").expect("left");
            }
            if let Some(purpose) = written {
                let esp = |relative: String| at(&format!("{}/{relative}", crate::machine::ESP));
                std::fs::write(esp(atomos_image::disk::boot_image("20261213T1200Z")), b"MZ")
                    .expect("written");
                let manifest = crate::manifest::Manifest {
                    purpose,
                    ..crate::manifest::tests::manifest()
                };
                let key = PrivateKey::generate().expect("a key");
                std::fs::write(
                    esp(atomos_image::disk::boot_manifest("20261213T1200Z")),
                    manifest.signed(&key).expect("signed"),
                )
                .expect("written");
            }
            machine
        }

        /// An ordinary version's purpose, its deadline in 2027.
        fn update() -> crate::manifest::Purpose {
            crate::manifest::Purpose::Update(crate::deadline::Deadline {
                at: jiff::Timestamp::constant(1_798_761_600, 0),
                urgency: crate::deadline::Urgency::Ordinary,
            })
        }

        #[test]
        fn a_version_on_trial_starts_the_machine_again_at_once() {
            // Technique: equivalence partitioning over the reasons left --
            // a version on trial, beside a version written or alone; oracle:
            // decision 0067 (a boot that did not complete falls back at
            // once) and the coordinator's ruling of 2026-12-26 (with the
            // trial's reason the program ends at once). No bus is there:
            // nothing is read of logind, and nothing asked.
            for reasons in [&[Restart::Trial][..], &[Restart::Written, Restart::Trial]] {
                let root = tempfile::tempdir().expect("a directory");
                let machine = machine(root.path(), "", reasons, None);
                assert_eq!(restart(&machine, "unix:path=/nonexistent/bus"), 0);
            }
        }

        #[test]
        fn reasons_that_do_not_read_end_in_a_failure_that_starts_nothing() {
            // Technique: equivalence partitioning over the reasons'
            // directory -- not there; holding a file that is no reason --
            // each a failure, said, which systemd counts no success, so the
            // machine is not started again; oracle: systemd.unit(5)
            // (`SuccessAction=` on a success alone). An empty one is waited
            // on (`a_reason_taken_away_while_the_run_waits_...`).
            let root = tempfile::tempdir().expect("a directory");
            let empty = machine(root.path(), "", &[], Some(update()));
            assert_eq!(empty.restart_reasons().expect("read"), []);
            std::fs::write(root.path().join(crate::machine::RESTART).join("later"), "")
                .expect("written");
            let unknown = atomos_error::said(&empty.restart_reasons().expect_err("refused"));
            assert!(
                unknown
                    .ends_with("later is no reason the updater leaves to start the machine again"),
                "{unknown}"
            );
            assert_eq!(restart(&empty, "unix:path=/nonexistent/bus"), 1);
            let root = tempfile::tempdir().expect("a directory");
            let none = Machine::under(root.path());
            assert!(none.restart_reasons().is_err(), "no directory to list");
            assert_eq!(restart(&none, "unix:path=/nonexistent/bus"), 1);
        }

        #[test]
        fn a_logind_out_of_reach_ends_the_run_in_a_failure_for_systemd_to_start_it_again() {
            // Technique: error guessing -- a version written, and no bus at
            // the address: the run fails, restarting nothing, and its unit's
            // `Restart=on-failure` starts it again. Oracle: the review of
            // 2026-12-26 (the program keeps no pause of its own).
            let root = tempfile::tempdir().expect("a directory");
            let written = machine(
                root.path(),
                "restart any\ntimezone UTC\n",
                &[Restart::Written],
                Some(update()),
            );
            assert_eq!(restart(&written, "unix:path=/nonexistent/bus"), 1);
        }

        #[test]
        fn what_a_restart_is_decided_by_is_read_from_the_settings_and_the_version_written() {
            // Technique: equivalence partitioning over what is there to read,
            // each missing piece refused with why; oracle: M9.63 (the device
            // computes its deadline from its signed manifest).
            let exploited = crate::manifest::Purpose::Update(crate::deadline::Deadline {
                at: jiff::Timestamp::constant(1_798_761_600, 0),
                urgency: crate::deadline::Urgency::Exploited,
            });
            let read = |lines: &str, written| {
                let root = tempfile::tempdir().expect("a directory");
                restarting(&machine(root.path(), lines, &[Restart::Written], written)).map(
                    |restarting| {
                        (
                            restarting.policy.to_string(),
                            restarting.deadline,
                            restarting.unlock,
                        )
                    },
                )
            };
            let full = "restart weekdays 02:00-04:00\ntimezone Europe/Berlin\n";
            let (policy, deadline, unlock) = read(full, Some(exploited)).expect("read");
            assert_eq!(policy, "weekdays 02:00-04:00");
            assert_eq!(deadline.urgency, crate::deadline::Urgency::Exploited);
            assert_eq!(unlock, crate::restart::Unlock::Unattended);
            for (lines, written, why) in [
                ("timezone UTC\n", Some(exploited), "say no `restart`"),
                ("restart any\n", Some(exploited), "say no `timezone`"),
                (
                    "restart any\ntimezone Mars/Olympus\n",
                    Some(exploited),
                    "not in the tz database",
                ),
                (full, None, "no version newer than 20261201T0000Z"),
                (
                    full,
                    Some(crate::manifest::Purpose::Proof),
                    "is no update's manifest",
                ),
                ("colour blue\n", Some(exploited), "no setting of an update"),
            ] {
                let refused = atomos_error::said(&read(lines, written).expect_err("refused"));
                assert!(refused.contains(why), "{refused}");
            }
            // Where what it restarts by does not read, it says so and fails
            // its unit, which starts the machine again for no failure: a bus
            // out of reach is reached anew (`restart::logind::run`).
            let root = tempfile::tempdir().expect("a directory");
            let unread = machine(root.path(), "", &[Restart::Written], Some(exploited));
            assert_eq!(restart(&unread, "unix:path=/nonexistent/bus"), 1);
        }

        #[test]
        fn a_version_written_whose_manifest_does_not_read_is_no_deadline() {
            // Technique: error guessing -- the written version's manifest
            // gone, and not a manifest. Oracle: M9.63 (the device restarts
            // by the deadline its signed manifest says, and by nothing
            // else).
            let full = "restart any\ntimezone UTC\n";
            let root = tempfile::tempdir().expect("a directory");
            let machine = machine(root.path(), full, &[Restart::Written], Some(update()));
            let manifest = root
                .path()
                .join(crate::machine::ESP)
                .join(atomos_image::disk::boot_manifest("20261213T1200Z"));
            std::fs::write(&manifest, b"not a manifest").expect("written");
            let garbled = atomos_error::said(&restarting(&machine).expect_err("refused"));
            assert!(garbled.contains("is no manifest"), "{garbled}");
            std::fs::remove_file(&manifest).expect("taken away");
            let gone = atomos_error::said(&restarting(&machine).expect_err("refused"));
            assert!(gone.contains("does not read"), "{gone}");
        }

        #[test]
        fn the_report_says_the_version_written_and_not_yet_run_but_none_fallen_back_from() {
            // Requirement: M9.63 reading 5 -- the pending version, its
            // deadline and its window in the machine's report -- and the
            // review's sixth finding: a version the machine fell back from
            // is no pending one. Technique: equivalence partitioning over
            // the ESP -- nothing newer; a version written; the same, its
            // tries used up -- and over what it restarts by. Oracle: the
            // ESP's names as systemd-boot counts them, and the window's
            // opening as atomos-maintenance proves it.
            let deadline = crate::deadline::Deadline {
                at: jiff::Timestamp::constant(1_798_761_600, 0),
                urgency: crate::deadline::Urgency::Ordinary,
            };
            let lines = "restart daily 02:00-04:00\ntimezone UTC\n";
            let now = jiff::Timestamp::constant(1_798_675_200, 0);
            let root = tempfile::tempdir().expect("a directory");
            let nothing = machine(root.path(), lines, &[], None);
            assert_eq!(
                pending(&nothing, "20261201T0000Z", now).expect("read"),
                None
            );
            let root = tempfile::tempdir().expect("a directory");
            let written = machine(
                root.path(),
                lines,
                &[],
                Some(crate::manifest::Purpose::Update(deadline)),
            );
            let said = pending(&written, "20261201T0000Z", now)
                .expect("read")
                .expect("pending");
            assert_eq!(
                (said.version.as_str(), said.deadline, said.restarts),
                (
                    "20261213T1200Z",
                    deadline,
                    crate::restart::Restarts::At(jiff::Timestamp::constant(1_798_682_400, 0))
                )
            );
            // Its manifest unread: said, as the report fails.
            std::fs::write(
                root.path()
                    .join(crate::machine::ESP)
                    .join(atomos_image::disk::boot_manifest("20261213T1200Z")),
                b"not a manifest",
            )
            .expect("written");
            let garbled =
                atomos_error::said(&pending(&written, "20261201T0000Z", now).expect_err("refused"));
            assert!(garbled.contains("is no manifest"), "{garbled}");
            // What it restarts by unread: said, as the report fails.
            let root = tempfile::tempdir().expect("a directory");
            let unread = machine(
                root.path(),
                "timezone UTC\n",
                &[],
                Some(crate::manifest::Purpose::Update(deadline)),
            );
            let refused =
                atomos_error::said(&pending(&unread, "20261201T0000Z", now).expect_err("refused"));
            assert!(refused.contains("say no `restart`"), "{refused}");
            // Its tries used up: fallen back from, never pending.
            let root = tempfile::tempdir().expect("a directory");
            let fell = machine(
                root.path(),
                lines,
                &[],
                Some(crate::manifest::Purpose::Update(deadline)),
            );
            let esp = root.path().join(crate::machine::ESP);
            atomos_syscall_process::replacement::moved(
                atomos_syscall_process::replacement::Name::path(
                    &esp.join(atomos_image::disk::boot_image("20261213T1200Z")),
                ),
                atomos_syscall_process::replacement::Name::path(
                    &esp.join("EFI/Linux/atomos_20261213T1200Z+0-3.efi"),
                ),
                atomos_syscall_process::replacement::Existing::Refused,
            )
            .expect("its tries used up");
            assert_eq!(pending(&fell, "20261201T0000Z", now).expect("read"), None);
        }

        /// A logind of the test's own on a system bus of the test's own,
        /// on a thread: nobody's session, and an inhibitor held where
        /// `held` says until it is first read, then let go -- `meanwhile`
        /// done first -- with a change announced where `announced` says.
        /// Every method asked of it is what the thread ends with, once
        /// nothing is asked any more; it answers each but `ListSessions` as a
        /// `Get` of `BlockInhibited`.
        fn logind(
            bus: &atomos_testkit::bus::Bus,
            (held, announced): (bool, bool),
            meanwhile: impl FnOnce() + Send + 'static,
        ) -> std::thread::JoinHandle<Vec<String>> {
            use atomos_dbus::connection::{Connection, PROPERTIES};
            use atomos_dbus::message::{Kind, Message};
            use atomos_dbus::signature::Type;
            use atomos_dbus::value::{Array, Value};
            use atomos_testkit::timeout::Timeout;

            use crate::restart::logind::{LOGIND, MANAGER, MANAGER_PATH};

            let mut logind =
                Connection::open(bus.address(), Timeout::Answer.duration()).expect("connected");
            logind
                .request_name(
                    const {
                        atomos_namespace::ReverseDomainName::standard(
                            atomos_namespace::Standard::FreeDesktop,
                            LOGIND,
                        )
                    },
                    0,
                    Timeout::Answer.duration(),
                )
                .expect("logind's name");
            std::thread::spawn(move || {
                let mut asked = Vec::new();
                let mut held = held;
                let mut meanwhile: Box<dyn FnOnce() + Send> = Box::new(meanwhile);
                while let Ok(Some(call)) = logind.receive(Timeout::Answer.duration()) {
                    if call.kind() != Kind::MethodCall {
                        continue;
                    }
                    let member = call
                        .member()
                        .map_or_else(String::new, |member| member.as_ref().to_owned());
                    asked.push(member.clone());
                    let body = match member.as_str() {
                        "ListSessions" => vec![Value::Array(
                            Array::new(
                                Type::Struct(vec![
                                    Type::String,
                                    Type::Uint32,
                                    Type::String,
                                    Type::String,
                                    Type::ObjectPath,
                                ]),
                                Vec::new(),
                            )
                            .expect("an array"),
                        )],
                        "Get" if held => {
                            held = false;
                            std::mem::replace(&mut meanwhile, Box::new(|| ()))();
                            let changed =
                                Message::signal(MANAGER_PATH, PROPERTIES, "PropertiesChanged")
                                    .and_then(|signal| {
                                        signal.with_body(vec![
                                            MANAGER.into(),
                                            Value::Array(
                                                Array::new(
                                                    Type::DictEntry(
                                                        Box::new(Type::String),
                                                        Box::new(Type::Variant),
                                                    ),
                                                    Vec::new(),
                                                )
                                                .expect("an array"),
                                            ),
                                            Value::Array(
                                                Array::new(
                                                    Type::String,
                                                    vec!["BlockInhibited".into()],
                                                )
                                                .expect("an array"),
                                            ),
                                        ])
                                    })
                                    .expect("a signal");
                            if announced {
                                logind
                                    .send(&changed, Timeout::Answer.duration())
                                    .expect("sent");
                            }
                            vec![Value::Variant(Box::new("shutdown".into()))]
                        }
                        _ => vec![Value::Variant(Box::new("".into()))],
                    };
                    let answer = Message::method_return(&call)
                        .and_then(|answer| answer.with_body(body))
                        .expect("an answer");
                    logind
                        .send(&answer, Timeout::Answer.duration())
                        .expect("answered");
                }
                asked
            })
        }

        /// The system bus of a test, logind's name its own.
        fn system_bus(name: &str) -> atomos_testkit::bus::Bus {
            atomos_testkit::bus::Bus::configured(
                name,
                atomos_testkit::bus::Configuration::system().owning(crate::restart::logind::LOGIND),
            )
        }

        #[test]
        fn a_version_written_ends_the_run_in_success_at_its_moment_asking_nothing() {
            // Technique: the program's one success for a version written,
            // against a logind of the test's own that keeps nobody's session
            // and no inhibitor. Oracle: M9.63 (any window, nobody there:
            // the restart at once) and the coordinator's ruling of
            // 2026-12-26 (it ends 0, and systemd restarts the machine as its
            // unit succeeds; it never asks logind or systemd's manager).
            let bus = system_bus("update-restart-ends");
            let answering = logind(&bus, (false, false), || {});
            let root = tempfile::tempdir().expect("a directory");
            let written = machine(
                root.path(),
                "restart any\ntimezone UTC\n",
                &[Restart::Written],
                Some(update()),
            );
            assert_eq!(restart(&written, bus.address()), 0);
            drop(bus);
            assert_eq!(
                answering.join().expect("logind answered"),
                ["ListSessions", "Get"]
            );
        }

        /// A version written whose restart an inhibitor holds, run against
        /// the test's logind on a bus named `name`, which announces the
        /// inhibitor let go where `announced` says: while the run waits a
        /// later push's writer takes the reason away as it begins to
        /// overwrite the version, the run reads the reasons anew and finds
        /// none, and only then the writer leaves the reason of the version
        /// it wrote -- what the run ends with, and every method it asked of
        /// logind.
        fn taken_away_and_left_again(name: &str, announced: bool) -> (u8, Vec<String>) {
            use std::os::fd::AsFd as _;

            use atomos_syscall::event::epoll::{self, Event, EventFlags, Events};
            use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
            use atomos_syscall::time::Timespec;

            let bus = system_bus(name);
            let root = tempfile::tempdir().expect("a directory");
            let written = machine(
                root.path(),
                "restart any\ntimezone UTC\n",
                &[Restart::Written],
                Some(update()),
            );
            let directory = root.path().join(crate::machine::RESTART);
            let taker = Machine::under(root.path());
            let watching = directory.clone();
            let (cleared, handed) = std::sync::mpsc::channel();
            let answering = logind(&bus, (true, announced), move || {
                // Each listing of the directory closed from here on: the
                // writer's own as it takes the reasons away, then the run's.
                let listings = inotify::init(CreateFlags::CLOEXEC).expect("inotify");
                inotify::add_watch(&listings, &watching, WatchFlags::CLOSE_NOWRITE)
                    .expect("watched");
                taker.restart_cleared().expect("taken away");
                cleared.send(listings).expect("the test waits");
            });
            let address = bus.address().to_owned();
            let (done, ended) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = done.send(restart(&written, &address));
            });
            let listings = handed
                .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
                .expect("taken away while the run waits");
            // Each within an answer's time.
            let ready = epoll::create().expect("epoll");
            epoll::add(
                &ready,
                listings.as_fd(),
                Event {
                    flags: EventFlags::IN,
                    data: 0,
                },
            )
            .expect("watched");
            let answer = Timespec {
                tv_sec: i64::try_from(
                    atomos_testkit::timeout::Timeout::Answer
                        .duration()
                        .as_secs(),
                )
                .expect("short"),
                tv_nsec: 0,
            };
            let mut closed = 0;
            while closed < 2 {
                let mut events = Events::with_capacity(1);
                epoll::wait(&ready, &mut events, Some(&answer)).expect("waited");
                assert!(
                    events.iter().next().is_some(),
                    "the run lists the reasons anew within an answer's time"
                );
                let mut told = [0_u8; 4096];
                closed += inotify::read(&listings, &mut told).expect("told").len();
            }
            std::fs::write(directory.join(Restart::Written.file()), "left\n").expect("left");
            let status = ended
                .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
                .expect("the run ended");
            drop(bus);
            (status, answering.join().expect("logind answered"))
        }

        #[test]
        fn a_reason_taken_away_while_the_run_waits_is_waited_for_and_the_version_then_written_decided()
         {
            // Technique: state transition -- an inhibitor holds the restart,
            // and while the run waits a second push's writer takes the
            // reason away as it begins to overwrite the version, and the
            // inhibitor is let go, a change logind announces: the change of
            // the reasons comes first, the run reads them anew, finds none,
            // and waits -- neither failing nor asking logind -- until the
            // writer leaves the reason of the version it wrote, which it
            // decides then: nobody there, nothing held, at once. Oracle:
            // decision 0067 as amended 2026-12-26 (the deadline and the
            // warning kept over a version written later), and
            // systemd.unit(5).
            assert_eq!(
                taken_away_and_left_again("update-restart-taken-away", true),
                (
                    0,
                    ["ListSessions", "Get", "ListSessions", "Get"]
                        .map(str::to_owned)
                        .to_vec()
                )
            );
        }

        #[test]
        fn a_change_of_the_reasons_while_the_run_waits_wakes_it_to_decide_anew() {
            // Technique: state transition -- an inhibitor holds the restart,
            // nothing of logind's changes, and while the run waits a later
            // push's writer takes the reason away as it begins to write:
            // the change of the reasons' directory alone wakes the run,
            // which would otherwise wait for the version's deadline, and it
            // decides anew once the writer left its version's reason.
            // Oracle: inotify(7) and the review of 2026-12-26.
            assert_eq!(
                taken_away_and_left_again("update-restart-reasons-changed", false),
                (
                    0,
                    ["ListSessions", "Get", "ListSessions", "Get"]
                        .map(str::to_owned)
                        .to_vec()
                )
            );
        }
    }
}
