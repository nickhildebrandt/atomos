// SPDX-License-Identifier: Apache-2.0

//! The program's parts, and which of them runs: its first argument says
//! (decision 0067). What each says goes to the journal, a line with its
//! priority on standard error (§5d rule 27); what a part says for its
//! caller -- the report, the brake, a device's link for udev -- goes to its
//! standard output.
//!
//! | Started as | By | It |
//! | --- | --- | --- |
//! | `atomos-update floor check <clock>` | `atomos-update-floor.service`, before `boot-complete.target`; `<clock>` is `settable` or `unsettable`, as the configuration says whether anything can set the machine's clock | takes away the pass an earlier run left (`held` in `/run/atomos-update-floor`) before it reads, 1 where it cannot, said; then reads the TPM's counter of the minimum version and the record of the last version marked good beside it through `atomos-tpm`, each held to the Name atomos defines it with, and leaves what it read -- or why not -- in `/run/atomos-update-floor` for the units and programs that reach no TPM, defining, counting and writing nothing in the TPM (atomos Setup defined both); 1 where nothing could be left; then says the minimum version the TPM holds, 0; 0 too where it is ahead of a clock its keeper set, said at the highest priority and not enforced -- where then no record of the last version marked good holds the version that runs, only a version of the last thirty days by its own signed moment passes, said as a warning; 1 where the TPM refused the unit -- the cause named: not reached, busy, an index missing or another program's -- the counter is not atomos's, the image says no version, or the version is of an earlier day than the minimum or the record: a version on trial then falls back, and one marked good is said, a unit failed. Of an earlier day, and only then, the clock waited for -- two minutes at most where `settable`, asked once where `unsettable` -- and where its keeper did not set it: 1, said at the highest priority (decisions 0078 and 0094); every other verdict at once, no clock waited for (decision 0078, as amended 2026-12-26); 2 for a `<clock>` it does not know, said; its pass left on a passing verdict alone -- which `boot-complete.target` asserts -- and 1 where it could not be, said (roadmap M9.101) |
//! | `atomos-update floor held <clock>` | `atomos-update-raise.service`, once it raised the minimum; `<clock>` as `floor check`'s | as `floor check`, but judges what `floor raise` left in `/run/atomos-update-floor`, reading no TPM again, and takes away and leaves no pass |
//! | `atomos-update networks held <networks>` | `atomos-update-networks.service`, before `boot-complete.target`, once NetworkManager started, as its own account, `atomos-networks`, that reaches the system bus alone; `<networks>` the administration and update networks the machine binds to a card, each `<network>:<uuid>` of its profile, apart by commas | asks NetworkManager of each ([`crate::networks`]): its profile loaded, and its device brought up or coming up, never failed for a reason of the configuration's, within [`crate::networks::PATIENCE`] of its start, waited on by NetworkManager's signals alone -- 0 where each is, or its card has no link, or nothing answers it, or its card is not there, said at the highest priority (decision 0086); 1 where a profile is not loaded, a device failed for a reason of the configuration's, a wired card with its link is never brought up or NetworkManager leaves it alone -- a version on trial then falls back -- or NetworkManager could not be asked; 2 where it was asked wrongly |
//! | `atomos-update floor record` | `atomos-update-raise.service`, once the version that runs is marked good and the clock set, before `floor raise` | reads the boot's assessment itself first, and writes nothing where the version that runs is not marked good, or that cannot be said, 1, said; then writes the day of the version that runs into the TPM's record of the last version marked good, by its write policy, where it is of a later day than the record or the record holds none; a record missing, not read, another's, or of its shape under another write policy is never written, said as a warning; 0 |
//! | `atomos-update floor raise` | `atomos-update-raise.service`, once the version that runs is marked good and the clock set | reads the boot's assessment itself first, and counts nothing where the version that runs is not marked good, or that cannot be said, 1, said; then counts the TPM's counter up to the day of the version that runs as its image says it; 0; 1 where it is raised to none: for an image that says no version, one of no day, one built after tomorrow, or a minimum ahead of the clock -- said at the highest priority, the unit failed on every start -- or where the TPM refused |
//! | `atomos-update trial` | `atomos-update-fallback.service`, confined, started by its timer the trial window after the vault is open and by a check of the boot's assessment that failed for good | takes away every reason to start the machine again earlier runs left ([`Machine::restart_cleared`]) -- 1 where it cannot -- then leaves the reason to start the machine again in `/run/atomos-update-restart` ([`Restart::Trial`]), its last act, where the boot that runs is counted, its file not renamed since, and a version's UKI on the ESP keeps a try -- the reason starts the unit that starts the machine again by itself, as it is there -- 0; 0 where it is not counted, or renamed since -- where it is not counted, started by a check that failed rather than by its timer (`$TRIGGER_UNIT`), and a version's UKI on the ESP has no try left, said at the highest priority, the versions named and what a person can do, nothing repaired; 1 where no version keeps one -- said at the highest priority: the machine stays where it is rather than start again into what has no try left -- and 1 where the ESP or the firmware's variable does not read, or the reason could not be left |
//! | `atomos-update marked-good` | `atomos-update-raise.service`, confined, as its first `ExecCondition=` | exits 0 where the version that runs is marked good, as the Boot Loader Interface's assessment says it -- on this boot (`good`) or before it (`clean`); 1 where it is on trial or marked bad (`indeterminate`, `bad`); 255 where that cannot be said -- the firmware's variable or the ESP unread, the file counted in under none of the names its assessment gives it -- said at an alert's priority |
//! | `atomos-update take <slot>` | the writer of a push, systemd's instance for each connection accepted on `<slot>`'s socket, the connection its standard input and output (decision 0098) | takes away every reason to start the machine again earlier runs left ([`Machine::restart_cleared`]) -- 1 where it cannot, said on the connection -- then writes into `<slot>`, which has to be the free one, what the administrator's command hands over as it asks -- the manifest first, an approval of it where the velocity brake blocks it, then each file, as it asks the administrator's command -- and says its verdict on the connection last: 0 where it wrote -- said as a warning where its acts reach half a limit -- the reason to start the machine again into it left in `/run/atomos-update-restart` ([`Restart::Written`]; on a server of a site's cluster, once it asked the administrator's word on the cluster's quorum, [`Restart::Risked`] where they risk it), which the unit its success starts is started on; a version written before and never started beside the running one counting no boots -- the restart into it not made -- is taken so again, nothing written, only as the very image signed for now; 3 where it took nothing and nothing is wrong with the machine -- a manifest it refuses, one the velocity brake blocks, said at the highest priority with how to release it, a version on trial, nothing newer, a connection cut and what was written of it cleared -- which its unit counts as a success, so that a push a machine refuses fails no unit, and no trial, and leaves no reason to start the machine again; 1 where writing failed, or the reason could not be left |
//! | `atomos-update admission` | `atomos-update-admission.service` on a server of a site's cluster, the writer's success, where it left a reason to start the machine again, as a user of the moment with k3s's client of etcd as its credentials and the loopback alone (roadmap M5.244) | says how the restart stands in `/run/atomos-update-admission/standing` as it goes; 0 where a version the administrator risked the quorum for is written, said as a warning, or where its restart is admitted ([`crate::quorum`]) -- the unit that starts the machine again started on its success; 1 where it is not within one start of k3s, the cluster's turn given back and the refusal said at the highest priority with the counts and what to do: the version stays laid, and the next push of it restarts the machine |
//! | `atomos-update rejoin` | `atomos-update-rejoin.service` on a server of a site's cluster where versions are pushed, at every start once k3s started, as the admission's user and with its credentials | says how its look stands in `/run/atomos-update-rejoin/standing`; its member back and the others keeping the quorum without it, the cluster's turn given back; 0 either way, said: a cluster not whole within one start of k3s is no fault of this machine's |
//! | `atomos-update report` | the report's unit, for each connection accepted on its socket, the connection its standard output | says what the machine is ([`crate::report`]) on its standard output, 0 -- also where its reader ended the connection first, said at debug (CONTRIBUTING §6) --; 1 where it could not be read or its connection failed on its own side, said |
//! | `atomos-update receive` | the receiver, systemd's instance for each connection accepted on its port, the connection its standard input (decision 0098) | completes mutual TLS on the connection under the key its credential holds, admitting an administrator's certificate for the machine's `update:` or `report:` principal alone, and hands it to the free slot's push socket or to the report's ([`crate::receive`]): 0 however the connection ended for its client -- refused, cut, or the version refused by the writer --, said; 1 where the machine's settings, administrators or key could not be read, or its writer or report could not be reached |
//! | `atomos-update hardware` | `atomos-update-hardware.service`, at every start and again before each of the writer's instances, which want and start after it, where the machine's network interfaces can be seen (decision 0099) | reads the hardware the machine has -- its processor's answer to CPUID, its kernel's files -- and records it for the writer, the last record taken away first: 0 where it was recorded; 1, each cause said at the highest priority, where it could not be read or recorded -- the writer then holds each version to nothing this machine has, and writes only one that asks nothing of it -- or where Secure Boot is off or in setup mode, or where the machine is short of the floor its image carries or that floor does not read (Q-513), for none of which an update is refused |
//! | `atomos-update slot-of <device>` | udev, for each disk and partition the machine could start from | says `ATOMOS_SLOT=<link>` where the device is one of the slots' partitions of the disk the machine started from ([`Machine::linked`]), nothing for any other; 0 always |
//! | `atomos-update brake` | a person, or a test, on the machine | says on its standard output what the velocity brake counts (decision 0097): an epoch and the publishes still blocked first, as alerts, then each class's limits -- one administrator's and all together -- and the counts in both windows, then the plans and releases, from the ledger on the ESP, which it reads and never writes; 0, 1 where the ledger or what the image carries do not read |
//! | `atomos-update brake metrics` | `atomos-brake-metrics@.service`, an instance a connection to the brake's socket `/run/systemd/report/de.ts13.atomos.Brake`, where versions are pushed | answers the connection -- its standard input and output -- with the same as its metric families ([`atomos_brake::metrics`]), every class, scope and window, by `io.systemd.Metrics` ([`atomos_metrics::serving`]), which `atomos-node` reads and ships (roadmap M7.2); a ledger or an image that does not read said and answered as an error; 0 -- also where the connection carried what is no call, said at debug (CONTRIBUTING §6) --; 1 where its stream failed on its own side |
//! | `atomos-update brake anchor` | the brake's clock unit, before each writer's pass | reads the ledger's anchor in the TPM and the record of the count it was begun at beside it through `atomos-tpm` (`NvIndex::LedgerAnchor`, `NvIndex::AnchorBegun`), does what the ledger asks of it -- begins it where the ledger asks for the begin and it was never counted, raises it where the ledger's last anchor is the one above the counter's -- and leaves what it holds then in `/run/atomos-brake/anchor` for the pass; 0, 1 where the TPM refused, the cause said and left for the pass |
//! | `atomos-update brake keep <days>` | `atomos-update-brake-keep.service`, from its timer every hour, once the brake's clock unit read the clocks | keeps the velocity brake's ledger for `<days>`, the project's `retention.security_evidence` (decision 0160): closes its open tile with padding where its first entry is a tenth of the days old, carries forward the last decision of each statement still blocked, and takes away every entry past the days by a wall clock NTS set both then and now and past every window ([`crate::ledger::kept`]); 0, said; 4 where entries a wall clock nobody authenticated says are past the days are kept for want of an authenticated one, said as a warning; 1 where the ledger does not read -- put aside and begun anew, as a pass would -- or cannot be kept, the ESP full among them, which takes nothing away; 2 for days that are no whole number from 1 to 3650 |
//!
//! Every part a unit starts says, as it ends, what its unit held at most
//! until then -- `<unit> held at most <bytes> bytes`, its group's peak
//! ([`atomos_peer::peak`]) -- whatever it exits with: each instance of the
//! receiver, the writer and the report, which are gone once they end, and
//! the units of a machine that reboots after a push, which nobody can ask
//! after it (measurement 0240, amended 2026-12-26); where it cannot read
//! it, or runs in no group of its unit's own, a warning says why. A part
//! udev or a person starts says none, nor do the brake's metrics, which a
//! reader asks for every minute.

use std::ffi::OsString;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_cryptography::tpm::Device;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::message::{Message, update};
use atomos_journal::{Journal, Priority, Process, say};
use atomos_ledger::anchor::{self, Asked};
use atomos_peer::peak::{self, Peak};
use atomos_vault::administrator::Day;

use crate::braked::Clocks;
use crate::floor::{Ahead, Clock, Lost, Minimum, Proven};
use crate::kept::{Kept, Unkept};
use crate::machine::{Machine, Restart, Sensing, SlotName};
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
    /// How what the unit that runs the program held at most is read, as a
    /// part a unit starts ends: [`own_peak`] on a machine.
    pub peak: fn() -> Result<Option<Peak>, peak::Error>,
    /// The clock waited for to be set, the time given at most, answering
    /// how the wait ended as the check says it ([`waited_said`]):
    /// [`wait_for_the_clock`] on a machine. The clock is read anew after it
    /// ([`Context::clocks`]), never taken from it.
    pub wait_for_the_clock: fn(Duration) -> (Priority, String),
    /// The TPM the units that reach one ask: the kernel's resource manager
    /// on a machine, a test's own emulator in a test.
    pub tpm: Device,
    /// The unit that started the program's own by its activation, where
    /// one did ([`TRIGGER_UNIT`]): the fallback's timer. None for a start
    /// an `OnFailure=` makes -- the fallback's, which a check of the boot's
    /// assessment that failed for good starts.
    pub trigger: Option<String>,
    /// How the check of the minimum reads the TPM, its context given:
    /// [`read_the_tpm`] on a machine; in a test of the check's verdicts,
    /// what the test stands in for the TPM with.
    pub floor_read: fn(&Context) -> crate::kept::Read,
}

/// [`Context::floor_read`] on a machine: the minimum and the record beside
/// it read from [`Context::tpm`] ([`crate::kept::read`]).
pub fn read_the_tpm(context: &Context) -> crate::kept::Read {
    crate::kept::read(context.tpm)
}

/// Where systemd names the timer or path unit that started a unit
/// (`$TRIGGER_UNIT`, systemd.exec(5)): kept for every later start of the
/// unit in the boot, as systemd 257 keeps a unit's first activation
/// details (`unit_start`, "older details object wins"). An `OnFailure=`
/// start names nothing, and `$MONITOR_UNIT` neither, where more than one
/// unit names the one started in its `OnFailure=`, as every check of the
/// boot's assessment names the fallback (`service_get_triggering_service`:
/// "multiple trigger source candidates").
pub const TRIGGER_UNIT: &str = "TRIGGER_UNIT";

/// What the unit the process runs in held at most until now, read on the
/// machine: its group as `/proc` names it, its peak as `/sys/fs/cgroup`
/// says it ([`Peak::own`]).
///
/// # Errors
///
/// As [`Peak::own`]'s.
pub fn own_peak() -> Result<Option<Peak>, peak::Error> {
    Peak::own(Path::new("/proc"), Path::new("/sys/fs/cgroup"))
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
        today: Day::today(),
        idle: source::IDLE,
        credentials: atomos_secret::credential::directory(),
        clocks: Clocks::read,
        peak: own_peak,
        wait_for_the_clock,
        tpm: Device::Kernel,
        trigger: std::env::var(TRIGGER_UNIT).ok(),
        floor_read: read_the_tpm,
    };
    run_with(
        arguments,
        &context,
        &mut std::io::stdin().lock(),
        &mut std::io::stdout().lock(),
    )
}

/// Who starts the program in a mode ([`MODES`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Starter {
    /// A unit the updates module writes.
    Unit,
    /// The udev rule the updates module writes.
    Udev,
    /// A person or a test, on the machine.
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
    /// Whether it says, as it ends, what its unit held at most
    /// (measurement 0240, amended 2026-12-26): every mode a unit starts but
    /// the brake's metrics, which `atomos-node` asks for every minute, a
    /// line each time for a part no measurement holds to a share -- and the
    /// trial, which says it itself before its last act, the reason that
    /// starts the machine again at once.
    says_held: bool,
    /// What it runs, on the machine, in its context, with the words given,
    /// its standard input and its standard output.
    run: fn(&Machine, &Context, &[&str], &mut dyn BufRead, &mut dyn Write) -> u8,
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
        says_held: true,
        run: |machine, context, given, _, _| {
            connection().map_or_else(unconnected, |stream| {
                take(machine, context, given[0], stream)
            })
        },
    },
    Mode {
        words: &["report"],
        starter: Starter::Unit,
        says_held: true,
        run: |machine, _, _, _, output| report(machine, output),
    },
    Mode {
        words: &["receive"],
        starter: Starter::Unit,
        says_held: true,
        run: |machine, context, _, _, _| receive(machine, context),
    },
    Mode {
        words: &["floor", "check", "<clock>"],
        starter: Starter::Unit,
        says_held: true,
        run: |machine, context, given, _, _| floor_held(machine, context, given[0], Pass::Left),
    },
    Mode {
        words: &["floor", "held", "<clock>"],
        starter: Starter::Unit,
        says_held: true,
        run: |machine, context, given, _, _| {
            floor_held(machine, context, given[0], Pass::Untouched)
        },
    },
    Mode {
        words: &["floor", "record"],
        starter: Starter::Unit,
        says_held: true,
        run: |machine, context, _, _, _| floor_record(machine, context),
    },
    Mode {
        words: &["floor", "raise"],
        starter: Starter::Unit,
        says_held: true,
        run: |machine, context, _, _, _| floor_raise(machine, context),
    },
    Mode {
        words: &["floor", "outstanding", "<clock>"],
        starter: Starter::Unit,
        says_held: true,
        run: |machine, context, given, _, _| floor_outstanding(machine, context, given[0]),
    },
    Mode {
        words: &["networks", "held", "<networks>"],
        starter: Starter::Unit,
        says_held: true,
        run: |_, _, given, _, _| {
            crate::networks::held(
                given[0],
                atomos_dbus::address::SYSTEM_BUS,
                crate::networks::PATIENCE,
                &mut atomos_journal::Process,
            )
        },
    },
    Mode {
        words: &["hardware"],
        starter: Starter::Unit,
        says_held: true,
        run: |machine, _, _, _, _| hardware(machine),
    },
    Mode {
        words: &["trial"],
        starter: Starter::Unit,
        // Said by the trial itself, before the reason that starts the
        // machine again at once.
        says_held: false,
        run: |machine, context, _, _, _| trial(machine, context),
    },
    Mode {
        words: &["admission"],
        starter: Starter::Unit,
        says_held: true,
        run: |machine, context, _, _, _| crate::quorum::admission(machine, context),
    },
    Mode {
        words: &["rejoin"],
        starter: Starter::Unit,
        says_held: true,
        run: |machine, context, _, _, _| crate::quorum::rejoin(machine, context),
    },
    Mode {
        words: &["renew"],
        starter: Starter::Unit,
        says_held: true,
        run: |_, context, _, _, _| crate::quorum::renewal(context),
    },
    Mode {
        words: &["marked-good"],
        starter: Starter::Unit,
        says_held: true,
        run: |machine, _, _, _, _| marked_good(machine),
    },
    Mode {
        words: &["brake", "anchor"],
        starter: Starter::Unit,
        says_held: true,
        run: |machine, context, _, _, _| brake_anchor(machine, context),
    },
    Mode {
        words: &["brake", "metrics"],
        starter: Starter::Unit,
        says_held: false,
        run: |machine, context, _, input, output| provided(machine, context, input, output),
    },
    Mode {
        words: &["brake", "keep", "<days>"],
        starter: Starter::Unit,
        says_held: true,
        run: |machine, context, given, _, _| brake_keep(machine, context, given[0], true),
    },
    Mode {
        words: &["brake", "keep", "<days>", "unsettable"],
        starter: Starter::Unit,
        says_held: true,
        run: |machine, context, given, _, _| brake_keep(machine, context, given[0], false),
    },
    Mode {
        words: &["slot-of", "<device>"],
        starter: Starter::Udev,
        says_held: false,
        run: |machine, _, given, _, output| slot_of(machine, given[0], output),
    },
    Mode {
        words: &["brake"],
        starter: Starter::Person,
        says_held: false,
        run: |machine, context, _, _, output| brake(machine, context, output),
    },
];

/// [`run`], given its context, its standard input and its standard
/// output: the mode of [`MODES`] its arguments start it in run, and 2 where
/// they start it in none, said with the modes it has.
pub fn run_with(
    arguments: impl IntoIterator<Item = OsString>,
    context: &Context,
    input: &mut dyn BufRead,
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
        let status = (mode.run)(&machine, context, &given, input, output);
        if mode.says_held {
            said_held((context.peak)(), &mut Process);
        }
        return status;
    }
    say(
        Priority::Error,
        &update::MODE_UNKNOWN,
        format_args!(
            "asked {rest:?}: atomos-update is started as {} by its units, as {} by udev, and \
             as {} by a person",
            started_by(Starter::Unit),
            started_by(Starter::Udev),
            started_by(Starter::Person)
        ),
    );
    2
}

/// The field of [`update::UNIT_MEMORY_PEAK`] that carries the bytes.
const MEMORY_PEAK: FieldName = FieldName::new("ATOMOS_MEMORY_PEAK");

/// Says in `journal` what a part a unit starts says as it ends of what its
/// unit held at most, `read` (measurement 0240, amended 2026-12-26): the
/// catalogue's [`update::UNIT_MEMORY_PEAK`], its text in the one form a test reads
/// it in ([`Peak`]'s) and its bytes as [`MEMORY_PEAK`], at the priority a
/// test image's console shows -- systemd's own line says it only where the
/// unit used a second of processor time, 64 MiB or a mebibyte of a disk,
/// and a unit instantiated for one connection, or one whose machine reboots
/// after it, is gone before anyone can ask --; a warning where it could not
/// be read ([`update::UNIT_MEMORY_PEAK_UNREAD`]), and where the process runs in no unit's own group -- a group
/// namespace of its own, which shows it its group as the root, or a group
/// below its unit's --: a part a unit starts runs in its unit's own group,
/// and one that does not is a unit changed under it, never a reading to
/// leave out.
fn said_held(read: Result<Option<Peak>, peak::Error>, journal: &mut dyn Journal) {
    match read {
        Ok(None) => journal.say(
            Priority::Warning,
            &update::UNIT_MEMORY_PEAK_UNREAD,
            "what its unit held at most could not be read: it runs in no group of its unit's \
             own -- a group namespace of its own, or a group below its unit's",
        ),
        Ok(Some(peak)) => {
            let bytes = peak.bytes.to_string();
            let text = peak.to_string();
            journal.record(
                &Entry::new(Priority::Info, &update::UNIT_MEMORY_PEAK, &text)
                    .with(&[(MEMORY_PEAK, &bytes)]),
            );
        }
        Err(error) => journal.say(
            Priority::Warning,
            &update::UNIT_MEMORY_PEAK_UNREAD,
            format_args!(
                "what its unit held at most could not be read: {}",
                atomos_error::said(&error)
            ),
        ),
    }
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

/// What the machine's hardware says of `version` as it is written
/// (decision 0099): why its record was not read, at the highest priority,
/// and each dimension in which it falls short of what `version`
/// recommends, a warning.
fn said_hardware(version: &str, hardware: &written::Hardware) {
    let held = &hardware.held;
    if let Some(unread) = &hardware.unread {
        say(
            Priority::Critical,
            &update::HARDWARE_UNRECORDED,
            format_args!(
                "the machine's hardware was not read -- {unread} -- and {version} is held to \
                 nothing it has, which it asks nothing of: see the unit \
                 atomos-update-hardware.service and `atomos doctor`"
            ),
        );
    }
    for shortfall in &held.shortfalls {
        say(
            Priority::Warning,
            &update::HARDWARE_BELOW_RECOMMENDED,
            format_args!(
                "{version} recommends more of this machine than it has -- {shortfall} -- and is \
                 written all the same: it runs, as the minimum is met"
            ),
        );
    }
}

/// `hardware`: the hardware the machine has, read where it can be seen --
/// the processor's answer to CPUID, the kernel's files -- recorded for the
/// writer, which holds each version to it (decision 0099), and held to the
/// floor the image carries: 0 where it holds; 1 where it was not read,
/// where Secure Boot is off on the machine, or where the machine is short
/// of its floor or the floor does not read -- each said at the highest
/// priority, as no update is refused for it.
fn hardware(machine: &Machine) -> u8 {
    let read = match machine.record_hardware(&atomos_hardware::cpuid::Processor::detected()) {
        Ok(read) => read,
        Err(error) => {
            say(
                Priority::Critical,
                &update::HARDWARE_UNRECORDED,
                format_args!(
                    "{}: nothing is recorded for the writer, which holds each version to \
                     nothing this machine has",
                    atomos_error::said(&error)
                ),
            );
            return 1;
        }
    };
    say(
        Priority::Info,
        &update::HARDWARE_RECORDED,
        format_args!(
            "the machine has {} MiB of memory, {} processors, {} disks and {} wired ports, \
             recorded for the writer",
            read.memory >> 20,
            read.cores,
            read.disks.len(),
            read.ports.len()
        ),
    );
    // Each disk as the record holds it: what the plan of the pools and a
    // person reading the journal see of it, fact by fact.
    for disk in &read.disks {
        say(
            Priority::Info,
            &update::HARDWARE_RECORDED,
            format_args!("recorded {}", disk.line()),
        );
    }
    let mut held = true;
    if matches!(
        read.secure_boot,
        atomos_hardware::sysfs::SecureBoot::Off | atomos_hardware::sysfs::SecureBoot::SetupMode
    ) {
        held = false;
        say(
            Priority::Critical,
            &update::SECURE_BOOT_OFF,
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
    // The floor the configuration alone holds the machine to, which the
    // image carries (decision 0099, amended 2026-12-26; Q-513): a machine
    // short of it says so at every start. What the version that runs needs
    // beyond it depends on its UKI's size and is not known here.
    match machine.hardware_floor() {
        Ok(floor) => {
            // The floor alone, and no rule: this unit knows no
            // configuration, and the hardware's rules are the installer's
            // and `atomos doctor`'s (decision 0099 as amended 2026-12-24).
            let judgement = atomos_hardware::judged::judged(&floor, None, &read);
            if judgement.refuses() {
                held = false;
                say(
                    Priority::Critical,
                    &update::HARDWARE_BELOW_FLOOR,
                    format_args!(
                        "this machine is short of the floor its configuration holds it to -- {} \
                         -- so it runs below what it was declared for: give it what it lacks, or \
                         run what it carries on another machine",
                        judgement.said()
                    ),
                );
            }
        }
        Err(error) => {
            held = false;
            say(
                Priority::Critical,
                &update::HARDWARE_FLOOR_UNREAD,
                format_args!(
                    "{}: the machine is held to no floor",
                    atomos_error::said(&error)
                ),
            );
        }
    }
    u8::from(!held)
}

/// `trial`: whether the machine is to start again, the boot that runs on
/// trial and its boot not complete -- what the unit that starts it again
/// runs (decision 0067), confined, reading the firmware's variable and the
/// ESP itself: where a version's UKI keeps a try -- so that a start again
/// starts this version's next try or the version before -- the reason left
/// for the unit that starts the machine again ([`Restart::Trial`]), 0;
/// where the boot is not counted, or its file renamed since, nothing, 0 --
/// but where it is not counted, the run started by a check that failed --
/// `by_a_failure`, as no timer started it -- and a version's UKI on the ESP
/// has no try left, that is said at the highest priority, the versions
/// named and what a person can do, and nothing repaired ([`stayed`]); where no version keeps a try -- a start again would start this one
/// again, or one no better, for ever -- said at the highest priority, the
/// machine left where it is and the unit failed, 1: a person decides. 1 as
/// well where the ESP, the firmware's variable or the reason's file does
/// not read or write, said. Every reason earlier runs left is taken away
/// first ([`Machine::restart_cleared`]), and where it cannot be, nothing is
/// decided, 1.
///
/// The reason is its last act: the machine is started again by the reason
/// itself, as it is there (roadmap M9.103), not once this program ended --
/// so what it says, what its unit held at most among it ([`said_held`]),
/// is said before it is left.
fn trial(machine: &Machine, context: &Context) -> u8 {
    let decided = trial_decided(machine, context.trigger.is_none());
    said_held((context.peak)(), &mut Process);
    let said = match decided {
        Ok(Some(said)) => said,
        Ok(None) => return 0,
        Err(status) => return status,
    };
    match machine.restart_for(Restart::Trial, said) {
        Ok(()) => 0,
        Err(error) => {
            say(
                Priority::Error,
                &update::RESTART_NOT_LEFT,
                format_args!(
                    "{}, so the machine is not started again",
                    atomos_error::said(&error)
                ),
            );
            1
        }
    }
}

/// What [`trial`] decided, said: the reason it leaves where the machine is
/// to start again, said as a warning; none where it is not; and the
/// status it ends with where nothing is decided or the machine stays. Where
/// the boot is not counted and a check that failed started the run
/// (`by_a_failure`), what [`stayed`] says.
fn trial_decided(machine: &Machine, by_a_failure: bool) -> Result<Option<&'static str>, u8> {
    use atomos_init::esp::trial::Trial;

    use crate::esp::Esp;
    if let Err(error) = machine.restart_cleared() {
        say(
            Priority::Error,
            &update::RESTART_REASONS_NOT_CLEARED,
            uncleared(&error),
        );
        return Err(1);
    }
    let esp = Esp::at(&machine.path(crate::machine::ESP));
    let passed = machine
        .floor_directory()
        .join(atomos_image::floor::HELD)
        .is_file();
    let trial = machine
        .counted()
        .map_err(|error| atomos_error::said(&error))
        .and_then(|counted| {
            esp.trial(counted.as_ref())
                .map_err(|error| atomos_error::said(&error))
        });
    if by_a_failure && matches!(trial, Ok(Trial::Uncounted)) {
        stayed(machine, &esp);
    }
    let (lines, decision) = decided(trial, passed);
    for (priority, message, line) in lines {
        say(priority, message, line);
    }
    decision
}

/// What the trial says to a boot on trial that did not complete, where a
/// version's UKI keeps a try: the machine starts again (decision 0067).
const RESTARTED: &str = "the version that runs is on trial, and its boot did not complete: the \
                         machine starts again, a try counted off";

/// What the trial says, critical, where no version's UKI keeps a try: the
/// machine stays where it is.
const EXHAUSTED: &str = "the version that runs is on trial, its boot did not complete, and no \
                         version on the ESP has a try left: starting the machine again would \
                         start this one again, or one no better, so it stays where it is, a unit \
                         failed -- a person decides";

/// What [`decided`] comes to: each line at its priority with its message
/// of the catalogue, in the order said, then the reason to start the
/// machine again, none, or the status the unit fails with.
type Decided = (
    Vec<(Priority, &'static Message, String)>,
    Result<Option<&'static str>, u8>,
);

/// What the trial says and decides of `trial` -- the boot's state as read,
/// or why it was not -- where the check of the minimum left its pass or not
/// (`passed`): each line at its priority with its message, in the order
/// said, then the reason to start the machine again ([`RESTARTED`]), none,
/// or the status the unit fails with. Pure, so that each state's lines are
/// tested.
fn decided(trial: Result<atomos_init::esp::trial::Trial, String>, passed: bool) -> Decided {
    use atomos_init::esp::trial::Trial;
    let mut lines = Vec::new();
    if let (Ok(Trial::Restarted | Trial::Exhausted), Some(late)) = (&trial, passed_late(passed)) {
        lines.push((
            Priority::Warning,
            &update::TRIAL_EARLY_DONE,
            late.to_owned(),
        ));
    }
    let decision = match trial {
        Ok(Trial::Restarted) => {
            lines.push((
                Priority::Warning,
                &update::TRIAL_FALL_BACK,
                RESTARTED.to_owned(),
            ));
            Ok(Some(RESTARTED))
        }
        Ok(Trial::Uncounted | Trial::Good | Trial::Bad | Trial::Renamed) => Ok(None),
        Ok(Trial::Exhausted) => {
            lines.push((
                Priority::Critical,
                &update::TRIAL_NO_TRY_LEFT,
                EXHAUSTED.to_owned(),
            ));
            Err(1)
        }
        Err(why) => {
            lines.push((
                Priority::Error,
                &update::TRIAL_UNDECIDED,
                format!("{why}, so the machine is not started again"),
            ));
            Err(1)
        }
    };
    (lines, decision)
}

/// What the trial says of a boot on trial that did not complete where the
/// check of the minimum left its pass all the same (`passed`): the start
/// systemd 257's early done struck, by its name -- the check counted done
/// before its verdict, and `boot-complete.target` judged before the pass
/// was there (roadmap M9.101, M24.79) -- unless another check failed it.
/// Nothing where no pass is there.
fn passed_late(passed: bool) -> Option<&'static str> {
    passed.then_some(
        "the check of the minimum passed, and its pass is there, yet the boot did not \
         complete: where no other check failed, systemd counted the check done before its \
         verdict and judged boot-complete.target's assertion before the pass was left (systemd \
         257's early done, roadmap M9.101) -- the version is tried again",
    )
}

/// What [`trial`] says where the boot that runs counts nothing and a check
/// of it failed, read on `machine`'s ESP `esp` ([`stayed_said`]); nothing
/// where the ESP does not list.
fn stayed(machine: &Machine, esp: &crate::esp::Esp) {
    let Ok(spent) = esp.out_of_tries() else {
        return;
    };
    if let Some((priority, line)) = stayed_said(machine.version().ok().as_deref(), &spent) {
        say(priority, &update::TRIAL_STAYED, line);
    }
}

/// What is said where `running` runs -- none where its image says no
/// version -- its boot counted by nothing, a check of the boot's
/// assessment failed, and the versions `spent` have a UKI on the ESP with
/// no try left -- each written, and failed three times: the machine stays
/// on the version before, which failed too, a fault of the machine's own
/// as like as not -- at the highest priority, the versions named and what
/// a person can do, and nothing repaired (decision 0067, amended
/// 2026-12-27); nothing where `spent` is empty.
fn stayed_said(running: Option<&str>, spent: &[String]) -> Option<(Priority, String)> {
    let newest = spent.last()?;
    let running = running.unwrap_or("the version, whose image says none,");
    Some((
        Priority::Critical,
        format!(
            "{running} runs, its boot counted by nothing, and a check of the boot failed, while \
             {} ran out of its tries here: no version on the ESP completes a boot on this \
             machine -- as a fault of the machine's own, a TPM that does not answer or a link \
             down, fails every version -- so it stays where it is, nothing repaired. A person \
             decides: `systemctl --failed` names the check and `journalctl -b -u <check>` says \
             why it failed, and with that mended a version newer than {newest}, which is not \
             tried again, is pushed",
            spent.join(", ")
        ),
    ))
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
    let (status, said) = marked_good_read(machine);
    if let Some((priority, line)) = said {
        say(priority, &update::MARKED_GOOD_UNKNOWN, line);
    }
    status
}

/// The boot's state on trial, as the Boot Loader Interface's assessment
/// says it, and the file this boot was counted in, read and judged
/// ([`marked_good_judged`]): what [`marked_good`] ends with and says, and
/// what [`floor_outstanding`] asks without saying it.
fn marked_good_read(machine: &Machine) -> (u8, Option<(Priority, String)>) {
    let esp = crate::esp::Esp::at(&machine.path(crate::machine::ESP));
    marked_good_judged(
        machine
            .counted()
            .map_err(|error| atomos_error::said(&error))
            .and_then(|counted| {
                esp.trial(counted.as_ref())
                    .map(|trial| (trial, counted))
                    .map_err(|error| atomos_error::said(&error))
            }),
    )
}

/// What [`marked_good`] ends with where the boot's state on trial read as
/// `read` -- the state and the file counted in, or why it was not read --
/// and what it says, at which priority, as [`update::MARKED_GOOD_UNKNOWN`].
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
                "{why}: whether the version that runs is marked good is not known, so \
                 {NOT_RAISED}"
            ),
        )),
    )
}

/// What the raise does not do where the version that runs is not known to
/// be marked good: the end of what the condition says then, and of what
/// `floor raise` says as it refuses.
const NOT_RAISED: &str = "the minimum is not raised";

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

/// What a writer says to `journal` of the brake's passing `version`: an
/// epoch begun, at the highest priority; an approval that let it pass; and
/// every act at half a limit or more, a warning -- what every administrator
/// reading the machine sees.
fn passed_the_brake(version: &str, braked: &crate::braked::Passed, journal: &mut dyn Journal) {
    kept_said(&braked.kept, journal);
    if let Some(by) = &braked.approvers {
        journal.say(
            Priority::Warning,
            &update::BRAKE_APPROVED,
            format_args!(
                "{version} passes the velocity brake approved by {}: its acts are recorded as \
                 approved, and counted",
                atomos_brake::ledger::signers_said(&by.recorded())
            ),
        );
        if by.recovery {
            journal.say(
                Priority::Critical,
                &update::RECOVERY_KEY_APPROVED,
                format_args!(
                    "the recovery key approved {version}: every use of it is said, as it gives \
                     every consent alone (Q-384)"
                ),
            );
        }
    }
    for judgement in &braked.judgements {
        if judgement.stage == atomos_brake::decision::Stage::Alerted {
            journal.say(
                Priority::Warning,
                &update::BRAKE_HALF_LIMIT,
                format_args!(
                    "{version} reaches half a limit of the velocity brake -- {judgement}: it is \
                     written, and every administrator is told; the next past the limit is \
                     blocked"
                ),
            );
        }
    }
}

/// What a pass says to `journal` of the ledger and the clocks, whatever was
/// decided.
fn kept_said(kept: &crate::braked::Kept, journal: &mut dyn Journal) {
    if let Some(why) = &kept.unread {
        journal.say(
            Priority::Critical,
            &update::BRAKE_LEDGER_PUT_ASIDE,
            Unread(why),
        );
    }
    for cause in &kept.epochs {
        journal.say(
            Priority::Critical,
            &update::BRAKE_EPOCH,
            format_args!(
                "the velocity brake begins an epoch: {} -- every act is held for an approval \
                 for a day, as no count is known, and the ledger is never taken for one with \
                 nothing in it (decision 0097)",
                cause.said()
            ),
        );
    }
    if let Some(why) = &kept.unsensed {
        journal.say(Priority::Warning, &update::BRAKE_UNSENSED, Unsensed(why));
    }
    if let Some(why) = &kept.unanchored {
        journal.say(
            Priority::Warning,
            &update::BRAKE_UNANCHORED,
            format_args!(
                "{why}: the velocity brake's ledger is not held to its anchor in the TPM at \
                 this pass, only to the machine's history"
            ),
        );
    }
}

/// What a writer says to `journal` of the brake's blocking `version`,
/// signed by `signer`: which acts past which limit or wanting which consent,
/// and how it is released -- at every push of it, until an approval names
/// it.
fn blocked_by_the_brake(
    version: &str,
    signer: &str,
    blocked: &crate::braked::Blocked,
    journal: &mut dyn Journal,
) {
    kept_said(&blocked.kept, journal);
    let statement = hex::encode(blocked.statement);
    let counts: Vec<String> = blocked.judgements.iter().map(ToString::to_string).collect();
    let (message, since) = if blocked.before {
        (
            &update::BRAKE_STILL_BLOCKED,
            "it was blocked at an earlier pass and stays blocked until approved, as waiting is \
             no release",
        )
    } else {
        (&update::BRAKE_BLOCKED, "it is blocked")
    };
    let by = match blocked.wants {
        atomos_brake::decision::Consent::Recovery => "signed with the recovery key",
        _ => {
            "signed by two administrators where the project has several -- one of them neither \
             the signer nor one the signer added in the last day -- or with the recovery key"
        }
    };
    journal.say(
        Priority::Critical,
        message,
        format_args!(
            "{version}, signed by {signer}, is not written: the velocity brake holds its acts -- \
             {} -- and {since}. The machine keeps the version it runs. Release it with `atomos \
             approve {statement}`, {by}; or revoke {signer}'s key where it was not theirs",
            counts.join("; ")
        ),
    );
    if let Some(why) = &blocked.unapproved {
        journal.say(
            Priority::Warning,
            &update::APPROVAL_NOT_RELEASING,
            format_args!("the approval offered for {version} does not release it: {why}"),
        );
    }
}

/// A ledger that did not read, put aside and begun anew.
struct Unread<'a>(&'a str);

impl std::fmt::Display for Unread<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the velocity brake's ledger on the ESP did not read ({}): it is put aside, a new one \
             begun, and every act held for an approval for a day, as no count is known",
            self.0
        )
    }
}

/// Why what the velocity brake counts on this machine was not read.
#[derive(Debug, thiserror::Error)]
enum Unbraked {
    /// The boot's clock, which it counts by.
    #[error("reading the boot's clock (CLOCK_BOOTTIME), which the velocity brake counts by")]
    Unclocked(#[source] atomos_syscall_process::Errno),
    /// The ledger's file on the ESP.
    #[error("reading the velocity brake's ledger")]
    Unopened(#[source] crate::ledger::Error),
    /// The ledger, read.
    #[error("the velocity brake's ledger")]
    Ledger(#[source] crate::ledger::Unread),
    /// What the image declares: its limits and administrators.
    #[error("reading what the image declares of the velocity brake")]
    Undeclared(#[source] crate::machine::Error),
}

/// What the velocity brake counts on this machine, read -- never written:
/// its ledger, what the image declares, and the clocks as `context` reads
/// them; a reading of the clocks that is not whole said, where `warned`.
///
/// # Errors
///
/// [`Unbraked`]: what does not read.
fn braked(
    machine: &Machine,
    context: &Context,
    warned: bool,
) -> Result<
    (
        atomos_brake::ledger::Ledger,
        crate::manifest::Declared,
        Sensing,
    ),
    Unbraked,
> {
    let sensing = (context.clocks)()
        .map(|clocks| machine.reading(clocks))
        .map_err(Unbraked::Unclocked)?;
    if let Some(why) = sensing.unsensed.as_ref().filter(|_| warned) {
        say(Priority::Warning, &update::BRAKE_UNSENSED, Unsensed(why));
    }
    let ledger = crate::ledger::read(&machine.path(crate::machine::ESP))
        .map_err(Unbraked::Unopened)?
        .map_err(Unbraked::Ledger)?;
    let declared = machine.declared().map_err(Unbraked::Undeclared)?;
    Ok((ledger, declared, sensing))
}

/// `brake metrics`: the brake's metric families answered over the
/// connection systemd accepted at the brake's socket and handed as
/// `input` and `output` ([`atomos_brake::metrics::INTERFACE`]), by
/// `io.systemd.Metrics` ([`atomos_metrics::serving`]), which `atomos-node`
/// reads and ships (roadmap M7.2): made from the ledger once, at the first
/// call that needs them -- what does not read said, and answered as an
/// error. 0 -- also where the connection carried what is no call or ended
/// early, its reader's doing, said at debug -- or 1 where its stream failed
/// on the provider's own side (CONTRIBUTING §6,
/// [`atomos_journal::per_connection`]).
fn provided(
    machine: &Machine,
    context: &Context,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> u8 {
    let mut families = || {
        // Neither warned of an unsensed clock nor said at error where the
        // ledger does not read: the reader asks every minute, and says once,
        // at error, that the replies are no reading -- this line, at debug,
        // says why; `ClockAnchored` says the clock.
        let (ledger, declared, sensing) = braked(machine, context, false).map_err(|error| {
            say(
                Priority::Debug,
                &update::BRAKE_UNREAD,
                atomos_error::said(&error),
            );
            std::io::Error::other(error)
        })?;
        let names: Vec<String> = declared
            .administrators
            .iter()
            .map(|administrator| administrator.name.clone())
            .collect();
        Ok(atomos_brake::metrics::families(
            &ledger,
            &declared.limits,
            &sensing.now,
            &names,
        ))
    };
    match atomos_metrics::serving::serve(input, output, "atomos-update", &mut families) {
        Ok(()) => 0,
        Err(error) => {
            let (priority, status) = atomos_journal::per_connection::ended(&error);
            say(
                priority,
                &update::BRAKE_METRICS_NOT_SERVED,
                format_args!(
                    "the brake's metrics were not read to the end: {}",
                    atomos_error::said(&error)
                ),
            );
            status
        }
    }
}

/// `brake`: what the velocity brake counts on this machine, onto `output`
/// -- read, never written: a ledger that does not read is said, and put
/// aside only by the writer.
fn brake(machine: &Machine, context: &Context, output: &mut dyn Write) -> u8 {
    let (ledger, declared, sensing) = match braked(machine, context, true) {
        Ok(read) => read,
        Err(error) => {
            say(
                Priority::Error,
                &update::BRAKE_UNREAD,
                atomos_error::said(&error),
            );
            return 1;
        }
    };
    let text = format!(
        "The velocity brake on this machine (decision 0097): {} leaves in its ledger, {}.\n{}",
        ledger.length(),
        match ledger.anchor() {
            Some(count) => format!("anchored at {count} in the TPM"),
            None => "never anchored in the TPM".to_owned(),
        },
        crate::braked::overview(&ledger, &declared.limits, &sensing.now)
    );
    match output.write_all(text.as_bytes()) {
        Ok(()) => 0,
        Err(error) => {
            say(
                Priority::Error,
                &update::ANSWER_NOT_WRITTEN,
                format_args!(
                    "saying what the velocity brake counts: {}",
                    atomos_error::said(&error)
                ),
            );
            1
        }
    }
}

/// `brake keep <days> [unsettable]`: the velocity brake's ledger kept for
/// `days` -- whole days, as `retention.security_evidence` says them -- as
/// of now, under the ESP's lock ([`crate::ledger::kept`]). On a machine whose
/// clock nothing can set (`unsettable`, decision 0207) the entries no
/// authenticated time proves old are kept, said, and the round succeeds.
fn brake_keep(machine: &Machine, context: &Context, days: &str, settable: bool) -> u8 {
    let Some(days) = days
        .parse::<u64>()
        .ok()
        .filter(|days| (1..=3_650).contains(days))
    else {
        say(
            Priority::Error,
            &update::BRAKE_KEEP_DAYS_REFUSED,
            format!("{days:?} is no number of days from 1 to 3650 to keep the brake's ledger for"),
        );
        return 2;
    };
    let esp = crate::esp::Esp::at(&machine.path(crate::machine::ESP));
    let kept = esp
        .locked()
        .map_err(|error| atomos_error::said(&error))
        .and_then(|alone| {
            let sensing = (context.clocks)()
                .map(|clocks| machine.reading(clocks))
                .map_err(|error| atomos_error::said(&Unbraked::Unclocked(error)))?;
            if let Some(why) = &sensing.unsensed {
                say(Priority::Warning, &update::BRAKE_UNSENSED, Unsensed(why));
            }
            let kept = crate::ledger::kept(
                &machine.path(crate::machine::ESP),
                sensing.now,
                days * atomos_brake::limits::Window::Day.milliseconds(),
            )
            .map_err(|error| atomos_error::said(&error));
            drop(alone);
            kept
        });
    match kept {
        Ok(Ok(kept)) => {
            say(
                Priority::Info,
                &update::BRAKE_LEDGER_KEPT,
                format!(
                    "the velocity brake's ledger is kept for {days} days: {} leaves before, {} \
                     now, every entry below {} taken away",
                    kept.before, kept.after, kept.minimum
                ),
            );
            if kept.unauthenticated == 0 {
                return 0;
            }
            if !settable {
                say(
                    Priority::Warning,
                    &update::BRAKE_LEDGER_UNAUTHENTICATED_KEPT,
                    format!(
                        "{} entries of the velocity brake's ledger are past {days} days by a \
                         wall clock nothing on this machine can set, and are kept: the ESP \
                         keeps its brake's evidence without end",
                        kept.unauthenticated
                    ),
                );
                return 0;
            }
            say(
                Priority::Warning,
                &update::BRAKE_LEDGER_UNAUTHENTICATED_KEPT,
                format!(
                    "{} entries of the velocity brake's ledger are past {days} days by a wall \
                     clock NTS did not set, and are kept until an authenticated one says so: \
                     let the machine reach its time servers",
                    kept.unauthenticated
                ),
            );
            4
        }
        Ok(Err(unread)) => {
            say(
                Priority::Alert,
                &update::BRAKE_LEDGER_PUT_ASIDE,
                format!(
                    "the velocity brake's ledger on the ESP did not read ({}): it is put aside, a \
                     new one is begun with an epoch, and every act is held for a day",
                    atomos_error::said(&unread)
                ),
            );
            1
        }
        Err(why) => {
            say(Priority::Error, &update::BRAKE_LEDGER_NOT_KEPT, why);
            1
        }
    }
}

/// `brake anchor`: the velocity brake's ledger anchor in the TPM kept as
/// its ledger asks ([`anchor::asked`]) before each writer's pass, by the
/// brake's clock unit -- what an earlier run left taken away first
/// ([`crate::kept::anchor_taken_away`]); read, the record of the count it was begun at
/// filled where a begin left it unwritten ([`Kept::anchor`]); begun or
/// raised ([`Kept::anchor_asked`]); read again -- and what it holds left
/// in [`atomos_brake::clock::ANCHOR`] for the pass, which reaches no TPM
/// ([`crate::kept::left_anchor`]). A ledger that does not read asks
/// nothing, said as a warning: the pass puts it aside and begins it anew.
/// 0; 1 where the TPM refused -- the cause, its response code among it,
/// said at error and left for the pass, which then keeps its ledger's last
/// anchor -- or what was read could not be left.
fn brake_anchor(machine: &Machine, context: &Context) -> u8 {
    let directory = machine.path(atomos_brake::clock::ANCHOR.trim_start_matches('/'));
    if let Err(error) = crate::kept::anchor_taken_away(&directory) {
        say(
            Priority::Error,
            &update::BRAKE_ANCHOR_NOT_LEFT,
            format_args!(
                "what an earlier run left of the ledger's anchor in {} could not be taken away: \
                 {error}",
                directory.display()
            ),
        );
        return 1;
    }
    let anchored = match braked(machine, context, false) {
        Ok((ledger, _, _)) => ledger.anchor(),
        Err(error) => {
            say(
                Priority::Warning,
                &update::BRAKE_ANCHOR_UNASKED,
                format_args!(
                    "{}: nothing is asked of the ledger's anchor in the TPM",
                    atomos_error::said(&error)
                ),
            );
            None
        }
    };
    let kept = || -> Result<_, Unkept> {
        let mut kept = Kept::open(context.tpm)?;
        let read = kept.anchor()?;
        let asked = anchor::asked(anchored, Some(read));
        if asked == Asked::Nothing {
            return Ok(read);
        }
        kept.anchor_asked(asked)?;
        say(
            Priority::Info,
            &update::BRAKE_ANCHOR_KEPT,
            format_args!("the ledger's anchor in the TPM, {read:?}, is kept as asked: {asked}"),
        );
        kept.anchor()
    };
    let read = kept();
    if let Err(error) = &read {
        say(
            Priority::Error,
            &update::BRAKE_ANCHOR_REFUSED,
            format_args!(
                "the velocity brake's ledger anchor in the TPM: {}",
                atomos_error::said(error)
            ),
        );
    }
    if let Err(error) = crate::kept::left_anchor(&directory, &read) {
        say(
            Priority::Error,
            &update::BRAKE_ANCHOR_NOT_LEFT,
            format_args!(
                "what was read of the ledger's anchor could not be left in {}: {error}",
                directory.display()
            ),
        );
        return 1;
    }
    u8::from(read.is_err())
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
                    &update::ANSWER_NOT_WRITTEN,
                    format_args!("saying {device}'s link: {error}"),
                );
            }
        }
        Ok(None) => {}
        Err(error) => say(
            Priority::Info,
            &update::SLOT_LINK_UNREAD,
            atomos_error::said(&error),
        ),
    }
    0
}

/// The clock what is outstanding of the minimum is judged by: `context`'s
/// day, where the kernel says the clock is set as the clocks are read now;
/// not set where it does not, or where the clocks would not read, said.
fn clock_of(context: &Context) -> Clock {
    clock_by(context, |_| context.today)
}

/// The clock as `context`'s reader says it stands now, the day it gives
/// where the kernel says it is set the one `day` takes from its reading:
/// the context's today, or the wall clock's own day in the same reading
/// ([`day_of_the_wall`]). Where the kernel would not say, that is said and
/// the clock taken as not set.
fn clock_by(context: &Context, day: impl FnOnce(&Clocks) -> Day) -> Clock {
    match (context.clocks)() {
        Ok(clocks) if clocks.synchronised => Clock::Synchronised(day(&clocks)),
        Ok(_) => Clock::Unsynchronised,
        Err(error) => {
            say(
                Priority::Warning,
                &update::CLOCK_STATE_UNREAD,
                format_args!(
                    "{}, and the clock is taken as not set",
                    atomos_error::said(&Unbraked::Unclocked(error))
                ),
            );
            Clock::Unsynchronised
        }
    }
}

/// The day the wall clock of `clocks` gives: what the check of the minimum
/// judges by, read with the kernel's word that the clock is set -- never
/// the day the program began on, which the time service may have stepped
/// since, as it may during a wait for the clock.
fn day_of_the_wall(clocks: &Clocks) -> Day {
    let since = Duration::from_millis(u64::try_from(clocks.wall).unwrap_or(0));
    Day::of(std::time::UNIX_EPOCH + since)
}

/// [`Context::wait_for_the_clock`] on a machine: the one wait for the clock
/// ([`atomos_time_record::waiting::on_the_machine`]), which `atomos-time
/// wait` waits by too, `within` at most, answering how it ended as the
/// program says its lines ([`waited_said`]).
#[must_use]
pub fn wait_for_the_clock(within: Duration) -> (Priority, String) {
    waited_said(&atomos_time_record::waiting::on_the_machine(within))
}

/// How a wait for the clock ended, `waited`, as the program says it, at
/// the weight the wait's own rule gives it
/// ([`atomos_time_record::waiting::Waited::warning`]): a warning where the
/// clock is not synchronised, information where it is, and an error, every
/// cause said, where the wait failed -- the clock then taken as not set.
#[must_use]
pub fn waited_said(
    waited: &Result<atomos_time_record::waiting::Waited, atomos_time_record::waiting::Error>,
) -> (Priority, String) {
    match waited {
        Ok(waited) if waited.warning() => (Priority::Warning, waited.to_string()),
        Ok(waited) => (Priority::Info, waited.to_string()),
        Err(error) => (Priority::Error, atomos_error::said(error)),
    }
}

/// Whether something can set the machine's clock, as the word `clock` a
/// unit hands the program says, the module having written it from the
/// configuration ([`atomos_image::floor::SETTABLE`],
/// [`atomos_image::floor::UNSETTABLE`]); none for a word it does not know,
/// said with what it was `asked`: a unit that would wait, or warn, as the
/// machine does not.
fn settable_of(clock: &str, asked: &str) -> Option<bool> {
    match clock {
        atomos_image::floor::SETTABLE => Some(true),
        atomos_image::floor::UNSETTABLE => Some(false),
        _ => {
            say(
                Priority::Error,
                &update::CLOCK_WORD_UNKNOWN,
                format_args!(
                    "asked {asked} on a clock {clock:?}: it is `{}` or `{}`, as the module writes \
                     the unit",
                    atomos_image::floor::SETTABLE,
                    atomos_image::floor::UNSETTABLE
                ),
            );
            None
        }
    }
}

/// What [`floor_held`] does before it judges, its exit where that ends it:
/// the pass an earlier run left taken away before anything is read, so
/// that only this run's passing verdict leaves one ([`Pass::Left`]);
/// `clock` read as whether something can set the clock, the answer; the
/// TPM read in this process by the boot's check; and the minimum and the
/// version that runs, as read.
fn floor_prepared(
    machine: &Machine,
    context: &Context,
    clock: &str,
    pass: Pass,
) -> Result<(bool, atomos_image::floor::Floor, String), u8> {
    let directory = machine.floor_directory();
    let unheld = match pass {
        Pass::Left => crate::kept::unheld(&directory),
        Pass::Untouched => Ok(()),
    };
    if let Err(error) = unheld {
        say(
            Priority::Error,
            &update::MINIMUM_PASS_NOT_KEPT,
            format_args!(
                "the pass an earlier check left in {} could not be taken away, so this check \
                 passes nothing: {error}",
                directory.display()
            ),
        );
        return Err(1);
    }
    let Some(settable) = settable_of(clock, "to hold the version that runs to the minimum") else {
        return Err(2);
    };
    // The TPM read in this process, never by a command before it whose
    // end systemd may count before it came -- by the boot's check; the
    // raise's judges what its `floor raise` left, read once, and never
    // risks a TPM busy now replacing it with a failure.
    if pass == Pass::Left && floor_read(machine, context) != 0 {
        return Err(1);
    }
    let held = || -> Result<(atomos_image::floor::Floor, String), crate::machine::Error> {
        Ok((machine.floor()?, machine.version()?))
    };
    match held() {
        Ok((floor, running)) => Ok((settable, floor, running)),
        Err(error) => {
            say(
                Priority::Error,
                &update::MINIMUM_UNREAD,
                atomos_error::said(&error),
            );
            Err(1)
        }
    }
}

/// `floor check <clock>` and `floor held <clock>`: the minimum version the
/// TPM holds, said, and the version that runs held to it -- the check
/// `boot-complete.target` waits for (decision 0078) -- by the clock, the
/// day of the reading in which the kernel says it is set
/// ([`Clocks::synchronised`], [`day_of_the_wall`]).
/// The version that runs is the one its verified root says
/// ([`Machine::version`]), and one that says none fails the check. The
/// clock decides one verdict alone: a version of an
/// earlier day than the minimum, below it or under a minimum ahead of the
/// clock ([`crate::floor::Error::Unsynchronised`]). There, and only there,
/// the clock is waited for, two minutes at most
/// ([`atomos_image::floor::CLOCK_PATIENCE`]), where `clock` says something
/// can set it -- asked once where nothing the machine reaches can -- and the
/// version judged again by the clock then; every other verdict is given at
/// once, so that a version's trial waits for no clock it does not need
/// (decision 0078, as amended 2026-12-26: an update proves itself offline).
/// A minimum ahead of the clock is said at the highest priority, and never
/// fails the check; a version below the minimum with no clock its keeper
/// set fails it, said at the highest priority. With the minimum ahead and
/// no record of the last version marked good, a version of the last thirty
/// days passes, said as a warning that names why there is no record
/// (decision 0094). A `clock` it does not know: 2, said.
///
/// Each run is one process from its first read to its verdict, as systemd
/// 257 may count a command of a unit alone in its PID namespace as done
/// while it still runs (roadmap M9.102). The boot's check, `floor check`
/// ([`Pass::Left`]), first takes away the pass an earlier run left
/// ([`crate::kept::unheld`]) -- 1 where it cannot, said -- reads the TPM
/// itself ([`floor_read`]), and leaves its pass
/// ([`atomos_image::floor::HELD`], [`passed`]) on a passing verdict alone,
/// which `boot-complete.target` asserts (roadmap M9.101). The raise's
/// `floor held` ([`Pass::Untouched`]) judges what its own `floor raise`
/// left, reading no TPM again, and touches no pass.
fn floor_held(machine: &Machine, context: &Context, clock: &str, pass: Pass) -> u8 {
    let directory = machine.floor_directory();
    let (settable, floor, running) = match floor_prepared(machine, context, clock, pass) {
        Ok(prepared) => prepared,
        Err(code) => return code,
    };
    // What a version is held to beside the minimum, and in its place while
    // it is ahead of the clock: a record not read is no record, and never
    // taken for one taken away.
    let record = machine.proven();
    let recorded = record
        .as_ref()
        .map_or(Proven::Lost(Lost::Unread), |proven| *proven);
    // Judged by the day of the reading that says the clock is set, never
    // the day the program began on: the check runs while the time service
    // may set the clock for the first time, and a day taken before that
    // step may be the firmware's, set back.
    let judged = |clock| crate::floor::held(floor, &running, clock, recorded);
    let mut verdict = judged(clock_by(context, day_of_the_wall));
    if settable && matches!(verdict, Err(crate::floor::Error::Unsynchronised { .. })) {
        let patience = Duration::from_secs(u64::from(atomos_image::floor::CLOCK_PATIENCE));
        let (priority, said) = (context.wait_for_the_clock)(patience);
        say(priority, &update::CLOCK_WAITED, said);
        verdict = judged(clock_by(context, day_of_the_wall));
    }
    match verdict {
        Ok(Minimum::InForce(floor)) => {
            if let Err(unread) = &record {
                say(
                    Priority::Warning,
                    &update::MARKED_GOOD_RECORD_UNREAD,
                    format_args!(
                        "{}: {running} is held to the minimum alone on this start",
                        atomos_error::said(unread)
                    ),
                );
            }
            say(
                Priority::Info,
                &update::MINIMUM_IN_FORCE,
                format_args!(
                    "the minimum version this machine's TPM holds is of {floor}, and {running} \
                     runs, as its image says"
                ),
            );
            passed(&directory, &running, pass)
        }
        Ok(Minimum::Ahead { day, tomorrow }) => {
            say(
                Priority::Critical,
                &update::MINIMUM_AHEAD,
                Ahead { day, tomorrow },
            );
            if let Proven::Lost(lost) = recorded {
                if let Err(unread) = &record {
                    say(
                        Priority::Warning,
                        &update::MARKED_GOOD_RECORD_UNREAD,
                        atomos_error::said(unread),
                    );
                }
                say(
                    Priority::Warning,
                    &update::ADMITTED_BY_ITS_MOMENT,
                    format_args!(
                        "no record of the last version marked good holds {running} in the \
                         minimum's place: {lost}. It passes as a version whose own moment, \
                         signed in its image, is of the last {} days, and {} (decision 0094)",
                        crate::floor::RECENT,
                        lost.afterwards()
                    ),
                );
            }
            passed(&directory, &running, pass)
        }
        Err(
            error @ (crate::floor::Error::Unsynchronised { .. }
            | crate::floor::Error::BelowProven { .. }
            | crate::floor::Error::Unrecorded { .. }),
        ) => {
            if let Err(unread) = &record {
                say(
                    Priority::Critical,
                    &update::MARKED_GOOD_RECORD_UNREAD,
                    atomos_error::said(unread),
                );
            }
            say(Priority::Critical, not_held(&error), error);
            1
        }
        Err(error) => {
            say(Priority::Error, not_held(&error), error);
            1
        }
    }
}

/// The message the version that runs is said with where `error` says why
/// it is not held to the minimum, or the minimum not raised to it.
fn not_held(error: &crate::floor::Error) -> &'static Message {
    match error {
        crate::floor::Error::Unversioned { .. } | crate::floor::Error::Future { .. } => {
            &update::VERSION_UNDATED
        }
        crate::floor::Error::Ahead(_) => &update::MINIMUM_AHEAD,
        crate::floor::Error::BelowProven { .. } | crate::floor::Error::Unrecorded { .. } => {
            &update::VERSION_BELOW_MARKED_GOOD
        }
        crate::floor::Error::Below { .. } | crate::floor::Error::Unsynchronised { .. } => {
            &update::VERSION_BELOW_MINIMUM
        }
    }
}

/// Whether a run of the check of the minimum is the boot's check, whose
/// pass `boot-complete.target` asserts (roadmap M9.101).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    /// `floor check`, `atomos-update-floor.service`'s: the pass an earlier
    /// run left taken away first, and left again on a passing verdict.
    Left,
    /// `floor held`, the raise's after it counted: what `floor raise` left
    /// judged, no TPM read again, and no pass taken away or left, so that
    /// the boot's check alone says whether it passed.
    Untouched,
}

/// What [`floor_held`] passes with, the version that runs, `running`, held
/// to the minimum: 0, and where its run is the boot's check (`pass`), its
/// pass left in `directory` ([`crate::kept::held`]) -- 1 where it could not
/// be, said: a pass not left is none, and `boot-complete.target` is not
/// reached.
fn passed(directory: &Path, running: &str, pass: Pass) -> u8 {
    if pass == Pass::Untouched {
        return 0;
    }
    match crate::kept::held(directory, running) {
        Ok(()) => 0,
        Err(error) => {
            say(
                Priority::Error,
                &update::MINIMUM_PASS_NOT_KEPT,
                format_args!(
                    "{running} is held to the minimum, and its pass could not be left in {}, \
                     so the boot is not marked good on it: {error}",
                    directory.display()
                ),
            );
            1
        }
    }
}

/// The TPM read by [`floor_held`] before it judges: the minimum version's
/// counter and the record of the last version marked good beside it, each
/// held to the Name atomos defines it with ([`Kept`]) -- and what was read,
/// or why not, left in [`atomos_image::floor::DIRECTORY`] for the check
/// itself, the writer and the reporter, which reach no TPM
/// ([`crate::kept::left`]). Nothing is defined, counted or written: atomos
/// Setup defined both and counted the counter as it installed the machine.
/// 0 where it left what it read -- a refusal among it, which the check
/// says and fails on; 1 where nothing could be left.
fn floor_read(machine: &Machine, context: &Context) -> u8 {
    let (minimum, proven) = (context.floor_read)(context);
    left_floor(machine, &minimum, &proven)
}

/// What was read of the minimum and the record left for the units after,
/// [`crate::kept::left`]: 0, and 1 where it could not be, said.
fn left_floor(
    machine: &Machine,
    minimum: &Result<atomos_image::floor::Floor, Unkept>,
    proven: &Result<Proven, Unkept>,
) -> u8 {
    let directory = machine.floor_directory();
    match crate::kept::left(&directory, minimum, proven) {
        Ok(()) => 0,
        Err(error) => {
            say(
                Priority::Error,
                &update::FLOOR_NOT_LEFT,
                format_args!(
                    "what was read of the TPM's minimum could not be left in {}: {error}",
                    directory.display()
                ),
            );
            1
        }
    }
}

/// `floor record`: the record of the last version marked good beside the
/// minimum raised to the day of the version that runs, marked good, as its
/// image says it -- where it is of a later day than the record, or the
/// record holds none, and not of a day after tomorrow by the clock its
/// keeper set -- written into the TPM under its write policy,
/// PCR 7 as this start measured it ([`Kept::record`]), whatever the counter
/// does: what holds a version beside the minimum and in its place while it
/// is ahead of the clock (decision 0094). Never written where it was not
/// read, is another program's index, is missing -- atomos Setup defines it
/// -- or is of its shape under another write policy, which is never taken
/// away (D-20261223-0423-2). Nothing is written where the version that
/// runs is not marked good, as the boot's assessment says it, read by this
/// step itself before it writes ([`unmarked`]): 1, said. Ends well
/// otherwise, so that the raise goes on; a record not written -- a TPM busy
/// among the causes -- is said as a warning, and the next start writes it.
fn floor_record(machine: &Machine, context: &Context) -> u8 {
    if let Some(status) = unmarked(marked_good_read(machine), "the record is not written") {
        return status;
    }
    let today = context.today;
    let running = match machine.version() {
        Ok(version) => version,
        Err(error) => {
            say(
                Priority::Warning,
                &update::MARKED_GOOD_NOT_RECORDED,
                atomos_error::said(&error),
            );
            return 0;
        }
    };
    let Some(built) = crate::floor::day_of(&running).filter(|built| *built <= today.days_later(1))
    else {
        say(
            Priority::Warning,
            &update::MARKED_GOOD_NOT_RECORDED,
            format_args!(
                "{running} is of no day, or of one after tomorrow, {}: it is not recorded as \
                 the last version marked good, as the minimum is raised to no such version",
                today.days_later(1)
            ),
        );
        return 0;
    };
    let recorded = || -> Result<bool, Unkept> {
        let mut kept = Kept::open(context.tpm)?;
        // A record not read, or another program's index, is never written:
        // it may hold a later day than the version that runs (the review of
        // 2026-12-16, finding 3).
        let written = match kept.proven()? {
            Proven::Of(before) => built > before,
            Proven::Lost(Lost::Empty) => true,
            Proven::Lost(lost @ (Lost::Absent | Lost::Unbound | Lost::Unread)) => {
                return Err(Unkept::Unrecordable(lost));
            }
        };
        if written {
            kept.record(built)?;
        }
        Ok(written)
    };
    match recorded() {
        Ok(true) => say(
            Priority::Info,
            &update::MARKED_GOOD_RECORDED,
            format_args!(
                "{running} is recorded as the last version marked good in this machine's TPM, \
                 which a version is held to while the minimum is ahead of the clock"
            ),
        ),
        Ok(false) => {}
        Err(error) => say(
            Priority::Warning,
            &update::MARKED_GOOD_NOT_RECORDED,
            format_args!(
                "{}: {running} is not recorded as the last version marked good, and {}",
                atomos_error::said(&error),
                unrecorded_since(&error)
            ),
        ),
    }
    0
}

/// What a step of the raise that writes the TPM ends with before it writes,
/// where the boot's assessment it read itself, `read` ([`marked_good_read`]),
/// does not say the version that runs is marked good: 1, and the line said
/// -- that the version is on trial or marked bad, and so `unwritten`, or
/// why the assessment was not read; none where it is marked good, and the
/// step goes on. The raise's condition reads the same and skips the unit
/// first; each step reads it again in its own process, as systemd 257 may
/// count a command of a unit alone in its PID namespace as done while it
/// still runs and start the next (roadmap M9.100): a minimum raised for a
/// version on trial would never come down, and hold the version before it
/// out for good.
fn unmarked(read: (u8, Option<(Priority, String)>), unwritten: &str) -> Option<u8> {
    let (priority, message, line) = unmarked_said(read, unwritten)?;
    say(priority, message, line);
    Some(1)
}

/// What [`unmarked`] says, at which priority and by which message: none
/// where `read` says the version that runs is marked good.
fn unmarked_said(
    read: (u8, Option<(Priority, String)>),
    unwritten: &str,
) -> Option<(Priority, &'static Message, String)> {
    match read {
        (0, _) => None,
        // The condition's own alert, naming what this step did not write.
        (_, Some((priority, said))) => Some((
            priority,
            &update::MARKED_GOOD_UNKNOWN,
            said.strip_suffix(NOT_RAISED)
                .map_or_else(|| said.clone(), |why| format!("{why}{unwritten}")),
        )),
        (_, None) => Some((
            Priority::Error,
            &update::RAISE_UNMARKED,
            format!(
                "the version that runs is on trial or marked bad, as the boot's assessment says \
                 it, so {unwritten}: the raise's condition, which skips it then, was taken as \
                 passed before it ended"
            ),
        )),
    }
}

/// `floor outstanding <clock>`: after every pass of the raise's unit,
/// however it ended -- skipped by its condition among them, which systemd
/// follows with the unit's `ExecStopPost=` too -- the raise said as
/// outstanding, a warning ([`crate::floor::Outstanding`]) naming what makes
/// it happen -- the clock as it comes where `clock` is
/// [`atomos_image::floor::SETTABLE`], a time source in the configuration
/// where it is [`atomos_image::floor::UNSETTABLE`], as the module writes
/// the unit from the configuration -- where the kernel says the clock
/// is not set, the version that runs is marked good, as the raise's
/// condition judges it ([`marked_good_judged`]), and the minimum the TPM
/// holds, as the minimum's units last read it, is of an earlier day than
/// the version. Judged from that state alone, so that it is said for as
/// long as it holds and no longer: not once the clock is set, which starts
/// the raise again, nor once the minimum is raised. Nothing said where the
/// version is on trial, which raises nothing, nor where anything was not
/// read, which the raise's own steps said. Ends well whatever it finds: it
/// changes nothing, and fails no unit -- but for a `clock` it does not know,
/// 2, said: a unit that would warn with the wrong remedy.
fn floor_outstanding(machine: &Machine, context: &Context, clock: &str) -> u8 {
    let Some(settable) = settable_of(clock, "whether the raise of the minimum is outstanding")
    else {
        return 2;
    };
    let marked_good = || marked_good_read(machine).0 == 0;
    let held = || machine.floor().ok().zip(machine.version().ok());
    if let Some(outstanding) = outstanding_judged(clock_of(context), settable, marked_good, held) {
        say(Priority::Warning, &update::RAISE_OUTSTANDING, outstanding);
    }
    0
}

/// What [`floor_outstanding`] says, where the clock stands as `clock` --
/// something able to set it where `settable` --, `marked_good` says whether the version that runs is marked good, and
/// `held` reads the minimum and the version that runs -- none where either
/// was not read: the raise outstanding where the clock is not set and the
/// version, marked good, is of a later day than the minimum. Each read only
/// where the one before it leaves the raise possibly outstanding.
fn outstanding_judged(
    clock: Clock,
    settable: bool,
    marked_good: impl FnOnce() -> bool,
    held: impl FnOnce() -> Option<(atomos_image::floor::Floor, String)>,
) -> Option<crate::floor::Outstanding> {
    if matches!(clock, Clock::Synchronised(_)) || !marked_good() {
        return None;
    }
    let (floor, running) = held()?;
    crate::floor::outstanding(floor, &running, settable)
}

/// What a version is held to while the minimum is ahead of the clock once
/// the record was not written for `error`: no record at all where it is
/// missing or of another Secure Boot state -- a version then passes by its
/// own moment alone (decision 0094 as amended 2026-12-27) -- and the record
/// as it stands otherwise.
fn unrecorded_since(error: &Unkept) -> &'static str {
    match error {
        Unkept::Unrecordable(Lost::Absent | Lost::Unbound) => {
            "while the minimum is ahead of the clock a version is held to no record, only to \
             its own moment"
        }
        _ => "a version is held to the record as it stands while the minimum is ahead of the clock",
    }
}

/// `floor raise`: the TPM's counter raised so that the minimum version is
/// the day of the version that runs, marked good ([`Kept::raise`]), as the
/// boot's assessment says it, read by this step itself before it counts
/// ([`unmarked`]) -- the count the TPM holds at the end, as it answered the
/// raise -- and left with the record read again for `floor held`
/// ([`crate::kept::left`]). 0; 1 where the version that runs is not marked
/// good, or that cannot be said, said; 1 where it is raised to none: for an
/// image that says no version, one of no day, one built after tomorrow, or
/// a minimum ahead of the clock -- said at the highest priority, the unit
/// failed on every start -- or the TPM refused, or was busy: the next start
/// counts on.
fn floor_raise(machine: &Machine, context: &Context) -> u8 {
    if let Some(status) = unmarked(marked_good_read(machine), NOT_RAISED) {
        return status;
    }
    let today = context.today;
    let running = match machine.version() {
        Ok(running) => running,
        Err(error) => {
            say(
                Priority::Error,
                &update::MINIMUM_NOT_RAISED,
                atomos_error::said(&error),
            );
            return 1;
        }
    };
    let mut kept = match Kept::open(context.tpm) {
        Ok(kept) => kept,
        Err(error) => {
            say(
                Priority::Error,
                &update::MINIMUM_NOT_RAISED,
                atomos_error::said(&error),
            );
            return 1;
        }
    };
    let floor = match kept.minimum() {
        Ok(floor) => floor,
        Err(error) => {
            say(
                Priority::Error,
                &update::MINIMUM_UNREAD,
                atomos_error::said(&error),
            );
            return 1;
        }
    };
    let target = match crate::floor::target(floor, &running, today) {
        Ok(target) => target,
        Err(error @ crate::floor::Error::Ahead(_)) => {
            say(Priority::Critical, &update::MINIMUM_AHEAD, error);
            return 1;
        }
        Err(error) => {
            say(Priority::Error, not_held(&error), error);
            return 1;
        }
    };
    let raised = if target > floor.count {
        match kept.raise(target) {
            Ok(count) => {
                say(
                    Priority::Notice,
                    &update::MINIMUM_RAISED,
                    format_args!(
                        "{running} is marked good: the minimum version this machine's TPM holds \
                         is raised from {} by {} day(s), and no version of an earlier day is \
                         taken again",
                        crate::floor::day(floor),
                        target - floor.count
                    ),
                );
                atomos_image::floor::Floor { count }
            }
            Err(error) => {
                say(
                    Priority::Error,
                    &update::MINIMUM_NOT_RAISED,
                    atomos_error::said(&error),
                );
                return 1;
            }
        }
    } else {
        floor
    };
    let proven = kept.proven();
    left_floor(machine, &Ok(raised), &proven)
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
        say(Priority::Warning, &update::ESP_NOT_TIDIED, untidy);
    }
    match &written.taken_up {
        written::TakenUp::Start => {}
        written::TakenUp::At(at) => say(
            Priority::Notice,
            &update::UPDATE_TAKEN_UP,
            format_args!(
                "the system of {} was taken up at byte {at}, where a push cut short left it, \
                 read back as it was written",
                written.version
            ),
        ),
        written::TakenUp::Unheld(why) => say(Priority::Warning, &update::UPDATE_NOT_TAKEN_UP, why),
    }
    passed_the_brake(&written.version, &written.braked, &mut Process);
    say(
        Priority::Notice,
        &update::UPDATE_WRITTEN,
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
        &update::CONNECTION_UNUSABLE,
        format_args!("the connection, its standard input: {error}"),
    );
    1
}

/// `take <slot>`: what an administrator pushes over `stream`, written into
/// `slot`, the free one, and the verdict said on it last (decision 0098):
/// 0 where it wrote, [`REFUSED`] where it took nothing and nothing is
/// wrong with the machine, 1 where writing failed -- or where the reasons
/// to start the machine again earlier runs left, taken away first
/// ([`Machine::restart_cleared`]), could not be.
#[must_use]
pub fn take(
    machine: &Machine,
    context: &Context,
    slot: &str,
    stream: std::os::unix::net::UnixStream,
) -> u8 {
    let pushed = Pushed::over(stream, context.idle);
    let (verdict, status) = match machine.restart_cleared() {
        Err(error) => {
            let said = uncleared(&error);
            say(Priority::Error, &update::RESTART_REASONS_NOT_CLEARED, &said);
            (Verdict::Failed { said }, 1)
        }
        Ok(()) => taken(machine, context, slot, &pushed),
    };
    if let Err(error) = pushed.told(&verdict) {
        say(
            Priority::Warning,
            &update::ANSWER_NOT_WRITTEN,
            format_args!("telling the administrator's command what was done: {error}"),
        );
    }
    status
}

/// What a run that decides whether the machine starts again says where
/// the reasons earlier runs left could not be taken away
/// ([`Machine::restart_cleared`]): it decides nothing, and fails.
fn uncleared(error: &crate::machine::Error) -> String {
    format!(
        "{}: a reason to start the machine again an earlier run left is not taken away, so \
         this run decides nothing and fails",
        atomos_error::said(error)
    )
}

/// `take <slot>`'s verdict and status, the reasons earlier runs left taken
/// away ([`take`]).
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
            say(Priority::Notice, &update::UPDATE_NOT_TAKEN, &said);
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
                    restarted_into(machine, written.version, on_quorum(machine, pushed))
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
                    blocked_by_the_brake(version, signer, blocked, &mut Process);
                    (
                        Verdict::Refused {
                            said: atomos_error::said(error),
                        },
                        REFUSED,
                    )
                }
                Err(error) => {
                    let said = atomos_error::said(&error);
                    if let Some(message) = refusal(&error) {
                        say(Priority::Notice, message, &said);
                        (Verdict::Refused { said }, REFUSED)
                    } else {
                        say(Priority::Error, &update::UPDATE_NOT_WRITTEN, &said);
                        (Verdict::Failed { said }, 1)
                    }
                }
            }
        }
    }
}

/// The reason a version written leaves to start the machine again into it:
/// on a server of a cluster, as the administrator's word on the cluster's
/// quorum says, asked of `pushed` (roadmap M5.244) -- [`Restart::Risked`]
/// where they risk it, and [`Restart::Written`], the restart admitted by
/// the quorum, where they keep it, or the word is not had, said; on any
/// other machine, [`Restart::Written`].
fn on_quorum(machine: &Machine, pushed: &dyn source::Source) -> Restart {
    if machine
        .settings()
        .map_or(true, |settings| settings.cluster.is_none())
    {
        return Restart::Written;
    }
    restart_by_word(source::bounded(pushed, &source::Request::Quorum, 16))
}

/// The reason [`on_quorum`] leaves for the administrator's word `word`, as
/// it was had.
fn restart_by_word(word: Result<Vec<u8>, std::io::Error>) -> Restart {
    match word.map(|word| crate::push::OnQuorum::read(&word)) {
        Ok(Some(crate::push::OnQuorum::Risked)) => Restart::Risked,
        Ok(Some(crate::push::OnQuorum::Kept)) => Restart::Written,
        Ok(None) => {
            say(
                Priority::Warning,
                &update::ON_QUORUM_WORD_UNREAD,
                "the administrator's word on the cluster's quorum is none: the restart is \
                 admitted by the quorum",
            );
            Restart::Written
        }
        Err(error) => {
            say(
                Priority::Warning,
                &update::ON_QUORUM_WORD_UNREAD,
                format_args!(
                    "the administrator's word on the cluster's quorum was not had -- {} -- so the \
                     restart is admitted by the quorum",
                    atomos_error::said(&error)
                ),
            );
            Restart::Written
        }
    }
}

/// The verdict on `version`, written: the reason the machine starts again
/// into it, `reason` ([`Restart::Written`] or [`Restart::Risked`]), left
/// for the unit that does once the writer ended, 0 -- and where it could
/// not be left, a failure said, 1: the version is in place, and the
/// machine starts it at its next start alone.
fn restarted_into(machine: &Machine, version: String, restart: Restart) -> (Verdict, u8) {
    let reason = format!("{version} is written: the machine starts again into it, on trial");
    match machine.restart_for(restart, &reason) {
        Ok(()) => (Verdict::Written { version }, 0),
        Err(error) => {
            let said = format!(
                "{version} is written and in place, and the machine is not started again into \
                 it -- {} -- so it starts {version} at its next start alone",
                atomos_error::said(&error)
            );
            say(Priority::Error, &update::RESTART_NOT_LEFT, &said);
            (Verdict::Failed { said }, 1)
        }
    }
}

/// What a push is refused with where the kernel does not say the clock is
/// set as the push arrives ([`Clocks::synchronised`], decision 0098).
pub const UNSET_CLOCK: &str = "the clock is not set by a source that proved who it is, and a \
                               version's days and its signer's are judged by it: nothing is \
                               judged before it is -- `atomos-time status` says why";

/// The message `error` is said with where it is a refusal of what was
/// pushed -- nothing written, and nothing wrong with the machine: what was
/// pushed is not taken, or the connection it came over was cut, and what
/// was written in part cleared or kept for the next push to take up -- and
/// none where it is a failure of the machine's.
fn refusal(error: &written::Error) -> Option<&'static Message> {
    use crate::judged::Refusal;
    Some(match error {
        written::Error::Refused(
            Refusal::Tampered(_) | Refusal::Signer(_) | Refusal::Schemes { .. },
        )
        | written::Error::Unadmitted { .. } => &update::UPDATE_SIGNATURE_REFUSED,
        written::Error::Refused(
            Refusal::Elsewhere { .. } | Refusal::Expired { .. } | Refusal::Future { .. },
        )
        | written::Error::Manifest(_) => &update::UPDATE_MANIFEST_REFUSED,
        written::Error::Refused(Refusal::Floor { .. }) => &update::UPDATE_BELOW_MINIMUM,
        written::Error::Refused(Refusal::Older { .. }) => &update::UPDATE_OLDER,
        written::Error::Refused(Refusal::Requires { .. } | Refusal::Hardware { .. }) => {
            &update::UPDATE_UNSUITED
        }
        written::Error::Refused(Refusal::Twin { .. })
        | written::Error::Asked { .. }
        | written::Error::Cut { .. }
        | written::Error::OnTrial { .. }
        | written::Error::Nothing { .. }
        | written::Error::Pinned { .. }
        | written::Error::Running { .. } => &update::UPDATE_NOT_TAKEN,
        // A beginning taken up, and then what any pass is: a connection
        // cut before a byte of the rest came is refused, a rest that is not
        // the manifest's a failure.
        written::Error::Resumed { source, .. } => return refusal(source),
        _ => return None,
    })
}

/// The report not said to the connection it was asked over.
#[derive(Debug, thiserror::Error)]
#[error("the report was not said")]
struct Unsaid(#[source] std::io::Error);

impl atomos_error::Sided for Unsaid {
    /// The reader's where it ended the connection before the report was
    /// said, the reporter's own where its connection failed otherwise.
    fn side(&self) -> atomos_error::Side {
        atomos_error::Side::of_stream(&self.0)
    }
}

/// `report`: what the machine is, said on `output` ([`crate::report`]).
fn report(machine: &Machine, output: &mut dyn Write) -> u8 {
    let read = || -> Result<crate::report::Report, written::Error> {
        let settings = machine.settings()?;
        // The report all the same where the minimum was not read -- a TPM
        // out of reach, or one whose owner another system set: `minimum
        // unread`, which the administrator is shown.
        let version = machine.version()?;
        let esp = crate::esp::Esp::at(&machine.path(crate::machine::ESP));
        let boot = if esp.on_trial(&version)? {
            crate::report::Boot::OnTrial
        } else {
            crate::report::Boot::Good
        };
        let cluster = settings.cluster.as_deref();
        Ok(crate::report::Report {
            admission: crate::quorum::admission_standing(machine, cluster)?,
            rejoin: crate::quorum::rejoin_standing(machine, cluster)?,
            project: settings.project,
            machine: settings.machine,
            version,
            root_hash: machine.root_hash()?,
            boot,
            minimum: machine.floor().ok().map(crate::floor::day),
        })
    };
    match read() {
        // Flushed here, its failure read: what a buffered standard output
        // holds back -- a tail after the last newline -- would otherwise be
        // written at the exit, where a failure goes unsaid.
        Ok(report) => match output
            .write_all(report.text().as_bytes())
            .and_then(|()| output.flush())
        {
            Ok(()) => 0,
            // A reader gone before the report was said is its doing; a
            // connection the reporter cannot write to its own (CONTRIBUTING
            // §6).
            Err(error) => {
                let unsaid = Unsaid(error);
                let (priority, status) = atomos_journal::per_connection::ended(&unsaid);
                say(
                    priority,
                    &update::ANSWER_NOT_WRITTEN,
                    atomos_error::said(&unsaid),
                );
                status
            }
        },
        Err(error) => {
            say(
                Priority::Error,
                &update::REPORT_UNREAD,
                atomos_error::said(&error),
            );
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
            &update::RECEIVER_FAILED,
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
    use atomos_brake::decision::{Act, Consent, Count, Judgement, Stage};
    use atomos_brake::ledger::Cause;
    use atomos_brake::limits::{Scope, Window};
    use atomos_journal::message::{Message, update};
    use atomos_journal::{Priority, Recording};

    use super::{
        EXHAUSTED, MODES, Mode, NOT_RAISED, RESTARTED, Starter, Unbraked, Unsaid,
        blocked_by_the_brake, decided, marked_good_judged, not_held, outstanding_judged,
        passed_late, passed_the_brake, refusal, restart_by_word, said_held, started_by,
        stayed_said, unconnected, unmarked_said,
    };
    use crate::braked::{Blocked, Kept, Passed};
    use crate::machine::Restart;

    #[test]
    fn the_administrator_s_word_on_the_quorum_risks_it_only_where_it_says_so() {
        // Requirement: roadmap M5.244 -- a restart is admitted by the quorum
        // unless the administrator risks it by its named option. Technique:
        // equivalence partitioning over the word as it was had: risked,
        // kept, another word, none, and not had. Oracle: the reason left.
        for (word, reason) in [
            (Ok(b"risked\n".to_vec()), Restart::Risked),
            (Ok(b"kept\n".to_vec()), Restart::Written),
            (Ok(b"maybe\n".to_vec()), Restart::Written),
            (Ok(Vec::new()), Restart::Written),
            (
                Err(std::io::ErrorKind::ConnectionReset.into()),
                Restart::Written,
            ),
        ] {
            assert_eq!(restart_by_word(word), reason);
        }
    }

    /// Verifies: REQ-UPDATE-227. Technique: partition. Oracle: specification.
    ///
    /// Each class of what the reading gives -- a peak, no unit's own group,
    /// a file that does not read -- said as the requirement says it: the
    /// catalogue's entry with the bytes as its field, a warning that it
    /// runs in no group of its unit's own, a warning naming the file.
    #[test]
    fn a_part_says_what_its_unit_held_at_most_or_why_it_could_not_read_it() {
        let peak = atomos_peer::peak::Peak {
            unit: "atomos-update-receive@1-10.0.2.15:7443-10.0.2.2:43792.service".to_owned(),
            bytes: 2_621_440,
        };
        let mut told = Recording::default();
        said_held(Ok(Some(peak)), &mut told);
        assert_eq!(told.said(), [update::UNIT_MEMORY_PEAK.name]);
        let held = &told.entries[0];
        assert_eq!(held.priority, Priority::Info);
        assert_eq!(
            held.text,
            "atomos-update-receive@1-10.0.2.15:7443-10.0.2.2:43792.service held at most 2621440 \
             bytes"
        );
        assert_eq!(
            held.fields,
            [("ATOMOS_MEMORY_PEAK".to_owned(), "2621440".to_owned())]
        );
        // In no unit's own group: a warning, never a reading left out.
        let mut told = Recording::default();
        said_held(Ok(None), &mut told);
        assert_eq!(told.said(), [update::UNIT_MEMORY_PEAK_UNREAD.name]);
        assert_eq!(told.entries[0].priority, Priority::Warning);
        assert!(
            told.entries[0]
                .text
                .contains("it runs in no group of its unit's own"),
            "{told:?}"
        );
        assert_eq!(told.entries[0].fields, Vec::<(String, String)>::new());
        let unread = atomos_peer::peak::Error::Unreadable {
            path: "/sys/fs/cgroup/base.slice/x.service/memory.peak".into(),
            source: std::io::Error::from_raw_os_error(2),
        };
        let mut told = Recording::default();
        said_held(Err(unread), &mut told);
        assert_eq!(told.said(), [update::UNIT_MEMORY_PEAK_UNREAD.name]);
        assert_eq!(told.entries[0].priority, Priority::Warning);
        assert!(
            told.entries[0]
                .text
                .contains("/sys/fs/cgroup/base.slice/x.service/memory.peak"),
            "{told:?}"
        );
        assert_eq!(told.entries[0].fields, Vec::<(String, String)>::new());
    }

    /// Verifies: REQ-UPDATE-227. Technique: decision-table. Oracle:
    /// specification.
    ///
    /// Every rule of who starts a mode: a unit's says what its unit held
    /// at most as it ends, but the brake's metrics, which a reader asks for
    /// every minute, and the trial, which says it itself before its last
    /// act (roadmap M9.103; the program's test of the trial counts it);
    /// udev's and a person's say none.
    #[test]
    fn every_mode_a_unit_starts_but_the_brake_s_metrics_says_what_its_unit_held() {
        for mode in MODES {
            let metrics = mode.words() == ["brake", "metrics"];
            let trial = mode.words() == ["trial"];
            assert_eq!(
                mode.says_held,
                mode.starter() == Starter::Unit && !metrics && !trial,
                "{:?}",
                mode.words()
            );
        }
        assert!(
            MODES
                .iter()
                .any(|mode| mode.words() == ["brake", "metrics"])
        );
    }

    #[test]
    fn a_boot_clock_that_did_not_read_is_said_with_the_kernel_s_answer() {
        assert_eq!(
            atomos_error::said(&Unbraked::Unclocked(atomos_syscall_process::Errno::INVAL)),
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
            stage,
        }
    }

    /// What `said` -- what a writer told its journal -- holds: each entry's
    /// message and priority, in order.
    fn identities(said: &Recording) -> Vec<(&'static str, Priority)> {
        said.entries
            .iter()
            .map(|entry| {
                (
                    entry.message.map_or("-", |message| message.name),
                    entry.priority,
                )
            })
            .collect()
    }

    /// Requirement: decision 0097 -- a pass says nothing below half a limit;
    /// at half a limit a warning naming the version, beside what the pass
    /// kept of the ledger and the clocks; an approval a warning naming its
    /// approvers, and the recovery key's at the highest priority as well
    /// (Q-384). Technique: equivalence partitioning over the stages and
    /// the approvals. Oracle: the messages and priorities decision 0256
    /// gives each.
    #[test]
    fn a_pass_below_half_a_limit_says_nothing_and_one_at_half_says_so() {
        let quiet = Passed {
            judgements: vec![judgement(Stage::Passed, 2)],
            ..Passed::default()
        };
        let mut said = Recording::default();
        passed_the_brake("20261216t0100z", &quiet, &mut said);
        assert_eq!(said.said(), Vec::<&str>::new());
        let alerted = Passed {
            judgements: vec![judgement(Stage::Passed, 2), judgement(Stage::Alerted, 3)],
            kept: Kept {
                unsensed: Some("no clock".to_owned()),
                unanchored: Some("no anchor".to_owned()),
                ..Kept::default()
            },
            ..Passed::default()
        };
        let mut said = Recording::default();
        passed_the_brake("20261216t0100z", &alerted, &mut said);
        assert_eq!(
            identities(&said),
            [
                (update::BRAKE_UNSENSED.name, Priority::Warning),
                (update::BRAKE_UNANCHORED.name, Priority::Warning),
                (update::BRAKE_HALF_LIMIT.name, Priority::Warning),
            ]
        );
        assert!(said.entries[0].text.contains("no clock"), "{said:?}");
        assert!(said.entries[1].text.contains("no anchor"), "{said:?}");
        assert!(said.entries[2].text.contains("20261216t0100z"), "{said:?}");
        // Approved by the recovery key: said at the highest priority.
        let recovered = Passed {
            approvers: Some(Approvers {
                names: Vec::new(),
                recovery: true,
                passed_over: Vec::new(),
            }),
            ..Passed::default()
        };
        let mut said = Recording::default();
        passed_the_brake("20261216t0100z", &recovered, &mut said);
        assert_eq!(
            identities(&said),
            [
                (update::BRAKE_APPROVED.name, Priority::Warning),
                (update::RECOVERY_KEY_APPROVED.name, Priority::Critical),
            ]
        );
        assert!(
            said.entries
                .iter()
                .all(|entry| entry.text.contains("20261216t0100z")),
            "{said:?}"
        );
        // By four eyes: one entry, naming both, no use of the recovery key
        // to say.
        let approved = Passed {
            approvers: Some(Approvers {
                names: vec!["nick".to_owned(), "anna".to_owned()],
                recovery: false,
                passed_over: Vec::new(),
            }),
            ..Passed::default()
        };
        let mut said = Recording::default();
        passed_the_brake("20261216t0100z", &approved, &mut said);
        assert_eq!(said.said(), [update::BRAKE_APPROVED.name]);
        let text = &said.entries[0].text;
        assert!(text.contains("nick") && text.contains("anna"), "{said:?}");
    }

    /// Requirement: decision 0097 -- a block says at the highest priority
    /// the version, its signer and the statement an approval names; a
    /// block at an earlier pass is said as one still blocked; what the
    /// pass kept of the ledger comes first, and an approval that does not
    /// release it last, a warning. Technique: equivalence partitioning over
    /// a first block and one again with everything else to say. Oracle:
    /// the messages and priorities decision 0256 gives each.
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
        let mut said = Recording::default();
        blocked_by_the_brake("20261216t0100z", "nick", &blocked, &mut said);
        assert_eq!(
            identities(&said),
            [(update::BRAKE_BLOCKED.name, Priority::Critical)]
        );
        let text = &said.entries[0].text;
        for data in ["20261216t0100z", "nick", &"ab".repeat(32)] {
            assert!(text.contains(data), "{data}: {said:?}");
        }
        let again = Blocked {
            before: true,
            wants: Consent::Recovery,
            unapproved: Some("signed by a stranger".to_owned()),
            kept: Kept {
                unread: Some("not a ledger".to_owned()),
                epochs: vec![Cause::Anchor],
                ..Kept::default()
            },
            ..blocked
        };
        let mut said = Recording::default();
        blocked_by_the_brake("20261216t0100z", "nick", &again, &mut said);
        assert_eq!(
            identities(&said),
            [
                (update::BRAKE_LEDGER_PUT_ASIDE.name, Priority::Critical),
                (update::BRAKE_EPOCH.name, Priority::Critical),
                (update::BRAKE_STILL_BLOCKED.name, Priority::Critical),
                (update::APPROVAL_NOT_RELEASING.name, Priority::Warning),
            ]
        );
        assert!(said.entries[0].text.contains("not a ledger"), "{said:?}");
        assert!(
            said.entries[1].text.contains(Cause::Anchor.said()),
            "{said:?}"
        );
        assert!(
            said.entries[3].text.contains("20261216t0100z")
                && said.entries[3].text.contains("signed by a stranger"),
            "{said:?}"
        );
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
        assert_eq!(started_by(Starter::Person), "`brake`");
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
    }

    /// Requirement: roadmap M9.100 -- each step of the raise that writes the
    /// TPM goes on only where the boot's assessment it read itself says the
    /// version that runs is marked good -- never on trial, never marked bad,
    /// never where that cannot be said -- whatever the raise's condition was
    /// taken to say: systemd 257 may count the condition as passed while it
    /// still runs. Technique: equivalence partitioning over every state of
    /// the boot on trial and its two faults, the assessment read as the
    /// condition reads it. Oracle: decision 0078 -- the minimum is raised to
    /// the version marked good alone; and the condition's own verdict,
    /// `marked_good_judged`'s status.
    #[test]
    fn a_step_of_the_raise_writes_nothing_where_its_own_read_finds_no_version_marked_good() {
        use atomos_init::esp::trial::Trial;
        let counted = atomos_init::slot::CountedFile {
            directory: "/EFI/Linux".to_owned(),
            name: "atomos_2+2-1.efi".to_owned(),
        };
        let unwritten = "the record is not written";
        for trial in [
            Trial::Good,
            Trial::Uncounted,
            Trial::Restarted,
            Trial::Exhausted,
            Trial::Bad,
            Trial::Renamed,
        ] {
            let read = marked_good_judged(Ok((trial, Some(counted.clone()))));
            let said = unmarked_said(read.clone(), unwritten);
            // It goes on exactly where the condition would.
            assert_eq!(said.is_none(), read.0 == 0, "{trial:?}");
            let Some((priority, message, line)) = said else {
                assert!(matches!(trial, Trial::Good | Trial::Uncounted), "{trial:?}");
                continue;
            };
            if matches!(trial, Trial::Renamed) {
                // The condition's own alert, naming what this step did not
                // write.
                let (condition, said) = read.1.clone().expect("the condition's alert");
                assert_eq!(priority, condition);
                assert_eq!(message.name, update::MARKED_GOOD_UNKNOWN.name);
                assert_eq!(line, said.replace(NOT_RAISED, unwritten));
            } else {
                assert_eq!(priority, Priority::Error, "{trial:?}");
                assert_eq!(message.name, update::RAISE_UNMARKED.name);
                assert_eq!(
                    line,
                    "the version that runs is on trial or marked bad, as the boot's \
                     assessment says it, so the record is not written: the raise's \
                     condition, which skips it then, was taken as passed before it ended"
                );
            }
        }
        // The assessment not read: its own alert said, naming what this
        // step did not write, nothing written.
        let unread = marked_good_judged(Err("reading the variable".to_owned()));
        let line = |said: Option<(Priority, &Message, String)>| {
            said.map(|(priority, message, line)| (priority, message.name, line))
        };
        assert_eq!(
            line(unmarked_said(unread.clone(), unwritten)),
            Some((
                Priority::Alert,
                update::MARKED_GOOD_UNKNOWN.name,
                "reading the variable: whether the version that runs is marked good is not \
                 known, so the record is not written"
                    .to_owned()
            )),
            "unread"
        );
        assert_eq!(
            line(unmarked_said(unread.clone(), NOT_RAISED))
                .map(|(priority, _, line)| (priority, line)),
            unread.1.clone(),
            "unread, the raise's"
        );
        assert_eq!(
            unread.1.map(|(priority, _)| priority),
            Some(Priority::Alert)
        );
    }

    /// Requirement: roadmap M9.101 -- a boot on trial that did not complete
    /// starts the machine again while a version keeps a try, and where none
    /// does stays, saying the critical line; the early done's line comes
    /// first wherever the check's pass is there, and nothing of it where it
    /// is not. Technique: decision table over every state and the pass.
    /// Oracle: decision 0067 and the coordinator's ruling of 2026-12-28 on
    /// the brief's Watch line.
    #[test]
    fn each_state_of_a_trial_is_said_and_decided_as_its_row() {
        use atomos_init::esp::trial::Trial;
        let named = |(lines, decision): super::Decided| {
            (
                lines
                    .into_iter()
                    .map(|(priority, message, line)| (priority, message.name, line))
                    .collect::<Vec<_>>(),
                decision,
            )
        };
        let late = passed_late(true).expect("said").to_owned();
        for passed in [false, true] {
            let first = passed.then(|| {
                (
                    Priority::Warning,
                    update::TRIAL_EARLY_DONE.name,
                    late.clone(),
                )
            });
            let restarted: Vec<_> = first
                .iter()
                .cloned()
                .chain([(
                    Priority::Warning,
                    update::TRIAL_FALL_BACK.name,
                    RESTARTED.to_owned(),
                )])
                .collect();
            assert_eq!(
                named(decided(Ok(Trial::Restarted), passed)),
                (restarted, Ok(Some(RESTARTED)))
            );
            let exhausted: Vec<_> = first
                .iter()
                .cloned()
                .chain([(
                    Priority::Critical,
                    update::TRIAL_NO_TRY_LEFT.name,
                    EXHAUSTED.to_owned(),
                )])
                .collect();
            assert_eq!(
                named(decided(Ok(Trial::Exhausted), passed)),
                (exhausted, Err(1))
            );
            for quiet in [Trial::Uncounted, Trial::Good, Trial::Bad, Trial::Renamed] {
                assert_eq!(named(decided(Ok(quiet), passed)), (Vec::new(), Ok(None)));
            }
            assert_eq!(
                named(decided(Err("unread".to_owned()), passed)),
                (
                    vec![(
                        Priority::Error,
                        update::TRIAL_UNDECIDED.name,
                        "unread, so the machine is not started again".to_owned()
                    )],
                    Err(1)
                )
            );
        }
    }

    #[test]
    fn a_start_the_early_done_struck_is_said_by_its_name() {
        let said = passed_late(true).expect("said");
        assert!(said.contains("systemd 257's early done"), "{said}");
        assert!(said.contains("tried again"), "{said}");
        assert_eq!(passed_late(false), None);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: roadmap M9.100 -- whatever a step of the raise is
        /// handed as its own read of the boot's assessment, it goes on only
        /// for the status 0 the assessment gives a version marked good, and
        /// says a line wherever it stops. Technique: property over every
        /// status and line. Oracle: systemd.service(5) -- the status 0 the
        /// condition passes on, and no other.
        #[test]
        fn a_step_of_the_raise_goes_on_for_a_version_marked_good_alone(
            status in proptest::num::u8::ANY,
            line in proptest::option::of("[a-z ]{0,20}"),
        ) {
            let said = line.map(|line| (Priority::Alert, line));
            let stopped = unmarked_said((status, said.clone()), "the minimum is not raised")
                .map(|(priority, _, line)| (priority, line));
            proptest::prop_assert_eq!(stopped.is_none(), status == 0);
            if status != 0 {
                if let Some(said) = said {
                    proptest::prop_assert_eq!(stopped, Some(said));
                } else {
                    let refused = stopped
                        .is_some_and(|(_, line)| line.contains("so the minimum is not raised"));
                    proptest::prop_assert!(refused);
                }
            }
        }
    }

    /// Requirement: decisions 0078 and 0098 -- a push refused is said by
    /// the message of its cause: its signature, its manifest, the minimum,
    /// an older version, a version that does not suit the machine, or a
    /// push not taken; a fault of the machine's is no refusal. Technique:
    /// equivalence partitioning, a cause of each message. Oracle: the
    /// messages' explanations, which name each cause.
    #[test]
    fn a_refusal_is_said_by_the_message_of_its_cause() {
        use crate::judged::Refusal;
        use crate::written::Error;
        let version = || "20261216t0100z".to_owned();
        for (error, message) in [
            (
                Error::Refused(Refusal::Schemes {
                    signed: "a".to_owned(),
                    required: "b".to_owned(),
                }),
                Some(&update::UPDATE_SIGNATURE_REFUSED),
            ),
            (
                Error::Refused(Refusal::Elsewhere {
                    project: "a".to_owned(),
                    machine: "b".to_owned(),
                    own_project: "c".to_owned(),
                    own_machine: "d".to_owned(),
                }),
                Some(&update::UPDATE_MANIFEST_REFUSED),
            ),
            (
                Error::Refused(Refusal::Floor {
                    version: version(),
                    floor: "2026-12-17".parse().expect("a day"),
                }),
                Some(&update::UPDATE_BELOW_MINIMUM),
            ),
            (
                Error::Refused(Refusal::Older {
                    version: version(),
                    running: version(),
                }),
                Some(&update::UPDATE_OLDER),
            ),
            (
                Error::Refused(Refusal::Hardware {
                    version: version(),
                    shortfalls: "memory".to_owned(),
                }),
                Some(&update::UPDATE_UNSUITED),
            ),
            (
                Error::Refused(Refusal::Twin { version: version() }),
                Some(&update::UPDATE_NOT_TAKEN),
            ),
            (
                Error::Nothing {
                    why: "the same".to_owned(),
                },
                Some(&update::UPDATE_NOT_TAKEN),
            ),
            (Error::Clock(atomos_syscall_process::Errno::INVAL), None),
        ] {
            assert_eq!(refusal(&error), message, "{}", atomos_error::said(&error));
        }
    }

    /// Requirement: decision 0078 -- the version that runs is said by the
    /// message of why it is not held to the minimum: of no day, below it,
    /// below the last version marked good, or the minimum ahead.
    /// Technique: equivalence partitioning, a cause of each message.
    #[test]
    fn a_version_not_held_is_said_by_the_message_of_its_cause() {
        use crate::floor::{Ahead, Error};
        let day = |day: &str| -> atomos_vault::administrator::Day { day.parse().expect("a day") };
        let version = || "20261216t0100z".to_owned();
        for (error, message) in [
            (
                Error::Unversioned { version: version() },
                &update::VERSION_UNDATED,
            ),
            (
                Error::Below {
                    version: version(),
                    floor: day("2026-12-17"),
                },
                &update::VERSION_BELOW_MINIMUM,
            ),
            (
                Error::BelowProven {
                    version: version(),
                    proven: day("2026-12-17"),
                },
                &update::VERSION_BELOW_MARKED_GOOD,
            ),
            (
                Error::Ahead(Ahead {
                    day: day("2126-12-17"),
                    tomorrow: day("2026-12-17"),
                }),
                &update::MINIMUM_AHEAD,
            ),
        ] {
            assert_eq!(not_held(&error), message, "{}", atomos_error::said(&error));
        }
    }

    /// Requirement: the brief raiseunsaid -- a raise of the minimum the
    /// clock holds back is said after the raise's pass, and only while it
    /// is outstanding: never with the clock set, never on trial, never once
    /// the minimum is of the version's day, and never where the minimum or
    /// the version was not read. Technique: decision table over the clock,
    /// the boot's assessment and the minimum's day against the version's.
    /// Oracle: decision 0078 -- the minimum raised to the day of the version
    /// marked good, by a clock its keeper set.
    #[test]
    fn a_raise_held_back_by_the_clock_is_said_while_it_is_outstanding_and_only_then() {
        use crate::floor::{Clock, Outstanding};
        let today: atomos_vault::administrator::Day = "2026-12-26".parse().expect("a day");
        let first = atomos_image::floor::Floor { count: 1 };
        let raised = atomos_image::floor::Floor {
            count: atomos_image::floor::count(today.number()),
        };
        let running = "20261226t0800z";
        let held = |floor| move || Some((floor, running.to_owned()));
        let floor: atomos_vault::administrator::Day = "2026-01-01".parse().expect("a day");
        // No clock, marked good, the minimum below the version: said --
        // the clock's to raise where something can set it, a time source's
        // in the configuration where nothing can.
        assert_eq!(
            outstanding_judged(Clock::Unsynchronised, true, || true, held(first)),
            Some(Outstanding::Unsynchronised {
                version: running.to_owned(),
                floor,
                built: today,
            })
        );
        assert_eq!(
            outstanding_judged(Clock::Unsynchronised, false, || true, held(first)),
            Some(Outstanding::Unsettable {
                version: running.to_owned(),
                floor,
                built: today,
            })
        );
        // The clock set: the raise runs, nothing outstanding to say -- and
        // nothing more is read.
        assert_eq!(
            outstanding_judged(
                Clock::Synchronised(today),
                true,
                || unreachable!("the clock decides first"),
                || unreachable!("the clock decides first"),
            ),
            None
        );
        // On trial: no raise is due, whatever the clock.
        assert_eq!(
            outstanding_judged(
                Clock::Unsynchronised,
                true,
                || false,
                || { unreachable!("on trial decides first") }
            ),
            None
        );
        // Raised already, on an earlier start of the version: nothing.
        assert_eq!(
            outstanding_judged(Clock::Unsynchronised, true, || true, held(raised)),
            None
        );
        // The minimum or the version not read: the raise's own steps said so.
        assert_eq!(
            outstanding_judged(Clock::Unsynchronised, false, || true, || None),
            None
        );
    }

    #[test]
    fn a_push_whose_stream_cannot_be_held_ends_one() {
        // A process with too many files open: what dup(2) says of the
        // descriptor it cannot copy.
        assert_eq!(unconnected(std::io::Error::from_raw_os_error(24)), 1);
    }

    /// Requirement: CONTRIBUTING §6, a peer's fault never fails the
    /// instance of its connection. Technique: the kernel's own failures of
    /// a write -- to a connection whose reader hung up, and to a
    /// descriptor opened only to read. Oracle: the report's end decided by
    /// `per_connection`: the reader's doing at debug with success, the
    /// reporter's own at error with failure.
    #[test]
    fn a_report_its_reader_hung_up_on_ends_well_and_one_it_cannot_write_fails() {
        use std::io::Write as _;

        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        drop(theirs);
        let hung_up = ours.write_all(b"atomos-report\n").expect_err("no reader");
        assert_eq!(
            atomos_journal::per_connection::ended(&Unsaid(hung_up)),
            (Priority::Debug, 0)
        );
        let mut read_only = std::fs::File::open("/dev/null").expect("opened");
        let unwritable = read_only
            .write_all(b"atomos-report\n")
            .expect_err("read only");
        assert_eq!(
            atomos_journal::per_connection::ended(&Unsaid(unwritable)),
            (Priority::Error, 1)
        );
    }

    /// Verifies: REQ-UPDATE-241. Technique: partition. Oracle: specification.
    #[test]
    fn a_failed_uncounted_boot_beside_a_version_out_of_tries_is_said_at_the_highest_priority() {
        // Decision 0067, amended 2026-12-27: the versions named, and what a
        // person can do; nothing where no version's UKI is out of tries.
        let spent = ["20261227t0800z".to_owned(), "20261228t0800z".to_owned()];
        let (priority, said) = stayed_said(Some("20261226t0800z"), &spent).expect("said");
        assert_eq!(priority, Priority::Critical);
        assert_eq!(
            said,
            "20261226t0800z runs, its boot counted by nothing, and a check of the boot failed, \
             while 20261227t0800z, 20261228t0800z ran out of its tries here: no version on the \
             ESP completes a boot on this machine -- as a fault of the machine's own, a TPM that \
             does not answer or a link down, fails every version -- so it stays where it is, \
             nothing repaired. A person decides: `systemctl --failed` names the check and \
             `journalctl -b -u <check>` says why it failed, and with that mended a version newer \
             than 20261228t0800z, which is not tried again, is pushed"
        );
        assert_eq!(stayed_said(Some("20261226t0800z"), &[]), None);
        // An image that says no version: said all the same.
        let (_, unversioned) = stayed_said(None, &spent).expect("said");
        assert!(
            unversioned.starts_with(
                "the version, whose image says none, runs, its boot counted by nothing"
            ),
            "{unversioned}"
        );
    }
}
