// SPDX-License-Identifier: Apache-2.0

//! The claims of a machine on a disk about the slot it runs from and the
//! version in it (decision 0061): what an update needs of the running
//! machine, and whether the version it booted is the one that stays.
//!
//! - `updates:slot`: the version the machine says it runs, `IMAGE_VERSION`
//!   in `/usr/lib/os-release` -- which the build stamps into the signed
//!   image, and its UKI's `.osrel` with it (decision 0078) -- is the one
//!   the entry systemd-boot says it started is named for
//!   (`LoaderEntrySelected`, `atomos_<version>.conf`, roadmap M8.32), and
//!   systemd is told the slot's system
//!   partition the verified root reads is the disk the root was laid over
//!   (`/run/systemd/volatile-root`).
//! - `updates:blessed`: the version booted is marked good. A version an
//!   update wrote starts with its boots counted in its system entry's name;
//!   `systemd-bless-boot` takes the count off once the boot completed with
//!   no unit failed, and the claim waits for that, up to two minutes. One
//!   installed, which nothing counted, is good as it is. Either way the
//!   version's system entry lies on the ESP the machine started from, under
//!   its own name, and its UKI beside it: what systemd-boot starts, and an
//!   update keeps. A claim that does
//!   not hold says which of these it found otherwise.
//! - `updates:floor`: the minimum version the machine's TPM holds is the day of
//!   the version that runs, marked good (decision 0078): its NV counter's
//!   bytes read by the test's stand-in for Setup (`atomos-test-setup nv
//!   read`), not by the updater the claim judges, and held to
//!   `IMAGE_VERSION` -- read again until it is,
//!   or until the unit that raises it ended, and once more after: no wait of
//!   the claim's own, the raise's whole timeout at the most, counted on the
//!   boot clock, which the time service's steps of the wall clock leave
//!   alone; where it is not, what the units said, the cause the TPM refused
//!   for among it. Broken by an `os-release` bound over the image's that
//!   names a version of another day.
//! - `updates:recorded`: and so is the record beside the counter of the
//!   last version marked good, which a version is held to at
//!   every start and in the counter's place while it is ahead of the clock
//!   (decision 0094): a record lost or left behind fails it. Asked as
//!   `updates:floor` is; a claim of its own, so that its breaker bites it
//!   alone: the record written a day lower under its own policy -- PCR 7
//!   of this start, as only a start of atomos's writes it -- and what it
//!   held written back; where no record is there yet, as `updates:floor`
//!   is broken.
//! - `updates:brake_<class>`, a claim for each class of the velocity brake
//!   (decision 0097): `/etc/atomos/brake`, which the writer counts every
//!   publish by, holds the class's limits over an hour and a day as the
//!   project's `brake` block sets them -- atomos's default where it says
//!   nothing of the class. Broken by the file's content replaced.
//! - What takes a pushed version (decision 0098) -- the writer, the
//!   receiver, the units they need, and that nothing listens where no
//!   receiver runs -- claims of its own ([`pushed`]).
//! - That each act of the updater proves its own precondition, and that a
//!   successor starts by its predecessor's result, never by its unit's
//!   state (roadmap M9.100 to M9.103): claims of their own ([`results`]).
//! - On a server of a site's cluster that versions are pushed to, every
//!   credential the units that ask its etcd declare handed them, by count
//!   and by name, read in a copy of one of them
//!   (`updates:quorum_uncredentialed`, [`uncredentialed`]).
//! - The wait for the clock, which holds no capability, a claim of its own
//!   (`updates:clock_wait_unprivileged`, [`waiting`]): last, as it cuts
//!   the clock's keeper off from its sources and starts it again.

use atomos_brake::class::Class;
use atomos_brake::limits::Scope;
use atomos_cryptography::tpm_policy::nv::NvIndex;
use atomos_uefi_identifiers::{Variable, Vendor};
use atomos_uefi_variables::EFIVARS;

use super::delivery::THE_COMMAND_LINE;
use super::{Argv, Breaker, Check, Expectation, Level, Origin, Outcome, Scripted};
use crate::schema::Config;
use crate::schema::update::{
    BRAKE, BRAKE_CLOCK, CHECK_FAILED, FALLBACK, FLOOR, FLOOR_EPOCH_DAY, FLOOR_READ_COUNT,
    FLOOR_READ_COUNT_REFUSED, FLOOR_READ_NO_RECORD, FLOOR_READ_RECORD, FLOOR_READ_RECORD_REFUSED,
    FLOOR_READ_RECORD_UNBOUND, FLOOR_READ_RECORD_UNWRITTEN, HARDWARE, RAISE, RAISE_TIMEOUT,
    RECOVERY,
};

mod pushed;
mod results;
mod uncredentialed;
mod waiting;

/// The velocity brake's fields, a class each: as a configuration writes
/// them for one administrator, and for every administrator together under
/// `brake.project` -- what the claims `updates:brake_<class>` come from.
const BRAKE_FIELDS: [(Class, &str, &str); Class::ALL.len()] = [
    (
        Class::AdministratorGrants,
        "brake.administrator_grants",
        "brake.project.administrator_grants",
    ),
    (
        Class::AdministratorRemovals,
        "brake.administrator_removals",
        "brake.project.administrator_removals",
    ),
    (
        Class::Publications,
        "brake.publications",
        "brake.project.publications",
    ),
    (
        Class::DeviceAdmissions,
        "brake.device_admissions",
        "brake.project.device_admissions",
    ),
    (
        Class::DeviceLocks,
        "brake.device_locks",
        "brake.project.device_locks",
    ),
    (
        Class::CertificateRevocations,
        "brake.certificate_revocations",
        "brake.project.certificate_revocations",
    ),
    (
        Class::ShellAccess,
        "brake.shell_access",
        "brake.project.shell_access",
    ),
    (
        Class::SecretReads,
        "brake.secret_reads",
        "brake.project.secret_reads",
    ),
    (
        Class::SecretChanges,
        "brake.secret_changes",
        "brake.project.secret_changes",
    ),
    (
        Class::Deletions,
        "brake.deletions",
        "brake.project.deletions",
    ),
    (
        Class::BackupReductions,
        "brake.backup_reductions",
        "brake.project.backup_reductions",
    ),
    (
        Class::Weakenings,
        "brake.weakenings",
        "brake.project.weakenings",
    ),
    (
        Class::IdentityChanges,
        "brake.identity_changes",
        "brake.project.identity_changes",
    ),
    (
        Class::Containment,
        "brake.containment",
        "brake.project.containment",
    ),
];

/// The claims `updates:brake_<class>`: the image's limits are `limits`,
/// the class's line -- one administrator's and the project's -- from its
/// fields of `config`'s `brake` block where they are written there, the
/// administrator's first, atomos's standard limits otherwise.
fn braked(config: &Config, limits: &atomos_brake::limits::Limits) -> Vec<Expectation> {
    BRAKE_FIELDS
        .iter()
        .map(|&(class, field, together)| {
            let written = config.brake.as_ref().and_then(|brake| {
                brake.scopes().into_iter().find_map(|(scope, block, _)| {
                    block
                        .into_iter()
                        .find_map(|(of, rates)| if of == class { rates } else { None })
                        .map(|rates| match scope {
                            Scope::Actor => (field, rates),
                            Scope::Project => (together, rates),
                        })
                })
            });
            Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("updates:brake_{}", class.word()),
                level: Level::One,
                origin: written.map_or_else(
                    || Origin::defaulted(field),
                    |(field, rates)| Origin::placed(field, rates),
                ),
                check: Check::FileContains {
                    path: BRAKE.to_owned(),
                    needle: format!("{}\n", limits.line(class)),
                },
            }
        })
        .collect()
}

/// The claim `updates:recovery`: the image carries the public half of the
/// project's recovery key, `recovery`, which may give any approval of the
/// velocity brake alone and which going from one administrator to two needs
/// (decision 0097), and which atomos Setup escrows the machine's own key to
/// where its TPM opens its vault (decision 0258 as amended 2026-12-24).
fn recovered(recovery: &crate::schema::update::RecoveryKey) -> Expectation {
    Expectation {
        breaker: Breaker::OfItsKind,
        id: "updates:recovery".to_owned(),
        level: Level::One,
        origin: Origin::at("recovery.key", recovery.at),
        check: Check::FileContains {
            path: RECOVERY.to_owned(),
            needle: format!("{}\n", recovery.key),
        },
    }
}

/// The claims, for every machine: each is on a disk.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let origin = Origin::placed("target", &config.target);
    // The first that does not hold, said.
    let (slot, in_the_slot) = bash(
        Scripted::UpdatesSlot,
        &format!(
            ". /usr/lib/os-release; {}; [ -n \"$data\" ] || \
             {{ echo 'the command line names no system partition'; exit 1; }}; \
             root=$(readlink /run/systemd/volatile-root); \
             [ \"$root\" = \"/dev/block/$(cat /sys/class/block/$data/dev)\" ] || \
             {{ echo \"systemd is told the root is on $root\"; exit 1; }}",
            selected(&format!(
                "{EFIVARS}/{}",
                Variable::LOADER_ENTRY_SELECTED.file_name()
            ))
        ),
    );
    let (marked, marked_argv) = Scripted::UpdatesBlessed.claim("", blessed(&ON_THE_MACHINE));
    let mut claims = vec![
        Expectation {
            breaker: Breaker::Commands {
                breaks: "mv /run/systemd/volatile-root /run/atomos-broken-volatile-root".to_owned(),
                mends: "mv /run/atomos-broken-volatile-root /run/systemd/volatile-root".to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: slot,
            level: Level::Two,
            origin: origin.clone(),
            check: in_the_slot,
        },
        Expectation {
            breaker: Breaker::Commands {
                breaks: ". /usr/lib/os-release && mv \
                         /efi/loader/entries/atomos_$IMAGE_VERSION.conf \
                         /efi/loader/entries/atomos_$IMAGE_VERSION+0-3.conf"
                    .to_owned(),
                mends: ". /usr/lib/os-release && mv \
                        /efi/loader/entries/atomos_$IMAGE_VERSION+0-3.conf \
                        /efi/loader/entries/atomos_$IMAGE_VERSION.conf"
                    .to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: marked,
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandSucceeds { argv: marked_argv },
        },
        pinned_to_nothing(origin),
    ];
    let published = config.published.as_ref();
    if let Some(published) = published {
        claims.extend(published_claims(config, published));
    }
    // Carried by every machine of a project that has one: what Setup
    // escrows a machine's own key to (decision 0258 as amended 2026-12-24).
    claims.extend(config.recovery.as_ref().map(recovered));
    // The wait for the clock last, as it cuts the clock's keeper off from
    // its sources and starts it again.
    if let Some(published) = published {
        claims.extend(waiting::unprivileged(
            config,
            Origin::at("administrators", published.at),
        ));
    }
    claims
}

/// The claims of a machine whose project admits an owner, `published`, who
/// signs its versions (decision 0098), but the wait for the clock, which
/// [`derive`] puts last.
fn published_claims(
    config: &Config,
    published: &crate::schema::update::Published,
) -> Vec<Expectation> {
    let mut claims = Vec::new();
    let origin = Origin::at("administrators", published.at);
    // What takes a pushed version, where versions are pushed and not taken
    // by stick alone, and the vault gives the receiver its key at boot
    // (decision 0098).
    let pushed = config.receives_pushes();
    // What says where a push may arrive from: the line of
    // `updates.reachable_from`, where it is written, and else what admits
    // the administrators.
    let reachable = config.reachable_from().map_or_else(
        || origin.clone(),
        |written| Origin::placed("updates.reachable_from", written),
    );
    // Nothing listens for a push wherever no receiver runs: versions by
    // stick alone, said or derived, a class, or no vault opened at boot.
    if !pushed {
        claims.push(pushed::by_stick_alone(reachable.clone()));
    }
    // Whether anything can set the machine's clock: where nothing can, the
    // claims hold it to what it does without one (decision 0078).
    let settable = crate::schema::time::settable(config);
    claims.push(floored(origin.clone(), settable));
    claims.push(checks_ordered(origin.clone()));
    claims.push(checks_fall_back(origin.clone()));
    claims.push(results::raise_proves_marked(origin.clone()));
    claims.push(results::floor_passed(origin.clone()));
    claims.push(results::trial_restarts_by_its_reason(origin.clone()));
    claims.push(recorded(origin.clone(), settable));
    // The writer's claims last of a push's: each starts a writer, which
    // starts after the raise of the minimum the claims above wait out, and
    // asks the time service itself whether the clock is set, as
    // `updates:units` saw it set -- or, where nothing can set it, not.
    if pushed {
        // Where it listens is what `updates.reachable_from` names.
        let listened = crate::openings::received_on(config);
        claims.extend(pushed::receiver_claims(&origin));
        claims.extend(pushed::on_named_networks(reachable, &listened));
        claims.push(pushed::units(origin.clone(), settable, &listened));
        claims.push(anchor_indices(origin.clone()));
        claims.extend(pushed::writer_claims(&origin, settable));
        claims.extend(restarted(config));
    }
    claims.extend(hardware_claims(
        &origin,
        crate::schema::desktop::carried(config).is_some(),
    ));
    claims.extend(braked(config, &published.brake));
    // On a server of a site's cluster that versions are pushed to, what the
    // units that ask its etcd are handed (roadmap M5.244).
    if config.cluster.is_some() && !crate::openings::received_on(config).is_empty() {
        claims.push(uncredentialed::quorum_uncredentialed(origin.clone()));
    }
    claims
}

/// Where the breaker of `updates:anchor_indices` keeps which index of
/// atomos's another program's took the place of, and what it held.
const FOREIGN_KEPT: &str = "/run/atomos-broken-anchor-index";

/// The claim `updates:anchor_indices`, on a machine versions are pushed to:
/// the velocity brake's clock unit ([`BRAKE_CLOCK`], decision 0097),
/// started again, ends well -- the ledger's anchor and the record of the
/// count it was begun at read through `atomos-tpm`, each held to the Name
/// atomos Setup defined it with (decision 0094 as amended 2026-12-26).
/// Broken by the test's stand-in for Setup setting another program's index
/// at the handle of one of them, which the unit refuses for what it is and
/// fails on; mended by atomos's defined there again as it was, which
/// refuses unless the other program's index is there as it was set --
/// never taken away, reset or written by the unit.
fn anchor_indices(origin: Origin) -> Expectation {
    use atomos_test_world::{SETUP_NV, SETUP_NV_FOREIGN, SETUP_NV_OWN, SETUP_PROGRAM};
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("{SETUP_PROGRAM} {SETUP_NV} {SETUP_NV_FOREIGN} {FOREIGN_KEPT}"),
            mends: format!(
                "{SETUP_PROGRAM} {SETUP_NV} {SETUP_NV_OWN} {FOREIGN_KEPT} && rm {FOREIGN_KEPT}"
            ),
            outcome: Outcome::Otherwise,
        },
        id: "updates:anchor_indices".to_owned(),
        level: Level::Two,
        origin,
        // The unit's own limit, three minutes, and a minute for a start job
        // queued behind another.
        check: Check::CommandSucceeds {
            argv: Argv::new(["timeout", "240", "systemctl", "start", BRAKE_CLOCK]),
        },
    }
}

/// Where the updater reads what the build tells it
/// (`atomos_update::settings::FILE`, the format's one owner, which the
/// build side links not): the file the restart's claim reads.
const SETTINGS: &str = "/etc/atomos/update";

/// The claim `updates:restart` (M9.63): the updater of a machine with a
/// desktop restarts into a version it wrote as the person in front of it
/// allows, as its settings say; one without a desktop restarts at once,
/// nobody to warn, and is claimed by nothing new.
fn restarted(config: &Config) -> Option<Expectation> {
    let desktop = config.desktop.as_ref()?;
    Some(Expectation {
        breaker: Breaker::OfItsKind,
        id: "updates:restart".to_owned(),
        level: Level::One,
        origin: Origin::placed("desktop", desktop),
        check: Check::FileContains {
            path: SETTINGS.to_owned(),
            needle: "restart session\n".to_owned(),
        },
    })
}

/// The claims of the hardware's unit (`atomos-update hardware`, decision
/// 0099), on every machine that carries the updater, pushed to or not: the
/// unit, started again, ends well -- the machine recorded -- and its
/// record is what the same reader reads of the machine outside the
/// unit's confinement ([`Check::HardwareSeen`]). One claim a reader, each
/// broken by a drop-in that makes its reader see nothing -- no TPM, no
/// firmware variable, no disk -- which the record then says and the
/// machine does not, and by hiding the memory blocks, which the reader must
/// then refuse to read. So each bites on every machine. The processor's
/// capabilities are CPUID's, which no
/// drop-in hides, and its unit tests hold. And its confinement, as
/// `systemctl show` says it, broken by lifting `ProcSubset=pid`. Where the
/// machine `draws` a session on its screen, its graphics cards too
/// (decision 0407), broken by hiding the PCI functions: every machine the
/// tests draw a session on has a card to hide -- QEMU's standard VGA, which
/// `atomos_qemu`'s `Display::for_screen` gives every machine with a
/// screen --, where one that draws none may lack it.
fn hardware_claims(origin: &Origin, draws: bool) -> Vec<Expectation> {
    let held = |id: &str, hidden: &str| Expectation {
        breaker: super::dropped_in(HARDWARE, super::Section::Service, hidden),
        id: id.to_owned(),
        level: Level::Two,
        origin: origin.clone(),
        check: Check::HardwareSeen {
            unit: HARDWARE.to_owned(),
            record: format!(
                "{}/{}",
                atomos_hardware::inventory::RECORDED,
                atomos_hardware::inventory::RECORD
            ),
        },
    };
    vec![
        held(
            "updates:hardware",
            "TemporaryFileSystem=/sys/class/tpm:ro\n",
        ),
        held(
            "updates:hardware_secure_boot",
            &format!("TemporaryFileSystem={EFIVARS}:ro\n"),
        ),
        held(
            "updates:hardware_disks",
            "TemporaryFileSystem=/sys/block:ro\n",
        ),
        held(
            "updates:hardware_memory",
            "InaccessiblePaths=/sys/devices/system/memory\n",
        ),
        confined(
            Scripted::UpdatesHardwareConfined,
            (HARDWARE, HARDWARE),
            HARDWARE_CONFINED,
            "ProcSubset=all\n",
            origin.clone(),
        ),
    ]
    .into_iter()
    .chain(draws.then(|| {
        held(
            "updates:hardware_graphics",
            "TemporaryFileSystem=/sys/bus/pci:ro\n",
        )
    }))
    .collect()
}

/// What the hardware's unit is confined by, as `systemctl show` says it:
/// no capability and none to gain, its own processes alone of `/proc` --
/// the processor's capabilities read with CPUID -- no socket of any family
/// (`RestrictAddressFamilies=none`, which `systemctl show --all` says as an
/// empty list of the families allowed, where a unit that restricts none is
/// shown `~`: systemd 257, read on a booted image and a build host on
/// 2026-12-22), in a PID namespace of its own, no device.
const HARDWARE_CONFINED: &[&str] = &[
    "CapabilityBoundingSet=",
    "NoNewPrivileges=yes",
    "ProcSubset=pid",
    "RestrictAddressFamilies=",
    "PrivatePIDs=yes",
    "DevicePolicy=closed",
];

/// Which half of the minimum a claim holds to the day of the version that
/// runs: the TPM's counter (`updates:floor`), or the record beside it of
/// the last version marked good (`updates:recorded`, decision
/// 0094) -- each a claim of its own, so that each has a breaker that bites
/// it alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Half {
    /// The counter.
    Counter,
    /// The record beside it.
    Record,
}

/// Where the claims `updates:floor` and `updates:recorded` ask what they
/// ask, and how long they wait for the minimum to be raised at the most:
/// the machine's own in an image, stand-ins of a test's in its tests.
struct Floored<'a> {
    /// What the machine says it runs: the image's own `os-release`, which
    /// the build stamps the version in (decision 0078).
    os_release: &'a str,
    /// The command that writes the counter's eight bytes on its standard
    /// output.
    counted: &'a str,
    /// The command that writes the record's eight bytes beside it -- the
    /// day of the last version marked good (decision 0094) --
    /// on its standard output.
    recorded: &'a str,
    /// The command that writes what the unit that reads the minimum said
    /// this boot on its standard output.
    said: &'a str,
    /// The half held to the version's day.
    half: Half,
    /// How long the unit that raises the minimum is waited for at the
    /// most, in seconds, where its end is not seen.
    seconds: u32,
    /// Where nothing the machine reaches can set its clock
    /// ([`crate::schema::time::settable`]): what else holds the claim.
    unset: Option<Unset<'a>>,
}

/// What the claims of the minimum hold a machine to whose clock nothing can
/// set (decision 0078: closed, not open): the unit that raises the minimum
/// is loaded and never started its command this boot, and the half is what
/// the unit that reads the minimum read of it at boot -- or, for a record
/// the TPM held none of then, or none written, none still -- and no more
/// than the count of the version that runs. Asked of what stays for the
/// boot: not the raise's result, which `systemctl reset-failed` forgets --
/// the breaking run asks it before each breaker, and an administrator may
/// -- nor its words, which the journal's retention drops. What the raise
/// said -- its condition that asks the time service, `atomos-update floor
/// clocked`, that nothing this machine reaches can set the clock -- is told
/// where the claim fails.
struct Unset<'a> {
    /// The command that succeeds where the unit that raises the minimum is
    /// loaded and its command never started this boot -- so that nothing
    /// but the unit that reads the minimum wrote the half's file.
    never_ran: &'a str,
    /// The command that writes what the unit that raises the minimum said
    /// this boot on its standard output.
    raised: &'a str,
    /// The file the unit that reads the minimum left the half's eight bytes
    /// in at boot.
    read: &'a str,
    /// The mark it leaves where the TPM refused it the half: none read for
    /// a refusal is no reading.
    refused: &'a str,
    /// The marks it leaves where the TPM held no value of the half: for
    /// the record, none at its handle, or one never written.
    none: &'a [&'a str],
}

/// Where a machine has them: the bytes of the index `index` -- the
/// counter's ([`NvIndex::Minimum`]) or the record's ([`NvIndex::Proven`])
/// --, as the TPM's resource manager answers them to the test's stand-in
/// for Setup (`atomos-test-setup nv read`), the index its own authority: no
/// tool of the TPM's is in an image (M3.309), and the updater the claim
/// judges reads nothing for it.
fn on_the_machine(index: u32) -> String {
    use atomos_test_world::{SETUP_NV, SETUP_NV_READ, SETUP_PROGRAM};
    format!("{SETUP_PROGRAM} {SETUP_NV} {SETUP_NV_READ} {index:#x}")
}

/// The command that holds where the half of the minimum `half` names -- the
/// TPM's counter, or the record beside it of the last version marked good (decision 0094) -- is the count of the day of the version that runs,
/// days since [`FLOOR_EPOCH_DAY`], the epoch a count of 1: read again until it
/// is, or until the unit that raises the minimum ended -- inactive again, or
/// active, as it stays once it ran -- or the unit that reads it failed,
/// which the raise needs, and read once more after; no time
/// of its own waited out, but the raise's whole timeout at the most, where
/// neither is seen, counted on the boot clock ([`waited_at_most`]). Otherwise
/// it says what it found of both halves and what the units did.
/// Where nothing the machine reaches can set its clock, it holds as well where
/// the half is still what was read at boot ([`Unset`]). Under `timeout`, ten
/// seconds past its wait.
fn floor_held(asked: &Floored<'_>) -> Vec<String> {
    let Floored {
        os_release,
        counted,
        recorded,
        said,
        half,
        seconds,
        unset,
    } = asked;
    let held = match half {
        Half::Counter => "count",
        Half::Record => "record",
    };
    // Where nothing can set the clock: the half as it was read at boot --
    // there, or for the record, its absence marked -- first in what a
    // failure says, as a report keeps only the start of it, and the raise's
    // word last.
    let (unraised, read_at_boot, why_unraised) = unset.as_ref().map_or_else(
        || (String::new(), String::new(), String::new()),
        |Unset {
             never_ran,
             raised,
             read,
             refused,
             none,
         }| {
            let there = none
                .iter()
                .fold("[ -n \"$read\" ]".to_owned(), |there, mark| {
                    format!("{there} || [ -e {mark} ]")
                });
            (
                format!(
                    "read=$(od -An -tu8 --endian=big {read} 2>/dev/null | tr -d ' '); \
                     [ \"${held}\" = \"$read\" ] && {{ {there}; }} && [ ! -e {refused} ] && \
                     {{ [ -z \"${held}\" ] || [ \"${held}\" -le \"$want\" ]; }} && \
                     {never_ran} && exit 0; "
                ),
                format!("the {held} read at boot ${{read:-unread}}; "),
                format!(
                    "; {RAISE} started its command at $(systemctl show -P \
                     ExecMainStartTimestampMonotonic {RAISE} 2>&1) us and said: $({raised} \
                     2>&1 | grep -E '^\\[[a-z0-9-]+\\] |atomos-(update|time): ' | tail -n 1)"
                ),
            )
        },
    );
    let script = format!(
        "{{ . {os_release} && [ -n \"$IMAGE_VERSION\" ]; }} || \
         {{ echo \"{os_release} names no IMAGE_VERSION\"; exit 1; }}; \
         day=$(( $(date -u -d \"${{IMAGE_VERSION:0:8}}\" +%s) / 86400 )) || exit 1; \
         want=$((day - {FLOOR_EPOCH_DAY} + 1)); \
         {waits}\
         while :; do \
         ended=; \
         {{ [ \"$(systemctl show -P InactiveEnterTimestampMonotonic {RAISE} 2>/dev/null)\" \
         != 0 ] || [ \"$(systemctl show -P ActiveState {RAISE} 2>/dev/null)\" = active ] || \
         systemctl -q is-failed {FLOOR} 2>/dev/null; }} && ended=1; \
         count=$({counted} 2>/dev/null | od -An -tu8 --endian=big | tr -d ' '); \
         record=$({recorded} 2>/dev/null | od -An -tu8 --endian=big | tr -d ' '); \
         [ \"${held}\" = \"$want\" ] && exit 0; \
         {unraised}[ -z \"$ended\" ] && [ -z \"$past\" ] || break; \
         sleep 1; {WAITED}done; \
         echo \"{read_at_boot}the TPM's counter is ${{count:-unread}}, the record of the last version marked good \
         beside it ${{record:-unread}}, and $IMAGE_VERSION runs, whose day is the count $want; \
         {FLOOR}: $(systemctl show -P Result {FLOOR} 2>&1), \
         $({said} 2>&1 | tail -n 2 | tr \"\\n\" \" \"); \
         {RAISE}: $(systemctl show -P ActiveState {RAISE} 2>&1) \
         $(systemctl show -P Result {RAISE} 2>&1)$([ \"$(systemctl show -P \
         InactiveExitTimestampMonotonic {RAISE} 2>/dev/null)\" = 0 ] && \
         echo ', not started this boot'){why_unraised}\"; exit 1",
        waits = waited_at_most(*seconds),
    );
    vec![
        "timeout".to_owned(),
        (seconds + 10).to_string(),
        "bash".to_owned(),
        "-c".to_owned(),
        script,
    ]
}

/// The start of a claim's wait of `seconds` at the most, counted on the
/// kernel's boot clock -- `/proc/uptime`, `CLOCK_BOOTTIME` in hundredths of
/// a second, which nothing sets or steps -- and never on the wall clock,
/// whose whole seconds bash's `SECONDS` counts: the time service steps that
/// clock while these claims wait for the units that wait for it,
/// and a count of whole seconds ends a wait up to a second early (roadmap
/// M0.202). Defines `boot_clock`, which reads the clock into `now` --
/// empty where it cannot -- sets `bound` a hundredth past the wait's end,
/// as `/proc/uptime` truncates, so that no wait is shorter than `seconds`,
/// and leaves `past` empty until [`WAITED`] finds the bound passed. The
/// wait starts with the claim, not with the unit it waits for, and the boot
/// clock counts a suspend, which systemd's monotonic timeouts do not: the
/// claims' bounds carry their margin for both.
fn waited_at_most(seconds: u32) -> String {
    format!(
        "boot_clock() {{ now=; read -r now _ < /proc/uptime && now=$((10#${{now/./}})); }} \
         2>/dev/null; boot_clock; bound=$((now + {hundredths} + 1)); past=; ",
        hundredths = u64::from(seconds) * 100
    )
}

/// What a claim's script runs after each pause of a wait
/// [`waited_at_most`] began: `past` set once the boot clock reached the
/// wait's bound -- or could not be read, which ends the wait too -- so that
/// the claim asks once more after its bound, and then judges. The first
/// question is never cut short by the bound: it comes before this.
const WAITED: &str = "boot_clock; [ \"$now\" -lt \"$bound\" ] 2>/dev/null || past=1; ";

/// What the claims of the minimum ask on the machine, of `half` -- and,
/// where nothing it reaches can set its clock (`settable` false), what it
/// does without one: the claim's id, and its check.
fn floored_on_the_machine(half: Half, settable: bool) -> (String, Check) {
    let never_ran = format!(
        "[ \"$(systemctl show -P LoadState {RAISE} 2>/dev/null)\" = loaded ] && \
         [ \"$(systemctl show -P ExecMainStartTimestampMonotonic {RAISE} 2>/dev/null)\" = 0 ]"
    );
    let raised = super::reading::read(&format!("-b -o cat --no-pager -u {RAISE}"));
    let unset = (!settable).then(|| match half {
        Half::Counter => Unset {
            never_ran: &never_ran,
            raised: &raised,
            read: FLOOR_READ_COUNT,
            refused: FLOOR_READ_COUNT_REFUSED,
            none: &[],
        },
        Half::Record => Unset {
            never_ran: &never_ran,
            raised: &raised,
            read: FLOOR_READ_RECORD,
            refused: FLOOR_READ_RECORD_REFUSED,
            none: &[
                FLOOR_READ_NO_RECORD,
                FLOOR_READ_RECORD_UNWRITTEN,
                FLOOR_READ_RECORD_UNBOUND,
            ],
        },
    });
    let family = match half {
        Half::Counter => Scripted::UpdatesFloor,
        Half::Record => Scripted::UpdatesRecorded,
    };
    let (id, argv) = family.claim(
        "",
        floor_held(&Floored {
            os_release: "/usr/lib/os-release",
            counted: &on_the_machine(NvIndex::Minimum.handle()),
            recorded: &on_the_machine(NvIndex::Proven.handle()),
            said: &super::reading::read(&format!("-b -o cat --no-pager -u {FLOOR}")),
            half,
            // The raise's own timeout, and half a minute for the claim to
            // read once more after it.
            seconds: RAISE_TIMEOUT + 30,
            unset,
        }),
    );
    (id, Check::CommandSucceeds { argv })
}

/// The claim `updates:floor` ([`floor_held`] of the counter): broken by an
/// `os-release` bound over the machine's whose version is of the epoch's
/// day, which no version marked good is of.
fn floored(origin: Origin, settable: bool) -> Expectation {
    let (id, check) = floored_on_the_machine(Half::Counter, settable);
    Expectation {
        breaker: Breaker::Commands {
            breaks: RENAMED.to_owned(),
            mends: NAMED_AGAIN.to_owned(),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin,
        check,
    }
}

/// What breaks a claim of the minimum by the day of the version that runs:
/// an `os-release` bound over the image's -- which `/etc/os-release` links
/// to, so that every reader reads it -- whose version is of the day before
/// the epoch: the count 0, which no minimum holds, below every count read
/// at boot as well.
const RENAMED: &str = "sed 's/^IMAGE_VERSION=.*/IMAGE_VERSION=20251231t0000z/' /usr/lib/os-release \
                       > /run/atomos-broken-os-release && \
                       mount --bind /run/atomos-broken-os-release /usr/lib/os-release";

/// What mends [`RENAMED`].
const NAMED_AGAIN: &str = "umount /usr/lib/os-release && rm /run/atomos-broken-os-release";

/// Where the breaker of `updates:recorded` keeps the record it read, to
/// write it back.
const RECORD_KEPT: &str = "/run/atomos-broken-record";

/// What the breaker of `updates:recorded` leaves where it broke the claim
/// by the version's day, no record being there.
const RENAMED_INSTEAD: &str = "/run/atomos-broken-record.renamed";

/// The claim `updates:recorded` ([`floor_held`] of the record beside the
/// counter, decision 0094): broken by the record written one day lower --
/// under its write policy, PCR 7 of this start, as
/// only a start of atomos's writes it -- and mended by what it held written
/// back, each by the test's stand-in for atomos Setup (decision 0094 as
/// amended 2026-12-26), which keeps nothing where no record is written yet
/// -- no version marked good raised the minimum --: there it is broken as
/// `updates:floor` is, by the version's day.
fn recorded(origin: Origin, settable: bool) -> Expectation {
    use atomos_test_world::{SETUP_NV, SETUP_NV_LOWER, SETUP_NV_RESTORE, SETUP_PROGRAM};
    let (id, check) = floored_on_the_machine(Half::Record, settable);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "{SETUP_PROGRAM} {SETUP_NV} {SETUP_NV_LOWER} {RECORD_KEPT} && \
                 {{ [ -e {RECORD_KEPT} ] || {{ {RENAMED} && touch {RENAMED_INSTEAD}; }}; }}"
            ),
            mends: format!(
                "if [ -e {RENAMED_INSTEAD} ]; then rm {RENAMED_INSTEAD} && {NAMED_AGAIN}; else \
                 {SETUP_PROGRAM} {SETUP_NV} {SETUP_NV_RESTORE} {RECORD_KEPT} && rm {RECORD_KEPT}; fi"
            ),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin,
        check,
    }
}

/// The command that holds where `boot-complete.target` is ordered after
/// every unit it requires -- each a check of the boot's assessment, which
/// `systemd-bless-boot` marks a version good after -- and says the first
/// it is not, under a timeout.
const CHECKS_ORDERED: &str = "after=\" $(systemctl show -P After boot-complete.target) \"; \
                              required=$(systemctl show -P Requires boot-complete.target); \
                              [ -n \"$required\" ] || { echo \"boot-complete.target requires \
                              nothing\"; exit 1; }; \
                              for unit in $required; do case \"$after\" in *\" $unit \"*) ;; \
                              *) echo \"boot-complete.target requires $unit, and is not ordered \
                              after it: the version is marked good before the check is done\"; \
                              exit 1;; esac; done";

/// The command that holds where every service `boot-complete.target`
/// requires -- each a check of the boot's assessment -- starts [`FALLBACK`]
/// at its first failure: its `OnFailure=` names [`CHECK_FAILED`], which
/// wants [`FALLBACK`], and every failure passes through the failed state
/// (`RestartMode=normal`), whatever the unit's own `Restart=` -- so that
/// its first verdict stands. Says the first that does not, under a timeout.
fn checks_fall_back_asked() -> String {
    format!(
        "case \" $(systemctl show -P Wants {CHECK_FAILED}) \" in *\" {FALLBACK} \"*) ;; \
         *) echo \"{CHECK_FAILED} does not want {FALLBACK}: a check that fails starts no \
         fallback\"; exit 1;; esac; \
         required=$(systemctl show -P Requires boot-complete.target); \
         [ -n \"$required\" ] || {{ echo \"boot-complete.target requires nothing\"; exit 1; }}; \
         for unit in $required; do case \"$unit\" in *.service) ;; *) continue;; esac; \
         case \" $(systemctl show -P OnFailure \"$unit\") \" in *\" {CHECK_FAILED} \"*) ;; \
         *) echo \"$unit, a check of the boot's assessment, does not reach {CHECK_FAILED} \
         where it fails: a version on trial whose check failed waits out the trial window\"; \
         exit 1;; esac; \
         mode=$(systemctl show -P RestartMode \"$unit\"); \
         [ \"$mode\" = normal ] || {{ echo \"$unit, a check of the boot's assessment, \
         restarts past the failed state ($mode): its first failure starts no fallback\"; \
         exit 1; }}; done"
    )
}

/// The claim `updates:checks_fall_back` ([`checks_fall_back_asked`]):
/// broken by a requirement of systemd-journald, ordered after it as a
/// check is, which starts no fallback where it fails.
fn checks_fall_back(origin: Origin) -> Expectation {
    let (id, argv) = Scripted::UpdatesChecksFallBack.claim(
        "",
        vec![
            "timeout".to_owned(),
            "30".to_owned(),
            "bash".to_owned(),
            "-c".to_owned(),
            checks_fall_back_asked(),
        ],
    );
    Expectation {
        breaker: super::dropped_in(
            "boot-complete.target",
            super::Section::Unit,
            "Requires=systemd-journald.service\nAfter=systemd-journald.service\n",
        ),
        id,
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// The claim `updates:checks_ordered` ([`CHECKS_ORDERED`]): broken by a
/// requirement of a unit of `DefaultDependencies=no`, which orders no
/// target after it by itself -- systemd-journald's, running anyway.
fn checks_ordered(origin: Origin) -> Expectation {
    let (id, argv) = Scripted::UpdatesChecksOrdered.claim(
        "",
        vec![
            "timeout".to_owned(),
            "30".to_owned(),
            "bash".to_owned(),
            "-c".to_owned(),
            CHECKS_ORDERED.to_owned(),
        ],
    );
    Expectation {
        breaker: super::dropped_in(
            "boot-complete.target",
            super::Section::Unit,
            "Requires=systemd-journald.service\n",
        ),
        id,
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// The claim of `family` that the unit `unit` -- an instance of `file`
/// where it is a template's -- is confined by each of `lines`, as
/// `systemctl show` says it: broken by a drop-in whose service section
/// takes it back, `undone`.
fn confined(
    family: Scripted,
    (unit, file): (&str, &str),
    lines: &[&str],
    undone: &str,
    origin: Origin,
) -> Expectation {
    let mut properties: Vec<&str> = Vec::new();
    for name in lines
        .iter()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name))
    {
        if !properties.contains(&name) {
            properties.push(name);
        }
    }
    let expected = lines.join("\n") + "\n";
    let (id, argv) = family.claim(
        "",
        vec![
            "bash".to_owned(),
            "-c".to_owned(),
            format!(
                "shown=$(systemctl show --all --property={} {unit} | sort); \
                 wanted=$(printf '{}' | sort); [ \"$shown\" = \"$wanted\" ] || \
                 {{ diff <(echo \"$shown\") <(echo \"$wanted\") | grep '^[<>]' | \
                 tr '\\n' ' '; exit 1; }}",
                properties.join(","),
                expected.replace('\n', "\\n")
            ),
        ],
    );
    Expectation {
        breaker: super::dropped_in(file, super::Section::Service, undone),
        id,
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// The shell that says what the firmware's variable in `file` holds, its
/// text without the attributes before it or the noughts of its UTF-16:
/// read whole by `cat` and cut in a pipe, never by `tail` from the file,
/// which seeks past the attributes -- and efivarfs refuses a seek (Linux
/// 6.12, `ESPIPE`), so `updates:slot` failed on every machine (stage 3 of
/// 88c6e7ca, the first boot that reached it).
fn variable(file: &str) -> String {
    format!("cat \"{file}\" | tail -c +5 | tr -d '\\000'")
}

/// The shell that holds where the entry systemd-boot says it started, in
/// the variable `file`, is the system entry of the version `IMAGE_VERSION`
/// names, `atomos_<version>.conf` -- counted or not -- in any case: a
/// version is written in small letters (`atomos_boot_disk::esp::is_version`),
/// and the entry of a file renamed in capitals, which FAT holds as the same
/// file, is given in its name's case where it counts its tries
/// (`atomos-init`'s `slot::version` reads it so). What does not hold, said.
fn selected(file: &str) -> String {
    format!(
        "[ -n \"$IMAGE_VERSION\" ] || {{ echo 'os-release names no IMAGE_VERSION'; exit 1; }}; \
         entry=$({} | tr '[:upper:]' '[:lower:]'); \
         case \"$entry\" in \"atomos_$IMAGE_VERSION.conf\"|\"atomos_$IMAGE_VERSION+\"*.conf) ;; \
         *) echo \"systemd-boot started $entry, and $IMAGE_VERSION runs\"; exit 1;; esac",
        variable(file)
    )
}

/// What `updates:unpinned` asks, the firmware's variables under `efivars`
/// and the ESP at `esp`: that nothing tells systemd-boot to start an entry
/// by its name rather than the newest version by itself -- no
/// `LoaderEntryOneShot` nor `LoaderEntryDefault` but one empty or leaving
/// the choice to the versions' order, and no `default` in its `loader.conf`
/// but such a one. A pattern leaves it where it takes every version's
/// system entry and no Setup entry, as atomos's own does
/// ([`atomos_image::entries::DEFAULT`]): judged as the one judge judges it
/// ([`atomos_image::entries::unpinned`]), over its probes
/// ([`atomos_image::entries::SYSTEM_PROBES`] and `SETUP_PROBES`), folded
/// to lower case as systemd-boot folds it. The guest's shell matches by
/// fnmatch(3), which `efi_fnmatch` follows in `*` and `?` but not in a set,
/// which may be negated there and not in systemd-boot: a pattern with a set
/// or an escape other than atomos's own is said as a pin, never let pass.
/// `*` and `atomos_*` take Setup's entries too, which systemd-boot would
/// start unasked where no system entry has a try left: pins. A pin left
/// from long ago would keep every version written from being started, or
/// kept; the writer refuses to write while there is one, and this says so
/// on the first version already. What it found, said.
fn unpinned(efivars: &str, esp: &str) -> String {
    use atomos_image::entries::{DEFAULT, SETUP_PROBES, SYSTEM_PROBES};
    let (systems, setups) = (SYSTEM_PROBES.join(" "), SETUP_PROBES.join(" "));
    format!(
        "unpinned() {{ p=$(printf %s \"$1\" | tr '[:upper:]' '[:lower:]'); \
         [ \"$p\" = '{DEFAULT}' ] && return 0; \
         case \"$p\" in *'['*|*'\\'*) return 1;; esac; \
         for id in {systems}; do case \"$id\" in $p) ;; *) return 1;; esac; done; \
         for id in {setups}; do case \"$id\" in $p) return 1;; esac; done; }}; \
         for name in {} {}; do \
         file={efivars}/$name-{}; \
         [ -e \"$file\" ] || continue; \
         entry=$({}); \
         [ -z \"$entry\" ] || unpinned \"$entry\" || \
         {{ echo \"$name names $entry, which the boot loader starts rather than the newest \
         version\"; exit 1; }}; done; \
         entry=$(sed -n 's/^[[:space:]]*default[[:space:]]*//p' {esp}/loader/loader.conf \
         2>/dev/null | tail -n 1); \
         if [ -z \"$entry\" ]; then \
         ! grep -qs '^[[:space:]]*default' {esp}/loader/loader.conf || \
         {{ echo 'loader.conf names an empty default'; exit 1; }}; \
         elif ! unpinned \"$entry\"; then \
         echo \"loader.conf names $entry as the default, which the boot loader starts \
         rather than the newest version\"; exit 1; fi",
        Variable::LOADER_ENTRY_ONE_SHOT.name(),
        Variable::LOADER_ENTRY_DEFAULT.name(),
        Vendor::BOOT_LOADER_INTERFACE.word(),
        variable("$file")
    )
}

/// The claim `updates:unpinned` ([`unpinned`]), on the machine's own: broken
/// by a `default` that pins the entry chosen last, put after any the
/// machine's `loader.conf` holds -- atomos's own on an ESP it owns;
/// systemd-boot reads the last -- and mended by the file as it was, kept
/// under `/run` as the other breakers keep what they change, or by none
/// where there was none. Nothing is kept on the ESP, whose readers would
/// find a file they do not know.
fn pinned_to_nothing(origin: Origin) -> Expectation {
    let (id, check) = bash(Scripted::UpdatesUnpinned, &unpinned(EFIVARS, "/efi"));
    Expectation {
        breaker: Breaker::Commands {
            breaks: "[ ! -e /run/atomos-loader-conf.kept ] && mkdir -p /efi/loader && \
                     { [ ! -e /efi/loader/loader.conf ] || \
                     cp /efi/loader/loader.conf /run/atomos-loader-conf.kept; } && \
                     echo 'default @saved' >> /efi/loader/loader.conf"
                .to_owned(),
            mends: "if [ -e /run/atomos-loader-conf.kept ]; then \
                    cp /run/atomos-loader-conf.kept /efi/loader/loader.conf && \
                    rm /run/atomos-loader-conf.kept; \
                    else rm /efi/loader/loader.conf; fi"
                .to_owned(),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Two,
        origin,
        check,
    }
}

/// Where the claim `updates:blessed` asks what it asks, and how long it
/// waits for a counted boot to be marked: the machine's own in an image,
/// stand-ins of a test's in its tests.
struct Asked<'a> {
    /// What the machine says it runs: `IMAGE_VERSION`, which `atomos-init`
    /// writes from the name of the UKI systemd-boot started.
    os_release: &'a str,
    /// The program that says whether the boot is counted, and how.
    bless_boot: &'a str,
    /// Where the ESP the machine started from is mounted
    /// (`atomos-init`'s `/efi`).
    esp: &'a str,
    /// How long a boot still counted is waited for, in seconds.
    seconds: u32,
}

/// Where a machine has them: two minutes for a boot to complete.
const ON_THE_MACHINE: Asked<'static> = Asked {
    os_release: "/usr/lib/os-release",
    bless_boot: "/usr/lib/systemd/systemd-bless-boot",
    esp: "/efi",
    seconds: 120,
};

/// The command that holds where the version booted is marked good, or
/// clean, its system entry is on the ESP under its own name and its UKI
/// beside it -- and otherwise says which it found: no version, a boot still
/// counted with the units that failed, a boot marked bad, the program's
/// failure, the ESP's `loader/entries/` without the entry, or its
/// `EFI/ATOMOS/` without the UKI. Its wait counted on the boot clock
/// ([`waited_at_most`]), the state asked once more after it; under
/// `timeout`, ten seconds past it, which the daemon waits out (testd's
/// `patience_of`).
fn blessed(asked: &Asked<'_>) -> Vec<String> {
    let Asked {
        os_release,
        bless_boot,
        esp,
        seconds,
    } = asked;
    let script = format!(
        "{{ . {os_release} && [ -n \"$IMAGE_VERSION\" ]; }} || \
         {{ echo \"{os_release} names no IMAGE_VERSION, which atomos-init writes from the \
         name of the entry systemd-boot started\"; exit 1; }}; \
         entry={esp}/loader/entries/atomos_$IMAGE_VERSION.conf; \
         uki={esp}/EFI/ATOMOS/atomos_$IMAGE_VERSION.efi; \
         {waits}\
         while :; do \
         state=$({bless_boot} status) || \
         {{ echo \"{bless_boot} status failed\"; exit 1; }}; \
         [ \"$state\" = indeterminate ] && [ -z \"$past\" ] || break; \
         sleep 1; {WAITED}done; \
         case $state in \
         good | clean) ;; \
         indeterminate) echo \"the boot of $IMAGE_VERSION is still counted after {seconds} s: \
         boot-complete.target was not reached; failed: \
         $(systemctl --failed --plain --no-legend 2>&1 | tr '\\n' ' ')\"; exit 1;; \
         *) echo \"{bless_boot} status says the boot of $IMAGE_VERSION is $state\"; exit 1;; \
         esac; \
         [ -f \"$entry\" ] || {{ echo \"the boot is $state, but $entry, the version's system \
         entry under its own name, is not there; {esp}/loader/entries holds: \
         $(ls {esp}/loader/entries 2>&1 | tr '\\n' ' ')\"; exit 1; }}; \
         [ -f \"$uki\" ] || {{ echo \"the boot is $state, but $uki, the version's UKI, is not \
         there\"; exit 1; }}",
        waits = waited_at_most(*seconds),
    );
    vec![
        "timeout".to_owned(),
        (seconds + 10).to_string(),
        "bash".to_owned(),
        "-c".to_owned(),
        script,
    ]
}

/// `script` run by `bash` after the words of the command line are read
/// ([`THE_COMMAND_LINE`]): the id of `family`'s claim, and its check.
fn bash(family: Scripted, script: &str) -> (String, Check) {
    let (id, argv) = family.claim(
        "",
        vec![
            "bash".to_owned(),
            "-c".to_owned(),
            format!("{THE_COMMAND_LINE}{script}"),
        ],
    );
    (id, Check::CommandSucceeds { argv })
}

#[cfg(test)]
mod tests;
