// SPDX-License-Identifier: Apache-2.0

//! The claims of a machine on a disk about the slot it runs from and the
//! version in it (decision 0061): what an update needs of the running
//! machine, and whether the version it booted is the one that stays.
//!
//! - `updates:slot`: the version the machine says it runs, `IMAGE_VERSION`
//!   in `/etc/os-release` -- which the manifest beside its UKI proves
//!   (decision 0078) -- is the name of the UKI systemd-boot says it started
//!   (`LoaderEntrySelected`), and systemd is told the slot's system
//!   partition the verified root reads is the disk the root was laid over
//!   (`/run/systemd/volatile-root`).
//! - `updates:blessed`: the version booted is marked good. A version an
//!   update wrote starts with its boots counted in its UKI's name;
//!   `systemd-bless-boot` takes the count off once the boot completed with
//!   no unit failed, and the claim waits for that, up to two minutes. One
//!   installed, which nothing counted, is good as it is. Either way the
//!   version's UKI lies on the ESP the machine started from, under its own
//!   name: what systemd-boot starts, and an update keeps. A claim that does
//!   not hold says which of these it found otherwise.
//! - `updates:writer`, for a machine of a project with an administrator,
//!   who can sign a version and push it (decisions 0067 and 0098): the
//!   writer, which alone writes the disk, reaches no network -- a namespace
//!   of its own with nothing in it, and Unix sockets alone, the push's
//!   connection -- and no device but its slot's two partitions, and the
//!   clock's to read, which systemd allows every unit it gives
//!   `ProtectClock=` (`char-rtc r`). Claimed of slot A's template, as every
//!   instance is the template's.
//! - `updates:writer_unreached`: what runs in the writer's sandbox, as
//!   root, cannot ask systemd anything -- `/run` holds no socket, none of
//!   systemd's or of the bus, and `systemctl` reaches no manager. Asked of what reaches, not of what is
//!   configured: an instance of the writer started with its commands
//!   replaced by the asking, its confinement the template's
//!   (decision 0067).
//! - `updates:writer_alone`: nor can it signal any process of the
//!   machine's -- PID 1, which stops, starts and reboots on signals, or
//!   another root process: it is PID 1 of a PID namespace of its own, and
//!   a signal to every process it may signal reaches none. Asked the same
//!   way.
//! - `updates:writer_dev_read_only`: nor write `/dev`, where udev's links
//!   are -- the slots' among them, which every instance of the writer is
//!   allowed its partitions by. Asked the same way, and broken by a drop-in
//!   that takes back the read-only bind over `/dev`.
//! - `updates:writer_clock` (decision 0098): and it sees, in its sandbox,
//!   that chrony set the clock it judges a manifest's days and its
//!   signer's by, as the clock's unit it starts after asked just before.
//!   Asked the same way, and broken the same way: without the bind, it sees
//!   no clock set, and refuses every push.
//! - `updates:by_stick_alone`, for a machine of a project with an
//!   administrator that runs no receiver -- `updates.reachable_from: []`,
//!   no network derived, a class, a vault that does not open at boot
//!   (decision 0098): nothing listens for a push -- neither the receiver's
//!   socket, nor either slot's, nor the report's is a unit of the
//!   machine's -- and the account the receiver runs as is none of its
//!   accounts. Broken by a push socket of the moment under `/run`.
//! - `updates:floor`: the minimum version the machine's TPM holds is the
//!   day of the version that runs, marked good (decision 0078): its NV
//!   counter read with `tpm2-tools` and held to `IMAGE_VERSION` -- read
//!   again until it is, or until the unit that raises it ended, and once
//!   more after: no wait of the claim's own, the raise's whole timeout at
//!   the most; where it is not, what the units said, the cause the TPM
//!   refused for among it. Where no manifest lies beside the version's UKI
//!   on the ESP and no proven version anchored the minimum yet -- a test's
//!   disk, whose UKI the build's manifest does not name, or one an older
//!   build laid -- the unit that reads the minimum says so instead, and
//!   raises nothing; once anchored, none there fails it. Broken by an
//!   `os-release` bound over the machine's that names a version of another
//!   day.
//! - `updates:recorded`: and so is the record beside the counter of the
//!   last version proven and marked good, which a version is held to at
//!   every start and in the counter's place while it is ahead of the clock
//!   (decision 0094): a record lost or left behind fails it. Asked as
//!   `updates:floor` is; a claim of its own, so that its breaker bites it
//!   alone: the record written a day lower under its own policy -- PCR 7
//!   of this start, as only a start of atomos's writes it -- and what it
//!   held written back; where no record is there yet, and the claim holds
//!   on the reading unit's word that the version is unproven, as
//!   `updates:floor` is broken.
//! - `updates:units`: every unit of the updater's is loaded, and so is
//!   every unit each requires or wants -- one the image does not carry
//!   fails each start of the unit that requires it -- and chrony says it
//!   set the clock, as the raise asks it before it judges a version's day.
//!   The names `systemctl show` says are read as the shell reads them: it
//!   quotes one with a character the shell would read otherwise, as the
//!   slice of a template's instances, `system-atomos\x2dupdate\x2dpush\x2da.slice`,
//!   is. Broken by a drop-in requiring a unit there is none of.
//! - `updates:receiver` (decision 0098): the receiver an administrator's
//!   `atomos publish` reaches runs as its account, with no capability and
//!   none to gain, in a network namespace of its own -- the connection it
//!   serves is the one systemd accepted and handed it -- and opens Unix
//!   sockets alone, the push's and the report's. Claimed of an instance of
//!   its template, as every instance is the template's. Broken by a drop-in
//!   that gives it the machine's network.
//! - `updates:receiver_powerless`, `updates:receiver_unnetworked`,
//!   `updates:receiver_unix_alone` and `updates:receiver_sees_its_sockets`
//!   (the review of 2026-12-16, M3): the same measured, not read -- a shell
//!   in an instance of the receiver's own, started by hand as a oneshot,
//!   finds no capability in effect, its loopback alone, an IPv4 and an
//!   IPv6 socket refused as of a family not supported, and of `/run` the
//!   push sockets and the report's alone. Each broken by a drop-in that
//!   takes back the one setting it holds to.
//! - `updates:receive_reached`: the free slot's writer and the report are
//!   the receiver's alone to reach -- each push socket and the report's are
//!   its account's, read and written by it and nobody else. Broken by a
//!   drop-in that gives the report's socket to root.
//! - `updates:brake_<class>`, a claim for each class of the velocity brake
//!   (decision 0097): `/etc/atomos/brake`, which the writer counts every
//!   publish by, holds the class's limits over an hour and a day as the
//!   project's `brake` block sets them -- atomos's default where it says
//!   nothing of the class. Broken by the file's content replaced.

use atomos_brake::class::Class;
use atomos_brake::limits::Scope;

use super::delivery::THE_COMMAND_LINE;
use super::{Breaker, Check, Expectation, Level, Origin};
use crate::schema::Config;
use crate::schema::update::{
    BRAKE, BRAKE_CLOCK, FALLBACK, FALLBACK_TIMER, FLOOR, FLOOR_EPOCH_DAY, FLOOR_INDEX, HARDWARE,
    PROVEN_INDEX, RAISE, RAISE_TIMEOUT, REBOOT, RECEIVE_ACCOUNT, RECEIVER, RECEIVER_SOCKET,
    RECOVERY, REPORT_SOCKET, REPORTED_AT, SLOT_LINKS, SLOTS, TAKE_REFUSED, push_socket, pushed_at,
    writer,
};

/// And the writer's, beside its slot's devices: the real-time clock's, to
/// read, among them, which systemd allows every unit whose device policy is
/// closed and which it gives `ProtectClock=` -- the clock is its to read
/// and no other's to set.
const WRITER_CONFINED: &[&str] = &[
    "PrivateNetwork=yes",
    "RestrictAddressFamilies=AF_UNIX",
    "DevicePolicy=closed",
    // What `ProtectClock=yes` allows by itself: reading the real-time
    // clock, never setting it.
    "DeviceAllow=char-rtc r",
];

/// What the writer's sandbox is asked, in it: that `/run` holds no socket,
/// and that `systemctl` reaches no manager.
const UNREACHED: &str = "[ -z \"$(find /run -type s)\" ] && \
     ! /usr/bin/systemctl list-units --no-legend >/dev/null 2>&1";

/// What the writer's sandbox is asked, in it: that it is PID 1 of a PID
/// namespace of its own, and that a signal to every process it may signal
/// -- `kill(-1)`, which spares PID 1, itself there -- reaches none.
const ALONE: &str = "[ $$ = 1 ] && ! kill -s 0 -- -1 2>/dev/null";

/// And that `/dev` is read-only to it, the first that is not said on the
/// unit's error output -- the journal, which a test machine's console shows.
const DEV_READ_ONLY: &str = "for at in /dev /dev/disk; do [ ! -w $at ] || \
     { echo \"$at is writable to the writer\" >&2; exit 1; }; done";

/// And that it sees, in it, that chrony set the clock it judges a
/// manifest's days and its signer's by, as the clock's unit it starts after
/// asked (decision 0098) -- on a machine whose claims chrony set the clock
/// for, as `updates:units` asks.
const CLOCK_SEEN: &str = "[ -e /run/atomos-update-clock/synchronised ] || \
     { echo \"the writer sees no clock chrony set\" >&2; exit 1; }";

/// What the drop-in a claim asked in the writer's sandbox starts its
/// instance with is named: not as a breaker's, which systemd would read the
/// instance's in place of.
const ASKED_DROP_IN: &str = "atomos-asked";

/// Where a machine has chrony's client.
const CHRONYC: &str = "/usr/bin/chronyc";

/// What `updates:units` asks: each of the updater's units, and each unit
/// one of them requires or wants, loaded -- the first that is not said --
/// and the question the writer's clock is asked answered, `chronyc` asked a
/// while at most. The names `systemctl show` says are read back by the shell
/// (`eval`), as systemd quotes them for it: a name with a backslash in
/// it, as a template's slice has, is said in double quotes.
fn resolved(chronyc: &str) -> String {
    let units: Vec<String> = [
        RECEIVER_SOCKET,
        REPORT_SOCKET,
        FALLBACK_TIMER,
        FALLBACK,
        FLOOR,
        RAISE,
        HARDWARE,
        BRAKE_CLOCK,
    ]
    .into_iter()
    .map(str::to_owned)
    .chain([RECEIVER.replace("@.", "@claim.")])
    .chain(SLOTS.map(push_socket))
    .chain(SLOTS.map(|slot| writer(slot).replace("@.", "@claim.")))
    .chain(SLOTS.map(|slot| REBOOT.replace("@.", &format!("@atomos-update-push-{slot}-claim."))))
    .collect();
    format!(
        "for unit in {}; do \
         eval \"set -- \\\"\\$unit\\\" $(systemctl show -P Requires \"$unit\") \
         $(systemctl show -P Wants \"$unit\")\"; \
         for needed; do \
         state=$(systemctl show -P LoadState \"$needed\"); \
         [ \"$state\" = loaded ] || {{ echo \"$unit needs $needed, which is $state\"; exit 1; }}; \
         done; done; \
         {chronyc} -n waitsync 12 1 0 10 >/dev/null || \
         {{ echo 'chrony did not set the clock within two minutes'; exit 1; }}",
        units.join(" ")
    )
}

/// The claim `updates:units` ([`resolved`]), under a timeout the daemon
/// waits out: broken by a drop-in on the report's socket requiring a unit
/// there is none of.
fn units(origin: Origin) -> Expectation {
    Expectation {
        breaker: super::dropped_in(
            REPORT_SOCKET,
            super::Section::Unit,
            "Requires=atomos-update-nothing.service\n",
        ),
        id: "updates:units".to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "timeout".to_owned(),
                "150".to_owned(),
                "bash".to_owned(),
                "-c".to_owned(),
                resolved(CHRONYC),
            ],
        },
    }
}

/// The claims of the writer a pushed version is taken by, slot A's standing
/// for both: its unit's confinement, and what a shell in its sandbox finds.
fn writer_claims(origin: &Origin) -> Vec<Expectation> {
    let mut out = Vec::new();
    let template = writer("a");
    let instance = template.replace("@.", "@claim.");
    let devices = [
        format!("DeviceAllow={SLOT_LINKS}/a rw"),
        format!("DeviceAllow={SLOT_LINKS}/a-verity rw"),
    ];
    let lines: Vec<&str> = WRITER_CONFINED
        .iter()
        .copied()
        .chain(devices.iter().map(String::as_str))
        .collect();
    out.push(confined(
        "updates:writer",
        (&instance, &template),
        &lines,
        "PrivateNetwork=no\n",
        origin.clone(),
    ));
    for (id, instance, script, undone) in [
        (
            "updates:writer_unreached",
            "claim",
            UNREACHED,
            "TemporaryFileSystem=\n",
        ),
        ("updates:writer_alone", "alone", ALONE, "PrivatePIDs=no\n"),
        (
            "updates:writer_dev_read_only",
            "dev",
            DEV_READ_ONLY,
            "BindReadOnlyPaths=\n",
        ),
        (
            "updates:writer_clock",
            "clock",
            CLOCK_SEEN,
            "BindReadOnlyPaths=\n",
        ),
    ] {
        out.push(in_the_sandbox(
            id,
            (&the_writer(&template), instance, script),
            undone,
            origin.clone(),
        ));
    }
    out
}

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
/// administrator's first, atomos's defaults otherwise.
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
                    |(field, rates)| Origin::declared(field, rates.defined.line()),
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
/// (decision 0097).
fn recovered(recovery: &crate::schema::update::RecoveryKey) -> Expectation {
    Expectation {
        breaker: Breaker::OfItsKind,
        id: "updates:recovery".to_owned(),
        level: Level::One,
        origin: Origin::declared("recovery.key", recovery.at.line),
        check: Check::FileContains {
            path: RECOVERY.to_owned(),
            needle: format!("{}\n", recovery.key),
        },
    }
}

/// The claims, for every machine: each is on a disk.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let origin = Origin::declared("target", config.target.defined.line());
    let mut claims = vec![
        Expectation {
            breaker: Breaker::Commands {
                breaks: "mv /run/systemd/volatile-root /run/atomos-broken-volatile-root".to_owned(),
                mends: "mv /run/atomos-broken-volatile-root /run/systemd/volatile-root".to_owned(),
            },
            id: "updates:slot".to_owned(),
            level: Level::Two,
            origin: origin.clone(),
            // The first that does not hold, said.
            check: bash(&format!(
                ". /etc/os-release; {}; [ -n \"$data\" ] || \
                 {{ echo 'the command line names no system partition'; exit 1; }}; \
                 root=$(readlink /run/systemd/volatile-root); \
                 [ \"$root\" = \"/dev/block/$(cat /sys/class/block/$data/dev)\" ] || \
                 {{ echo \"systemd is told the root is on $root\"; exit 1; }}",
                selected(&format!(
                    "{EFIVARS}/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
                ))
            )),
        },
        Expectation {
            breaker: Breaker::Commands {
                breaks: ". /etc/os-release && mv /efi/EFI/Linux/atomos_$IMAGE_VERSION.efi \
                         /efi/EFI/Linux/atomos_$IMAGE_VERSION+0-3.efi"
                    .to_owned(),
                mends: ". /etc/os-release && mv /efi/EFI/Linux/atomos_$IMAGE_VERSION+0-3.efi \
                        /efi/EFI/Linux/atomos_$IMAGE_VERSION.efi"
                    .to_owned(),
            },
            id: "updates:blessed".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandSucceeds {
                argv: blessed(&ON_THE_MACHINE),
            },
        },
        pinned_to_nothing(origin),
    ];
    let Some(published) = &config.published else {
        return claims;
    };
    let origin = Origin::declared("administrators", published.at.line);
    // What takes a pushed version, where versions are pushed and not taken
    // by stick alone, and the vault gives the receiver its key at boot
    // (decision 0098).
    let pushed = config.receives_pushes();
    if pushed {
        claims.extend(writer_claims(&origin));
    }
    // Nothing listens for a push wherever no receiver runs: versions by
    // stick alone, said or derived, a class, or no vault opened at boot.
    if !pushed {
        let written = config.reachable_from();
        claims.push(by_stick_alone(written.map_or_else(
            || origin.clone(),
            |written| Origin::declared("updates.reachable_from", written.defined.line()),
        )));
    }
    claims.push(floored(origin.clone()));
    claims.push(checks_ordered(origin.clone()));
    claims.push(checks_fall_back(origin.clone()));
    if pushed {
        claims.extend(receiver_claims(&origin));
        claims.push(units(origin.clone()));
    }
    claims.push(recorded(origin.clone()));
    claims.extend(hardware_claims(&origin));
    claims.extend(braked(config, &published.brake));
    claims.extend(published.recovery.as_ref().map(recovered));
    claims
}

/// What the receiver is confined by, as `systemctl show` says it: its
/// account, no capability and none to gain, the network systemd handed it
/// alone, and Unix sockets alone to open.
const RECEIVER_CONFINED: &[&str] = &[
    "User=atomos-receive",
    "CapabilityBoundingSet=",
    "AmbientCapabilities=",
    "NoNewPrivileges=yes",
    "PrivateNetwork=yes",
    "RestrictAddressFamilies=AF_UNIX",
    "DevicePolicy=closed",
];

/// What the receiver's sandbox is asked, in it: that no capability is in
/// effect for it -- its account's, and none it was given.
const POWERLESS: &str = "effective=$(grep \"^CapEff:\" /proc/self/status) || exit 1; \
     [ \"${effective##*[[:space:]]}\" = 0000000000000000 ] || \
     { echo \"the receiver runs with capabilities $effective\" >&2; exit 1; }";

/// And that it reaches no network: the namespace it is in holds its
/// loopback alone, as the kernel lists the interfaces of the process's own.
const UNNETWORKED: &str = "names=; { read -r; read -r; while read -r name _; do \
     names=\"$names ${name%%:*}\"; done; } < /proc/self/net/dev; [ \"$names\" = \" lo\" ] || \
     { echo \"the receiver sees the interfaces$names\" >&2; exit 1; }";

/// And that it opens no socket but a Unix one: an IPv4 and an IPv6 socket
/// refused as of a family not supported -- not made, and then refused
/// something else. A datagram's, whose connecting sends nothing: a
/// stream's, allowed, would wait out the handshake its `IPAddressDeny=`
/// drops (measured under QEMU, 2026-12-16), and the instance would still
/// be asking when the claim is asked again, mended.
const UNIX_ALONE: &str = "for at in 127.0.0.1 ::1; do \
     said=$({ exec 3<>/dev/udp/$at/9; } 2>&1); case $said in *\"not supported\"*) ;; \
     *) echo \"the receiver opened a socket to $at: $said\" >&2; exit 1;; esac; done";

/// What the receiver's sandbox is asked, in it, of `/run`: that it holds
/// the sockets it hands a connection to, `sockets`, and no other.
fn sees_its_sockets(sockets: &[String]) -> String {
    let mut wanted = sockets.to_vec();
    wanted.sort();
    format!(
        "found=$(find /run -type s 2>/dev/null | sort | tr \"\\n\" \" \"); [ \"$found\" = \"{} \" ] || \
         {{ echo \"the receiver sees the sockets $found\" >&2; exit 1; }}",
        wanted.join(" ")
    )
}

/// The claims of the receiver ([`RECEIVER`]): its confinement as its unit
/// says it; what a shell in its sandbox finds -- no capability in effect,
/// no network, no socket but a Unix one, and of `/run` the sockets it hands
/// a connection to alone -- each broken by a drop-in that takes back the
/// one setting it holds to; and that those sockets are its alone.
fn receiver_claims(origin: &Origin) -> Vec<Expectation> {
    let instance = RECEIVER.replace("@.", "@claim.");
    // A socket's owner is set as it is bound: the socket is bound again,
    // over the drop-in and without it.
    let restarted = format!("systemctl restart {REPORT_SOCKET}");
    let sockets: Vec<String> = SLOTS
        .into_iter()
        .map(pushed_at)
        .chain([REPORTED_AT.to_owned()])
        .collect();
    let seen = sees_its_sockets(&sockets);
    let mut out = vec![
        confined(
            "updates:receiver",
            (&instance, RECEIVER),
            RECEIVER_CONFINED,
            "PrivateNetwork=no\n",
            origin.clone(),
        ),
        Expectation {
            breaker: super::dropped_in_sections(
                REPORT_SOCKET,
                &[(super::Section::Socket, "SocketUser=root\n")],
                Some((&restarted, &restarted)),
            ),
            id: "updates:receive_reached".to_owned(),
            level: Level::Two,
            origin: origin.clone(),
            check: bash(&format!(
                "for at in {}; do said=$(stat -c '%U:%G %a' \"$at\") || exit 1; \
                 [ \"$said\" = '{RECEIVE_ACCOUNT}:{RECEIVE_ACCOUNT} 600' ] || \
                 {{ echo \"$at is $said\"; exit 1; }}; done",
                sockets.join(" ")
            )),
        },
    ];
    for (id, instance, script, undone) in [
        (
            "updates:receiver_powerless",
            "powerless",
            POWERLESS,
            "CapabilityBoundingSet=CAP_NET_RAW\nAmbientCapabilities=CAP_NET_RAW\n",
        ),
        (
            "updates:receiver_unnetworked",
            "unnetworked",
            UNNETWORKED,
            "PrivateNetwork=no\n",
        ),
        (
            "updates:receiver_unix_alone",
            "unix",
            UNIX_ALONE,
            "RestrictAddressFamilies=\n",
        ),
        (
            "updates:receiver_sees_its_sockets",
            "sockets",
            &seen,
            "TemporaryFileSystem=\n",
        ),
    ] {
        out.push(in_the_sandbox(
            id,
            (&THE_RECEIVER, instance, script),
            undone,
            origin.clone(),
        ));
    }
    out
}

/// The claims of the hardware's unit (`atomos-update hardware`, decision
/// 0099), on every machine that carries the updater, pushed to or not: the
/// unit, started again, ends well -- the machine recorded, and held to what
/// the version that runs needs, as the manifest that proves it signs it,
/// where one does: the comparison of the installer, the writer and `atomos
/// doctor`, made in full on every booted image, where a reader's false
/// negative would refuse no update but be said at the highest priority --
/// and its record is what the same reader reads of the machine outside the
/// unit's confinement ([`Check::HardwareSeen`]). One claim a reader, each
/// broken by a drop-in that makes its reader see nothing -- no TPM, no
/// firmware variable, no disk -- which the record then says and the
/// machine does not, and by hiding the memory blocks, which the reader must
/// then refuse to read. So each bites on every machine, a test's disk among
/// them, whose version no manifest proves and whose unit compares nothing
/// (the pairwise variants' breaking runs of 02559723, where hiding the TPM
/// changed no answer). The processor's capabilities are CPUID's, which no
/// drop-in hides, and its unit tests hold. And its confinement, as
/// `systemctl show` says it, broken by lifting `ProcSubset=pid`.
fn hardware_claims(origin: &Origin) -> Vec<Expectation> {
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
            "TemporaryFileSystem=/sys/firmware/efi/efivars:ro\n",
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
            "updates:hardware_confined",
            (HARDWARE, HARDWARE),
            HARDWARE_CONFINED,
            "ProcSubset=all\n",
            origin.clone(),
        ),
    ]
}

/// What the hardware's unit is confined by, as `systemctl show` says it:
/// no capability and none to gain, its own processes alone of `/proc` --
/// the processor's capabilities read with CPUID -- Unix sockets alone, in a
/// PID namespace of its own, no device.
const HARDWARE_CONFINED: &[&str] = &[
    "CapabilityBoundingSet=",
    "NoNewPrivileges=yes",
    "ProcSubset=pid",
    "RestrictAddressFamilies=AF_UNIX",
    "PrivatePIDs=yes",
    "DevicePolicy=closed",
];

/// Which half of the minimum a claim holds to the day of the version that
/// runs: the TPM's counter (`updates:floor`), or the record beside it of
/// the last version proven and marked good (`updates:recorded`, decision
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
    /// What the machine says it runs.
    os_release: &'a str,
    /// Where the ESP the machine started from is mounted, which holds the
    /// manifest that proves the version beside its UKI.
    esp: &'a str,
    /// The command that writes the counter's eight bytes on its standard
    /// output.
    counted: &'a str,
    /// The command that writes the record's eight bytes beside it -- the
    /// day of the last version proven and marked good (decision 0094) --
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
}

/// Where a machine has them: `tpm2_nvread` of the index `index` told the
/// TPM's resource manager, the index its own authority -- the counter's
/// ([`FLOOR_INDEX`]) or the record's ([`PROVEN_INDEX`]).
fn on_the_machine(index: u32) -> String {
    format!("TPM2TOOLS_TCTI=device:/dev/tpmrm0 /usr/bin/tpm2_nvread -C {index:#x} -s 8 {index:#x}")
}

/// The command that holds where the half of the minimum `half` names --
/// the TPM's counter, or the record beside it of the last version proven
/// and marked good (decision 0094) -- is the count of the day of the
/// version that runs, days since [`FLOOR_EPOCH_DAY`], the epoch a count of
/// 1: read again until it is, or until the unit that raises the minimum
/// ended -- or the unit that reads it failed, which the raise needs --
/// and read once more after; no time of its own waited out, but the
/// raise's whole timeout at the most, where neither is seen. Otherwise it
/// says what it found of both halves and what the units did. Where no
/// manifest lies beside the version's UKI and the minimum is not anchored
/// -- a test's disk, or one an older build laid, whose version nothing
/// proves -- it holds where the unit that reads the minimum said so
/// instead, as it raises nothing (decision 0078). Under `timeout`, ten
/// seconds past its wait.
fn floor_held(asked: &Floored<'_>) -> Vec<String> {
    let Floored {
        os_release,
        esp,
        counted,
        recorded,
        said,
        half,
        seconds,
    } = asked;
    let held = match half {
        Half::Counter => "count",
        Half::Record => "record",
    };
    let script = format!(
        "{{ . {os_release} && [ -n \"$IMAGE_VERSION\" ]; }} || \
         {{ echo \"{os_release} names no IMAGE_VERSION\"; exit 1; }}; \
         day=$(( $(date -u -d \"${{IMAGE_VERSION:0:8}}\" +%s) / 86400 )) || exit 1; \
         want=$((day - {FLOOR_EPOCH_DAY} + 1)); \
         manifest={esp}/EFI/Linux/atomos_$IMAGE_VERSION.manifest; \
         unproven=\"no manifest an administrator signed for $IMAGE_VERSION lies beside its UKI\"; \
         unanchored=\"no version a manifest proves raised this machine's minimum yet\"; \
         deadline=$((SECONDS + {seconds})); \
         while :; do \
         ended=; \
         {{ [ \"$(systemctl show -P InactiveEnterTimestampMonotonic {RAISE} 2>/dev/null)\" \
         != 0 ] || systemctl -q is-failed {FLOOR} 2>/dev/null; }} && ended=1; \
         if [ -f \"$manifest\" ]; then \
         count=$({counted} 2>/dev/null | od -An -tu8 --endian=big | tr -d ' '); \
         record=$({recorded} 2>/dev/null | od -An -tu8 --endian=big | tr -d ' '); \
         [ \"${held}\" = \"$want\" ] && exit 0; \
         else {said} 2>/dev/null | grep -F \"$unproven\" | grep -qF \"$unanchored\" && exit 0; fi; \
         [ -z \"$ended\" ] || break; \
         [ $SECONDS -lt $deadline ] || break; \
         sleep 1; done; \
         [ -f \"$manifest\" ] || {{ echo \"no manifest of $IMAGE_VERSION lies at $manifest, and \
         {FLOOR} did not say the version is unproven and the minimum not anchored: $({said} 2>&1 | tail -n 2 | \
         tr \"\\n\" \" \")\"; exit 1; }}; \
         echo \"the TPM's counter is ${{count:-unread}}, the record of the last version proven \
         beside it ${{record:-unread}}, and $IMAGE_VERSION runs, whose day is the count $want; \
         {FLOOR}: $(systemctl show -P Result {FLOOR} 2>&1), \
         $(journalctl -b -o cat -n 2 --no-pager -u {FLOOR} 2>&1 | tr \"\\n\" \" \"); \
         {RAISE}: $(systemctl show -P ActiveState {RAISE} 2>&1) \
         $(systemctl show -P Result {RAISE} 2>&1)\"; exit 1"
    );
    vec![
        "timeout".to_owned(),
        (seconds + 10).to_string(),
        "bash".to_owned(),
        "-c".to_owned(),
        script,
    ]
}

/// What the claims of the minimum ask on the machine, of `half`.
fn floored_on_the_machine(half: Half) -> Check {
    Check::CommandSucceeds {
        argv: floor_held(&Floored {
            os_release: "/etc/os-release",
            esp: "/efi",
            counted: &on_the_machine(FLOOR_INDEX),
            recorded: &on_the_machine(PROVEN_INDEX),
            said: &format!("journalctl -b -o cat --no-pager -u {FLOOR}"),
            half,
            // The raise's own timeout, and half a minute for the claim to
            // read once more after it.
            seconds: RAISE_TIMEOUT + 30,
        }),
    }
}

/// The claim `updates:floor` ([`floor_held`] of the counter): broken by an
/// `os-release` bound over the machine's whose version is of the epoch's
/// day, which no version marked good is of.
fn floored(origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: RENAMED.to_owned(),
            mends: NAMED_AGAIN.to_owned(),
        },
        id: "updates:floor".to_owned(),
        level: Level::Three,
        origin,
        check: floored_on_the_machine(Half::Counter),
    }
}

/// What breaks a claim of the minimum by the day of the version that runs:
/// an `os-release` bound over the machine's whose version is of the epoch's
/// day, which no version marked good is of -- and which the unit that reads
/// the minimum never said unproven, where no manifest proves the version.
const RENAMED: &str = "sed 's/^IMAGE_VERSION=.*/IMAGE_VERSION=20260101T0000Z/' /etc/os-release \
                       > /run/atomos-broken-os-release && \
                       mount --bind /run/atomos-broken-os-release /etc/os-release";

/// What mends [`RENAMED`].
const NAMED_AGAIN: &str = "umount /etc/os-release && rm /run/atomos-broken-os-release";

/// Where the breaker of `updates:recorded` keeps the record it read, to
/// write it back.
const RECORD_KEPT: &str = "/run/atomos-broken-record";

/// What the breaker of `updates:recorded` leaves where it broke the claim
/// by the version's day, no record being there.
const RENAMED_INSTEAD: &str = "/run/atomos-broken-record.renamed";

/// The claim `updates:recorded` ([`floor_held`] of the record beside the
/// counter, decision 0094): broken by the record written one day lower --
/// under the policy it is written by, PCR 7 of this start, as only a start
/// of atomos's writes it -- and mended by what it held written back. Where
/// no record is there -- no proven version anchored the minimum yet, a
/// test's disk among them -- the claim holds on the reading unit's word
/// that the version is unproven, and is broken as `updates:floor` is, by
/// the version's day; the record's index looked for first, as lowering one
/// that is not there fails (the pairwise variants' breaking runs of
/// 02559723).
fn recorded(origin: Origin) -> Expectation {
    let tpm = "TPM2TOOLS_TCTI=device:/dev/tpmrm0";
    let index = format!("{PROVEN_INDEX:#x}");
    let written = |from: &str| {
        format!("{tpm} /usr/bin/tpm2_nvwrite -C {index} -P pcr:sha256:7 -i {from} {index}")
    };
    let lowered = format!("{RECORD_KEPT}.lowered");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "if {tpm} /usr/bin/tpm2_nvreadpublic {index} > /dev/null 2>&1; then \
                 {tpm} /usr/bin/tpm2_nvread -C {index} -s 8 -o {RECORD_KEPT} {index} && \
                 v=$(($(od -An -tu8 --endian=big {RECORD_KEPT} | tr -d ' ') - 1)) && \
                 for s in 56 48 40 32 24 16 8 0; do \
                 printf \"\\\\$(printf %03o $(((v >> s) & 255)))\"; done >{lowered} && \
                 {} && rm -f {lowered}; else {RENAMED} && touch {RENAMED_INSTEAD}; fi",
                written(&lowered)
            ),
            mends: format!(
                "if [ -e {RENAMED_INSTEAD} ]; then rm {RENAMED_INSTEAD} && {NAMED_AGAIN}; else \
                 {} && rm -f {RECORD_KEPT}; fi",
                written(RECORD_KEPT)
            ),
        },
        id: "updates:recorded".to_owned(),
        level: Level::Three,
        origin,
        check: floored_on_the_machine(Half::Record),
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
/// where it fails, and fails only for good: it does not restart, or
/// restarts without passing through the failed state. Says the first that
/// does not, under a timeout.
fn checks_fall_back_asked() -> String {
    format!(
        "required=$(systemctl show -P Requires boot-complete.target); \
         [ -n \"$required\" ] || {{ echo \"boot-complete.target requires nothing\"; exit 1; }}; \
         for unit in $required; do case \"$unit\" in *.service) ;; *) continue;; esac; \
         case \" $(systemctl show -P OnFailure \"$unit\") \" in *\" {FALLBACK} \"*) ;; \
         *) echo \"$unit, a check of the boot's assessment, does not start {FALLBACK} where \
         it fails: a version on trial whose check failed waits out the trial window\"; \
         exit 1;; esac; \
         restart=$(systemctl show -P Restart \"$unit\"); \
         mode=$(systemctl show -P RestartMode \"$unit\"); \
         [ \"$restart\" = no ] || [ \"$mode\" = direct ] || {{ echo \"$unit restarts \
         ($restart) through the failed state ($mode): a failure it mends starts the \
         fallback, and holds back the boot's completion\"; exit 1; }}; done"
    )
}

/// The claim `updates:checks_fall_back` ([`checks_fall_back_asked`]):
/// broken by a requirement of systemd-journald, ordered after it as a
/// check is, which starts no fallback where it fails.
fn checks_fall_back(origin: Origin) -> Expectation {
    Expectation {
        breaker: super::dropped_in(
            "boot-complete.target",
            super::Section::Unit,
            "Requires=systemd-journald.service\nAfter=systemd-journald.service\n",
        ),
        id: "updates:checks_fall_back".to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "timeout".to_owned(),
                "30".to_owned(),
                "bash".to_owned(),
                "-c".to_owned(),
                checks_fall_back_asked(),
            ],
        },
    }
}

/// The claim `updates:checks_ordered` ([`CHECKS_ORDERED`]): broken by a
/// requirement of a unit of `DefaultDependencies=no`, which orders no
/// target after it by itself -- systemd-journald's, running anyway.
fn checks_ordered(origin: Origin) -> Expectation {
    Expectation {
        breaker: super::dropped_in(
            "boot-complete.target",
            super::Section::Unit,
            "Requires=systemd-journald.service\n",
        ),
        id: "updates:checks_ordered".to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "timeout".to_owned(),
                "30".to_owned(),
                "bash".to_owned(),
                "-c".to_owned(),
                CHECKS_ORDERED.to_owned(),
            ],
        },
    }
}

/// What `updates:by_stick_alone` asks: no receiver's socket, no push
/// socket, no report's, and no account the receiver runs as -- the first
/// that is there, said.
fn listening_for_nothing() -> String {
    let sockets: Vec<String> = SLOTS
        .into_iter()
        .map(push_socket)
        .chain([RECEIVER_SOCKET.to_owned(), REPORT_SOCKET.to_owned()])
        .collect();
    format!(
        "for unit in {}; do \
         [ \"$(systemctl show -P LoadState \"$unit\")\" = not-found ] || \
         {{ echo \"$unit is a unit of this machine\"; exit 1; }}; done; \
         ! getent passwd {RECEIVE_ACCOUNT} >/dev/null || \
         {{ echo \"{RECEIVE_ACCOUNT} is an account of this machine\"; exit 1; }}",
        sockets.join(" ")
    )
}

/// The claim `updates:by_stick_alone` ([`listening_for_nothing`]): broken by
/// slot A's push socket of the moment, under `/run`, gone with the boot.
fn by_stick_alone(origin: Origin) -> Expectation {
    let socket = push_socket("a");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "printf '[Socket]\\nListenStream=/run/atomos-broken-push\\n' > \
                 /run/systemd/system/{socket} && systemctl daemon-reload"
            ),
            mends: format!("rm /run/systemd/system/{socket} && systemctl daemon-reload"),
        },
        id: "updates:by_stick_alone".to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec!["bash".to_owned(), "-c".to_owned(), listening_for_nothing()],
        },
    }
}

/// A template a claim asks in the sandbox of: what its instance is started
/// as, and how it ends where what it was asked held.
struct Sandboxed<'a> {
    /// The template's file.
    template: &'a str,
    /// What the drop-in that asks says besides its command: how the
    /// instance is started by hand, without the connection systemd hands it.
    started: &'a str,
    /// What what held ends with, as the unit counts a success.
    held: u8,
}

/// Slot A's writer, standing for both: a oneshot, what held ending as a
/// refusal does -- a success, which the reboot the writer's success starts
/// reads and starts nothing for.
fn the_writer(template: &str) -> Sandboxed<'_> {
    Sandboxed {
        template,
        started: "StandardInput=null\nStandardOutput=journal\n",
        held: TAKE_REFUSED,
    }
}

/// The receiver: started by hand as a oneshot, so that its start ends
/// when what it was asked did, and says how.
const THE_RECEIVER: Sandboxed<'static> = Sandboxed {
    template: RECEIVER,
    started: "Type=oneshot\nStandardInput=null\nStandardOutput=journal\n",
    held: 0,
};

/// The claim `id` that `script` holds in the sandbox of `sandboxed`'s
/// template: an instance of it, `instance` -- each claim's its own --
/// started with its commands replaced by `script`, run by `bash` in the C
/// locale, a drop-in of the claim's own taken away again, passes where its
/// start succeeds. Broken by a drop-in that takes back what the template is
/// confined by, `undone`.
fn in_the_sandbox(
    id: &str,
    (sandboxed, instance, script): (&Sandboxed<'_>, &str, &str),
    undone: &str,
    origin: Origin,
) -> Expectation {
    let Sandboxed {
        template,
        started,
        held,
    } = sandboxed;
    let instance = template.replace("@.", &format!("@{instance}."));
    // The drop-in written as a breaker's is, on the claim's own instance,
    // under a name of its own -- named as the breaker's on the template, it
    // would be read in its place, and the breaker never: started by hand
    // rather than for a connection, it has none to read.
    // What did not hold ends a failure.
    let asked = format!(
        "{started}ExecStart=\nExecStart=/bin/bash -c {}\n",
        // A dollar and a percent sign doubled, as systemd reads one it is
        // not to expand.
        super::quoted(
            &format!("export LC_ALL=C; {{ {script}; }} && exit {held}; exit 1")
                .replace('$', "$$")
                .replace('%', "%%")
        )
    );
    let (dropped, taken) = super::drop_in(
        &instance,
        ASKED_DROP_IN,
        &[(super::Section::Service, &asked)],
    );
    Expectation {
        breaker: super::dropped_in(template, super::Section::Service, undone),
        id: id.to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "bash".to_owned(),
                "-c".to_owned(),
                format!(
                    "{dropped} && systemctl start {instance}; reached=$?; {taken}; exit $reached"
                ),
            ],
        },
    }
}

/// The claim `id` that the unit `unit` -- an instance of `file` where it is
/// a template's -- is confined by each of `lines`, as `systemctl show` says
/// it: broken by a drop-in whose service section takes it back, `undone`.
fn confined(
    id: &str,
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
    Expectation {
        breaker: super::dropped_in(file, super::Section::Service, undone),
        id: id.to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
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
        },
    }
}

/// Where the firmware's variables are on a machine: efivarfs.
const EFIVARS: &str = "/sys/firmware/efi/efivars";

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
/// the variable `file`, is the version `IMAGE_VERSION` names -- counted or
/// not -- in any case: systemd-boot gives an entry's name in small letters,
/// and a version is a moment written in capitals (`atomos-init`'s
/// `slot::version` reads it so), so `updates:slot` failed on every machine
/// (stage 3 of 88c6e7ca, the first boot that reached it). What does not
/// hold, said.
fn selected(file: &str) -> String {
    format!(
        "[ -n \"$IMAGE_VERSION\" ] || {{ echo 'os-release names no IMAGE_VERSION'; exit 1; }}; \
         entry=$({} | tr '[:upper:]' '[:lower:]'); \
         case \"$entry\" in \"atomos_${{IMAGE_VERSION,,}}.efi\"|\"atomos_${{IMAGE_VERSION,,}}+\"*.efi) ;; \
         *) echo \"systemd-boot started $entry, and $IMAGE_VERSION runs\"; exit 1;; esac",
        variable(file)
    )
}

/// What `updates:unpinned` asks, the firmware's variables under `efivars`
/// and the ESP at `esp`: that nothing tells systemd-boot to start an entry
/// by its name rather than the newest version by itself -- no
/// `LoaderEntryOneShot` nor `LoaderEntryDefault` but one empty or naming
/// every version, and no `default` in its `loader.conf` but such a one. A
/// pin left from long ago would keep every version written from being
/// started, or kept; the writer refuses to write while there is one, and
/// this says so on the first version already. What it found, said.
fn unpinned(efivars: &str, esp: &str) -> String {
    format!(
        "for name in LoaderEntryOneShot LoaderEntryDefault; do \
         file={efivars}/$name-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f; \
         [ -e \"$file\" ] || continue; \
         entry=$({}); \
         case \"$entry\" in ''|'*'|'atomos_*') ;; \
         *) echo \"$name names $entry, which the boot loader starts rather than the newest \
         version\"; exit 1;; esac; done; \
         entry=$(sed -n 's/^[[:space:]]*default[[:space:]]*//p' {esp}/loader/loader.conf \
         2>/dev/null | tail -n 1); \
         case \"$entry\" in '*'|'atomos_*') ;; \
         '') ! grep -qs '^[[:space:]]*default' {esp}/loader/loader.conf || \
         {{ echo 'loader.conf names an empty default'; exit 1; }};; \
         *) echo \"loader.conf names $entry as the default, which the boot loader starts \
         rather than the newest version\"; exit 1;; esac",
        variable("$file")
    )
}

/// The claim `updates:unpinned` ([`unpinned`]), on the machine's own: broken
/// by a `loader.conf` that pins the entry chosen last.
fn pinned_to_nothing(origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: "[ ! -e /efi/loader/loader.conf ] && mkdir -p /efi/loader && \
                     echo 'default @saved' > /efi/loader/loader.conf"
                .to_owned(),
            mends: "rm /efi/loader/loader.conf".to_owned(),
        },
        id: "updates:unpinned".to_owned(),
        level: Level::Two,
        origin,
        check: bash(&unpinned(EFIVARS, "/efi")),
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
    os_release: "/etc/os-release",
    bless_boot: "/usr/lib/systemd/systemd-bless-boot",
    esp: "/efi",
    seconds: 120,
};

/// The command that holds where the version booted is marked good, or
/// clean, and its UKI is on the ESP under its own name -- and otherwise says
/// which it found: no version, a boot still counted with the units that
/// failed, a boot marked bad, the program's failure, or the ESP's
/// `EFI/Linux/` without the UKI. Under `timeout`, ten seconds past its wait,
/// which the daemon waits out (testd's `patience_of`).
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
         name of the UKI systemd-boot started\"; exit 1; }}; \
         uki={esp}/EFI/Linux/atomos_$IMAGE_VERSION.efi; \
         deadline=$((SECONDS + {seconds})); \
         while :; do \
         state=$({bless_boot} status) || \
         {{ echo \"{bless_boot} status failed\"; exit 1; }}; \
         [ \"$state\" = indeterminate ] && [ $SECONDS -lt $deadline ] || break; \
         sleep 1; done; \
         case $state in \
         good | clean) ;; \
         indeterminate) echo \"the boot of $IMAGE_VERSION is still counted after {seconds} s: \
         boot-complete.target was not reached; failed: \
         $(systemctl --failed --plain --no-legend 2>&1 | tr '\\n' ' ')\"; exit 1;; \
         *) echo \"{bless_boot} status says the boot of $IMAGE_VERSION is $state\"; exit 1;; \
         esac; \
         [ -f \"$uki\" ] || {{ echo \"the boot is $state, but $uki, the version's UKI under \
         its own name, is not there; {esp}/EFI/Linux holds: \
         $(ls {esp}/EFI/Linux 2>&1 | tr '\\n' ' ')\"; exit 1; }}"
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
/// ([`THE_COMMAND_LINE`]).
fn bash(script: &str) -> Check {
    Check::CommandSucceeds {
        argv: vec![
            "bash".to_owned(),
            "-c".to_owned(),
            format!("{THE_COMMAND_LINE}{script}"),
        ],
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::path::Path;
    use std::process::Command;

    use atomos_brake::class::Class;

    use super::super::{Breaker, Check};
    use super::{
        Asked, Floored, Half, ON_THE_MACHINE, blessed, checks_fall_back_asked, floor_held,
        on_the_machine,
    };
    use crate::schema::update::{FLOOR_INDEX, PROVEN_INDEX, Published};

    /// The version the machine in these tests says it runs.
    const VERSION: &str = "20261213T0900Z";

    /// What the claim of `half` -- `updates:floor` or `updates:recorded`
    /// -- says on a machine that runs `version` and whose TPM's counter
    /// answers `count` and the record beside it `record` -- nothing for an
    /// index that does not answer -- the manifest beside its UKI there where
    /// `proven` says, and the unit that reads the minimum having said
    /// `said`: whether it held, and what it said.
    fn floor_asked(
        (version, half): (&str, Half),
        (count, record): (Option<u64>, Option<u64>),
        (proven, said): (bool, &str),
    ) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let linux = at.join("efi/EFI/Linux");
        std::fs::create_dir_all(&linux).expect("made");
        if proven {
            std::fs::write(linux.join(format!("atomos_{version}.manifest")), b"signed")
                .expect("written");
        }
        let log = at.join("said");
        std::fs::write(&log, said).expect("written");
        let os_release = at.join("os-release");
        std::fs::write(&os_release, format!("ID=debian\nIMAGE_VERSION={version}\n"))
            .expect("written");
        let kept = at.join("counter");
        if let Some(count) = count {
            std::fs::write(&kept, count.to_be_bytes()).expect("written");
        }
        let counted = format!("cat {}", kept.display());
        let written = at.join("record");
        if let Some(record) = record {
            std::fs::write(&written, record.to_be_bytes()).expect("written");
        }
        let recorded = format!("cat {}", written.display());
        let argv = floor_held(&Floored {
            os_release: &os_release.display().to_string(),
            esp: &at.join("efi").display().to_string(),
            counted: &counted,
            recorded: &recorded,
            said: &format!("cat {}", log.display()),
            half,
            seconds: 1,
        });
        let out = Command::new(&argv[0])
            .args(&argv[1..])
            .output()
            .expect("timeout runs");
        let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
        said.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.success(), said)
    }

    /// A machine pushed to (decision 0098) whose vault opens at boot, and
    /// so gives the receiver its key: every claim of the updater's.
    fn receiving() -> crate::schema::Config {
        // A network it provides, which its file names for the receiver;
        // and a vault opened at boot: a project that admits an administrator
        // references the receiver's key in it, so that it opens for
        // something.
        let mut config = crate::recommended::on(
            "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
             vlan: 10\n",
            "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
        )
        .expect("parses");
        config.updates =
            crate::project::machine("gw.atomos.yaml", "updates:\n  reachable_from: [lan]\n")
                .expect("parses")
                .updates;
        config.published = Some(Published {
            project: "office".to_owned(),
            at: crate::error::Location { line: 7, column: 3 },
            administrators: Vec::new(),
            recovery: None,
            brake: atomos_brake::limits::Limits::default(),
        });
        config
    }

    /// What `updates:by_stick_alone` decides where `systemctl` says each
    /// unit's load state as `loaded` names it and `getent` finds the account
    /// where `account`: whether it holds, and what it said.
    fn stick_asked(loaded: &str, account: bool) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        atomos_testkit::executable::write(
            at.join("systemctl"),
            format!("#!/bin/sh\ncase \"$4\" in {loaded}) echo loaded;; *) echo not-found;; esac\n"),
            0o755,
        );
        atomos_testkit::executable::write(
            at.join("getent"),
            format!("#!/bin/sh\nexit {}\n", if account { 0 } else { 2 }),
            0o755,
        );
        let out = Command::new("bash")
            .args(["-c", &super::listening_for_nothing()])
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    at.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .expect("bash runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    #[test]
    fn a_machine_by_stick_alone_is_claimed_to_listen_for_no_push() {
        let source = "users:\n  - name: nick\n    service: false\nupdates:\n  reachable_from: []\nacknowledge:\n  \
                      - warning: updates-by-stick-alone\n    because: a machine nobody reaches\n";
        let mut config = receiving();
        let pushed: Vec<String> = super::derive(&config)
            .into_iter()
            .map(|claim| claim.id)
            .collect();
        assert!(!pushed.contains(&"updates:by_stick_alone".to_owned()));
        assert!(pushed.contains(&"updates:writer".to_owned()));
        let read = crate::project::machine("gw.atomos.yaml", source).expect("parses");
        config.updates = read.updates;
        let claims = super::derive(&config);
        let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "updates:slot",
                "updates:blessed",
                "updates:unpinned",
                "updates:by_stick_alone",
                "updates:floor",
                "updates:checks_ordered",
                "updates:checks_fall_back",
                "updates:recorded",
                "updates:hardware",
                "updates:hardware_secure_boot",
                "updates:hardware_disks",
                "updates:hardware_memory",
                "updates:hardware_confined"
            ]
            .into_iter()
            .map(str::to_owned)
            .chain(Class::ALL.map(|class| format!("updates:brake_{}", class.word())))
            .collect::<Vec<_>>()
        );
        let stick = &claims[3];
        assert_eq!(
            (stick.origin.field.as_str(), stick.origin.line),
            ("updates.reachable_from", Some(5))
        );
        let Breaker::Commands { breaks, mends } = &stick.breaker else {
            panic!("{:?}", stick.breaker);
        };
        assert_eq!(
            breaks,
            "printf '[Socket]\\nListenStream=/run/atomos-broken-push\\n' > \
             /run/systemd/system/atomos-update-push-a.socket && systemctl daemon-reload"
        );
        assert_eq!(
            mends,
            "rm /run/systemd/system/atomos-update-push-a.socket && systemctl daemon-reload"
        );
    }

    #[test]
    #[ignore = "an oracle: needs bash, and the mechanism stage runs it"]
    fn the_stick_claim_holds_where_nothing_listens_for_a_push() {
        assert_eq!(stick_asked("none", false), (true, String::new()));
        assert_eq!(
            stick_asked("atomos-update-report.socket", false),
            (
                false,
                "atomos-update-report.socket is a unit of this machine\n".to_owned()
            )
        );
        assert_eq!(
            stick_asked("none", true),
            (
                false,
                "atomos-receive is an account of this machine\n".to_owned()
            )
        );
    }

    #[test]
    fn the_floor_claims_read_the_tpm_until_the_raise_ended_under_its_timeout() {
        // The review of 2026-12-16 (finding 12): no wait of the claim's
        // own -- the raise's end, or its whole timeout at the most.
        for (half, held) in [(Half::Counter, "$count"), (Half::Record, "$record")] {
            let argv = floor_held(&Floored {
                os_release: "/etc/os-release",
                esp: "/efi",
                counted: &on_the_machine(FLOOR_INDEX),
                recorded: &on_the_machine(PROVEN_INDEX),
                said: "journalctl -b -o cat --no-pager -u atomos-update-floor.service",
                half,
                seconds: 1230,
            });
            assert_eq!(argv[..4], ["timeout", "1240", "bash", "-c"]);
            for asked in [
                "TPM2TOOLS_TCTI=device:/dev/tpmrm0 /usr/bin/tpm2_nvread -C 0x1a70001 -s 8 \
                 0x1a70001",
                "TPM2TOOLS_TCTI=device:/dev/tpmrm0 /usr/bin/tpm2_nvread -C 0x1a70002 -s 8 \
                 0x1a70002",
                "want=$((day - 20454 + 1))",
                &format!("[ \"{held}\" = \"$want\" ] && exit 0"),
                "systemctl show -P InactiveEnterTimestampMonotonic atomos-update-raise.service",
                "systemctl -q is-failed atomos-update-floor.service",
                "[ -z \"$ended\" ] || break",
                "manifest=/efi/EFI/Linux/atomos_$IMAGE_VERSION.manifest",
                "journalctl -b -o cat --no-pager -u atomos-update-floor.service",
            ] {
                assert!(argv[4].contains(asked), "{asked}: {}", argv[4]);
            }
        }
    }

    #[test]
    #[ignore = "an oracle: needs timeout, bash, date, od, tr, cat, systemctl and journalctl, and the mechanism stage runs it"]
    fn the_floor_claim_holds_where_the_counter_is_the_day_of_the_version_that_runs() {
        // 2026-12-13 is the 347th day of 2026: the count 347, and the
        // record beside the counter the same -- each claim holding its own
        // half, whatever the other's.
        let proven = (true, "");
        let counter = (VERSION, Half::Counter);
        let record = (VERSION, Half::Record);
        assert_eq!(
            floor_asked(counter, (Some(347), Some(347)), proven),
            (true, String::new())
        );
        assert_eq!(
            floor_asked(counter, (Some(347), Some(346)), proven),
            (true, String::new())
        );
        assert_eq!(
            floor_asked(record, (Some(346), Some(347)), proven),
            (true, String::new())
        );
        // Its half a day short, a day ahead, or nothing read -- a record
        // written as none among them: said, with the other half.
        let read = |index: Option<u64>| index.map_or("unread".to_owned(), |n| n.to_string());
        for (asked, count, written) in [
            (counter, Some(346), Some(347)),
            (counter, Some(348), Some(347)),
            (counter, None, Some(347)),
            (record, Some(347), Some(346)),
            (record, Some(347), Some(0)),
            (record, Some(347), None),
        ] {
            let (held, said) = floor_asked(asked, (count, written), proven);
            assert!(!held, "{asked:?} {count:?} {written:?}");
            assert!(
                said.contains(&format!(
                    "the TPM's counter is {}, the record of the last version proven beside it \
                     {}, and {VERSION} runs, whose day is the count 347",
                    read(count),
                    read(written)
                )),
                "{said}"
            );
        }
        // No manifest beside the version's UKI: held where the unit said the
        // version is unproven and the minimum not anchored, whatever the
        // counter -- and where it said it of another version, said the
        // minimum anchored, or said nothing, not (decision 0078).
        let unproven = format!(
            "atomos-update: no manifest an administrator signed for {VERSION} lies beside its \
             UKI, at /efi/EFI/Linux/atomos_{VERSION}.manifest, and no version a manifest proves \
             raised this machine's minimum yet\n"
        );
        assert_eq!(
            floor_asked(counter, (Some(1), None), (false, &unproven)),
            (true, String::new())
        );
        assert_eq!(
            floor_asked(record, (Some(1), None), (false, &unproven)),
            (true, String::new())
        );
        let anchored = format!(
            "atomos-update: no manifest an administrator signed for {VERSION} lies beside its \
             UKI, at /efi/EFI/Linux/atomos_{VERSION}.manifest, and this machine's minimum \
             version, of 2026-12-13, was raised by a version a manifest proved\n"
        );
        for said in [
            unproven.replace(VERSION, "20260101T0000Z"),
            anchored,
            String::new(),
        ] {
            let (held, told) = floor_asked(counter, (Some(1), None), (false, &said));
            assert!(!held, "{said}");
            assert!(
                told.contains(&format!("no manifest of {VERSION} lies at "))
                    && told.contains(
                        "did not say the version is unproven and the minimum not anchored"
                    ),
                "{told}"
            );
        }
    }

    /// What the claim `updates:checks_ordered` says where `systemctl`
    /// answers `after` and `requires` for `boot-complete.target`: whether it
    /// held, and what it said.
    fn ordered_asked(after: &str, requires: &str) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let systemctl = directory.path().join("systemctl");
        atomos_testkit::executable::write(
            &systemctl,
            format!(
                "#!/bin/sh\ncase \"$3\" in After) echo \"{after}\";; Requires) echo \"{requires}\";; \
                 esac\n"
            ),
            0o755,
        );
        let out = Command::new("bash")
            .args(["-c", super::CHECKS_ORDERED])
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    directory.path().display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .expect("bash runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    #[test]
    #[ignore = "an oracle: needs sh, od, tr, cp, touch and rm, and the mechanism stage runs it"]
    fn the_record_s_breaker_writes_it_a_day_lower_and_its_mend_writes_it_back() {
        // The review of 2026-12-16 (finding 5): `updates:recorded` broken
        // by the record one day lower, and mended by what it held. The
        // tools stand in for the TPM, an index a file: that the TPM writes
        // it under PCR 7's policy is the swtpm oracle's of atomos-update.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let index = at.join("index");
        std::fs::write(&index, 347u64.to_be_bytes()).expect("written");
        for (tool, script) in [
            (
                "tpm2_nvreadpublic",
                format!("#!/bin/sh\n[ -e {} ]\n", index.display()),
            ),
            (
                "tpm2_nvread",
                format!(
                    "#!/bin/sh\nwhile [ $# -gt 1 ]; do [ \"$1\" = -o ] && cp {} \"$2\"; \
                     shift; done\n",
                    index.display()
                ),
            ),
            (
                "tpm2_nvwrite",
                format!(
                    "#!/bin/sh\ncase \"$*\" in *\"-P pcr:sha256:7 \"*) ;; *) exit 1;; esac\n\
                     while [ $# -gt 1 ]; do [ \"$1\" = -i ] && cp \"$2\" {}; shift; done\n",
                    index.display()
                ),
            ),
        ] {
            atomos_testkit::executable::write(at.join(tool), script, 0o755);
        }
        let claim = super::recorded(crate::expectations::Origin::defaulted("update"));
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            panic!("{:?}", claim.breaker);
        };
        let kept = at.join("kept");
        let renamed = at.join("renamed");
        let instead = at.join("instead");
        // The version's day bound over `os-release`, which a test cannot
        // mount, stood in for by a file made and taken away.
        let here = |command: &str| {
            command
                .replace("/usr/bin/", &format!("{}/", at.display()))
                .replace(super::RENAMED_INSTEAD, &instead.display().to_string())
                .replace(super::RECORD_KEPT, &kept.display().to_string())
                .replace(super::RENAMED, &format!("touch {}", renamed.display()))
                .replace(super::NAMED_AGAIN, &format!("rm {}", renamed.display()))
        };
        let ran = |command: &str| {
            let out = Command::new("sh")
                .args(["-c", &here(command)])
                .output()
                .expect("sh runs");
            assert!(out.status.success(), "{command}: {out:?}");
        };
        ran(breaks);
        assert_eq!(std::fs::read(&index).expect("read"), 346u64.to_be_bytes());
        assert!(!renamed.exists(), "a record there is broken by itself");
        ran(mends);
        assert_eq!(std::fs::read(&index).expect("read"), 347u64.to_be_bytes());
        assert!(!kept.exists(), "the kept record left behind");
        // No record there -- nothing anchored the minimum yet: the version's
        // day broken instead, and put back.
        std::fs::remove_file(&index).expect("removed");
        ran(breaks);
        assert!(renamed.exists() && instead.exists() && !index.exists());
        ran(mends);
        assert!(!renamed.exists() && !instead.exists() && !index.exists());
    }

    #[test]
    #[ignore = "an oracle: needs bash, and the mechanism stage runs it"]
    fn the_ordering_claim_holds_where_the_target_is_after_every_check() {
        assert_eq!(
            ordered_asked(
                "sysinit.target nftables.service atomos-update-floor.service",
                "sysinit.target atomos-update-floor.service nftables.service"
            ),
            (true, String::new())
        );
        let (held, said) = ordered_asked(
            "sysinit.target atomos-update-floor.service",
            "sysinit.target nftables.service atomos-update-floor.service",
        );
        assert!(!held);
        assert!(
            said.contains("requires nftables.service, and is not ordered after it"),
            "{said}"
        );
        // A name that is a part of another's is not taken for it.
        let (held, _) = ordered_asked("sysinit.target-x", "sysinit.target");
        assert!(!held);
        let (held, said) = ordered_asked("sysinit.target", "");
        assert!(!held && said.contains("requires nothing"), "{said}");
    }

    /// What the claim `updates:checks_fall_back` says where `systemctl`
    /// answers `requires` for `boot-complete.target`, and for each unit its
    /// `OnFailure=`, `Restart=` and `RestartMode=` from `units`: whether it
    /// held, and what it said.
    fn fall_back_asked(requires: &str, units: &[(&str, &str, &str, &str)]) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let systemctl = directory.path().join("systemctl");
        let mut answers = format!(
            "#!/bin/sh\ncase \"$3 $4\" in \"Requires boot-complete.target\") echo \"{requires}\";;\n"
        );
        for (unit, on_failure, restart, mode) in units {
            for (property, value) in [
                ("OnFailure", on_failure),
                ("Restart", restart),
                ("RestartMode", mode),
            ] {
                writeln!(answers, "\"{property} {unit}\") echo \"{value}\";;").expect("a string");
            }
        }
        answers.push_str("*) echo \"asked $*\" >&2; exit 1;;\nesac\n");
        atomos_testkit::executable::write(&systemctl, answers, 0o755);
        let out = Command::new("bash")
            .args(["-c", &checks_fall_back_asked()])
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    directory.path().display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .expect("bash runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    #[test]
    #[ignore = "an oracle: needs bash, and the mechanism stage runs it"]
    fn the_fall_back_claim_holds_where_every_check_starts_the_fallback_for_good() {
        let fallback = "atomos-update-fallback.service";
        let floor = ("atomos-update-floor.service", fallback, "no", "normal");
        let ssh = (
            "ssh.service",
            "notify-failure.service atomos-update-fallback.service",
            "on-failure",
            "direct",
        );
        // A target it requires is no check, and asked nothing.
        assert_eq!(
            fall_back_asked(
                "sysinit.target atomos-update-floor.service ssh.service",
                &[floor, ssh]
            ),
            (true, String::new())
        );
        // A check that starts no fallback, or another's of a longer name.
        for on_failure in ["", "atomos-update-fallback.service-x"] {
            let (held, said) = fall_back_asked(
                "ssh.service",
                &[("ssh.service", on_failure, "no", "normal")],
            );
            assert!(!held);
            assert!(
                said.contains("ssh.service, a check of the boot's assessment, does not start"),
                "{said}"
            );
        }
        // One that restarts through the failed state.
        let (held, said) = fall_back_asked(
            "ssh.service",
            &[("ssh.service", fallback, "on-failure", "normal")],
        );
        assert!(!held);
        assert!(
            said.contains("ssh.service restarts (on-failure) through the failed state (normal)"),
            "{said}"
        );
        let (held, said) = fall_back_asked("", &[]);
        assert!(!held && said.contains("requires nothing"), "{said}");
    }

    #[test]
    fn the_blessed_claim_waits_under_a_timeout_the_daemon_waits_out() {
        let argv = blessed(&ON_THE_MACHINE);
        assert_eq!(argv[..4], ["timeout", "130", "bash", "-c"]);
        for asked in [
            "/etc/os-release",
            "/usr/lib/systemd/systemd-bless-boot status",
            "/efi/EFI/Linux/atomos_$IMAGE_VERSION.efi",
            "deadline=$((SECONDS + 120))",
        ] {
            assert!(argv[4].contains(asked), "{asked}: {}", argv[4]);
        }
    }

    /// What the claim says on a machine whose `systemd-bless-boot` answers
    /// `states` in turn -- `fails` for one that fails -- and whose ESP's
    /// `EFI/Linux/` holds `on_the_esp`: whether it held, and what it said.
    fn asked(states: &[&str], on_the_esp: &[&str], version: bool) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let os_release = at.join("os-release");
        let line = if version {
            format!("IMAGE_VERSION={VERSION}\n")
        } else {
            String::new()
        };
        std::fs::write(&os_release, format!("ID=debian\n{line}")).expect("written");
        // A stand-in that answers the next of `states` each time it is run.
        let answers = states.join("\n") + "\n";
        std::fs::write(at.join("answers"), answers).expect("written");
        let bless_boot = at.join("systemd-bless-boot");
        atomos_testkit::executable::write(
            &bless_boot,
            format!(
                "#!/bin/sh\n\
                 state=$(head -n 1 {answers})\n\
                 [ \"$(wc -l < {answers})\" -gt 1 ] && sed -i 1d {answers}\n\
                 [ \"$state\" = fails ] && {{ echo 'Failed to read LoaderBootCountPath' >&2; \
                 exit 1; }}\n\
                 echo \"$state\"\n",
                answers = at.join("answers").display()
            ),
            0o755,
        );
        let esp = at.join("esp");
        std::fs::create_dir_all(esp.join("EFI/Linux")).expect("an ESP");
        for name in on_the_esp {
            std::fs::write(esp.join("EFI/Linux").join(name), b"MZ").expect("written");
        }
        let text = |path: &Path| path.display().to_string();
        let argv = blessed(&Asked {
            os_release: &text(&os_release),
            bless_boot: &text(&bless_boot),
            esp: &text(&esp),
            seconds: 2,
        });
        let out = Command::new(&argv[0])
            .args(&argv[1..])
            .output()
            .expect("timeout runs");
        let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
        said.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.success(), said)
    }

    #[test]
    #[ignore = "an oracle: needs bash, timeout, sh, head, wc, sed, ls and tr, and the mechanism stage runs it"]
    fn the_blessed_claim_holds_where_the_boot_is_good_or_clean_and_its_uki_is_named_for_it() {
        let named = format!("atomos_{VERSION}.efi");
        // Installed, which nothing counted: clean.
        assert_eq!(asked(&["clean"], &[&named], true), (true, String::new()));
        // Updated, its boots counted, and marked good while the claim waits.
        assert_eq!(
            asked(&["indeterminate", "good"], &[&named], true),
            (true, String::new())
        );
    }

    #[test]
    #[ignore = "an oracle: needs bash, timeout, sh, head, wc, sed, ls and tr, and the mechanism stage runs it"]
    fn the_blessed_claim_says_which_state_or_file_it_found_where_it_does_not_hold() {
        let named = format!("atomos_{VERSION}.efi");
        let counted = format!("atomos_{VERSION}+2-1.efi");
        for (states, on_the_esp, version, says) in [
            // A boot still counted when the wait is over.
            (
                &["indeterminate"][..],
                &[counted.as_str()][..],
                true,
                format!("the boot of {VERSION} is still counted after 2 s"),
            ),
            // One counted and marked bad.
            (
                &["bad"],
                &[],
                true,
                format!("status says the boot of {VERSION} is bad"),
            ),
            // The program that says it, failing: its own words, and that.
            (&["fails"], &[], true, "status failed".to_owned()),
            // Clean, as a boot that started the UKI at the fallback path
            // is: no UKI under its own name on the ESP it started from.
            (
                &["clean"],
                &[],
                true,
                format!("atomos_{VERSION}.efi, the version's UKI under its own name, is not there"),
            ),
            // Clean, but the UKI renamed as one with no tries left: the
            // breaker's.
            (
                &["clean"],
                &[format!("atomos_{VERSION}+0-3.efi").as_str()][..],
                true,
                format!("holds: atomos_{VERSION}+0-3.efi"),
            ),
            // No version at all.
            (
                &["good"],
                &[named.as_str()][..],
                false,
                "names no IMAGE_VERSION".to_owned(),
            ),
        ] {
            let (held, said) = asked(states, on_the_esp, version);
            assert!(!held, "{states:?} held");
            assert!(said.contains(&says), "{states:?}: {said}");
        }
        let (_, said) = asked(&["fails"], &[], true);
        assert!(
            said.contains("Failed to read LoaderBootCountPath"),
            "{said}"
        );
    }

    #[test]
    #[ignore = "an oracle: needs bash, cat, tail and tr, and the mechanism stage runs it"]
    fn the_entry_started_is_the_version_named_in_whatever_case_it_is_given() {
        // systemd-boot names the entry in small letters; the version is
        // written in capitals. The entry of another version, or of none,
        // is not it.
        let temporary = tempfile::tempdir().expect("a directory");
        let file = temporary.path().join("LoaderEntrySelected-4a67b082");
        let path = file.display().to_string();
        let held = |entry: &str, version: &str| {
            let mut variable = vec![6, 0, 0, 0];
            for unit in entry.encode_utf16().chain([0]) {
                variable.extend_from_slice(&unit.to_le_bytes());
            }
            std::fs::write(&file, variable).expect("written");
            Command::new("bash")
                .args(["-c", &super::selected(&path)])
                .env("IMAGE_VERSION", version)
                .status()
                .expect("bash runs")
                .success()
        };
        for entry in [
            "atomos_20261214t0900z.efi",
            "atomos_20261214T0900Z.efi",
            "atomos_20261214t0900z+2-1.efi",
        ] {
            assert!(held(entry, "20261214T0900Z"), "{entry}");
        }
        for (entry, version) in [
            ("atomos_20261213t0900z.efi", "20261214T0900Z"),
            ("other.efi", "20261214T0900Z"),
            ("atomos_20261214t0900z.efi", ""),
        ] {
            assert!(!held(entry, version), "{entry} {version}");
        }
        // What does not hold, said: the entry started beside the version.
        held("atomos_20261213t0900z.efi", "20261214T0900Z");
        let said = Command::new("bash")
            .args(["-c", &super::selected(&path)])
            .env("IMAGE_VERSION", "20261214T0900Z")
            .output()
            .expect("bash runs");
        assert_eq!(
            String::from_utf8_lossy(&said.stdout),
            "systemd-boot started atomos_20261213t0900z.efi, and 20261214T0900Z runs\n"
        );
    }

    #[test]
    #[ignore = "an oracle: needs bash, cat, tail and tr, and the mechanism stage runs it"]
    fn a_firmware_variable_is_read_whole_and_cut_in_a_pipe() {
        // efivarfs refuses a seek (Linux 6.12, `ESPIPE`): `tail` handed the
        // file seeks past its four bytes of attributes and fails, as
        // `updates:slot` did on every machine in stage 3. The file is read
        // whole by `cat`, and only the pipe is cut.
        let temporary = tempfile::tempdir().expect("a directory");
        let file = temporary.path().join("LoaderEntrySelected-4a67b082");
        let mut held = vec![6, 0, 0, 0];
        for unit in "atomos_20261214T0900Z+2-1.efi".encode_utf16().chain([0]) {
            held.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&file, held).expect("written");
        let path = file.display().to_string();
        let script = super::variable(&path);
        assert!(
            script.starts_with(&format!("cat \"{path}\" | ")),
            "{script}"
        );
        let out = Command::new("bash")
            .args(["-c", &script])
            .output()
            .expect("bash runs");
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "atomos_20261214T0900Z+2-1.efi"
        );
    }

    /// What `updates:unpinned` says, asked of `variables` -- each by its
    /// name, with what it holds -- and of a `loader.conf` holding `conf`:
    /// whether it holds, and what it said.
    fn pinned(variables: &[(&str, &str)], conf: Option<&str>) -> (bool, String) {
        let temporary = tempfile::tempdir().expect("a directory");
        let (efivars, esp) = (temporary.path().join("vars"), temporary.path().join("esp"));
        std::fs::create_dir_all(&efivars).expect("made");
        std::fs::create_dir_all(esp.join("loader")).expect("made");
        for (name, entry) in variables {
            let mut held = vec![7, 0, 0, 0];
            for unit in entry.encode_utf16().chain([0]) {
                held.extend_from_slice(&unit.to_le_bytes());
            }
            std::fs::write(
                efivars.join(format!("{name}-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f")),
                held,
            )
            .expect("written");
        }
        if let Some(conf) = conf {
            std::fs::write(esp.join("loader/loader.conf"), conf).expect("written");
        }
        let text = |path: &Path| path.display().to_string();
        let out = Command::new("bash")
            .args(["-c", &super::unpinned(&text(&efivars), &text(&esp))])
            .output()
            .expect("bash runs");
        let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
        said.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.success(), said)
    }

    #[test]
    #[ignore = "an oracle: needs bash, tail, tr, sed and grep, and the mechanism stage runs it"]
    fn the_unpinned_claim_fails_where_the_boot_loader_is_told_to_start_an_entry() {
        // Nothing named, or the newest version by itself: holds.
        for (variables, conf) in [
            (&[][..], None),
            (&[("LoaderEntryDefault", "")][..], Some("timeout 3\n")),
            (
                &[("LoaderEntryDefault", "atomos_*")][..],
                Some("default atomos_*\n"),
            ),
            (&[("LoaderEntryOneShot", "*")][..], Some("default *\n")),
        ] {
            assert_eq!(
                pinned(variables, conf),
                (true, String::new()),
                "{variables:?} {conf:?}"
            );
        }
        // A version's entry, or anything else, named: fails, and says what.
        for (variables, conf, says) in [
            (
                &[("LoaderEntryDefault", "atomos_20261201T0800Z.efi")][..],
                None,
                "LoaderEntryDefault names atomos_20261201T0800Z.efi",
            ),
            (
                &[("LoaderEntryOneShot", "windows.conf")][..],
                None,
                "LoaderEntryOneShot names windows.conf",
            ),
            (
                &[][..],
                Some("default @saved\n"),
                "names @saved as the default",
            ),
            (&[][..], Some("default\n"), "names an empty default"),
        ] {
            let (held, said) = pinned(variables, conf);
            assert!(!held, "{variables:?} {conf:?} held");
            assert!(said.contains(says), "{said}");
        }
    }

    #[test]
    fn each_class_of_the_brake_is_claimed_of_the_image_from_its_own_field() {
        // Every class of the catalogue, by its word, under the block.
        for (&(class, field, together), listed) in super::BRAKE_FIELDS.iter().zip(Class::ALL) {
            assert_eq!(class, listed);
            assert_eq!(field, format!("brake.{}", class.word()));
            assert_eq!(together, format!("brake.project.{}", class.word()));
        }
        let mut config = crate::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
        config.brake = Some(
            serde_saphyr::from_str("\n\ndeletions: [3/h, 7/d]\nproject:\n  publications: [9/h]\n")
                .expect("it reads"),
        );
        let limits = crate::schema::brake::limits("p", config.brake.as_ref()).expect("limits");
        let claims = super::braked(&config, &limits);
        assert_eq!(claims.len(), Class::ALL.len());
        let deletions = claims
            .iter()
            .find(|claim| claim.id == "updates:brake_deletions")
            .expect("claimed");
        assert_eq!(
            (deletions.origin.field.as_str(), deletions.origin.line),
            ("brake.deletions", Some(3))
        );
        assert_eq!(
            deletions.check,
            Check::FileContains {
                path: "/etc/atomos/brake".to_owned(),
                needle: "deletions 3 7 20 40\n".to_owned(),
            }
        );
        assert_eq!(deletions.breaker, Breaker::OfItsKind);
        // The project's limit alone written: from its own field.
        let publications = claims
            .iter()
            .find(|claim| claim.id == "updates:brake_publications")
            .expect("claimed");
        assert_eq!(
            (publications.origin.field.as_str(), publications.origin.line),
            ("brake.project.publications", Some(5))
        );
        // A class the block says nothing of: atomos's default, defaulted.
        let grants = &claims[0];
        assert_eq!(grants.id, "updates:brake_administrator_grants");
        assert_eq!(
            (grants.origin.field.as_str(), grants.origin.line),
            ("brake.administrator_grants", None)
        );
        assert_eq!(
            grants.check,
            Check::FileContains {
                path: "/etc/atomos/brake".to_owned(),
                needle: "administrator_grants 3 5 6 10\n".to_owned(),
            }
        );
        // Each needle a whole line of what the build writes.
        let written = limits.text();
        for claim in &claims {
            let Check::FileContains { needle, .. } = &claim.check else {
                panic!("{:?}", claim.check);
            };
            assert!(
                written.lines().any(|line| format!("{line}\n") == *needle),
                "{needle}"
            );
        }
    }

    #[test]
    fn a_machine_that_takes_updates_claims_its_writer_confined() {
        let mut config = crate::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
        let ids = |config: &crate::schema::Config| -> Vec<String> {
            super::derive(config)
                .into_iter()
                .map(|claim| claim.id)
                .collect()
        };
        assert_eq!(
            ids(&config),
            ["updates:slot", "updates:blessed", "updates:unpinned"]
        );
        // Pushed to, on no network and its vault opened by nothing at boot:
        // no receiver, and so nothing of a push's (M8.4) -- the minimum and
        // the fallback alone, and nothing listening, claimed.
        config.published = Some(Published {
            project: "office".to_owned(),
            at: crate::error::Location { line: 7, column: 3 },
            administrators: Vec::new(),
            recovery: None,
            brake: atomos_brake::limits::Limits::default(),
        });
        assert_eq!(
            ids(&config),
            [
                "updates:slot",
                "updates:blessed",
                "updates:unpinned",
                "updates:by_stick_alone",
                "updates:floor",
                "updates:checks_ordered",
                "updates:checks_fall_back",
                "updates:recorded",
                "updates:hardware",
                "updates:hardware_secure_boot",
                "updates:hardware_disks",
                "updates:hardware_memory",
                "updates:hardware_confined"
            ]
            .into_iter()
            .map(str::to_owned)
            .chain(Class::ALL.map(|class| format!("updates:brake_{}", class.word())))
            .collect::<Vec<_>>()
        );
        let claims = super::derive(&receiving());
        let writer = &claims[3];
        assert_eq!(writer.id, "updates:writer");
        assert_eq!(writer.origin.field, "administrators");
        assert_eq!(writer.origin.line, Some(7));
        let Breaker::Commands { breaks, mends } = &writer.breaker else {
            panic!("{:?}", writer.breaker);
        };
        // Its drop-in, written as every breaker's is, takes the namespace
        // back.
        assert!(
            breaks
                .starts_with("mkdir -p '/run/systemd/system/atomos-update-push-a@.service.d' && "),
            "{breaks}"
        );
        assert!(breaks.contains("PrivateNetwork=no\n' > "), "{breaks}");
        assert_eq!(
            mends,
            "rm '/run/systemd/system/atomos-update-push-a@.service.d'/atomos-broken.conf && \
             systemctl daemon-reload"
        );
        let Check::CommandSucceeds { argv } = &writer.check else {
            panic!("{:?}", writer.check);
        };
        assert!(
            argv[2].contains(
                "--property=PrivateNetwork,RestrictAddressFamilies,DevicePolicy,DeviceAllow \
                 atomos-update-push-a@claim.service | sort"
            ),
            "{}",
            argv[2]
        );
        assert!(
            argv[2].contains(
                "DevicePolicy=closed\\nDeviceAllow=char-rtc r\\n\
                 DeviceAllow=/dev/disk/atomos/a rw\\nDeviceAllow=/dev/disk/atomos/a-verity rw\\n"
            ),
            "{}",
            argv[2]
        );
        assert_eq!(claims.len(), 24 + Class::ALL.len());
    }

    #[test]
    fn the_writer_is_claimed_unreached_in_its_own_sandbox() {
        let config = receiving();
        let claims = super::derive(&config);
        // What reaches, asked in the writer's own sandbox: started with its
        // commands replaced, and the drop-in taken away whatever came of it.
        let unreached = &claims[4];
        assert_eq!(unreached.id, "updates:writer_unreached");
        let Check::CommandSucceeds { argv } = &unreached.check else {
            panic!("{:?}", unreached.check);
        };
        let script = &argv[2];
        assert!(
            script.starts_with(
                "mkdir -p '/run/systemd/system/atomos-update-push-a@claim.service.d' && printf \
                 %s "
            ),
            "{script}"
        );
        // Started by hand, with no connection to read or answer on.
        assert!(
            script.contains("StandardInput=null\nStandardOutput=journal\nExecStart=\n"),
            "{script}"
        );
        // Each dollar doubled, as systemd reads one it is not to expand;
        // what held ends as a refusal does, which reboots nothing.
        assert!(script.contains("\"$$(find /run -type s)\""), "{script}");
        assert!(script.contains("; } && exit 3; exit 1"), "{script}");
        assert!(
            script.ends_with(
                "systemctl start atomos-update-push-a@claim.service; reached=$?; rm \
                 '/run/systemd/system/atomos-update-push-a@claim.service.d'/atomos-asked.conf \
                 && systemctl daemon-reload; exit $reached"
            ),
            "{script}"
        );
        // Not named as the breaker's drop-in on the template: systemd reads
        // the instance's alone of two named alike, and the breaker, unread,
        // broke nothing (the QEMU boot of 2026-12-16).
        assert!(!script.contains("atomos-broken.conf"), "{script}");
        let Breaker::Commands { breaks, .. } = &unreached.breaker else {
            panic!("{:?}", unreached.breaker);
        };
        assert!(breaks.contains("TemporaryFileSystem=\n"), "{breaks}");
        assert!(
            breaks.starts_with("mkdir -p '/run/systemd/system/atomos-update-push-a@.service.d'"),
            "{breaks}"
        );
    }

    /// What `updates:units` says on a machine whose `systemctl` says what
    /// systemd 257 says -- each writer's instance requiring its template's
    /// slice, a name with backslashes, which it quotes for the shell -- and
    /// knows the units `loaded` alone: whether it held, and what it said.
    fn units_asked(loaded: &[&str]) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let known = at.join("loaded");
        std::fs::write(&known, loaded.join("\n") + "\n").expect("written");
        atomos_testkit::executable::write(
            at.join("systemctl"),
            format!(
                "#!/bin/sh\n\
                 [ \"$1 $2\" = 'show -P' ] || exit 2\n\
                 case $3 in\n\
                 Requires) case $4 in\n\
                 atomos-update-push-a@*) echo '\"system-atomos\\\\x2dupdate\\\\x2dpush\\\\x2da.slice\" \
                 sysinit.target';;\n\
                 *) echo sysinit.target;;\n\
                 esac;;\n\
                 Wants) echo;;\n\
                 LoadState) if grep -qxF -- \"$4\" {known}; then echo loaded; \
                 else echo not-found; fi;;\n\
                 *) exit 2;;\n\
                 esac\n",
                known = known.display()
            ),
            0o755,
        );
        let chronyc = at.join("chronyc");
        atomos_testkit::executable::write(&chronyc, "#!/bin/sh\nexit 0\n", 0o755);
        let path = format!(
            "{}:{}",
            at.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let out = Command::new("bash")
            .args(["-c", &super::resolved(&chronyc.display().to_string())])
            .env("PATH", path)
            .output()
            .expect("bash runs");
        let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
        said.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.success(), said)
    }

    #[test]
    #[ignore = "an oracle: needs bash, sh and grep, and the mechanism stage runs it"]
    fn the_units_claim_reads_a_quoted_name_as_the_unit_it_names() {
        // Every unit there, the slice among them, which systemd quotes:
        // holds -- read word by word, its quotes and doubled backslashes
        // were taken for the name, which no unit has (stage 3 at 0ee0371e).
        let mut loaded = vec![
            "atomos-update-receive.socket",
            "atomos-update-receive@claim.service",
            "atomos-update-report.socket",
            "atomos-update-fallback.timer",
            "atomos-update-fallback.service",
            "atomos-update-floor.service",
            "atomos-update-raise.service",
            "atomos-update-hardware.service",
            "atomos-update-brake-clock.service",
            "atomos-update-push-a.socket",
            "atomos-update-push-b.socket",
            "atomos-update-push-a@claim.service",
            "atomos-update-push-b@claim.service",
            "atomos-update-reboot@atomos-update-push-a-claim.service",
            "atomos-update-reboot@atomos-update-push-b-claim.service",
            "sysinit.target",
            "system-atomos\\x2dupdate\\x2dpush\\x2da.slice",
        ];
        assert_eq!(units_asked(&loaded), (true, String::new()));
        // The slice gone: fails, and says which unit needs which.
        loaded.pop();
        let (held, said) = units_asked(&loaded);
        assert!(!held, "{said}");
        assert_eq!(
            said,
            "atomos-update-push-a@claim.service needs \
             system-atomos\\x2dupdate\\x2dpush\\x2da.slice, which is not-found\n"
        );
    }

    #[test]
    fn every_check_is_claimed_to_start_the_fallback_where_it_fails_for_good() {
        let config = receiving();
        let claims = super::derive(&config);
        // Broken by a requirement of a unit that starts none, ordered
        // after it, so that the ordering claim's breaker is not this one.
        let falls_back = &claims[10];
        assert_eq!(falls_back.id, "updates:checks_fall_back");
        let Check::CommandSucceeds { argv } = &falls_back.check else {
            panic!("{:?}", falls_back.check);
        };
        assert_eq!(argv[..4], ["timeout", "30", "bash", "-c"]);
        assert!(
            argv[4].contains("systemctl show -P OnFailure \"$unit\"")
                && argv[4].contains("*\" atomos-update-fallback.service \"*"),
            "{}",
            argv[4]
        );
        let Breaker::Commands { breaks, .. } = &falls_back.breaker else {
            panic!("{:?}", falls_back.breaker);
        };
        assert!(
            breaks.contains("boot-complete.target.d")
                && breaks.contains("Requires=systemd-journald.service")
                && breaks.contains("After=systemd-journald.service"),
            "{breaks}"
        );
    }

    #[test]
    fn the_writer_is_claimed_alone_and_dev_read_only_in_its_own_sandbox() {
        let config = receiving();
        let claims = super::derive(&config);
        // Alone in its PID namespace, /dev read-only, and the clock chrony
        // set seen: each asked in an instance of its own, each broken by
        // taking back what holds it.
        for (claim, id, instance, asked, undone) in [
            (
                &claims[5],
                "updates:writer_alone",
                "alone",
                "[ $$$$ = 1 ] && ! kill -s 0 -- -1 2>/dev/null",
                "PrivatePIDs=no\n",
            ),
            (
                &claims[6],
                "updates:writer_dev_read_only",
                "dev",
                "for at in /dev /dev/disk; do [ ! -w $$at ] || { echo \"$$at is writable to the \
                 writer\" >&2; exit 1; }; done",
                "BindReadOnlyPaths=\n",
            ),
            (
                &claims[7],
                "updates:writer_clock",
                "clock",
                "[ -e /run/atomos-update-clock/synchronised ] || { echo \"the writer sees no \
                 clock chrony set\" >&2; exit 1; }",
                "BindReadOnlyPaths=\n",
            ),
        ] {
            assert_eq!(claim.id, id);
            let Check::CommandSucceeds { argv } = &claim.check else {
                panic!("{:?}", claim.check);
            };
            assert!(
                argv[2].contains(&format!("atomos-update-push-a@{instance}.service.d")),
                "{}",
                argv[2]
            );
            assert!(argv[2].contains(asked), "{}", argv[2]);
            let Breaker::Commands { breaks, .. } = &claim.breaker else {
                panic!("{:?}", claim.breaker);
            };
            assert!(breaks.contains(undone), "{breaks}");
        }
        // Every unit of the updater's, and what each needs, loaded; and
        // the writer's question of the clock answered, under a timeout the
        // daemon waits out.
        // The minimum the TPM holds, the day of the version that runs,
        // broken by a version of the epoch's day bound over os-release.
        let floor = &claims[8];
        assert_eq!(floor.id, "updates:floor");
        let Breaker::Commands { breaks, mends } = &floor.breaker else {
            panic!("{:?}", floor.breaker);
        };
        assert!(
            breaks.contains("IMAGE_VERSION=20260101T0000Z")
                && breaks.contains("mount --bind /run/atomos-broken-os-release /etc/os-release"),
            "{breaks}"
        );
        assert!(mends.starts_with("umount /etc/os-release"), "{mends}");
        // Every check of the boot's assessment ordered before the target,
        // broken by a requirement of a unit that orders nothing by itself.
        let ordered = &claims[9];
        assert_eq!(ordered.id, "updates:checks_ordered");
        let Check::CommandSucceeds { argv } = &ordered.check else {
            panic!("{:?}", ordered.check);
        };
        assert_eq!(argv[..4], ["timeout", "30", "bash", "-c"]);
        let Breaker::Commands { breaks, .. } = &ordered.breaker else {
            panic!("{:?}", ordered.breaker);
        };
        assert!(
            breaks.contains("boot-complete.target.d")
                && breaks.contains("Requires=systemd-journald.service"),
            "{breaks}"
        );
    }

    #[test]
    fn the_record_is_claimed_and_broken_whichever_way_it_holds() {
        let claims = super::derive(&receiving());
        // The record beside the counter, a claim of its own, broken by the
        // record written a day lower under this start's policy, and mended
        // by what it held written back (the review of 2026-12-16, finding
        // 5).
        // And a claim for each class of the velocity brake after it.
        assert_eq!(claims.len(), 24 + Class::ALL.len());
        let recorded = &claims[18];
        assert_eq!(recorded.id, "updates:recorded");
        let Check::CommandSucceeds { argv } = &recorded.check else {
            panic!("{:?}", recorded.check);
        };
        assert_eq!(argv[..4], ["timeout", "1240", "bash", "-c"]);
        assert!(
            argv[4].contains("[ \"$record\" = \"$want\" ] && exit 0"),
            "{}",
            argv[4]
        );
        let Breaker::Commands { breaks, mends } = &recorded.breaker else {
            panic!("{:?}", recorded.breaker);
        };
        // Where no record is there, the version's day, as `updates:floor`'s.
        assert!(
            breaks.starts_with(
                "if TPM2TOOLS_TCTI=device:/dev/tpmrm0 /usr/bin/tpm2_nvreadpublic 0x1a70002 > \
                 /dev/null 2>&1; then "
            ),
            "{breaks}"
        );
        for asked in [
            "/usr/bin/tpm2_nvread -C 0x1a70002 -s 8 -o /run/atomos-broken-record 0x1a70002",
            "- 1))",
            "/usr/bin/tpm2_nvwrite -C 0x1a70002 -P pcr:sha256:7 -i \
             /run/atomos-broken-record.lowered 0x1a70002",
            "; else sed 's/^IMAGE_VERSION=.*/IMAGE_VERSION=20260101T0000Z/'",
            "&& touch /run/atomos-broken-record.renamed; fi",
        ] {
            assert!(breaks.contains(asked), "{asked}: {breaks}");
        }
        assert_eq!(
            mends,
            "if [ -e /run/atomos-broken-record.renamed ]; then rm \
             /run/atomos-broken-record.renamed && umount /etc/os-release && rm \
             /run/atomos-broken-os-release; else TPM2TOOLS_TCTI=device:/dev/tpmrm0 \
             /usr/bin/tpm2_nvwrite -C 0x1a70002 -P pcr:sha256:7 -i /run/atomos-broken-record \
             0x1a70002 && rm -f /run/atomos-broken-record; fi"
        );
    }

    #[test]
    fn every_unit_of_the_updater_s_and_what_it_needs_is_claimed_loaded() {
        let config = receiving();
        let claims = super::derive(&config);
        let units = &claims[17];
        assert_eq!(units.id, "updates:units");
        let Check::CommandSucceeds { argv } = &units.check else {
            panic!("{:?}", units.check);
        };
        assert_eq!(argv[..4], ["timeout", "150", "bash", "-c"]);
        assert!(
            argv[4].starts_with(
                "for unit in atomos-update-receive.socket atomos-update-report.socket \
                 atomos-update-fallback.timer atomos-update-fallback.service \
                 atomos-update-floor.service atomos-update-raise.service \
                 atomos-update-hardware.service atomos-update-brake-clock.service \
                 atomos-update-receive@claim.service atomos-update-push-a.socket \
                 atomos-update-push-b.socket atomos-update-push-a@claim.service \
                 atomos-update-push-b@claim.service \
                 atomos-update-reboot@atomos-update-push-a-claim.service \
                 atomos-update-reboot@atomos-update-push-b-claim.service; do "
            ),
            "{}",
            argv[4]
        );
        // A name systemd quotes for the shell read back by the shell, as it
        // is (the oracle above).
        assert!(
            argv[4].contains("do eval \"set -- \\\"\\$unit\\\" $(systemctl show -P Requires "),
            "{}",
            argv[4]
        );
        assert!(
            argv[4].contains("chronyc -n waitsync 12 1 0 10"),
            "{}",
            argv[4]
        );
        let Breaker::Commands { breaks, .. } = &units.breaker else {
            panic!("{:?}", units.breaker);
        };
        assert!(
            breaks.contains("atomos-update-report.socket.d")
                && breaks.contains("Requires=atomos-update-nothing.service"),
            "{breaks}"
        );
    }

    #[test]
    fn the_receiver_is_claimed_confined_and_the_sockets_it_hands_on_to_its_alone() {
        let claims = super::derive(&receiving());
        let receiver = &claims[11];
        assert_eq!(receiver.id, "updates:receiver");
        assert_eq!(receiver.origin.field, "administrators");
        let Check::CommandSucceeds { argv } = &receiver.check else {
            panic!("{:?}", receiver.check);
        };
        assert!(
            argv[2].contains(" atomos-update-receive@claim.service | sort"),
            "{}",
            argv[2]
        );
        for line in super::RECEIVER_CONFINED {
            assert!(argv[2].contains(line), "{line}: {}", argv[2]);
        }
        let Breaker::Commands { breaks, .. } = &receiver.breaker else {
            panic!("{:?}", receiver.breaker);
        };
        assert!(
            breaks.starts_with("mkdir -p '/run/systemd/system/atomos-update-receive@.service.d'")
                && breaks.contains("PrivateNetwork=no\n"),
            "{breaks}"
        );
        let reached = &claims[12];
        assert_eq!(reached.id, "updates:receive_reached");
        let Check::CommandSucceeds { argv } = &reached.check else {
            panic!("{:?}", reached.check);
        };
        assert!(
            argv[2].contains(
                "for at in /run/atomos-update/push-a /run/atomos-update/push-b \
                 /run/atomos-update/report; do "
            ),
            "{}",
            argv[2]
        );
        let Breaker::Commands { breaks, mends } = &reached.breaker else {
            panic!("{:?}", reached.breaker);
        };
        assert!(
            breaks.contains("atomos-update-report.socket.d")
                && breaks.contains("SocketUser=root\n")
                && breaks.ends_with("systemctl restart atomos-update-report.socket"),
            "{breaks}"
        );
        assert!(
            mends.ends_with("systemctl restart atomos-update-report.socket"),
            "{mends}"
        );
    }

    /// What `updates:receive_reached` says where `stat` says `said` of
    /// each socket: whether it held, and what it said.
    fn reached_asked(said: &str) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        atomos_testkit::executable::write(
            at.join("stat"),
            format!(
                "#!/bin/sh
echo '{said}'
"
            ),
            0o755,
        );
        let claims = super::derive(&receiving());
        let Check::CommandSucceeds { argv } = &claims[12].check else {
            panic!("{:?}", claims[12].check);
        };
        let out = Command::new(&argv[0])
            .args(&argv[1..])
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    at.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .expect("bash runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    #[test]
    fn the_receiver_is_claimed_powerless_unnetworked_and_unix_alone_in_its_own_sandbox() {
        let claims = super::derive(&receiving());
        for (claim, id, instance, undone) in [
            (
                &claims[13],
                "updates:receiver_powerless",
                "powerless",
                "CapabilityBoundingSet=CAP_NET_RAW\nAmbientCapabilities=CAP_NET_RAW\n",
            ),
            (
                &claims[14],
                "updates:receiver_unnetworked",
                "unnetworked",
                "PrivateNetwork=no\n",
            ),
            (
                &claims[15],
                "updates:receiver_unix_alone",
                "unix",
                "RestrictAddressFamilies=\n",
            ),
            (
                &claims[16],
                "updates:receiver_sees_its_sockets",
                "sockets",
                "TemporaryFileSystem=\n",
            ),
        ] {
            assert_eq!(claim.id, id);
            assert_eq!(claim.origin.field, "administrators");
            let Check::CommandSucceeds { argv } = &claim.check else {
                panic!("{:?}", claim.check);
            };
            // Its own instance, started by hand as a oneshot whose start
            // ends with what it was asked, held ending 0; its percent signs
            // and dollars doubled for systemd; its drop-in named apart from
            // the breaker's, and taken away whatever came of it.
            let drop_in = format!("/run/systemd/system/atomos-update-receive@{instance}.service.d");
            for asked in [
                format!("mkdir -p '{drop_in}'"),
                "Type=oneshot\nStandardInput=null\nStandardOutput=journal\nExecStart=\n\
                 ExecStart=/bin/bash -c "
                    .to_owned(),
                "export LC_ALL=C; { ".to_owned(),
                "&& exit 0; exit 1".to_owned(),
                format!("systemctl start atomos-update-receive@{instance}.service; reached=$?"),
                format!("rm '{drop_in}'/atomos-asked.conf"),
            ] {
                assert!(argv[2].contains(&asked), "{asked}: {}", argv[2]);
            }
            let Breaker::Commands { breaks, .. } = &claim.breaker else {
                panic!("{:?}", claim.breaker);
            };
            assert!(
                breaks
                    .starts_with("mkdir -p '/run/systemd/system/atomos-update-receive@.service.d'")
                    && breaks.contains(undone)
                    && breaks.contains("atomos-broken.conf"),
                "{breaks}"
            );
        }
        let Check::CommandSucceeds { argv } = &claims[14].check else {
            panic!("{:?}", claims[14].check);
        };
        assert!(argv[2].contains("${name%%%%:*}"), "{}", argv[2]);
        let Check::CommandSucceeds { argv } = &claims[16].check else {
            panic!("{:?}", claims[16].check);
        };
        assert!(
            argv[2].contains(
                "= \"/run/atomos-update/push-a /run/atomos-update/push-b \
                 /run/atomos-update/report \" ]"
            ),
            "{}",
            argv[2]
        );
    }

    /// What `script` -- one a claim asks in the receiver's sandbox -- says
    /// run by `bash` here, under `wrapper` where there is one: whether it
    /// held, and what it said.
    fn asked_here(script: &str, wrapper: &[&str]) -> (bool, String) {
        let mut argv: Vec<&str> = wrapper.to_vec();
        argv.extend(["bash", "-c", script]);
        let out = Command::new(argv[0])
            .args(&argv[1..])
            .env("LC_ALL", "C")
            .output()
            .expect("bash runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    #[test]
    #[ignore = "an oracle: needs bash, grep, find, sort, tr, unshare and mount, and the mechanism stage runs it"]
    fn the_receiver_s_sandbox_claims_hold_in_such_a_sandbox_and_bite_outside_it() {
        // A process of an account's with no capability: powerless.
        assert_eq!(asked_here(super::POWERLESS, &[]), (true, String::new()));
        // In a network namespace of its own, its loopback alone; on this
        // machine's network, its interfaces said.
        assert_eq!(
            asked_here(
                super::UNNETWORKED,
                &["unshare", "--user", "--map-root-user", "--net"]
            ),
            (true, String::new())
        );
        let (held, said) = asked_here(super::UNNETWORKED, &[]);
        assert!(
            !held && said.starts_with("the receiver sees the interfaces lo "),
            "{said}"
        );
        // Where an IPv4 socket is made, and refused a connection: said.
        let (held, said) = asked_here(super::UNIX_ALONE, &[]);
        assert!(
            !held && said.starts_with("the receiver opened a socket to 127.0.0.1: "),
            "{said}"
        );
        // Of a /run of the test's own: its socket alone holds; one more
        // beside it is said by its path.
        assert_eq!(sockets_asked(&[]), (true, String::new()));
        assert_eq!(
            sockets_asked(&["another.sock"]),
            (
                false,
                "the receiver sees the sockets /run/another.sock /run/atomos-update/report \n"
                    .to_owned()
            )
        );
    }

    /// What `updates:receiver_sees_its_sockets` says of a `/run` of the
    /// test's own holding the receiver's socket and a socket named each of
    /// `others`: whether it held, and what it said. That `/run` is a
    /// directory of the test's bound over the machine's in a user and mount
    /// namespace of its own, so the claim's `find` walks nothing of the
    /// machine's -- a FUSE mount of a person's session under `/run/user`
    /// held a walk of the machine's `/run` for hours (2026-12-18).
    fn sockets_asked(others: &[&str]) -> (bool, String) {
        // Under the system's temporary directory, which namespaces see
        // whole, and each socket bound through its descriptor: a socket's
        // address holds 107 bytes.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir(directory.path().join("atomos-update")).expect("made");
        let run = std::fs::File::open(directory.path()).expect("the directory");
        let at = |name: &str| {
            format!(
                "/proc/self/fd/{}/{name}",
                std::os::fd::AsRawFd::as_raw_fd(&run)
            )
        };
        let _sockets: Vec<std::os::unix::net::UnixListener> = others
            .iter()
            .chain(&["atomos-update/report"])
            .map(|name| std::os::unix::net::UnixListener::bind(at(name)).expect("a socket"))
            .collect();
        let script = format!(
            "mount --bind '{}' /run || exit 2; {}",
            directory.path().display(),
            super::sees_its_sockets(&["/run/atomos-update/report".to_owned()])
        );
        asked_here(
            &script,
            &["unshare", "--user", "--map-root-user", "--mount"],
        )
    }

    #[test]
    #[ignore = "an oracle: needs bash, and the mechanism stage runs it"]
    fn the_sockets_the_receiver_hands_on_to_are_its_account_s_alone() {
        assert_eq!(
            reached_asked("atomos-receive:atomos-receive 600"),
            (true, String::new())
        );
        for other in ["root:root 600", "atomos-receive:atomos-receive 666"] {
            assert_eq!(
                reached_asked(other),
                (false, format!("/run/atomos-update/push-a is {other}\n"))
            );
        }
    }

    #[test]
    fn the_hardware_is_claimed_held_to_what_runs_with_a_breaker_for_each_reader() {
        let claims = super::derive(&receiving());
        let hardware: Vec<&super::Expectation> = claims
            .iter()
            .filter(|claim| claim.id.starts_with("updates:hardware"))
            .collect();
        let broken: Vec<(&str, String)> = hardware
            .iter()
            .map(|claim| {
                let Breaker::Commands { breaks, .. } = &claim.breaker else {
                    panic!("{:?}", claim.breaker);
                };
                (claim.id.as_str(), breaks.clone())
            })
            .collect();
        for (id, hidden) in [
            ("updates:hardware", "TemporaryFileSystem=/sys/class/tpm:ro"),
            (
                "updates:hardware_secure_boot",
                "TemporaryFileSystem=/sys/firmware/efi/efivars:ro",
            ),
            (
                "updates:hardware_disks",
                "TemporaryFileSystem=/sys/block:ro",
            ),
            (
                "updates:hardware_memory",
                "InaccessiblePaths=/sys/devices/system/memory",
            ),
            ("updates:hardware_confined", "ProcSubset=all"),
        ] {
            let Some((_, breaks)) = broken.iter().find(|(named, _)| *named == id) else {
                panic!("{id} in {broken:?}");
            };
            assert!(
                breaks.contains("atomos-update-hardware.service.d")
                    && breaks.contains(&format!("{hidden}\n")),
                "{id}: {breaks}"
            );
        }
        for claim in &hardware[..4] {
            assert_eq!(
                claim.check,
                Check::HardwareSeen {
                    unit: "atomos-update-hardware.service".to_owned(),
                    record: "/run/atomos-update-hardware/inventory".to_owned(),
                },
                "{}",
                claim.id
            );
        }
        let Check::CommandSucceeds { argv } = &hardware[4].check else {
            panic!("{:?}", hardware[4].check);
        };
        assert!(
            argv[2].contains(
                "--property=CapabilityBoundingSet,NoNewPrivileges,ProcSubset,\
                 RestrictAddressFamilies,PrivatePIDs,DevicePolicy atomos-update-hardware.service"
            ),
            "{}",
            argv[2]
        );
    }
}
