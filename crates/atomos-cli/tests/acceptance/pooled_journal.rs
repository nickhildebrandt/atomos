// SPDX-License-Identifier: Apache-2.0

//! The journal's rooms measured on the pooled machine (decision 0094 as
//! amended 2026-12-25, measurement 0094): `exhaustion:disk_fill` asked with
//! the journal's room set by hand, where journald's files are their largest
//! and where its journal is, and what journald's file size costs a reader.

use std::path::{Path, PathBuf};

use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::building::{Fittings, built_answering, fitted_with, signing_keys};
use super::kept::vault_secret;
use super::pooled::{
    LOADED, ORDINARY, POOLED_CONFIGURATION, Shape, as_root, pooled_booted, the_machine_measured,
};
use super::vaulted::{PASSPHRASE, admitted};
use super::vm::changed_in_its_project;

/// The pool the journal's rooms are measured on: large enough that
/// journald's files are the largest it makes -- an eighth of what it keeps
/// at most, a tenth of the pool, and never above 128 MiB (journald.conf(5),
/// `SystemMaxFileSize=`) -- as on the flagship and every larger pool.
const AT_JOURNALD_S_LARGEST_FILES: &str = "capacity: 12GiB";

/// One round of [`journal_rooms_measured`]: the journal's room above what
/// journald fills, in MiB, or the machine's own; four processes spinning
/// beside the claim or none; a service logging 200 lines a second beside
/// it or none.
struct Round {
    room: Option<u64>,
    spinning: bool,
    logging: bool,
}

/// The rounds [`journal_rooms_measured`] asks: the machine's own room,
/// [`atomos_journal::room::ROOM_LEAST`] on this pool, five times
/// quiet and three times beside four spinning processes; the margin below
/// it, 96 and 64 MiB, once each way; and
/// [`atomos_journal::room::ROOM_MOST`] with a service logging
/// 200 lines a second besides, three times beside the spinning processes,
/// and the least once so.
const ROUNDS: [Round; 16] = [
    Round {
        room: None,
        spinning: false,
        logging: false,
    },
    Round {
        room: None,
        spinning: false,
        logging: false,
    },
    Round {
        room: None,
        spinning: false,
        logging: false,
    },
    Round {
        room: None,
        spinning: false,
        logging: false,
    },
    Round {
        room: None,
        spinning: false,
        logging: false,
    },
    Round {
        room: None,
        spinning: true,
        logging: false,
    },
    Round {
        room: None,
        spinning: true,
        logging: false,
    },
    Round {
        room: None,
        spinning: true,
        logging: false,
    },
    Round {
        room: Some(96),
        spinning: false,
        logging: false,
    },
    Round {
        room: Some(96),
        spinning: true,
        logging: false,
    },
    Round {
        room: Some(64),
        spinning: false,
        logging: false,
    },
    Round {
        room: Some(64),
        spinning: true,
        logging: false,
    },
    Round {
        room: Some(512),
        spinning: true,
        logging: true,
    },
    Round {
        room: Some(512),
        spinning: true,
        logging: true,
    },
    Round {
        room: Some(512),
        spinning: true,
        logging: true,
    },
    Round {
        room: None,
        spinning: true,
        logging: true,
    },
];

/// Measurement 0094's rooms proven anew where journald's files are its
/// largest (decision 0094 as amended 2026-12-25): the pooled machine built
/// in `at` on a pool of [`AT_JOURNALD_S_LARGEST_FILES`], and
/// `exhaustion:disk_fill` -- the claim as the machine derives it -- asked
/// once for each of [`ROUNDS`], the journal's reservation set by hand to
/// what journald fills and the round's room above it, and given back by
/// its unit after. Each round said as `MEASURED journal room <MiB> spinning
/// <0|1> logging <lines a second> exit <the claim's>`, then what the claim
/// printed and noted: the pool's dirt in three groups, by group and by
/// dataset, and how many journal files journald rotated.
///
/// # Panics
///
/// Where the machine does not boot, or root's script does not run.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn journal_rooms_measured(at: &Path) {
    let (mut machine, port, root, filled) =
        measured_on_a_pool_of(at, AT_JOURNALD_S_LARGEST_FILES, ORDINARY, None);
    for (number, round) in ROUNDS.iter().enumerate() {
        println!(
            "{}",
            measured_round((&mut machine, port, &root), number, round, filled)
        );
    }
    println!("{}", the_machine_measured(port, &root));
    drop(machine);
}

/// The pool journald keeps its largest journal on: a tenth of it is its
/// most, 4 GiB (`SystemMaxUse=`'s cap), with room to spare.
const AT_JOURNALD_S_LARGEST_JOURNAL: &str = "capacity: 42GiB";

/// The file sizes [`journal_at_its_largest_measured`] measures a reader by,
/// each a namespace of journald's own the test image's fitting lays
/// ([`atomos_test_image::fitting::Fitting::JournalSizes`]): about 256
/// files of a mebibyte, about 32 of eight, each flooded with [`FLOODED`]
/// lines, then each read whole [`READS`] times, by turns, by the units the
/// test lays ([`super::fixture_units::flood_and_measurement`]). Its
/// configuration the machine's as it ships, given where the machine is
/// known ([`measured_on_a_pool_of`]).
const JOURNAL_SIZES: atomos_test_image::fitting::JournalSizes<'static> =
    atomos_test_image::fitting::JournalSizes {
        shipped: "",
        mebibytes: &[8, 1],
    };

/// The lines each of [`JOURNAL_SIZES`]'s namespaces is flooded with.
const FLOODED: u32 = 600_000;

/// How often each of [`JOURNAL_SIZES`]'s namespaces is read whole.
const READS: u32 = 5;

/// How long the measurement of [`JOURNAL_SIZES`] is given, as the daemon
/// measures it: each flood its unit's most and a minute more, each read its
/// own ([`atomos_test_world::fitted::measured_within`]).
fn journals_measured_within() -> std::time::Duration {
    atomos_test_world::fitted::measured_within(
        u32::try_from(JOURNAL_SIZES.mebibytes.len()).expect("a few sizes"),
        READS,
    )
}

/// The rounds [`journal_at_its_largest_measured`] asks at
/// [`atomos_journal::room::ROOM_LEAST`], set by hand on a pool
/// whose share would give the journal more: five quiet, three beside
/// processes spinning.
const AT_THE_LEAST: [Round; 8] = [
    Round {
        room: Some(128),
        spinning: false,
        logging: false,
    },
    Round {
        room: Some(128),
        spinning: false,
        logging: false,
    },
    Round {
        room: Some(128),
        spinning: false,
        logging: false,
    },
    Round {
        room: Some(128),
        spinning: false,
        logging: false,
    },
    Round {
        room: Some(128),
        spinning: false,
        logging: false,
    },
    Round {
        room: Some(128),
        spinning: true,
        logging: false,
    },
    Round {
        room: Some(128),
        spinning: true,
        logging: false,
    },
    Round {
        room: Some(128),
        spinning: true,
        logging: false,
    },
];

/// What journald's file size costs a reader, and the least room proven at
/// journald's largest journal (decision 0094 as amended 2026-12-25): the
/// pooled machine built in `at` on a pool of
/// [`AT_JOURNALD_S_LARGEST_JOURNAL`], with eight processors. The reader's
/// cost of journald's most of 4 GiB in 256 files of
/// [`atomos_journal::room::FILE_MOST`] rather than 32 of its own
/// 128 MiB, at an eighth of the scale: journald took 900 to 3 400 lines a
/// second in a guest on a loaded build machine, so 4 GiB would take hours.
/// Both sizes side by side in one boot, as the test image's fitting lays
/// them ([`JOURNAL_SIZES`]): a namespace of journald's own each, its file
/// size its configuration -- no journald is told another size while it
/// runs -- flooded each by its unit and read by turns by the unit that
/// measures them, which the test starts on the daemon's line
/// ([`journals_measured`]). Then all of the pool's space but 3 GiB held by
/// a dataset of the measurement's reservation -- a full pool as OpenZFS
/// counts it, which is where its in-flight charge refuses, so that the
/// claim's own fill, bounded to a minute, fills only the rest -- and
/// `exhaustion:disk_fill` asked in each of [`AT_THE_LEAST`] as
/// [`measured_round`] asks it.
///
/// # Panics
///
/// Where the machine does not boot, the measurement does not start or end,
/// or root's script does not run.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn journal_at_its_largest_measured(at: &Path) {
    let (mut machine, port, root, filled) = measured_on_a_pool_of(
        at,
        AT_JOURNALD_S_LARGEST_JOURNAL,
        LOADED,
        Some(JOURNAL_SIZES),
    );
    println!("{}", journals_measured(&mut machine, (port, &root)));
    println!(
        "{}",
        as_root(
            port,
            &root,
            "left=$(zfs get -Hp -o value available data) && zfs create -o \
             canmount=off -o reservation=$((left - 3 * 1073741824)) data/atomos-measured-held && \
             echo \"MEASURED held $(zfs get -Hp -o value reservation data/atomos-measured-held) \
             available $(zfs get -Hp -o value available data) journal $(zfs get -Hp -o value \
             used,reservation data/atomos-journal | tr '\\n' ' ')files $(ls /var/log/journal/*/ | wc \
             -l)\""
        )
    );
    for (number, round) in AT_THE_LEAST.iter().enumerate() {
        println!(
            "{}",
            measured_round((&mut machine, port, &root), number, round, filled)
        );
    }
    println!("{}", the_machine_measured(port, &root));
    drop(machine);
}

/// What each file size of [`JOURNAL_SIZES`] costs a reader, measured by
/// the unit the test image's fitting lays, started on `machine`'s daemon's
/// line ([`atomos_test_world::fitted::MEASURE`]): its end, or its failure,
/// waited for as its line comes on the console, and what it measured read
/// as root through `port` with `root`'s key from the unit's journal, from
/// [`atomos_test_world::fitted::MEASURED`] on, to its last,
/// [`atomos_test_world::fitted::MEASURED_DONE`].
///
/// # Panics
///
/// Where the unit does not start, fails, or does not say it is done within
/// [`journals_measured_within`].
fn journals_measured(machine: &mut Machine, (port, root): (u16, &Path)) -> String {
    use atomos_test_world::fitted::{MEASURE, MEASURED, MEASURED_DONE, MEASURED_FAILED};
    let started = machine.started(MEASURE, None, Timeout::Start.duration());
    assert_eq!(
        started.as_str().trim_end(),
        format!("TESTD started {MEASURE}"),
        "the measurement of the journal's sizes did not start"
    );
    let said = plain(&machine.until_any(
        &[MEASURED_DONE, MEASURED_FAILED],
        journals_measured_within(),
    ));
    assert!(
        !said.contains(MEASURED_FAILED),
        "the measurement of the journal's sizes failed:\n{}",
        tail(&said)
    );
    let read = as_root(
        port,
        root,
        &format!("journalctl --sync && journalctl -b --no-pager -o cat -u {MEASURE}"),
    );
    let measured: Vec<&str> = read
        .lines()
        .filter_map(|line| line.find(MEASURED).map(|at| &line[at..]))
        .collect();
    assert!(
        measured.contains(&MEASURED_DONE),
        "the measurement of the journal's sizes did not end:\n{read}"
    );
    measured.join("\n")
}

/// The pooled machine built in `at` with its pool of `capacity` (a line of
/// its configuration), its test image fitted with the journal's `sizes`
/// where a reader is measured by them -- each the journal as this machine
/// ships it, its file size alone changed -- booted in `shape` with a line
/// to its daemon, which asks `exhaustion:disk_fill` ([`MEASURED_CLAIM`])
/// as the machine claims it: the machine, the port its SSH is reached at,
/// root's key, and what journald fills at most of the journal's dataset on
/// its pool, by the one reckoning of the journal's room
/// ([`atomos_journal::room::filled`] of the size `zpool` says).
fn measured_on_a_pool_of(
    at: &Path,
    capacity: &str,
    shape: Shape,
    sizes: Option<atomos_test_image::fitting::JournalSizes<'_>>,
) -> (Machine, u16, PathBuf, u64) {
    use atomos_config::expectations::Check;
    let configuration = changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| {
        fixture.replace("capacity: 2GiB", capacity)
    });
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let assembled = super::vm::assembled(&configuration);
    if let Some(sizes) = sizes {
        // The journal as the machine ships it, measured at each size.
        let shipped = atomos_modules::journal::configuration(
            assembled
                .journal_pool()
                .map_or("", |pool| pool.name.value.as_str()),
            assembled.journal_keeps(),
        );
        let sizes = atomos_test_image::fitting::JournalSizes {
            shipped: &shipped,
            ..sizes
        };
        let measuring =
            super::fixture_units::flood_and_measurement(sizes.mebibytes, FLOODED, READS);
        fitted_with(
            at,
            &configuration,
            &Fittings {
                laid: &measuring,
                journal_sizes: Some(sizes),
            },
        );
    }
    let own = vault_secret(at, "machines/pooled/passphrase");
    let claims = atomos_config::expectations::derive(&assembled);
    assert!(
        claims
            .iter()
            .any(|claim| claim.id == MEASURED_CLAIM && matches!(claim.check, Check::Attack { .. })),
        "the machine claims its pool's filling"
    );
    let (machine, port, root, _) = pooled_booted(at, at, &own, shape, (None, &[]), &[]);
    let size = as_root(port, &root, "zpool get -Hp -o value size data");
    let size: u64 = size
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the pool's size, not {size:?}"));
    (machine, port, root, atomos_journal::room::filled(size))
}

/// The claim the journal's rooms are measured by: the pool's filling, an
/// attack its daemon makes when asked it once on its line.
const MEASURED_CLAIM: &str = "exhaustion:disk_fill";

/// How long one ask of [`MEASURED_CLAIM`] is given: a machine under QEMU
/// answering -- the claim's own two minutes, and its daemon's settling
/// after it.
const MEASURED_CLAIM_WITHIN: std::time::Duration = Timeout::Boot.duration();

/// One round of a measurement of the journal's rooms, numbered `number`, on
/// the machine reached as `machine`'s daemon's line and as root through
/// `port` with `root`'s key: the journal's room set to `round`'s by hand
/// where it names one, above what journald fills at most, `filled`, four
/// processes spinning for each processor and a service logging 200 lines a
/// second where it asks them, and [`MEASURED_CLAIM`] asked once by the
/// machine's daemon -- which tells the claim's script what it tells every
/// command it runs --; then the room given back by its unit. Said as
/// `MEASURED journal round <n> room <MiB or own> reservation <bytes>
/// spinning <0|1> logging <lines a second> exit <the daemon's verdict>`,
/// then the daemon's answer -- what the claim printed and noted --,
/// journald's lines and the journal's files.
fn measured_round(
    (machine, port, root): (&mut Machine, u16, &Path),
    number: usize,
    round: &Round,
    filled: u64,
) -> String {
    let reserving = round.room.map_or_else(String::new, |mebibytes| {
        format!(
            "zfs set reservation={} data/atomos-journal; ",
            filled + mebibytes * 1_048_576
        )
    });
    let spinning = if round.spinning {
        "for i in $(seq 1 $(($(nproc) * 4))); do systemd-run --quiet --collect \
         --unit=atomos-spin-$i bash -c 'while :; do :; done'; done; "
    } else {
        ""
    };
    let logging = if round.logging {
        "systemd-run --quiet --collect --unit=atomos-logging -p LogRateLimitIntervalSec=0 \
         bash -c 'while :; do for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; \
         do echo \"atomos-logging, a line of a service saying what it did, at some length, \
         as services do\"; done; sleep 0.1; done'; "
    } else {
        ""
    };
    let began = as_root(
        port,
        root,
        &format!(
            "date +%s; {reserving}{spinning}{logging}\
             zfs get -Hp -o value reservation data/atomos-journal"
        ),
    );
    let mut began = began.lines().map(str::trim);
    let (since, kept) = (
        began.next().unwrap_or_default().to_owned(),
        began.next_back().unwrap_or_default().to_owned(),
    );
    let answer = machine.asked_once(MEASURED_CLAIM, MEASURED_CLAIM_WITHIN);
    let ended = answer
        .as_str()
        .split_whitespace()
        .nth(1)
        .unwrap_or("unanswered")
        .to_owned();
    let after = as_root(
        port,
        root,
        &format!(
            "systemctl stop 'atomos-spin-*' atomos-logging >/dev/null 2>&1; \
             systemctl restart atomos-pool-reserve-data; \
             journalctl -t atomos-layers -o cat --since @{since}; journalctl -u \
             systemd-journald -o short-monotonic --since @{since}; ls -l /var/log/journal/*/ | \
             tail -n 12"
        ),
    );
    format!(
        "MEASURED journal round {number} room {room_said} reservation {kept} spinning {spun} \
         logging {lines} exit {ended}\n{}{after}",
        answer.as_str(),
        room_said = round
            .room
            .map_or_else(|| "own".to_owned(), |room| room.to_string()),
        spun = u8::from(round.spinning),
        lines = if round.logging { 200 } else { 0 },
    )
}
