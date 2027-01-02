// SPDX-License-Identifier: Apache-2.0

//! The journal's rooms measured on the pooled machine (decision 0094 as
//! amended 2026-12-25, measurement 0094): `exhaustion:disk_fill` asked with
//! the journal's room set by hand, where journald's files are their largest
//! and where its journal is, and what journald's file size costs a reader.

use std::path::{Path, PathBuf};

use atomos_testkit::qemu::Machine;

use super::building::{built_answering, signing_keys};
use super::kept::vault_secret;
use super::login::handed_as;
use super::pooled::{
    LOADED, ORDINARY, POOLED_CONFIGURATION, Shape, as_root, pooled_booted, the_machine_measured,
    told_as_the_daemon_tells_it,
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
    let (machine, port, root, filled) =
        measured_on_a_pool_of(at, AT_JOURNALD_S_LARGEST_FILES, ORDINARY);
    for (number, round) in ROUNDS.iter().enumerate() {
        println!("{}", measured_round(port, &root, number, round, filled));
    }
    println!("{}", the_machine_measured(port, &root));
    drop(machine);
}

/// The pool journald keeps its largest journal on: a tenth of it is its
/// most, 4 GiB (`SystemMaxUse=`'s cap), with room to spare.
const AT_JOURNALD_S_LARGEST_JOURNAL: &str = "capacity: 42GiB";

/// The lines [`journal_at_its_largest_measured`] floods the journal with
/// for each file size: about 256 files of a mebibyte, about 32 of eight.
const FLOODED_LINES: u32 = 600_000;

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
/// In a unit of the system's own: for files of 8 MiB and then of 1 MiB --
/// a drop-in of journald's in `/run`, journald started again, its archives
/// removed -- the journal flooded with [`FLOODED_LINES`] lines each other
/// than the last, its archives moved to a directory of the size's, the
/// files, bytes and entries said as `MEASURED reader size <file size>
/// files <n> bytes <n> entries <n> seconds <flood's>`; then the two
/// journals read whole by turns, five times each (`journalctl -D <dir> -b
/// -o cat`), so that the machine's load falls on both alike, each said as
/// `MEASURED reader size <file size> run <n> ns <time> load <one minute's
/// load>`; then, with the
/// image's own files again, the pool's room and the journal's said as
/// `MEASURED before the rounds available <bytes> journal <used> <reserved>
/// files <n>`, and `exhaustion:disk_fill` asked in each of
/// [`AT_THE_LEAST`] as [`measured_round`] asks it: the claim's own fill
/// fills the pool of 42 GiB in a time its capacity does not lengthen --
/// ten seconds written, then all of it but a gibibyte held by a
/// reservation of its own (measurement 0609) -- so the measurement holds
/// none of its own.
///
/// # Panics
///
/// Where the machine does not boot, or root's script does not run.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn journal_at_its_largest_measured(at: &Path) {
    let (machine, port, root, filled) =
        measured_on_a_pool_of(at, AT_JOURNALD_S_LARGEST_JOURNAL, LOADED);
    let (written, said) = handed_as(
        "root",
        port,
        &root,
        "cat > /run/atomos-measured-flood",
        b"seq \"$1\" \"$2\" | sed 's/$/ atomos-flood, a line of a service saying what it did, at some length, as services do/'\n",
    );
    assert!(written, "the flood's script was not handed over: {said}");
    let (written, said) = handed_as(
        "root",
        port,
        &root,
        "cat > /run/atomos-measured-reader",
        format!(
            "id=$(cat /etc/machine-id); mkdir -p /run/systemd/journald.conf.d \
             /var/log/journal/atomos-measured; for size in 8M 1M; do printf \
             '[Journal]\\nSystemMaxFileSize=%s\\n' \"$size\" > \
             /run/systemd/journald.conf.d/zz-atomos-measured.conf && systemctl restart \
             systemd-journald && journalctl --rotate >/dev/null && journalctl --vacuum-files=1 \
             >/dev/null 2>&1; began=$(date +%s); systemd-run --quiet --wait --collect -p \
             LogRateLimitIntervalSec=0 -p RuntimeMaxSec=2400 --unit=atomos-measured-flood bash \
             /run/atomos-measured-flood 1 {FLOODED_LINES}; flooded=$(($(date +%s) - began)); \
             journalctl --rotate >/dev/null; mkdir /var/log/journal/atomos-measured/$size && mv \
             /var/log/journal/$id/system@*.journal /var/log/journal/atomos-measured/$size/; echo \
             \"MEASURED reader size $size files $(ls /var/log/journal/atomos-measured/$size | wc -l) \
             bytes $(du -sb /var/log/journal/atomos-measured/$size | cut -f1) entries $(journalctl \
             -D /var/log/journal/atomos-measured/$size -b -q -o cat | wc -l) seconds $flooded\"; \
             done; rm /run/systemd/journald.conf.d/zz-atomos-measured.conf && systemctl restart \
             systemd-journald; for run in 1 2 3 4 5; do for size in 8M 1M; do start=$(date +%s%N); \
             journalctl -D /var/log/journal/atomos-measured/$size -b -o cat > /dev/null; \
             end=$(date +%s%N); echo \"MEASURED reader size $size run $run ns $((end - start)) \
             load $(cut -d' ' -f1 /proc/loadavg)\"; done; done\n"
        )
        .as_bytes(),
    );
    assert!(written, "the reader's script was not handed over: {said}");
    // In a unit of the system's own, not root's session, which the
    // machine's memory pressure may end under a flood (M7, 2026-12-25:
    // every session closed by the machine mid-flood).
    println!(
        "{}",
        as_root(
            port,
            &root,
            "systemd-run --quiet --wait --pipe --collect -p RuntimeMaxSec=6000 \
             --unit=atomos-measured-reader bash /run/atomos-measured-reader"
        )
    );
    println!(
        "{}",
        as_root(
            port,
            &root,
            "echo \"MEASURED before the rounds available $(zfs get -Hp -o value available data) \
             journal $(zfs get -Hp -o value used,reservation data/atomos-journal | tr '\\n' ' \
             ')files $(ls /var/log/journal/*/ | wc -l)\""
        )
    );
    for (number, round) in AT_THE_LEAST.iter().enumerate() {
        println!("{}", measured_round(port, &root, number, round, filled));
    }
    println!("{}", the_machine_measured(port, &root));
    drop(machine);
}

/// The pooled machine built in `at` as [`super::pooled::pooled_built`]
/// builds it, its pool of `capacity` (a line of its configuration,
/// `capacity: 16GiB`, in place of the fixture's): its configuration's file
/// and its own passphrase.
pub(crate) fn pooled_built_on_a_pool_of(at: &Path, capacity: &str) -> (PathBuf, String) {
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
    let own = vault_secret(at, "machines/pooled/passphrase");
    (configuration, own)
}

/// The pooled machine built in `at` with its pool of `capacity` (a line of
/// its configuration), booted in `shape`, and `exhaustion:disk_fill` --
/// the claim as the machine derives it -- handed to it as
/// `/run/atomos-measured-claim`: the machine, the port its SSH is reached
/// at, root's key, and what journald fills at most of the journal's
/// dataset on its pool, by the one reckoning of the journal's room
/// ([`atomos_journal::room::filled`] of the size `zpool` says).
fn measured_on_a_pool_of(at: &Path, capacity: &str, shape: Shape) -> (Machine, u16, PathBuf, u64) {
    use atomos_config::expectations::Check;
    let (configuration, own) = pooled_built_on_a_pool_of(at, capacity);
    let assembled = super::vm::assembled(&configuration);
    let claims = atomos_config::expectations::derive(&assembled);
    let Some(Check::Attack { argv, .. }) = claims
        .iter()
        .find(|claim| claim.id == "exhaustion:disk_fill")
        .map(|claim| &claim.check)
    else {
        panic!("the machine claims its pool's filling");
    };
    let (machine, port, root, _) = pooled_booted(at, at, &own, shape, (None, &[]), &[]);
    let (written, said) = handed_as(
        "root",
        port,
        &root,
        "cat > /run/atomos-measured-claim",
        argv.last().expect("the claim's script").as_bytes(),
    );
    assert!(written, "the claim's script was not handed over: {said}");
    let size = as_root(port, &root, "zpool get -Hp -o value size data");
    let size: u64 = size
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the pool's size, not {size:?}"));
    (machine, port, root, atomos_journal::room::filled(size))
}

/// One round of a measurement of the journal's rooms, numbered `number`:
/// the journal's room set to `round`'s by hand where it names one, above
/// what journald fills at most, `filled`, four processes
/// spinning for each processor and a service logging 200 lines a second
/// where it asks them, and the claim handed over asked; then the room given
/// back by its unit. Said as `MEASURED journal round <n> room <MiB or own>
/// reservation <bytes> spinning <0|1> logging <lines a second> exit <the
/// claim's>`, then what the claim printed and noted, journald's lines and
/// the journal's files.
fn measured_round(port: u16, root: &Path, number: usize, round: &Round, filled: u64) -> String {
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
    as_root(
        port,
        root,
        &format!(
            "since=$(date +%s); {reserving}{spinning}{logging}\
             kept=$(zfs get -Hp -o value reservation data/atomos-journal); \
             said=$({told} timeout 120 bash /run/atomos-measured-claim 2>&1); ended=$?; \
             systemctl stop 'atomos-spin-*' atomos-logging >/dev/null 2>&1; \
             systemctl restart atomos-pool-reserve-data; \
             echo \"MEASURED journal round {number} room {room_said} reservation $kept \
             spinning {spun} logging {lines} exit $ended\"; echo \"$said\"; \
             journalctl -t atomos-layers -o cat --since @$since; journalctl -u \
             systemd-journald -o short-monotonic --since @$since; ls -l /var/log/journal/*/ | \
             tail -n 12",
            room_said = round
                .room
                .map_or_else(|| "own".to_owned(), |room| room.to_string()),
            spun = u8::from(round.spinning),
            lines = if round.logging { 200 } else { 0 },
            told = told_as_the_daemon_tells_it(),
        ),
    )
}
