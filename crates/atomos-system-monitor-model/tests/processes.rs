// SPDX-License-Identifier: GPL-3.0-or-later

//! The Processes page's table from two samples: each row's processor
//! share, storage rates, state, name and user, and a row set against its
//! own process only.

use atomos_system_monitor_model::accounts;
use atomos_system_monitor_model::proc::cpu::{Cpus, Ticks};
use atomos_system_monitor_model::proc::io::Io;
use atomos_system_monitor_model::proc::meminfo::Memory;
use atomos_system_monitor_model::proc::stat::{Stat, State};
use atomos_system_monitor_model::proc::uptime::Uptime;
use atomos_system_monitor_model::processes::table;
use atomos_system_monitor_model::sample::{ProcessSample, Sample};
use atomos_system_monitor_model::signal::Target;
use proptest::prelude::{prop_assert, proptest};

/// A process `pid` that has used `ticks` of the processor and read and
/// written `bytes`.
fn process(pid: u32, start_ticks: u64, ticks: u64, bytes: Option<u64>) -> ProcessSample {
    ProcessSample {
        stat: Stat {
            pid,
            name: "worker".to_owned(),
            state: State::Sleeping,
            user_ticks: ticks,
            system_ticks: 0,
            start_ticks,
        },
        uid: 1000,
        resident: 8192,
        shared: 4096,
        io: bytes.map(|bytes| Io {
            read_bytes: bytes,
            write_bytes: bytes * 2,
        }),
        arguments: vec!["/usr/bin/worker".to_owned(), "--fast".to_owned()],
    }
}

/// A sample at `centiseconds`, the processors' whole time `ticks`.
fn sample(centiseconds: u64, ticks: u64, processes: Vec<ProcessSample>) -> Sample {
    Sample {
        uptime: Uptime { centiseconds },
        cpus: Cpus {
            total: Ticks {
                busy: 0,
                idle: ticks,
            },
            each: Vec::new(),
        },
        memory: Memory::default(),
        interfaces: Vec::new(),
        disks: Vec::new(),
        processes,
        omitted: 0,
    }
}

#[test]
fn a_row_s_share_and_rates_come_from_the_sample_before() {
    let accounts = accounts::read(b"ada:x:1000:1000::/home/ada:/bin/sh\n");
    let before = sample(1000, 400, vec![process(7, 1, 100, Some(1000))]);
    let now = sample(1200, 800, vec![process(7, 1, 200, Some(3000))]);
    let rows = table(Some(&before), &now, &accounts);
    let row = &rows[0];
    assert_eq!(row.pid, 7);
    assert_eq!(row.name, "worker");
    assert_eq!(row.user, "ada");
    assert_eq!(row.cpu, 25.0);
    assert_eq!(row.state, State::Running, "it used the processor");
    assert_eq!(row.memory, 4096);
    assert_eq!(row.disk_read, Some(1000.0));
    assert_eq!(row.disk_write, Some(2000.0));
    assert_eq!(row.start_ticks, 1);
    assert_eq!(row.arguments, "/usr/bin/worker --fast");
    assert_eq!(
        Target::from(row),
        Target {
            pid: 7,
            start_ticks: 1,
            uid: 1000,
            name: "worker".to_owned(),
        }
    );
}

#[test]
fn a_first_sample_and_a_reused_id_have_nothing_before() {
    let accounts = accounts::Accounts::default();
    let now = sample(
        1200,
        800,
        vec![process(7, 2, 200, Some(3000)), process(9, 1, 0, None)],
    );
    let first = table(None, &now, &accounts);
    assert_eq!(first[0].cpu, 0.0);
    assert_eq!(first[0].disk_read, Some(0.0));
    assert_eq!(first[0].state, State::Sleeping);
    assert_eq!(first[1].disk_read, None);
    assert_eq!(first[1].user, "1000", "no account names the user");
    let before = sample(1000, 400, vec![process(7, 1, 100, Some(1000))]);
    let reused = table(Some(&before), &now, &accounts);
    assert_eq!(reused[0].cpu, 0.0, "another process had the ID before");
    let stalled = table(Some(&now), &now, &accounts);
    assert_eq!((stalled[0].cpu, stalled[0].disk_read), (0.0, Some(0.0)));
}

proptest! {
    #[test]
    fn a_share_is_within_the_whole_machine(
        used in 0_u64..10_000,
        elapsed in 0_u64..10_000,
    ) {
        let before = sample(0, 0, vec![process(7, 1, 0, None)]);
        let now = sample(100, elapsed, vec![process(7, 1, used, None)]);
        let cpu = table(Some(&before), &now, &accounts::Accounts::default())[0].cpu;
        prop_assert!((0.0..=100.0).contains(&cpu));
    }
}
