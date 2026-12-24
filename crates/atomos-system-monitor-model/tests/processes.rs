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
use atomos_system_monitor_model::sample::{Found, ProcessSample, Sample};
use atomos_system_monitor_model::signal::Target;
use atomos_user_database::multiplexer::{Multiplexer, Records, user};
use atomos_user_database::{Database, WITHIN};
use proptest::prelude::{prop_assert, proptest};

/// A process `pid` that has used `ticks` of the processor and read and
/// written `bytes`.
fn process(pid: u32, start_ticks: u64, ticks: u64, bytes: Option<u64>) -> ProcessSample {
    ProcessSample {
        stat: Stat {
            pid,
            name: "worker".to_owned(),
            state: State::Sleeping,
            parent: 1,
            user_ticks: ticks,
            system_ticks: 0,
            priority: 25,
            nice: 5,
            start_ticks,
        },
        uid: 1000,
        virtual_size: 65536,
        resident: 8192,
        shared: 4096,
        io: bytes.map(|bytes| Io {
            read_bytes: bytes,
            write_bytes: bytes * 2,
        }),
        arguments: vec!["/usr/bin/worker".to_owned(), "--fast".to_owned()],
        extras: Found {
            writable: Some(1024),
            security_context: Some("unconfined".to_owned()),
            waiting_channel: None,
            control_group: Some("/user.slice".to_owned()),
        },
    }
}

/// A sample at `centiseconds`, the processors' whole time `ticks`, of a
/// machine of four processors booted at the epoch's second 1,000,000.
fn sample(centiseconds: u64, ticks: u64, processes: Vec<ProcessSample>) -> Sample {
    Sample {
        uptime: Uptime { centiseconds },
        cpus: Cpus {
            total: Ticks {
                busy: 0,
                idle: ticks,
            },
            each: vec![Ticks::default(); 4],
            boot: 1_000_000,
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
    let directory =
        atomos_testkit::shallow::directory("system-monitor-processes").expect("a directory");
    let multiplexer = Multiplexer::serving(
        &directory.path().join("io.systemd.Multiplexer"),
        Records {
            users: vec![user("ada", 1000)],
            ..Records::default()
        },
    )
    .expect("the multiplexer serving");
    let mut accounts = accounts::Accounts::default();
    accounts.ask(
        &[1000].into_iter().collect(),
        &Database::at(multiplexer.socket().to_path_buf(), WITHIN),
    );
    let before = sample(1000, 400, vec![process(7, 1, 100, Some(1000))]);
    let now = sample(1200, 800, vec![process(7, 1, 200, Some(3000))]);
    let rows = table(Some(&before), &now, &accounts, true);
    let row = &rows[0];
    assert_eq!(row.pid, 7);
    assert_eq!(row.parent, 1);
    assert_eq!((row.nice, row.priority), (5, 25));
    assert_eq!(
        (row.virtual_memory, row.resident_memory, row.shared_memory),
        (65536, 8192, 4096)
    );
    assert_eq!(row.writable_memory, Some(1024));
    assert_eq!(row.cpu_time, 200);
    assert_eq!(
        row.started, 1_000_000,
        "a start of one tick is within the first second"
    );
    assert_eq!(
        (row.disk_read_total, row.disk_write_total),
        (Some(3000), Some(6000))
    );
    assert_eq!(row.security_context.as_deref(), Some("unconfined"));
    assert_eq!(row.waiting_channel, None);
    assert_eq!(row.control_group.as_deref(), Some("/user.slice"));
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
    let first = table(None, &now, &accounts, true);
    assert_eq!(first[0].cpu, 0.0);
    assert_eq!(first[0].disk_read, Some(0.0));
    assert_eq!(first[0].state, State::Sleeping);
    assert_eq!(first[1].disk_read, None);
    assert_eq!(first[1].user, "1000", "no account names the user");
    let before = sample(1000, 400, vec![process(7, 1, 100, Some(1000))]);
    let reused = table(Some(&before), &now, &accounts, true);
    assert_eq!(reused[0].cpu, 0.0, "another process had the ID before");
    let stalled = table(Some(&now), &now, &accounts, true);
    assert_eq!((stalled[0].cpu, stalled[0].disk_read), (0.0, Some(0.0)));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_share_is_within_the_whole_machine(
        used in 0_u64..10_000,
        elapsed in 0_u64..10_000,
    ) {
        let before = sample(0, 0, vec![process(7, 1, 0, None)]);
        let now = sample(100, elapsed, vec![process(7, 1, used, None)]);
        let cpu = table(Some(&before), &now, &accounts::Accounts::default(), true)[0].cpu;
        prop_assert!((0.0..=100.0).contains(&cpu));
        let undivided = table(Some(&before), &now, &accounts::Accounts::default(), false)[0].cpu;
        prop_assert!((undivided - cpu * 4.0).abs() < 1e-9);
    }
}

#[test]
fn a_share_not_divided_is_of_one_processor_and_a_start_counts_from_the_boot() {
    let accounts = accounts::Accounts::default();
    let before = sample(1000, 400, vec![process(7, 1, 100, None)]);
    let now = sample(1200, 800, vec![process(7, 250, 200, None)]);
    let mut same = now.clone();
    same.processes[0].stat.start_ticks = 1;
    assert_eq!(table(Some(&before), &same, &accounts, false)[0].cpu, 100.0);
    assert_eq!(table(None, &now, &accounts, false)[0].started, 1_000_002);
    let mut lone = now.clone();
    lone.cpus.each.clear();
    assert_eq!(table(Some(&before), &lone, &accounts, false)[0].cpu, 0.0);
}
