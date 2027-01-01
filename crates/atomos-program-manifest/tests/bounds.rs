// SPDX-License-Identifier: Apache-2.0

//! A manifest's bounds (decision 0411 item 8): a program that runs beyond
//! its start is refused without a bound of its tasks and one of its
//! memory; its memory throttled, and ended only where it parses what an
//! attacker writes; and whether its memory holds a secret, decided from
//! what it is handed and shown alone.

mod common;

use atomos_program_manifest::{
    Exception, KEYRING_RUN, Kind, Limits, Memory, PASSWORD_QUESTIONS, ProgramManifest, Shown,
    Slice, spared,
};

use common::plain;

/// A mebibyte.
const MIB: u64 = 1 << 20;

/// `plain()` of `kind`, bounded by `limits`.
fn of(kind: Kind, limits: Limits) -> ProgramManifest {
    ProgramManifest {
        kind,
        limits,
        ..plain()
    }
}

/// Requirement: decision 0411 item 8 -- a unit that runs beyond its start
/// cannot be built without a bound of its tasks and one of its memory.
/// Technique: decision table over each kind, each bound absent, nought
/// (which systemd reads as none) and said. Oracle: systemd.service(5),
/// the kinds whose start is their run; the refusal names the unit and
/// what it lacks.
#[test]
fn a_unit_that_runs_beyond_its_start_unbounded_is_refused_naming_what_it_lacks() {
    let long = [
        Kind::Simple,
        Kind::Exec,
        Kind::Batch,
        Kind::Notify,
        Kind::NotifyReload,
        Kind::Holding,
        Kind::Forking,
    ];
    let throttled = Some(Memory::Throttled(MIB));
    for kind in long {
        assert!(kind.runs_beyond_its_start(), "{kind:?}");
        for (limits, lacks) in [
            (Limits::default(), "no bound of its tasks"),
            (
                Limits {
                    memory: throttled,
                    ..Limits::default()
                },
                "no bound of its tasks",
            ),
            (
                Limits {
                    tasks: Some(0),
                    memory: throttled,
                    ..Limits::default()
                },
                "a bound of its tasks of 0",
            ),
            (
                Limits {
                    tasks: Some(4),
                    ..Limits::default()
                },
                "no bound of its memory",
            ),
            (
                Limits {
                    tasks: Some(4),
                    memory: Some(Memory::Throttled(0)),
                    ..Limits::default()
                },
                "a bound of its memory of 0 bytes",
            ),
            (
                Limits {
                    tasks: Some(4),
                    memory: Some(Memory::Ended {
                        high: 0,
                        most: MIB,
                        parses: "x",
                    }),
                    ..Limits::default()
                },
                "a bound of its memory of 0 bytes",
            ),
            (
                Limits {
                    tasks: Some(4),
                    memory: Some(Memory::Ended {
                        high: MIB,
                        most: 2 * MIB,
                        parses: "",
                    }),
                    ..Limits::default()
                },
                "without saying the hostile input it parses",
            ),
        ] {
            let said = of(kind, limits).unbounded().expect("refused");
            assert!(
                said.starts_with("thing runs beyond its start")
                    && said.contains(lacks)
                    && said.ends_with("(decision 0411 item 8)"),
                "{kind:?}: {said}"
            );
        }
        // Bounded, by a throttle or by an end, it is written.
        assert_eq!(of(kind, Limits::throttled(MIB, 4)).unbounded(), None);
        // Throttled at 2 MiB, a mebibyte and a quarter rounded up; ended at 4.
        let ended = Limits::ended(MIB, 4 * MIB, "what any client sends", 4);
        assert_eq!(of(kind, ended).unbounded(), None);
    }
    // A unit whose start is its run is bounded by its start's end.
    for kind in [Kind::Oneshot, Kind::Standing, Kind::Held, Kind::Act] {
        assert!(!kind.runs_beyond_its_start(), "{kind:?}");
        assert_eq!(of(kind, Limits::default()).unbounded(), None, "{kind:?}");
    }
}

/// Requirement: decision 0411 item 8 -- a unit bounded by its account's or
/// the workload's slice is bounded so only where the slice bounds it.
/// Technique: decision table over where it runs, whether it opens a
/// session and whether it is the container host. Oracle: Q-229 (an
/// account's slice bounds what runs in it) and decision 0152 item 4 (the
/// workload's slice bounds what a container host runs).
#[test]
fn a_bound_left_to_a_slice_holds_only_where_the_slice_bounds_it() {
    let persons = Limits {
        tasks: Some(16),
        memory: Some(Memory::Persons),
        ..Limits::default()
    };
    // In a layer's slice with no login session, nothing of an account's
    // bounds it.
    let layered = ProgramManifest {
        slice: Slice::Layer,
        ..of(Kind::Simple, persons.clone())
    };
    let said = layered.unbounded().expect("refused");
    assert!(said.contains("no login session"), "{said}");
    // In an account's slice, it is the account's.
    let account = ProgramManifest {
        slice: Slice::Account(1000),
        ..of(Kind::Simple, persons)
    };
    assert_eq!(account.unbounded(), None);
    // The workload's, both bounds, for the container host alone.
    let delegated = Limits {
        memory: Some(Memory::Delegated),
        ..Limits::default()
    };
    let host = of(Kind::Notify, delegated.clone()).excepted(Exception::ContainerHost);
    assert_eq!(host.unbounded(), None);
    let said = of(Kind::Notify, delegated).unbounded().expect("refused");
    assert!(said.contains("no bound of its tasks"), "{said}");
    let tasked = Limits {
        tasks: Some(64),
        memory: Some(Memory::Delegated),
        ..Limits::default()
    };
    let said = of(Kind::Notify, tasked).unbounded().expect("refused");
    assert!(said.contains("divides no control group"), "{said}");
}

/// Requirement: a throttle holds a quarter over a part's measured peak,
/// in the whole mebibytes systemd's suffix writes (measurement 0193's
/// margin). Technique: boundary values at nought, a byte, a whole
/// mebibyte, one byte past it and the largest size. Oracle: the
/// arithmetic, by hand.
#[test]
fn a_throttle_spares_a_quarter_over_a_peak_in_whole_mebibytes() {
    assert_eq!(spared(0), 0);
    assert_eq!(spared(1), MIB);
    assert_eq!(spared(4 * MIB), 5 * MIB);
    // 4 MiB and a byte, a quarter more: 5 MiB and two bytes.
    assert_eq!(spared(4 * MIB + 1), 6 * MIB);
    assert_eq!(spared(u64::MAX), u64::MAX);
    assert_eq!(
        Limits::throttled(4 * MIB, 8),
        Limits {
            memory: Some(Memory::Throttled(5 * MIB)),
            tasks: Some(8),
            ..Limits::default()
        }
    );
}

/// Requirement: a unit says its memory's bound by the directives its kind
/// of bound is, and why, beside them: a throttle alone; for a parser of
/// hostile input a throttle and then an end above it; none for a bound
/// left to a slice or for one unthrottled. Technique: one case each kind,
/// a size in whole mebibytes and one not. Oracle:
/// systemd.resource-control(5), `MemoryHigh=` throttles and `MemoryMax=`
/// ends; sizes in bytes or with the suffix `M`.
#[test]
fn each_bound_of_memory_is_said_by_its_own_directives_and_reason() {
    assert_eq!(
        Memory::Throttled(64 * MIB).directives(),
        [("MemoryHigh", "64M".to_owned())]
    );
    assert_eq!(
        Memory::Throttled(4_743_168).directives(),
        [("MemoryHigh", "4743168".to_owned())]
    );
    let ended = Memory::Ended {
        high: 4_743_168,
        most: 64 * MIB,
        parses: "what any client of the internet sends",
    };
    // The throttle first, then the end above it.
    assert_eq!(
        ended.directives(),
        [
            ("MemoryHigh", "4743168".to_owned()),
            ("MemoryMax", "64M".to_owned())
        ]
    );
    assert!(
        ended
            .because()
            .contains("a security property: it parses what any client of the internet sends")
    );
    assert!(Memory::Throttled(MIB).because().contains("never ended"));
    for left in [Memory::Persons, Memory::Delegated] {
        assert!(left.directives().is_empty(), "{left:?}");
        assert!(left.because().contains("slice"), "{left:?}");
    }
    let unthrottled = Memory::Unthrottled {
        because: "every unit of the machine waits for it",
    };
    assert_eq!(unthrottled.directives(), Vec::<(&str, String)>::new());
    assert!(
        unthrottled
            .because()
            .contains("neither throttled nor ended: every unit of the machine waits for it"),
        "{}",
        unthrottled.because()
    );
}

/// Requirement: decision 0411 item 8 -- a unit ended for its memory is
/// throttled first, so that its end lies above its throttle. Technique:
/// boundary values of the end about the throttle: one below it, at it
/// and one byte above it. Oracle: systemd.resource-control(5), an end at
/// or below the throttle ends the unit before the kernel throttles it.
#[test]
fn an_end_at_or_below_its_throttle_is_refused_and_one_above_it_is_written() {
    let ended = |high: u64, most: u64| {
        of(
            Kind::Simple,
            Limits {
                tasks: Some(4),
                memory: Some(Memory::Ended {
                    high,
                    most,
                    parses: "what any client sends",
                }),
                ..Limits::default()
            },
        )
        .unbounded()
    };
    for most in [4 * MIB - 1, 4 * MIB] {
        let said = ended(4 * MIB, most).expect("refused");
        assert!(
            said.contains("ended at or below its throttle")
                && said.ends_with("(decision 0411 item 8)"),
            "{most}: {said}"
        );
    }
    assert_eq!(ended(4 * MIB, 4 * MIB + 1), None);
}

/// Requirement: decision 0411 item 8 -- a unit neither throttled nor
/// ended is the keyring's alone, and says why in its unit. Technique:
/// decision table over the program it runs (the keyring, another) and the
/// reason (empty, said), and the keyring run only before, after, at the stop
/// of or as the reload of another. Oracle: the coordinator's ruling of
/// 2026-12-31 on unitbounds' decision 2: the keyring, which every other unit
/// waits for, gets no memory throttle; the second review of 2026-12-31 and
/// the interdiff review: no other unit opts out, its client neither.
#[test]
fn a_unit_unthrottled_is_refused_but_the_keyring_s_with_its_reason() {
    let unthrottled = |keyring: bool, because: &'static str| {
        ProgramManifest {
            own: keyring.then_some(&atomos_programs::KEYRING),
            ..of(
                Kind::Notify,
                Limits {
                    tasks: Some(32),
                    memory: Some(Memory::Unthrottled { because }),
                    ..Limits::default()
                },
            )
        }
        .unbounded()
    };
    let reason = "every unit of the machine waits for its vault";
    for keyring in [true, false] {
        let said = unthrottled(keyring, "").expect("refused");
        assert!(
            said.contains("neither throttled nor ended without saying why"),
            "{said}"
        );
    }
    assert_eq!(unthrottled(true, reason), None);
    let said = unthrottled(false, reason).expect("refused");
    assert!(said.contains("which the keyring alone may be"), "{said}");
    // A unit that runs the keyring only around its start -- before it, after
    // it, as it stops or reloads -- is its client, not the keyring.
    let keyring = [
        atomos_programs::KEYRING.path.to_owned(),
        "opened".to_owned(),
    ];
    for around in 0..4 {
        let mut client = ProgramManifest {
            own: None,
            start: vec!["/usr/sbin/a-daemon".to_owned()],
            ..of(
                Kind::Notify,
                Limits {
                    tasks: Some(32),
                    memory: Some(Memory::Unthrottled { because: reason }),
                    ..Limits::default()
                },
            )
        };
        match around {
            0 => client.start_before = vec![keyring.to_vec()],
            1 => client.start_after = vec![keyring.to_vec()],
            2 => client.stop_after = vec![keyring.to_vec()],
            _ => client.reload = keyring.to_vec(),
        }
        let said = client.unbounded().expect("refused");
        assert!(
            said.contains("which the keyring alone may be"),
            "{around}: {said}"
        );
    }
}

/// Requirement: a parser of hostile input is throttled above its need
/// with the same margin as every other unit (measurement 0193's), and
/// ended where its caller says. Technique: boundary values of the need --
/// nought, a byte past a whole mebibyte, and a measured peak. Oracle: the
/// arithmetic, by hand.
#[test]
fn an_ended_unit_is_throttled_above_its_need_with_the_margin() {
    for (need, high) in [(0, 0), (4 * MIB + 1, 6 * MIB), (7_544_832, 9 * MIB)] {
        assert_eq!(spared(need), high, "{need}");
        assert_eq!(
            Limits::ended(need, 64 * MIB, "the names clients give", 16),
            Limits {
                memory: Some(Memory::Ended {
                    high,
                    most: 64 * MIB,
                    parses: "the names clients give",
                }),
                tasks: Some(16),
                ..Limits::default()
            },
            "{need}"
        );
    }
}

/// Requirement: a unit of a person's session is bounded in its tasks, its
/// memory left to its account's or its session's slice, and a manifest
/// takes its bounds whole as they are given it. Technique: one case of
/// each builder. Oracle: the bounds written out field by field.
#[test]
fn a_person_s_unit_is_bounded_in_its_tasks_and_a_manifest_takes_its_bounds_whole() {
    let persons = Limits {
        memory: Some(Memory::Persons),
        tasks: Some(32),
        ..Limits::default()
    };
    assert_eq!(Limits::persons(32), persons);
    let bounded = plain().bounded(Limits::persons(32));
    assert_eq!(bounded.limits, persons);
    assert_eq!(plain().bounded(Limits::default()).limits, Limits::default());
}

/// Requirement: what each bound throttles a unit above is read alike by
/// every reader of it -- the build's check of a unit against the
/// workload's throttle among them. Technique: one case each kind of bound.
/// Oracle: the bound's own `MemoryHigh=`, where it says one
/// (`Memory::directives`).
#[test]
fn what_a_unit_is_throttled_above_is_its_throttle_where_it_has_one() {
    let ended = Memory::Ended {
        high: 9 * MIB,
        most: 64 * MIB,
        parses: "x",
    };
    assert_eq!(Memory::Throttled(5 * MIB).high(), Some(5 * MIB));
    assert_eq!(ended.high(), Some(9 * MIB));
    for unthrottled in [
        Memory::Persons,
        Memory::Delegated,
        Memory::Unthrottled { because: "x" },
    ] {
        assert_eq!(unthrottled.high(), None, "{unthrottled:?}");
    }
    // The same figure as the directive says.
    for memory in [Memory::Throttled(5 * MIB), ended] {
        assert_eq!(
            memory.directives().first(),
            memory
                .high()
                .map(|high| ("MemoryHigh", format!("{}M", high / MIB)))
                .as_ref(),
            "{memory:?}"
        );
    }
}

/// Requirement: decision 0411 item 8 -- one function decides whether a
/// unit's memory holds a secret, from what it is handed, shown and may
/// read, and what it runs. Technique: decision table, each way of holding
/// one alone -- a credential, an import, the password agents' questions,
/// the keyring's sockets by any road, a key file by its name, a program
/// that declares it -- beside a credential the verified `/usr` holds, a
/// path shown that is no question, a public key and a name beside the
/// keyring's directory. Oracle: decision 0033 (what the keyring gives is a
/// secret, what `/usr` holds is not), systemd-ask-password(1) and the
/// names every key file of the image is given.
#[test]
fn what_holds_a_secret_is_read_from_what_it_is_handed() {
    let handed = |source: &str| ProgramManifest {
        credentials: vec![("key".to_owned(), source.to_owned())],
        ..plain()
    };
    let shown = |path: &str| ProgramManifest {
        own_run: Some(vec![Shown::read(path)]),
        ..plain()
    };
    assert!(handed("/run/atomos-keyring/give").holds_a_secret());
    assert!(handed("/etc/atomos/key").holds_a_secret());
    assert!(!handed("/usr/share/atomos/rules").holds_a_secret());
    assert!(
        ProgramManifest {
            imported_credentials: vec!["atomos.vault".to_owned()],
            ..plain()
        }
        .holds_a_secret()
    );
    assert!(shown(PASSWORD_QUESTIONS).holds_a_secret());
    assert!(shown(&format!("{PASSWORD_QUESTIONS}/")).holds_a_secret());
    assert!(!shown("/run/systemd/notify").holds_a_secret());
    // The keyring's sockets, by any road; a key file read, opened for it or
    // shown, by its name; a public key and a configuration are none.
    assert!(shown("/run/atomos-keyring/keep").holds_a_secret());
    assert!(shown(KEYRING_RUN).holds_a_secret());
    assert!(!shown("/run/atomos-keyringer/x").holds_a_secret());
    let read = |path: &str| ProgramManifest {
        readable: vec![path.to_owned()],
        ..plain()
    };
    assert!(read("/etc/atomos/time/nts.key").holds_a_secret());
    assert!(read("-/etc/ssh/ssh_host_ed25519_key").holds_a_secret());
    assert!(read("/etc/ssl/private/snakeoil.pem").holds_a_secret());
    assert!(!read("/etc/ssh/ssh_host_ed25519_key.pub").holds_a_secret());
    assert!(!read("/etc/atomos/keyring.toml").holds_a_secret());
    assert!(
        ProgramManifest {
            writable: vec!["/run/atomos-keyring/give".to_owned()],
            ..plain()
        }
        .holds_a_secret()
    );
    assert!(
        ProgramManifest {
            open_files: vec![("key".to_owned(), "/var/lib/atomos/failover.key".to_owned())],
            ..plain()
        }
        .holds_a_secret()
    );
    // A person's unit is decided by the one answer a system unit's takes.
    assert!(atomos_program_manifest::runs_a_secret_holder(
        &atomos_programs::KEYRING
    ));
    assert!(!atomos_program_manifest::runs_a_secret_holder(
        &atomos_programs::TIME
    ));
    assert!(
        plain()
            .program(&atomos_programs::KEYRING, &[])
            .holds_a_secret()
    );
    assert!(
        !plain()
            .program(&atomos_programs::TIME, &[])
            .holds_a_secret()
    );
    assert!(!plain().holds_a_secret());
}
