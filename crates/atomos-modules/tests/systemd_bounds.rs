// SPDX-License-Identifier: Apache-2.0

//! What a slice or a scope may hold of the machine's memory, and what is
//! kept for it (Q-229; measurements 0052 and 0193): the drop-ins
//! `systemd::bound` writes, what it refuses to write, and the oracle --
//! systemd itself, in test mode -- reading them as shares of the memory of
//! the machine it runs on.

use std::collections::BTreeMap;

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Amount, Bounded, Protection};

/// The logins' bounds, as the memory module lays them over `user.slice`.
fn logins_bounded() -> Bounded<'static> {
    Bounded {
        unit: "user.slice",
        name: "20-atomos-logins",
        because: &["Every login together.", "", "None of it in swap."],
        limit: Some(25),
        swap_limit: Some(0),
        protection: None,
    }
}

/// The drop-in `bound` writes.
fn bounded(bounded: &Bounded<'_>) -> String {
    let mut rootfs = Rootfs::new();
    systemd::bound(&mut rootfs, bounded)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    String::from_utf8(
        rootfs
            .read(&format!(
                "/etc/systemd/system/{}.d/{}.conf",
                bounded.unit, bounded.name
            ))
            .expect("the drop-in is written")
            .to_vec(),
    )
    .expect("a drop-in is text")
}

#[test]
fn a_slice_is_bounded_by_a_share_of_the_memory_and_swaps_only_where_it_may() {
    // A share, which systemd works out on the machine the image boots: the
    // build does not know how much memory that is (Q-229).
    let written = bounded(&logins_bounded());
    assert!(
        written.ends_with(
            "# Every login together.\n#\n# None of it in swap.\n[Slice]\nMemoryMax=25%\n\
             MemorySwapMax=0\n"
        ),
        "{written}"
    );
    let swapping = bounded(&Bounded {
        swap_limit: None,
        ..logins_bounded()
    });
    assert!(swapping.ends_with("[Slice]\nMemoryMax=25%\n"), "{swapping}");
    // A share of it in swap, and a share kept for it: the logins of a
    // machine with a seat session.
    let desktop = bounded(&Bounded {
        limit: Some(60),
        swap_limit: Some(15),
        protection: Some(Protection::BestEffort(Amount::Share(30))),
        ..logins_bounded()
    });
    assert!(
        desktop.ends_with("[Slice]\nMemoryMax=60%\nMemorySwapMax=15%\nMemoryLow=30%\n"),
        "{desktop}"
    );
    // Nothing but a guarantee: the services' share of the floor.
    let services = bounded(&Bounded {
        unit: "system.slice",
        limit: None,
        swap_limit: None,
        protection: Some(Protection::Hard(Amount::Share(8))),
        ..logins_bounded()
    });
    assert!(services.ends_with("[Slice]\nMemoryMin=8%\n"), "{services}");
    // Its header says what it is: what is kept, where nothing is bounded.
    assert!(
        services.starts_with(
            "# Written by atomos: what of the memory is kept for everything in system.slice.\n"
        ),
        "{services}"
    );
    assert!(
        written.starts_with(
            "# Written by atomos: what everything in user.slice holds of the memory.\n"
        ),
        "{written}"
    );
    // A scope's section is named for it, every login's by its name's start.
    let each = bounded(&Bounded {
        unit: "session-.scope",
        limit: Some(20),
        ..logins_bounded()
    });
    assert!(
        each.ends_with("[Scope]\nMemoryMax=20%\nMemorySwapMax=0\n"),
        "{each}"
    );
    // A service's, a template's for each of its instances, keeps a size:
    // what it runs in does not grow with the machine.
    let survivor = bounded(&Bounded {
        unit: "modprobe@.service",
        limit: None,
        swap_limit: None,
        protection: Some(Protection::Hard(Amount::Mebibytes(4))),
        ..logins_bounded()
    });
    assert!(
        survivor.ends_with("[Service]\nMemoryMin=4M\n"),
        "{survivor}"
    );
    // A size kept is no share, and is not weighed against one: 64 MiB kept
    // within a bound of a fifth is what any machine this runs on has -- on a
    // slice a step down the tree, as the survivors' are; a top-level one
    // keeps a share alone (the next test).
    let sized = bounded(&Bounded {
        unit: "system-modprobe.slice",
        limit: Some(20),
        swap_limit: None,
        protection: Some(Protection::BestEffort(Amount::Mebibytes(64))),
        ..logins_bounded()
    });
    assert!(
        sized.ends_with("[Slice]\nMemoryMax=20%\nMemoryLow=64M\n"),
        "{sized}"
    );
}

/// That each bound of `cases` is refused, saying what its case names and
/// the unit, and nothing written.
fn each_refused(cases: Vec<(Bounded<'_>, &str)>) {
    for (refused, named) in cases {
        let mut rootfs = Rootfs::new();
        let said = systemd::bound(&mut rootfs, &refused)
            .expect_err(named)
            .to_string();
        assert!(
            said.contains(named) && said.contains(refused.unit),
            "{named}: {said}"
        );
        assert!(
            rootfs.entries().is_empty(),
            "nothing is written for a refusal: {said}"
        );
    }
}

#[test]
fn what_a_bound_cannot_say_is_refused() {
    each_refused(vec![
        (
            Bounded {
                unit: "user.socket",
                ..logins_bounded()
            },
            "no slice, scope or service",
        ),
        (
            Bounded {
                unit: "user.Slice",
                ..logins_bounded()
            },
            "no slice, scope or service",
        ),
        (
            Bounded {
                unit: "user slice",
                ..logins_bounded()
            },
            "not a unit's name",
        ),
        (
            Bounded {
                name: "20 atomos",
                ..logins_bounded()
            },
            "is not a drop-in's name",
        ),
        (
            Bounded {
                because: &["two\nlines"],
                ..logins_bounded()
            },
            "is not one line",
        ),
    ]);
}

#[test]
fn a_share_no_memory_is_or_more_kept_than_held_is_refused() {
    each_refused(vec![
        (
            Bounded {
                limit: Some(0),
                ..logins_bounded()
            },
            "MemoryMax=0% is not a share of memory anything can run in",
        ),
        (
            Bounded {
                limit: Some(101),
                ..logins_bounded()
            },
            "MemoryMax=101% is not a share of memory anything can run in",
        ),
        (
            Bounded {
                swap_limit: Some(101),
                ..logins_bounded()
            },
            "MemorySwapMax=101% is more than all of the memory",
        ),
        (
            Bounded {
                protection: Some(Protection::Hard(Amount::Share(0))),
                ..logins_bounded()
            },
            "MemoryMin=0% is not a share of memory anything can run in",
        ),
        (
            Bounded {
                protection: Some(Protection::BestEffort(Amount::Share(101))),
                limit: None,
                ..logins_bounded()
            },
            "MemoryLow=101% is not a share of memory anything can run in",
        ),
        (
            Bounded {
                protection: Some(Protection::BestEffort(Amount::Share(26))),
                ..logins_bounded()
            },
            "MemoryLow=26% keeps more than MemoryMax=25% lets it hold",
        ),
        (
            Bounded {
                limit: None,
                protection: Some(Protection::Hard(Amount::Mebibytes(0))),
                ..logins_bounded()
            },
            "MemoryMin=0M keeps nothing",
        ),
        (
            Bounded {
                limit: None,
                swap_limit: None,
                protection: None,
                ..logins_bounded()
            },
            "a bound that bounds nothing and keeps nothing",
        ),
        // Decision 0152 as amended 2026-12-26 (the review of that day): what
        // a top-level slice beside the base and the workload keeps, the
        // workload's bound leaves room for as a share; a size there
        // the layers' generator refuses at every start, laying neither
        // layer's bounds, so the build refuses to write it.
        (
            Bounded {
                limit: None,
                protection: Some(Protection::BestEffort(Amount::Mebibytes(16))),
                ..logins_bounded()
            },
            "MemoryLow=16M is a size kept by a top-level slice beside the base and the workload",
        ),
        (
            Bounded {
                unit: "machine.slice",
                limit: None,
                protection: Some(Protection::Hard(Amount::Mebibytes(64))),
                ..logins_bounded()
            },
            "MemoryMin=64M is a size kept by a top-level slice beside the base and the workload",
        ),
    ]);
}

/// What the image's systemd, Debian's pinned (decision 0077), in test
/// mode, makes of each unit of `units` -- loaded by
/// its name, with the bound's drop-in laid over the unit, the name's start
/// or the template it is of: every setting it prints of each, by the unit's
/// name.
fn as_systemd_reads(units: &[(&str, Bounded<'_>)]) -> BTreeMap<String, BTreeMap<String, String>> {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-bounded-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let mut wants = Vec::new();
    for (loaded, bound) in units {
        let drop_ins = directory.join(format!("{}.d", bound.unit));
        std::fs::create_dir_all(&drop_ins).expect("a directory for the units");
        // A service's instance is of its template's file; a slice is a
        // file of its own.
        let (file, text) = match loaded.split_once('@') {
            Some((template, _)) => (
                format!("{template}@.service"),
                "[Service]\nExecStart=/bin/true\n",
            ),
            None => ((*loaded).to_owned(), "[Unit]\nDescription=A slice\n"),
        };
        std::fs::write(directory.join(file), text).expect("the unit");
        std::fs::write(
            drop_ins.join(format!("{}.conf", bound.name)),
            bounded(bound),
        )
        .expect("the drop-in");
        wants.push(*loaded);
    }
    std::fs::write(
        directory.join("atomos-test.target"),
        format!("[Unit]\nWants={}\n", wants.join(" ")),
    )
    .expect("the target");

    let out = atomos_testkit::run::pinned("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("unshare runs");
    let complaints: Vec<String> = String::from_utf8_lossy(&out.stderr)
        .lines()
        .filter(|line| line.contains(&*directory.to_string_lossy()))
        .map(str::to_owned)
        .collect();
    assert!(complaints.is_empty(), "{complaints:?}");

    let printed = String::from_utf8_lossy(&out.stdout);
    units
        .iter()
        .map(|(loaded, _)| {
            let section = printed
                .split("\u{2192} Unit ")
                .find(|section| section.starts_with(&format!("{loaded}:")))
                .unwrap_or_else(|| panic!("systemd did not load {loaded}:\n{printed}"));
            let settings = section
                .lines()
                .filter_map(|line| line.trim().split_once(": "))
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect();
            ((*loaded).to_owned(), settings)
        })
        .collect()
}

/// What the kernel says this machine has, in bytes.
fn this_machine_s_memory() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .expect("the kernel's account")
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|kilobytes| kilobytes.trim().trim_end_matches(" kB").parse::<u64>().ok())
        .expect("MemTotal")
        * 1024
}

/// That `settings` hold `name` at `share` percent of `total`, to the page
/// below it, as systemd rounds it.
fn holds_share(settings: &BTreeMap<String, String>, name: &str, share: u64, total: u64) {
    let value: u64 = settings
        .get(name)
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("no {name} in {settings:?}"));
    let exact = total * share / 100;
    assert!(
        value <= exact && exact - value < 4096,
        "{name} {value} is not {share}% of {total}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned systemd, and the mechanism stage runs it"]
fn systemd_reads_a_slice_s_bounds_as_a_share_of_this_machine_s_memory() {
    let total = this_machine_s_memory();
    // Without a seat session: a quarter of what this machine has, and none
    // of it in swap.
    let read = as_systemd_reads(&[("user.slice", logins_bounded())]);
    holds_share(&read["user.slice"], "MemoryMax", 25, total);
    assert_eq!(read["user.slice"]["MemorySwapMax"], "0", "{read:?}");
    // With one: a share in swap, which systemd 257 takes of the memory --
    // not of the swap the machine has, as its manual says, which the claim
    // on the running machine holds as well -- what is kept for the logins,
    // and what the services are guaranteed.
    let read = as_systemd_reads(&[
        (
            "user.slice",
            Bounded {
                limit: Some(60),
                swap_limit: Some(15),
                protection: Some(Protection::BestEffort(Amount::Share(30))),
                ..logins_bounded()
            },
        ),
        (
            "system.slice",
            Bounded {
                unit: "system.slice",
                limit: None,
                swap_limit: None,
                protection: Some(Protection::Hard(Amount::Share(8))),
                ..logins_bounded()
            },
        ),
    ]);
    holds_share(&read["user.slice"], "MemoryMax", 60, total);
    holds_share(&read["user.slice"], "MemorySwapMax", 15, total);
    holds_share(&read["user.slice"], "MemoryLow", 30, total);
    holds_share(&read["system.slice"], "MemoryMin", 8, total);
    // No bound of its own: systemd's limit that is none, `u64::MAX`.
    assert_eq!(
        read["system.slice"]["MemoryMax"],
        u64::MAX.to_string(),
        "{read:?}"
    );
    // Every account's slice by its name's start, and a seat session's
    // account's by its own name over it, as a later drop-in: its share wins.
    let account = Bounded {
        unit: "user-.slice",
        name: "20-atomos-account",
        limit: Some(25),
        ..logins_bounded()
    };
    let read = as_systemd_reads(&[
        ("user.slice", logins_bounded()),
        ("user-1000.slice", account),
        ("user-1001.slice", account),
        (
            "user-1000.slice",
            Bounded {
                unit: "user-1000.slice",
                name: "30-atomos-seat-account",
                limit: Some(60),
                swap_limit: Some(15),
                protection: Some(Protection::BestEffort(Amount::Share(30))),
                ..logins_bounded()
            },
        ),
        // A template's instance keeps the size its template's drop-in
        // says, in bytes.
        (
            "modprobe@loop.service",
            Bounded {
                unit: "modprobe@.service",
                name: "20-atomos-survives",
                limit: None,
                swap_limit: None,
                protection: Some(Protection::Hard(Amount::Mebibytes(4))),
                ..logins_bounded()
            },
        ),
    ]);
    holds_share(&read["user-1001.slice"], "MemoryMax", 25, total);
    assert_eq!(read["user-1001.slice"]["MemorySwapMax"], "0", "{read:?}");
    holds_share(&read["user-1000.slice"], "MemoryMax", 60, total);
    holds_share(&read["user-1000.slice"], "MemorySwapMax", 15, total);
    holds_share(&read["user-1000.slice"], "MemoryLow", 30, total);
    assert_eq!(
        read["modprobe@loop.service"]["MemoryMin"],
        (4u64 << 20).to_string(),
        "{read:?}"
    );
}
