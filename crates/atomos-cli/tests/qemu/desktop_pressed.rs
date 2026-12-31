// SPDX-License-Identifier: Apache-2.0

//! A desktop machine's memory measured as its logins are pressed: what its
//! start holds with and without the attack round (measurement 0404), a
//! workload's memory bomb beside its session kept three ways (measurement
//! 0406), and its logins kept and weighed against attacks beside and inside
//! them (measurement 0409). Apart from `desktop_session`, which holds the
//! rest of a desktop session's machines, as that file reached its length.

use std::path::Path;

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance;
use crate::acceptance::booted::it_handed_over;
use crate::acceptance::building::started_from;
use crate::acceptance::desktop::{DesktopMachine, a_desktop_built, a_desktop_started};

/// `count` desktop machines at once, each given what the desktop test's
/// hardware gives it, shown as a machine's screen is.
fn machines_at_once(count: u64) -> Machines {
    Machines::of(count, acceptance::desktop::MEMORY, Display::OF_A_MACHINE)
}

/// How many starts of each kind measurement 0404 reads: with the attack
/// round and without it.
const STARTS_OF_EACH_KIND: usize = 10;

/// How many of measurement 0404's machines run side by side: half of them
/// asking the attack round and half not, so that both kinds meet the same
/// host.
const SIDE_BY_SIDE: usize = 10;

#[test]
#[ignore = "a measurement: run it with --ignored when what a desktop machine's start holds of its memory is in question, on a build VM (measurement 0404)"]
fn a_desktop_machine_s_memory_over_its_start_with_and_without_the_attack_round() {
    // Measurement 0404: what presses a desktop machine's logins into swap
    // by the time its apps run. STARTS_OF_EACH_KIND machines start from
    // copies of the built disk asking the attack round (decision 0152), as
    // the memory test's first start does, and as many asking none, as every
    // other start does, SIDE_BY_SIDE at a time, the kinds alternating. Each
    // is read each second from its test daemon's first answer on, and read
    // out whole at rest once its apps run (`over_its_start`); each start is
    // said in one line, and each kind in how many of its starts swapped,
    // met the logins' bound in swap, or were reclaimed below what the
    // logins are kept.
    use acceptance::desktop::a_desktop_started_read_as_root;
    use acceptance::desktop_memory::{MemoryOverStart, over_its_start};

    let _machines = qemu::declared(machines_at_once(SIDE_BY_SIDE as u64));
    let at = workspace();
    let key = a_desktop_built(&at);
    let (at, key, root): (&Path, &Path, &Path) = (&at, &key, &at.join("keys/ssh-root"));
    let kinds: Vec<bool> = (0..2 * STARTS_OF_EACH_KIND)
        .map(|number| number % 2 == 0)
        .collect();
    let mut starts: Vec<MemoryOverStart> = Vec::new();
    for (batch, kinds) in kinds.chunks(SIDE_BY_SIDE).enumerate() {
        let ended: Vec<(usize, std::thread::Result<MemoryOverStart>)> =
            std::thread::scope(|scope| {
                let running: Vec<_> = kinds
                    .iter()
                    .enumerate()
                    .map(|(index, attacked)| {
                        let number = batch * SIDE_BY_SIDE + index + 1;
                        let attacked = *attacked;
                        let reading = scope.spawn(move || {
                            let one = at.join(format!("machine-{number}"));
                            std::fs::create_dir(&one).expect("a directory of the machine's own");
                            std::fs::copy(started_from(at), started_from(&one))
                                .expect("a copy of the disk not yet started from");
                            let (powered_on, files) =
                                a_desktop_started_read_as_root(at, &one, key, attacked);
                            let start = over_its_start(
                                powered_on,
                                &files,
                                root,
                                attacked,
                                &format!("machine {number}"),
                            );
                            std::fs::remove_dir_all(&one)
                                .expect("the machine's directory, removed");
                            start
                        });
                        (number, reading)
                    })
                    .collect();
                running
                    .into_iter()
                    .map(|(number, reading)| (number, reading.join()))
                    .collect()
            });
        for (number, start) in ended {
            match start {
                Ok(start) => {
                    println!(
                        "MEASURED machine {number}, {}: the logins held {} bytes, at most {} of \
                         {} in swap, first at {:?} s, reclaimed below what they are kept {} \
                         times; the compressed swap took at most {} bytes; on the console {:?}",
                        if start.attacked {
                            "the attack round asked"
                        } else {
                            "no round asked"
                        },
                        start.held,
                        start.swapped,
                        start.swap_bound,
                        start.first_swapped,
                        start.below_low,
                        start.compressed_most,
                        start.marks
                    );
                    starts.push(start);
                }
                Err(_) => println!("MEASURED machine {number}: unread, its thread failed above"),
            }
        }
    }
    for attacked in [true, false] {
        let of: Vec<&MemoryOverStart> = starts
            .iter()
            .filter(|start| start.attacked == attacked)
            .collect();
        let count =
            |held: &dyn Fn(&MemoryOverStart) -> bool| of.iter().filter(|start| held(start)).count();
        println!(
            "MEASURED {}: {} starts read; swapped {}, at the logins' bound in swap {}, reclaimed \
             below what the logins are kept {}; held in swap {:?} bytes; the compressed swap \
             took at most {:?} bytes",
            if attacked {
                "asking the attack round"
            } else {
                "asking none"
            },
            of.len(),
            count(&|start| start.swapped > 0),
            count(&|start| start.swapped >= start.swap_bound),
            count(&|start| start.below_low > 0),
            of.iter().map(|start| start.swapped).collect::<Vec<_>>(),
            of.iter()
                .map(|start| start.compressed_most)
                .collect::<Vec<_>>(),
        );
    }
}

/// How many attacks of each variant measurement 0406 reads.
const ATTACKS_OF_EACH_KIND: usize = 9;

#[test]
#[ignore = "a measurement: run it with --ignored when how a desktop machine's session is kept beside a workload at its bound is in question, on a build VM (measurement 0406)"]
fn a_workload_s_memory_bomb_beside_a_desktop_session_kept_three_ways() {
    // Measurement 0406: decision 0152's promise -- a workload at its bound
    // never presses the person's session below its share -- as a60c5cd08c
    // keeps it (the logins' share as `MemoryLow=`, the attacker weighed as
    // a unit started in the workload is, 0), and the two halves of the way
    // examined: the share as `MemoryMin=`, and that with the attacker
    // weighed 1000, the kernel's first choice. Each variant attacks
    // ATTACKS_OF_EACH_KIND machines at rest, their apps running, with the
    // round's memory bomb (`a_workload_attacks`), the three variants side
    // by side; each attack is said in one line, and each variant in what
    // the kernel killed, what the session lost, the least the logins held
    // against their share, and how long the machine stalled.
    use acceptance::desktop_memory::{Attacked, Kept, ShareLaid, a_workload_attacks};

    const VARIANTS: [Kept; 3] = [
        Kept {
            laid: ShareLaid::Low,
            attacker_weight: 0,
        },
        Kept {
            laid: ShareLaid::Min,
            attacker_weight: 0,
        },
        Kept {
            laid: ShareLaid::Min,
            attacker_weight: 1000,
        },
    ];
    // Three of each way at once.
    let _machines = qemu::declared(machines_at_once(3 * VARIANTS.len() as u64));
    let at = workspace();
    let key = a_desktop_built(&at);
    let (at, key, root): (&Path, &Path, &Path) = (&at, &key, &at.join("keys/ssh-root"));
    let mut read: Vec<Attacked> = Vec::new();
    for round in 0..ATTACKS_OF_EACH_KIND / 3 {
        let ended: Vec<(usize, std::thread::Result<Attacked>)> = std::thread::scope(|scope| {
            let running: Vec<_> = (0..3 * VARIANTS.len())
                .map(|index| {
                    let number = round * 3 * VARIANTS.len() + index + 1;
                    let kept = VARIANTS[index % VARIANTS.len()];
                    let reading = scope.spawn(move || {
                        let one = at.join(format!("machine-{number}"));
                        std::fs::create_dir(&one).expect("a directory of the machine's own");
                        std::fs::copy(started_from(at), started_from(&one))
                            .expect("a copy of the disk not yet started from");
                        let DesktopMachine { machine, port, .. } =
                            a_desktop_started(at, &one, key, acceptance::desktop::PROCESSORS)
                                .session();
                        it_handed_over(&plain(
                            &machine.until(&["TESTD summary"], Timeout::Boot.duration()),
                        ));
                        let attacked = a_workload_attacks(
                            &machine,
                            port,
                            (key, root),
                            kept,
                            &format!("machine {number}"),
                        );
                        drop(machine);
                        std::fs::remove_dir_all(&one).expect("the machine's directory, removed");
                        attacked
                    });
                    (number, reading)
                })
                .collect();
            running
                .into_iter()
                .map(|(number, reading)| (number, reading.join()))
                .collect()
        });
        for (number, attacked) in ended {
            match attacked {
                Ok(attacked) => {
                    println!(
                        "MEASURED machine {number}, the logins kept by {:?}, the attacker weighed \
                         {}: killed {:?}; the session lost {:?}; the logins held at least {:?} of \
                         their {}, at most {} in swap, below memory.low {} times; stalled {:?} \
                         us (some, full); the attackers ended {}",
                        attacked.kept.laid,
                        attacked.kept.attacker_weight,
                        attacked.killed,
                        attacked.lost,
                        attacked.least,
                        attacked.share,
                        attacked.swapped,
                        attacked.below_low,
                        attacked.stalled,
                        attacked.ended
                    );
                    read.push(attacked);
                }
                Err(_) => println!("MEASURED machine {number}: unread, its thread failed above"),
            }
        }
    }
    for kept in VARIANTS {
        println!("{}", each_variant(&read, kept));
    }
}

/// Measurement 0406's line of the variant `kept`, of the attacks `read`,
/// what the kernel killed, what the session lost, the logins against their
/// share and in swap, the time to the first kill and the stalls: said.
fn each_variant(
    read: &[acceptance::desktop_memory::Attacked],
    kept: acceptance::desktop_memory::Kept,
) -> String {
    use acceptance::desktop_memory::Attacked;

    let of: Vec<&Attacked> = read
        .iter()
        .filter(|attacked| attacked.kept == kept)
        .collect();
    let count = |held: &dyn Fn(&Attacked) -> bool| of.iter().filter(|each| held(each)).count();
    let attacker = |task: &str| task.contains("/workload.slice/atomos-probe-attack-");
    format!(
        "MEASURED the logins kept by {:?}, the attacker weighed {}: {} attacks read; killed \
         the attacker alone {}, killed another {}, killed none {}; the session lost a \
         process {}; the logins below their share {}, swapped {}; the first kill after {:?} \
         s; stalled (some) {:?} us, the base {:?} us",
        kept.laid,
        kept.attacker_weight,
        of.len(),
        count(&|each| !each.killed.is_empty() && each.killed.iter().all(|(_, task)| attacker(task))),
        count(&|each| each.killed.iter().any(|(_, task)| !attacker(task))),
        count(&|each| each.killed.is_empty()),
        count(&|each| !each.lost.is_empty()),
        count(&|each| each.least.is_some_and(|least| least < each.share)),
        count(&|each| each.swapped > 0),
        of.iter()
            .filter_map(|each| each.killed.first().and_then(|(after, _)| *after))
            .collect::<Vec<_>>(),
        of.iter().map(|each| each.stalled.0).collect::<Vec<_>>(),
        of.iter().map(|each| each.base_stalled).collect::<Vec<_>>(),
    )
}

/// How many machines measurement 0409 reads, and how many of them at once.
const KEPT_AND_WEIGHED: usize = 10;
const KEPT_AND_WEIGHED_AT_ONCE: usize = 5;

#[test]
#[ignore = "a measurement: run it with --ignored when how a desktop machine keeps its logins against attacks beside and inside them is in question, on a build VM (measurement 0409)"]
fn a_desktop_machine_s_logins_kept_and_weighed_against_attacks_beside_and_inside_them() {
    // Measurement 0409: how the machine as built keeps its logins against
    // attacks beside and inside them -- measured on tree bef84fcc90, the
    // logins' share kept as `MemoryMin=` and every process weighed by what
    // it must not lose, which was not taken (the record says why) -- on
    // KEPT_AND_WEIGHED machines at rest, their
    // apps running: the round's memory bomb in the workload, sustained;
    // then, a workload's service holding its working set within its own
    // bound, one of ada's apps leaking without end; a fork bomb in her
    // login over SSH, and one as her app; and her logins' memory filled
    // with file cache, the workload's memory bomb then. Each machine is
    // said in its lines, and the whole in one.
    use acceptance::desktop_memory::{
        Attacked, Kept, ShareLaid, Withstood, a_machine_at_rest_has_swapped_none_of_its_session,
        a_workload_attacks, kept_and_weighed,
    };

    let _machines = qemu::declared(machines_at_once(KEPT_AND_WEIGHED_AT_ONCE as u64));
    let at = workspace();
    let key = a_desktop_built(&at);
    let (at, key, root): (&Path, &Path, &Path) = (&at, &key, &at.join("keys/ssh-root"));
    let mut read: Vec<(Attacked, Withstood)> = Vec::new();
    for round in 0..KEPT_AND_WEIGHED / KEPT_AND_WEIGHED_AT_ONCE {
        let ended: Vec<(usize, std::thread::Result<(Attacked, Withstood)>)> =
            std::thread::scope(|scope| {
                let running: Vec<_> = (0..KEPT_AND_WEIGHED_AT_ONCE)
                    .map(|index| {
                        let number = round * KEPT_AND_WEIGHED_AT_ONCE + index + 1;
                        let reading = scope.spawn(move || {
                            let one = at.join(format!("machine-{number}"));
                            std::fs::create_dir(&one).expect("a directory of the machine's own");
                            std::fs::copy(started_from(at), started_from(&one))
                                .expect("a copy of the disk not yet started from");
                            let DesktopMachine { machine, port, .. } =
                                a_desktop_started(at, &one, key, acceptance::desktop::PROCESSORS)
                                    .session();
                            it_handed_over(&plain(
                                &machine.until(&["TESTD summary"], Timeout::Boot.duration()),
                            ));
                            let name = format!("machine {number}");
                            a_machine_at_rest_has_swapped_none_of_its_session(
                                &machine,
                                port,
                                (key, root),
                            );
                            let attacked = a_workload_attacks(
                                &machine,
                                port,
                                (key, root),
                                Kept {
                                    laid: ShareLaid::AsBuilt,
                                    attacker_weight: 0,
                                },
                                &name,
                            );
                            let withstood = kept_and_weighed(&machine, port, (key, root), &name);
                            drop(machine);
                            std::fs::remove_dir_all(&one)
                                .expect("the machine's directory, removed");
                            (attacked, withstood)
                        });
                        (number, reading)
                    })
                    .collect();
                running
                    .into_iter()
                    .map(|(number, reading)| (number, reading.join()))
                    .collect()
            });
        for (number, ended) in ended {
            match ended {
                Ok((attacked, withstood)) => {
                    print!(
                        "{}",
                        one_machine_kept_and_weighed(number, &attacked, &withstood)
                    );
                    read.push((attacked, withstood));
                }
                Err(_) => println!("MEASURED machine {number}: unread, its thread failed above"),
            }
        }
    }
    println!("{}", every_machine_kept_and_weighed(&read));
}

/// Measurement 0409's lines of machine `number`: what the workload's bomb,
/// each attack inside the logins and the bomb beside the logins' file
/// cache did.
fn one_machine_kept_and_weighed(
    number: usize,
    attacked: &acceptance::desktop_memory::Attacked,
    withstood: &acceptance::desktop_memory::Withstood,
) -> String {
    use std::fmt::Write as _;

    let mut said = String::new();
    let _ = writeln!(
        said,
        "MEASURED machine {number}, the workload's bomb: killed {:?}; the session \
         lost {:?}; the logins held at least {:?} of their {}, {} in swap; the base \
         stalled {:?} us",
        attacked.killed,
        attacked.lost,
        attacked.least,
        attacked.share,
        attacked.swapped,
        attacked.base_stalled
    );
    for (what, turned) in [
        ("an app leaking", &withstood.leak),
        ("a fork bomb in a login", &withstood.forks_in_a_login),
        ("a fork bomb as an app", &withstood.forks_in_an_app),
    ] {
        let _ = writeln!(
            said,
            "MEASURED machine {number}, {what}: killed {:?}; the session lost \
             {:?}; the workload's service kept {}; root's login lost {}; the base stalled \
             {:?} us; ada's slice: {}",
            turned.killed,
            turned.lost,
            turned.service_kept,
            turned.root_lost,
            turned.base_stalled,
            turned.bounds
        );
    }
    let _ = writeln!(
        said,
        "MEASURED machine {number}, the logins weighed: root's over SSH {}, ada's over SSH {}",
        withstood.logins_weighed.0, withstood.logins_weighed.1
    );
    let cached = &withstood.cached;
    let _ = writeln!(
        said,
        "MEASURED machine {number}, the workload's bomb beside {} bytes of the \
         logins' file cache: killed {:?}; the session lost {:?}; the logins held \
         at least {:?} of their {}; the base stalled {:?} us",
        withstood.cache,
        cached.killed,
        cached.lost,
        cached.least,
        cached.share,
        cached.base_stalled
    );
    said
}

/// Measurement 0409's line of every machine `read`: how often each attack
/// killed what it should alone, and cost the session or the workload's
/// service.
fn every_machine_kept_and_weighed(
    read: &[(
        acceptance::desktop_memory::Attacked,
        acceptance::desktop_memory::Withstood,
    )],
) -> String {
    use acceptance::desktop_memory::{Attacked, Withstood};

    let attacker = |task: &str| task.contains("/workload.slice/atomos-probe-attack-");
    let alone = |attacked: &Attacked| {
        !attacked.killed.is_empty() && attacked.killed.iter().all(|(_, task)| attacker(task))
    };
    let count = |held: &dyn Fn(&(Attacked, Withstood)) -> bool| {
        read.iter().filter(|each| held(each)).count()
    };
    format!(
        "MEASURED {} machines: the workload's bomb killed the attacker alone on {}, the session \
         lost a process on {}, the logins below their share on {}; the leaking app killed alone \
         on {}, the workload's service kept on {}; a fork bomb in a login cost the session a \
         process on {}, the service on {}; as an app on {}, {}, root's login on {} (in a login \
         on {}); with file cache the attacker alone killed on {}, the session lost a process on {}",
        read.len(),
        count(&|(attacked, _)| alone(attacked)),
        count(&|(attacked, _)| !attacked.lost.is_empty()),
        count(&|(attacked, _)| attacked.least.is_some_and(|least| least < attacked.share)),
        count(&|(_, withstood)| {
            !withstood.leak.killed.is_empty()
                && withstood
                    .leak
                    .killed
                    .iter()
                    .all(|(_, task)| task.contains("atomos-probe-leak"))
        }),
        count(&|(_, withstood)| withstood.leak.service_kept),
        count(&|(_, withstood)| !withstood.forks_in_a_login.lost.is_empty()),
        count(&|(_, withstood)| !withstood.forks_in_a_login.service_kept),
        count(&|(_, withstood)| !withstood.forks_in_an_app.lost.is_empty()),
        count(&|(_, withstood)| !withstood.forks_in_an_app.service_kept),
        count(&|(_, withstood)| withstood.forks_in_an_app.root_lost),
        count(&|(_, withstood)| withstood.forks_in_a_login.root_lost),
        count(&|(_, withstood)| alone(&withstood.cached)),
        count(&|(_, withstood)| !withstood.cached.lost.is_empty()),
    )
}
