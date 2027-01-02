// SPDX-License-Identifier: Apache-2.0

//! The judgement over claimants held to decision 0276 (roadmap M3.167):
//! each case of its tables, the research prototype's cases with the lab's
//! observations of two programs started together as their oracle, the
//! judgement over a machine's declarations, and its properties -- the
//! order its claims are handed in changes nothing, a claim stated twice is
//! one, every root cause is one finding, and the findings are those of
//! every pair of claims judged one by one.

use std::collections::{BTreeMap, BTreeSet};

use atomos_composition::resource::{Group, Identifier, KernelModule, Setting, Sysctl};
use atomos_composition::{
    Catalogue, Claim, Claimed, Declared, Evidence, Finding, Frame, Liveness, Outcome, Party,
    Provenance, Resolution, Resource, claims_of, judge,
};
use atomos_objects::{Aggregate, Core, Lock, ModuleName, Name, Object, SysctlKey};
use proptest::prelude::{
    BoxedStrategy, Just, Strategy, any, prop, prop_assert, prop_assert_eq, prop_oneof, proptest,
};

fn object(text: &str) -> Object {
    Object::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn exclusive(text: &str) -> Claim {
    Claim::Exclusive(object(text))
}

/// The claim `holder` of `party` makes on the object `text` spells,
/// exclusively and live as `liveness`.
fn claimed(
    holder: &'static str,
    party: Party,
    text: &str,
    liveness: Liveness,
) -> Claimed<&'static str> {
    Claimed::new(holder, party, exclusive(text), liveness)
}

/// The findings of `claims`, with no locked core.
fn findings_of(claims: &[Claimed<&'static str>]) -> Vec<Finding<&'static str>> {
    judge(claims, &Core::default())
}

/// The one finding of `claims`, as its outcome, subject and other.
fn one(claims: &[Claimed<&'static str>], core: &Core) -> (Outcome, &'static str, &'static str) {
    let findings = judge(claims, core);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let finding = &findings[0];
    (finding.outcome, finding.subject, finding.other)
}

/// Verifies: REQ-RESOURCE-44. Technique: decision table, the module's
/// table's rows before a precedence: one value shared, dormancy, a bounded
/// claim. Oracle: specification (decision 0276 points 3 and 6; CD-F2).
#[test]
fn where_two_holders_meet_sharing_dormancy_and_a_bound_decide_first() {
    use Liveness::{Dormant, Present, Running};
    use Party::{Atomos, Person};
    let none = Core::default();
    let file = "path:/etc/motd";
    // Both set one value: shared.
    assert_eq!(
        findings_of(&[
            claimed("copy", Person, file, Present).valued("hello"),
            claimed("motd", Atomos, file, Present).valued("hello"),
        ]),
        Vec::new()
    );
    // Both dormant: nothing; one dormant: a note, befalling the dormant.
    let listen = "listen:inet:host:udp/53:[::]";
    assert_eq!(
        findings_of(&[
            claimed("dnsmasq", Person, listen, Dormant),
            claimed("unbound", Atomos, listen, Dormant),
        ]),
        Vec::new()
    );
    // ... whichever of the two is handed in first.
    let dormant = claimed("dnsmasq", Person, listen, Dormant);
    let running = claimed("unbound", Atomos, listen, Running);
    for pair in [
        [dormant.clone(), running.clone()],
        [running.clone(), dormant],
    ] {
        assert_eq!(
            one(&pair, &none),
            (Outcome::DormantConflict, "dnsmasq", "unbound")
        );
    }
    // One only bounded: unknown, befalling the bounded, whichever is first.
    let unread = claimed("unread", Person, listen, Running).bounded();
    for pair in [
        [unread.clone(), running.clone()],
        [running.clone(), unread.clone()],
    ] {
        assert_eq!(one(&pair, &none), (Outcome::Unknown, "unread", "unbound"));
    }
    // Both bounded: unknown, befalling the person's.
    assert_eq!(
        one(&[running.bounded(), unread], &none),
        (Outcome::Unknown, "unread", "unbound")
    );
}

/// Verifies: REQ-RESOURCE-44. Technique: decision table, the module's
/// table's rows from a precedence on: a written order, a take-over, and
/// otherwise a contradiction, both directions. Oracle: specification
/// (decision 0276 points 2, 6 and 8; CD-F1 (a), CD-F8).
#[test]
fn where_two_holders_meet_a_written_order_or_a_take_over_displaces() {
    use Liveness::{Activatable, AtBoot, Present, Running};
    use Party::{Atomos, Person};
    let none = Core::default();
    let file = "path:/etc/motd";
    let listen = "listen:inet:host:udp/53:[::]";
    // A written precedence: at every boot over the tree, then by rank.
    assert_eq!(
        one(
            &[
                claimed("copy", Person, file, Present),
                claimed("mount", Person, "path:/etc/", AtBoot),
            ],
            &none
        ),
        (Outcome::Displacement, "copy", "mount")
    );
    let key = "sysctl:fs.suid_dumpable";
    assert_eq!(
        one(
            &[
                claimed("hardening", Atomos, key, AtBoot)
                    .valued("0")
                    .ranked("90-atomos.conf"),
                claimed("corekeeper", Person, key, AtBoot)
                    .valued("2")
                    .ranked("corekeeper.conf"),
            ],
            &none
        ),
        (Outcome::Displacement, "hardening", "corekeeper")
    );
    // ... the other way: atomos's key over the person's (CD-F8).
    assert_eq!(
        one(
            &[
                claimed("hardening", Atomos, key, AtBoot)
                    .valued("0")
                    .ranked("90-atomos.conf"),
                claimed("own", Person, key, AtBoot)
                    .valued("1")
                    .ranked("10-own.conf"),
            ],
            &none
        ),
        (Outcome::Displacement, "own", "hardening")
    );
    // ... and one rank, or none, is no order.
    assert_eq!(
        one(
            &[
                claimed("hardening", Atomos, key, AtBoot)
                    .valued("0")
                    .ranked("90"),
                claimed("own", Person, key, AtBoot).valued("1").ranked("90"),
            ],
            &none
        ),
        (Outcome::Contradiction, "own", "hardening")
    );
    // Taking atomos's object over: a displacement of atomos's, whichever
    // is handed in first.
    let copy = claimed("copy", Person, file, Present).taking_over();
    let motd = claimed("motd", Atomos, file, Present);
    for pair in [[copy.clone(), motd.clone()], [motd, copy]] {
        assert_eq!(one(&pair, &none), (Outcome::Displacement, "motd", "copy"));
    }
    // Otherwise a contradiction, whatever the liveness of two programs.
    for (liveness, other) in [
        (Running, Activatable),
        (Activatable, Running),
        (Running, Running),
    ] {
        assert_eq!(
            one(
                &[
                    claimed("unbound", Atomos, listen, other),
                    claimed("dnsmasq", Person, listen, liveness),
                ],
                &none
            ),
            (Outcome::Contradiction, "dnsmasq", "unbound")
        );
    }
}

/// Verifies: REQ-RESOURCE-44. Technique: decision table over a kernel
/// parameter's key and glob, both directions and both orders of their
/// files. Oracle: specification (`sysctl.d(5)`: an explicit key takes
/// precedence over a glob, whatever the files' order; globs among
/// themselves by the files' order).
#[test]
fn a_kernel_parameter_s_explicit_key_takes_effect_over_a_glob() {
    use Liveness::AtBoot;
    use Party::{Atomos, Person};
    let none = Core::default();
    // An explicit key over a glob that includes it, whatever the ranks:
    // the glob's holder is displaced on that key.
    let glob = "sysctl:net.ipv4.conf.*.rp_filter";
    let explicit = "sysctl:net.ipv4.conf.eth0.rp_filter";
    for (atomos_s, persons, displaced, kept) in [
        (explicit, glob, "loose", "hardening"),
        (glob, explicit, "hardening", "loose"),
    ] {
        for rank in ["10-loose.conf", "99-loose.conf"] {
            assert_eq!(
                one(
                    &[
                        claimed("hardening", Atomos, atomos_s, AtBoot)
                            .valued("1")
                            .ranked("90-atomos.conf"),
                        claimed("loose", Person, persons, AtBoot)
                            .valued("0")
                            .ranked(rank),
                    ],
                    &none
                ),
                (Outcome::Displacement, displaced, kept),
                "{atomos_s} against {persons} in {rank}"
            );
        }
    }
    // ... two globs by their ranks.
    assert_eq!(
        one(
            &[
                claimed("hardening", Atomos, glob, AtBoot)
                    .valued("1")
                    .ranked("90-atomos.conf"),
                claimed("loose", Person, "sysctl:net.ipv4.conf.e*.rp_filter", AtBoot)
                    .valued("0")
                    .ranked("99-loose.conf"),
            ],
            &none
        ),
        (Outcome::Displacement, "hardening", "loose")
    );
}

/// Verifies: REQ-RESOURCE-44. Technique: equivalence partitioning over two
/// subtrees: two mounts one below the other, in either order and of
/// either party, two mounts at one path, and two subtrees present in the
/// tree one below the other. Oracle: specification (systemd.mount(5):
/// mounts are ordered by their paths, a deeper one mounted over the one it
/// lies in; decision 0276 point 6: two exclusive claims with no written
/// order between them contradict).
#[test]
fn a_deeper_mount_takes_effect_over_the_mount_it_lies_in() {
    use Liveness::{AtBoot, Present};
    use Party::{Atomos, Person};
    let none = Core::default();
    // A pool's dataset at /srv and a mount at /srv/media; the kernel's
    // /tmp and a person's mount below it.
    // `/bin` is mounted where it leads, below `/usr`.
    for (outer, inner, at, below) in [
        (Person, Person, "path:/srv/", "path:/srv/media/"),
        (Atomos, Person, "path:/tmp/", "path:/tmp/x/"),
        (Person, Person, "path:/usr/", "path:/bin/"),
    ] {
        let mounted = claimed("outer", outer, at, AtBoot);
        let deeper = claimed("inner", inner, below, AtBoot);
        for pair in [
            [mounted.clone(), deeper.clone()],
            [deeper.clone(), mounted.clone()],
        ] {
            assert_eq!(
                one(&pair, &none),
                (Outcome::Displacement, "outer", "inner"),
                "{at} and {below}"
            );
        }
    }
    // Two mounts at one place -- one path, or two links of the root that
    // lead to one directory, in either order: neither is mounted over the
    // other by any written order.
    for (at, again) in [
        ("path:/srv/", "path:/srv/"),
        ("path:/lib64/", "path:/usr/lib64/"),
        ("path:/usr/lib64/", "path:/lib64/"),
    ] {
        assert_eq!(
            one(
                &[
                    claimed("first", Person, at, AtBoot),
                    claimed("second", Person, again, AtBoot),
                ],
                &none
            )
            .0,
            Outcome::Contradiction,
            "{at} and {again}"
        );
    }
    // Two directories each held whole, one below the other: no order.
    assert_eq!(
        one(
            &[
                claimed("tree", Atomos, "path:/srv/", Present),
                claimed("copy", Person, "path:/srv/media/", Present),
            ],
            &none
        ),
        (Outcome::Contradiction, "copy", "tree")
    );
}

/// Verifies: REQ-RESOURCE-49. Technique: equivalence partitioning over the
/// parties of two holders, each outcome that offers ways out. Oracle:
/// specification (the coordinator's ruling on the review of block
/// conflictalgebra, finding 7: a clash between two of atomos's own holders
/// is atomos's defect, said as such, with no way out offered to the
/// person).
#[test]
fn a_clash_of_two_of_atomos_s_own_holders_is_its_defect_with_no_way_out() {
    use Liveness::{AtBoot, Present, Running};
    use Party::{Atomos, Person};
    let key = "sysctl:fs.suid_dumpable";
    let listen = "listen:inet:host:udp/53:[::]";
    let file = "path:/etc/motd";
    for (pair, outcome) in [
        (
            [
                claimed("hardening", Atomos, key, AtBoot)
                    .valued("0")
                    .ranked("10-hardening.conf"),
                claimed("tuning", Atomos, key, AtBoot)
                    .valued("2")
                    .ranked("90-tuning.conf"),
            ],
            Outcome::Displacement,
        ),
        (
            [
                claimed("resolver", Atomos, listen, Running),
                claimed("dhcp", Atomos, listen, Running),
            ],
            Outcome::Contradiction,
        ),
        (
            [
                claimed("motd", Atomos, file, Present).bounded(),
                claimed("issue", Atomos, file, Present),
            ],
            Outcome::Unknown,
        ),
    ] {
        let found = findings_of(&pair);
        assert_eq!(found.len(), 1, "{found:#?}");
        assert_eq!(found[0].outcome, outcome);
        assert!(found[0].is_atomos_s_defect());
        assert_eq!(found[0].resolutions, BTreeSet::new(), "{outcome:?}");
    }
    // Beside the person's holder, the same clash offers its ways out.
    let between = findings_of(&[
        claimed("resolver", Atomos, listen, Running),
        claimed("dnsmasq", Person, listen, Running),
    ]);
    assert!(!between[0].is_atomos_s_defect());
    assert!(between[0].resolutions.contains(&Resolution::StandDown));
    let persons = findings_of(&[
        claimed("dnsmasq", Person, listen, Running),
        claimed("unbound", Person, listen, Running),
    ]);
    assert!(!persons[0].is_atomos_s_defect());
    assert!(persons[0].resolutions.contains(&Resolution::GiveUp));
}

/// Verifies: REQ-RESOURCE-45. Technique: exhaustive over the locked core
/// atomos marks. Oracle: specification (decision 0276 point 9, items 1, 4
/// and 7, each object in its one spelling, REQ-RESOURCE-1) -- every object
/// the decision names is in it, spelled as an object reads, and nothing
/// else.
#[test]
fn atomos_s_locked_core_holds_each_object_the_decision_names_in_its_one_spelling() {
    let named = [
        "aggregate:firewall",
        "control:clock",
        "kmod:zfs",
        "path:/efi/",
        "path:/etc/atomos-firewall/declaration.json",
        "path:/etc/atomos/time.yaml",
    ];
    let core = Core::atomos();
    let spelled: BTreeSet<String> = core.objects().iter().map(ToString::to_string).collect();
    assert_eq!(
        spelled,
        named.iter().map(|text| (*text).to_owned()).collect()
    );
    for text in named {
        assert!(core.objects().contains(&object(text)), "{text}");
        assert_eq!(core.lock(&object(text)), Lock::Locked);
    }
    // Below the EFI system partition, everything is locked with it.
    assert_eq!(
        core.lock(&object("path:/efi/EFI/BOOT/BOOTX64.EFI")),
        Lock::Locked
    );
    assert_eq!(core.lock(&object("path:/etc/motd")), Lock::Displaceable);
}

/// Verifies: REQ-RESOURCE-45. Technique: decision table over the locked
/// core and each way atomos's claim could be displaced. Oracle:
/// specification (decision 0276 point 9: a claim on the locked core is a
/// contradiction, never a displacement; CD-F5 (b)).
#[test]
fn the_locked_core_is_never_displaced_and_offers_no_stand_down() {
    use Liveness::{AtBoot, Present, Running};
    use Party::{Atomos, Person};
    let core = Core::new([
        object("path:/etc/atomos/time.yaml"),
        object("control:clock"),
    ]);
    let time = "path:/etc/atomos/time.yaml";
    let taken = [
        claimed("copy", Person, time, Present).taking_over(),
        claimed("time", Atomos, time, Present),
    ];
    assert_eq!(one(&taken, &core), (Outcome::Contradiction, "copy", "time"));
    let finding = &judge(&taken, &core)[0];
    assert!(finding.locked);
    assert!(!finding.resolutions.contains(&Resolution::StandDown));
    // Displaceable, the same pair is a displacement to acknowledge.
    let displaceable = findings_of(&taken);
    assert_eq!(displaceable[0].outcome, Outcome::Displacement);
    assert_eq!(
        displaceable[0].resolutions,
        BTreeSet::from([Resolution::Acknowledge, Resolution::GiveUp])
    );
    // By a precedence: atomos's locked claim beneath a later one.
    assert_eq!(
        one(
            &[
                claimed("time", Atomos, time, Present),
                claimed("mount", Person, "path:/etc/atomos/", AtBoot),
            ],
            &core
        ),
        (Outcome::Contradiction, "mount", "time")
    );
    // A person's claim atomos's core takes effect over stays a
    // displacement of the person's.
    assert_eq!(
        one(
            &[
                claimed("copy", Person, "path:/etc/atomos/time.yaml", Present),
                claimed("core-mount", Atomos, "path:/etc/atomos/", AtBoot),
            ],
            &core
        ),
        (Outcome::Displacement, "copy", "core-mount")
    );
    // What is only bounded is no unknown to acknowledge on the core, either
    // side bounded; beside it, the same pair is.
    for (person_s, atomos_s) in [
        (Evidence::Bounded, Evidence::Derived),
        (Evidence::Derived, Evidence::Bounded),
    ] {
        let mut command = claimed("command", Person, "path:/etc/atomos/", Present);
        command.evidence = person_s;
        let mut time_s = claimed("time", Atomos, time, Present);
        time_s.evidence = atomos_s;
        let pair = [command, time_s];
        assert_eq!(
            one(&pair, &core),
            (Outcome::Contradiction, "command", "time")
        );
        assert_eq!(one(&pair, &Core::default()).0, Outcome::Unknown);
    }
    // The clock: two disciplines contradict, with no stand-down.
    let clock = judge(
        &[
            claimed("ntpsec", Person, "control:clock", Running),
            claimed("time", Atomos, "control:clock", Running),
        ],
        &core,
    );
    assert_eq!(clock[0].outcome, Outcome::Contradiction);
    assert_eq!(
        clock[0].resolutions,
        BTreeSet::from([Resolution::GiveUp, Resolution::Rebind])
    );
}

/// Verifies: REQ-RESOURCE-46. Technique: decision table over the
/// namespaces' rules of where two claims meet. Oracle: specification
/// (decision 0276 point 2; 0275 point 4; the primitivesplan review's
/// finding D4; REQ-RESOURCE-21 for sockets).
#[test]
fn claims_meet_by_their_namespace_s_rule() {
    use Liveness::{Present, Running};
    use Party::{Atomos, Person};
    let meets = |first: Claimed<&'static str>, second: Claimed<&'static str>| {
        !findings_of(&[first, second]).is_empty()
    };
    let pair = |first: &str, second: &str| {
        meets(
            claimed("a", Person, first, Present),
            claimed("b", Atomos, second, Present),
        )
    };
    // Containment: a subtree and what lies below it, a file and its keys,
    // a glob and the keys it matches.
    assert!(pair("path:/srv/", "path:/srv/data/x"));
    assert!(pair("path:/srv/data/x", "path:/srv/"));
    assert!(!pair("path:/srv/", "path:/srvx"));
    // Below a link of the root, what lies below the directory it leads
    // to, by either spelling, both orders: `/lib` and `/usr/lib`, and the
    // line's one library directory under x86-64's names, `/lib64` and
    // `/usr/lib64` (study systemdfirst, row 16).
    assert!(pair("path:/lib/", "path:/usr/lib/x"));
    assert!(pair("path:/lib/x", "path:/lib/"));
    assert!(!pair("path:/lib/", "path:/usr/libexec/x"));
    assert!(pair("path:/lib64/", "path:/usr/lib/ld-linux-x86-64.so.2"));
    assert!(pair("path:/usr/lib64/", "path:/lib/ld-linux-x86-64.so.2"));
    assert!(pair("path:/usr/lib/x", "path:/usr/lib64/"));
    assert!(!pair("path:/lib64/", "path:/usr/lib64x/y"));
    assert!(!pair("path:/lib64/", "path:/usr/bin/x"));
    // Two subtrees at links to one directory are one subtree.
    assert!(pair("path:/lib64/", "path:/usr/lib64/"));
    assert!(pair("path:/lib/", "path:/lib64/"));
    assert!(pair("path:/usr/lib/", "path:/lib64/"));
    assert!(!pair("path:/bin/", "path:/lib64/"));
    // A subtree at an ancestor of the directory a link leads to holds the
    // link's subtree, both orders.
    assert!(pair("path:/usr/", "path:/bin/"));
    assert!(pair("path:/lib64/", "path:/usr/"));
    assert!(!pair("path:/usr/share/", "path:/lib64/"));
    assert!(pair("path:/etc/os-release", "key:/etc/os-release#NAME"));
    assert!(pair(
        "sysctl:net.ipv4.conf.*.rp_filter",
        "sysctl:net.ipv4.conf.eth0.rp_filter"
    ));
    // Sockets by the kernel's rule: the wildcard takes 127.0.0.1's port;
    // two UDP sockets both reusing an address share it.
    assert!(pair(
        "listen:inet:host:udp/53:0.0.0.0",
        "listen:inet:host:udp/53:127.0.0.1"
    ));
    assert!(!pair(
        "listen:inet:host:udp/53:0.0.0.0",
        "listen:inet:host:tcp/53:0.0.0.0"
    ));
    assert!(!pair(
        "listen:inet:host:udp/5353:0.0.0.0;reuseaddr",
        "listen:inet:host:udp/5353:0.0.0.0;reuseaddr"
    ));
    // What accumulates never meets: memberships, a kernel module's options.
    assert!(!pair("group:video#ada", "group:video#ada"));
    assert!(!pair(
        "kmod:usb_storage#options",
        "kmod:usb_storage#options"
    ));
    assert!(pair("kmod:usb_storage", "kmod:usb_storage"));
    // Contributions meet within an aggregate of one value an object alone.
    let contribution = |holder, to: Aggregate, at: &str| {
        Claimed::new(
            holder,
            Person,
            Claim::Contributes { to, at: object(at) },
            Present,
        )
    };
    assert!(meets(
        contribution("a", Aggregate::Accounts, "uid:100").valued("kea"),
        contribution("b", Aggregate::Accounts, "uid:100").valued("dnsmasq"),
    ));
    assert!(!meets(
        contribution("a", Aggregate::Accounts, "uid:100").valued("kea"),
        contribution("b", Aggregate::Accounts, "uid:100").valued("kea"),
    ));
    let opening = "listen:inet:host:tcp/22:[::]";
    assert!(!meets(
        contribution("a", Aggregate::Firewall, opening),
        contribution("b", Aggregate::Firewall, opening),
    ));
    // A contribution never meets an exclusive claim: an opening and the
    // service that listens behind it.
    assert!(!meets(
        contribution("a", Aggregate::Firewall, opening),
        claimed("b", Atomos, opening, Running),
    ));
    // One holder never meets itself.
    assert!(!meets(
        claimed("a", Person, opening, Running),
        claimed("a", Person, opening, Running),
    ));
}

/// The claims of a program the lab started (conflictdetect-lab
/// `results/l3/*.after.json`): what it listens on, `party`'s, live as
/// `liveness`.
fn program(
    holder: &'static str,
    party: Party,
    liveness: Liveness,
    sockets: &[&str],
) -> Vec<Claimed<&'static str>> {
    sockets
        .iter()
        .map(|socket| {
            claimed(
                holder,
                party,
                &format!("listen:inet:host:{socket}"),
                liveness,
            )
        })
        .collect()
}

/// Verifies: REQ-RESOURCE-44. Technique: equivalence partitioning, the
/// research prototype's cases (report 3.6), each program's sockets as the
/// lab observed them with its packaged configuration. Oracle: the lab's
/// pair observations (`results/l3-pairs-summary.txt`): of dnsmasq and
/// Unbound, of systemd-resolved and dnsmasq, of sshd and dropbear, the one
/// started second fails or stands down -- a contradiction; and the
/// owner's example: dnsmasq conflicts on the router and not on the server.
#[test]
fn the_prototype_s_cases_are_judged_as_the_lab_observed_the_pairs() {
    use Liveness::{Dormant, Running};
    use Party::{Atomos, Person};
    let dnsmasq = |liveness| {
        program(
            "dnsmasq",
            Person,
            liveness,
            &[
                "udp/53:0.0.0.0",
                "udp/53:[::]",
                "tcp/53:0.0.0.0",
                "tcp/53:[::]",
            ],
        )
    };
    let unbound = program(
        "unbound",
        Atomos,
        Running,
        &["udp/53:127.0.0.1", "udp/53:[::1]"],
    );
    // The router: a contradiction, every socket listed in one finding.
    let router = findings_of(&[dnsmasq(Running), unbound.clone()].concat());
    assert_eq!(router.len(), 1, "{router:#?}");
    assert_eq!(
        (router[0].outcome, router[0].subject, router[0].other),
        (Outcome::Contradiction, "dnsmasq", "unbound")
    );
    // udp/53 on 0.0.0.0 meets 127.0.0.1 alone; [::] without v6only meets
    // both; TCP meets nothing of Unbound's.
    assert_eq!(router[0].objects.len(), 3, "{:#?}", router[0].objects);
    assert!(router[0].resolutions.contains(&Resolution::StandDown));
    assert!(!router[0].resolutions.contains(&Resolution::Share));
    // Installed and never started: a dormant conflict.
    let installed = findings_of(&[dnsmasq(Dormant), unbound].concat());
    assert_eq!(installed[0].outcome, Outcome::DormantConflict);
    // The server of the same project runs no resolver: nothing.
    assert_eq!(findings_of(&dnsmasq(Running)), Vec::new());
    // systemd-resolved's stub and dnsmasq.
    let resolved = program(
        "resolved",
        Person,
        Running,
        &["udp/53:127.0.0.53", "udp/53:127.0.0.54"],
    );
    let both = findings_of(&[dnsmasq(Running), resolved].concat());
    assert_eq!(both[0].outcome, Outcome::Contradiction);
    // sshd and dropbear on 22.
    let ssh = findings_of(
        &[
            program("dropbear", Person, Running, &["tcp/22:0.0.0.0"]),
            program("sshd", Atomos, Running, &["tcp/22:[::]"]),
        ]
        .concat(),
    );
    assert_eq!(
        (ssh[0].outcome, ssh[0].subject),
        (Outcome::Contradiction, "dropbear")
    );
    // avahi's mDNS beside resolved's, both reusing the address: shared.
    assert_eq!(
        findings_of(
            &[
                program("avahi", Person, Running, &["udp/5353:0.0.0.0;reuseaddr"]),
                program("resolved", Atomos, Running, &["udp/5353:0.0.0.0;reuseaddr"]),
            ]
            .concat()
        ),
        Vec::new()
    );
}

fn provenance_of(module: &str) -> Provenance {
    let name =
        |text| Name::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Provenance::new(Frame {
        module: name(module),
        instance: name("main"),
    })
}

fn kernel_parameter(key: &str, value: &str) -> Resource {
    Resource::Sysctl(Sysctl {
        key: SysctlKey::read(key).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        value: atomos_objects::Line::read(value)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    })
}

/// The party of a declaration: the person's where its first frame is the
/// module `person`, else atomos's.
fn party_of(provenance: &Provenance) -> Party {
    if provenance.frames()[0].module.to_string() == "person" {
        Party::Person
    } else {
        Party::Atomos
    }
}

/// Verifies: REQ-RESOURCE-47. Technique: equivalence partitioning over a
/// machine's declarations: one declaration made by two modules, two values
/// of one kernel parameter. Oracle: specification (decision 0276 points 2
/// and 3: a value equal to another's is shared; a kernel parameter is
/// applied at every boot, by two declarations with no written order
/// between them a contradiction).
#[test]
fn a_machine_s_kernel_parameters_are_judged_by_the_values_they_set() {
    let shared = Catalogue::new([
        Declared {
            resource: kernel_parameter("kernel.kptr_restrict", "2"),
            provenance: provenance_of("hardening"),
        },
        Declared {
            resource: kernel_parameter("kernel.kptr_restrict", "2"),
            provenance: provenance_of("person"),
        },
    ]);
    let claims = claims_of(&shared, party_of);
    assert_eq!(claims.len(), 2);
    assert!(
        claims
            .iter()
            .all(|claim| claim.liveness == Liveness::AtBoot)
    );
    assert_eq!(judge(&claims, &Core::default()), Vec::new());
    let differing = Catalogue::new([
        Declared {
            resource: kernel_parameter("kernel.kptr_restrict", "2"),
            provenance: provenance_of("hardening"),
        },
        Declared {
            resource: kernel_parameter("kernel.kptr_restrict", "0"),
            provenance: provenance_of("person"),
        },
    ]);
    let findings = judge(&claims_of(&differing, party_of), &Core::default());
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].outcome, Outcome::Contradiction);
    assert_eq!(findings[0].subject, provenance_of("person"));
    assert_eq!(findings[0].other, provenance_of("hardening"));
    assert!(findings[0].resolutions.contains(&Resolution::Share));
    // A glob and a key it includes, set alike: one value, shared.
    let alike = Catalogue::new([
        Declared {
            resource: kernel_parameter("net.ipv4.conf.*.rp_filter", "1"),
            provenance: provenance_of("hardening"),
        },
        Declared {
            resource: kernel_parameter("net.ipv4.conf.all.rp_filter", "1"),
            provenance: provenance_of("person"),
        },
    ]);
    assert_eq!(
        judge(&claims_of(&alike, party_of), &Core::default()),
        Vec::new()
    );
}

/// Verifies: REQ-RESOURCE-47. Technique: equivalence partitioning over
/// the kinds other than a kernel parameter: one applied at every boot (a
/// kernel module's presence) and one present in the tree (a group). Oracle:
/// specification (decision 0276 points 2 and 3: of every other kind the
/// declaration is the value, so equal declarations share and unequal ones
/// contradict).
#[test]
fn a_machine_s_other_declarations_are_judged_by_their_text() {
    // Of every other kind the declaration is the value: a module loaded by
    // two modules is shared, loaded and blocked contradicts.
    let module = |setting| {
        Resource::KernelModule(KernelModule {
            name: ModuleName::read("zfs")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            setting,
        })
    };
    let declared = |by: &str, setting| Declared {
        resource: module(setting),
        provenance: provenance_of(by),
    };
    let loaded = Catalogue::new([
        declared("hardening", Setting::Load),
        declared("person", Setting::Load),
    ]);
    assert_eq!(
        judge(&claims_of(&loaded, party_of), &Core::default()),
        Vec::new()
    );
    let blocked = Catalogue::new([
        declared("hardening", Setting::Load),
        declared("person", Setting::Block),
    ]);
    let findings = judge(&claims_of(&blocked, party_of), &Core::default());
    assert_eq!(
        (findings.len(), findings[0].outcome),
        (1, Outcome::Contradiction)
    );
    // A kind that is not applied at boot is present in the tree: a group
    // two modules make alike, shared.
    let group = |by: &str| Declared {
        resource: Resource::Group(Group {
            name: Name::read("render")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            gid: Identifier::Allocated,
        }),
        provenance: provenance_of(by),
    };
    let groups = claims_of(
        &Catalogue::new([group("hardening"), group("person")]),
        party_of,
    );
    assert_eq!(groups.len(), 2);
    assert!(
        groups
            .iter()
            .all(|claim| claim.liveness == Liveness::Present)
    );
    assert_eq!(judge(&groups, &Core::default()), Vec::new());
}

/// The objects claims are drawn over: few enough that drawn claims meet,
/// each way two objects can meet among them.
const OBJECTS: &[&str] = &[
    "path:/etc/motd",
    "path:/etc/",
    "path:/etc/os-release",
    "key:/etc/os-release#NAME",
    "path:/srv/data/",
    "path:/srv/data/x",
    "path:/srvx",
    "path://",
    // The root's links: below a link, what lies below the directory it
    // leads to; a subtree at a link, one at that directory, one at its
    // ancestor.
    "path:/lib/",
    "path:/usr/lib/x",
    "path:/bin/x",
    "path:/bin/",
    "path:/lib64/",
    "path:/usr/lib64/",
    "path:/usr/",
    "sysctl:net.ipv4.ip_forward",
    "sysctl:net.ipv4.*",
    "sysctl:net.*.ip_forward",
    "cmdline:quiet",
    "listen:inet:host:udp/53:0.0.0.0",
    "listen:inet:host:udp/53:127.0.0.1",
    "listen:inet:host:udp/53:[::];v6only",
    "control:clock",
    "group:video#ada",
    "kmod:zfs",
    "kmod:zfs#options",
    "account:kea",
];

fn drawn_claim() -> BoxedStrategy<Claim> {
    let objects = prop::sample::select(OBJECTS);
    prop_oneof![
        3 => objects.clone().prop_map(exclusive),
        1 => (
            prop::sample::select(vec![Aggregate::Accounts, Aggregate::Cmdline, Aggregate::Firewall]),
            objects,
        )
            .prop_map(|(to, at)| Claim::Contributes { to, at: object(at) }),
    ]
    .boxed()
}

fn drawn() -> BoxedStrategy<Claimed<u8>> {
    let liveness = prop::sample::select(vec![
        Liveness::Dormant,
        Liveness::Present,
        Liveness::AtBoot,
        Liveness::Activatable,
        Liveness::Running,
    ]);
    (
        0u8..5,
        drawn_claim(),
        liveness,
        prop::option::of(prop::sample::select(vec!["0", "1"])),
        prop::option::of(prop::sample::select(vec!["10", "90"])),
        any::<bool>(),
        prop_oneof![4 => Just(Evidence::Derived), 1 => Just(Evidence::Bounded)],
    )
        .prop_map(
            |(holder, claim, liveness, value, rank, takes_over, evidence)| {
                // A holder is one party's: the first two the person's.
                let party = if holder < 2 {
                    Party::Person
                } else {
                    Party::Atomos
                };
                let mut claimed = Claimed::new(holder, party, claim, liveness);
                claimed.value = value.map(str::to_owned);
                claimed.rank = rank.map(str::to_owned);
                claimed.takes_over = takes_over;
                claimed.evidence = evidence;
                claimed
            },
        )
        .boxed()
}

fn core() -> Core {
    Core::new([object("control:clock"), object("path:/etc/os-release")])
}

/// Whether two claims meet, by decision 0276 point 2's rules read
/// literally, with the library's own containment ([`Object::includes`])
/// and the kernel's overlap of sockets, each held to its own oracle
/// elsewhere.
fn meets(first: &Claim, second: &Claim) -> bool {
    let accumulates = |object: &Object| {
        matches!(object, Object::Member { .. }) || object.to_string().ends_with("#options")
    };
    let intersect = |object: &Object, other: &Object| match (object, other) {
        (Object::Listen(socket), Object::Listen(another)) => socket.overlaps(another),
        _ => object.includes(other) || other.includes(object),
    };
    match (first, second) {
        (Claim::Exclusive(object), Claim::Exclusive(other)) => {
            !accumulates(object) && !accumulates(other) && intersect(object, other)
        }
        (
            Claim::Contributes { to, at },
            Claim::Contributes {
                to: other_to,
                at: other_at,
            },
        ) => {
            to == other_to
                && [
                    Aggregate::Accounts,
                    Aggregate::Cmdline,
                    Aggregate::Credentials,
                ]
                .contains(to)
                && !accumulates(at)
                && intersect(at, other_at)
        }
        _ => false,
    }
}

/// Whether the first of two claims takes effect over the second by a
/// written order, read literally: a later stage, then a kernel
/// parameter's explicit key over a glob, then a greater rank.
fn takes_effect_first(first: &Claimed<u8>, second: &Claimed<u8>) -> Option<bool> {
    let stage = |liveness: Liveness| match liveness {
        Liveness::Present => Some(0),
        Liveness::AtBoot => Some(1),
        _ => None,
    };
    let explicit = |claimed: &Claimed<u8>| !claimed.claim.object().to_string().contains('*');
    let parameters = [first, second]
        .iter()
        .all(|claimed| matches!(claimed.claim.object(), Object::Sysctl(_)));
    // Two mounts, one below the other where each is -- a link of the root
    // the directory it leads to: the deeper is mounted over it.
    let mounts = match (first.claim.object(), second.claim.object()) {
        (Object::Subtree(one), Object::Subtree(other))
            if first.liveness == Liveness::AtBoot && one.led_to() != other.led_to() =>
        {
            Some(one.led_to().within(&other.led_to()))
        }
        _ => None,
    };
    match (stage(first.liveness), stage(second.liveness)) {
        (Some(one), Some(other)) if one != other => Some(one > other),
        (Some(_), Some(_)) if mounts.is_some() => mounts,
        (Some(_), Some(_)) if parameters && explicit(first) != explicit(second) => {
            Some(explicit(first))
        }
        (Some(_), Some(_)) => match (&first.rank, &second.rank) {
            (Some(one), Some(other)) if one != other => Some(one > other),
            _ => None,
        },
        _ => None,
    }
}

/// What follows where two holders' claims meet, by decision 0276 point
/// 6's table read literally, row by row in the module's order, and whether
/// it befalls the first: none where nothing does. The table itself is
/// held to the decision tables above; this copy holds the index and the
/// grouping to it over every pair.
fn follows(first: &Claimed<u8>, second: &Claimed<u8>, locked: bool) -> Option<(Outcome, bool)> {
    let person_first = match (first.party, second.party) {
        (Party::Person, Party::Atomos) => true,
        (Party::Atomos, Party::Person) => false,
        _ => first.holder < second.holder,
    };
    let dormant = [first, second].map(|claimed| claimed.liveness == Liveness::Dormant);
    let bounded = [first, second].map(|claimed| claimed.evidence == Evidence::Bounded);
    if first.holder == second.holder
        || (first.value.is_some() && first.value == second.value)
        || dormant == [true, true]
    {
        return None;
    }
    if dormant[0] || dormant[1] {
        return Some((Outcome::DormantConflict, dormant[0]));
    }
    if (bounded[0] || bounded[1]) && locked {
        return Some((Outcome::Contradiction, person_first));
    }
    if bounded[0] || bounded[1] {
        let subject = if bounded == [true, true] {
            person_first
        } else {
            bounded[0]
        };
        return Some((Outcome::Unknown, subject));
    }
    let over = |claim: &Claimed<u8>, from: &Claimed<u8>| {
        claim.party == Party::Person && claim.takes_over && from.party == Party::Atomos
    };
    let first_loses = match takes_effect_first(first, second) {
        Some(first_wins) => !first_wins,
        None if over(first, second) => false,
        None if over(second, first) => true,
        None => return Some((Outcome::Contradiction, person_first)),
    };
    let loser = if first_loses { first } else { second };
    if locked && loser.party == Party::Atomos {
        Some((Outcome::Contradiction, person_first))
    } else {
        Some((Outcome::Displacement, first_loses))
    }
}

/// What follows where two claims meet, by the decision's tables read
/// literally, over every pair: the oracle the judgement's index of
/// candidates and its grouping are held to.
fn every_pair(
    claims: &[Claimed<u8>],
    core: &Core,
) -> BTreeMap<(Outcome, u8, u8), BTreeSet<(Object, Object)>> {
    let mut found: BTreeMap<(Outcome, u8, u8), BTreeSet<(Object, Object)>> = BTreeMap::new();
    for (at, first) in claims.iter().enumerate() {
        for second in &claims[at + 1..] {
            if !meets(&first.claim, &second.claim) {
                continue;
            }
            let locked = [first, second].iter().any(|claim| {
                core.objects().iter().any(|locked| {
                    locked.includes(claim.claim.object()) || claim.claim.object().includes(locked)
                })
            });
            let Some((outcome, subject_first)) = follows(first, second, locked) else {
                continue;
            };
            let (subject, other) = if subject_first {
                (first, second)
            } else {
                (second, first)
            };
            found
                .entry((outcome, subject.holder, other.holder))
                .or_default()
                .insert((subject.claim.object().clone(), other.claim.object().clone()));
        }
    }
    found
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-RESOURCE-48. Technique: property-based, differential
    /// against every pair judged one by one. Oracle: specification
    /// (decision 0276 points 2, 3, 6 and 9, read as the module's tables)
    /// -- the index finds every pair that meets, and the grouping keeps
    /// every pair under its root cause.
    #[test]
    fn the_findings_are_every_pair_s_judged_one_by_one(
        claims in prop::collection::vec(drawn(), 0..24),
    ) {
        let core = core();
        let findings: BTreeMap<(Outcome, u8, u8), BTreeSet<(Object, Object)>> = judge(&claims, &core)
            .into_iter()
            .map(|finding| ((finding.outcome, finding.subject, finding.other), finding.objects))
            .collect();
        prop_assert_eq!(findings, every_pair(&claims, &core));
    }

    /// Verifies: REQ-RESOURCE-48. Technique: metamorphic property, the
    /// claims reversed and rotated, and each stated twice. Oracle:
    /// invariant (decision 0276 point 6: one order-independent function; a
    /// claim stated twice is one claim).
    #[test]
    fn neither_the_order_of_the_claims_nor_a_claim_stated_twice_changes_a_finding(
        claims in prop::collection::vec(drawn(), 0..24),
        turn in 0usize..24,
    ) {
        let core = core();
        let findings = judge(&claims, &core);
        let mut reversed = claims.clone();
        reversed.reverse();
        prop_assert_eq!(&judge(&reversed, &core), &findings);
        let mut rotated = claims.clone();
        rotated.rotate_left(turn.min(claims.len()));
        prop_assert_eq!(&judge(&rotated, &core), &findings);
        let twice = [claims.as_slice(), claims.as_slice()].concat();
        prop_assert_eq!(&judge(&twice, &core), &findings);
    }

    /// Verifies: REQ-RESOURCE-49. Technique: property-based. Oracle:
    /// invariant (decision 0276 point 6: one finding per root cause, the
    /// addition, the atomos component and the outcome, listing every
    /// object; point 8: no stand-down on the locked core, a dormant
    /// conflict a note that asks nothing).
    #[test]
    fn every_root_cause_is_one_finding_listing_each_object(
        claims in prop::collection::vec(drawn(), 0..24),
    ) {
        let findings = judge(&claims, &core());
        let causes: BTreeSet<(Outcome, u8, u8)> = findings
            .iter()
            .map(|finding| (finding.outcome, finding.subject, finding.other))
            .collect();
        prop_assert_eq!(causes.len(), findings.len());
        for finding in &findings {
            prop_assert!(!finding.objects.is_empty());
            prop_assert!(finding.subject != finding.other);
            prop_assert!(!(finding.locked && finding.resolutions.contains(&Resolution::StandDown)));
            prop_assert!(
                !(finding.locked
                    && finding.outcome == Outcome::Displacement
                    && finding.subject_party == Party::Atomos)
            );
            // No way out of a dormant conflict, nor of atomos's own defect.
            prop_assert_eq!(
                finding.resolutions.is_empty(),
                finding.outcome == Outcome::DormantConflict
                    || (finding.subject_party, finding.other_party) == (Party::Atomos, Party::Atomos)
            );
        }
    }

    /// Verifies: REQ-RESOURCE-48. Technique: metamorphic property, claims
    /// added. Oracle: invariant (decision 0276 point 6: a finding is of
    /// two holders' claims alone) -- what more claims add never takes a
    /// pair away from a finding.
    #[test]
    fn more_claims_take_no_pair_away_from_a_finding(
        claims in prop::collection::vec(drawn(), 0..16),
        more in prop::collection::vec(drawn(), 0..8),
    ) {
        let core = core();
        let wider: BTreeMap<(Outcome, u8, u8), BTreeSet<(Object, Object)>> =
            judge(&[claims.as_slice(), more.as_slice()].concat(), &core)
                .into_iter()
                .map(|finding| ((finding.outcome, finding.subject, finding.other), finding.objects))
                .collect();
        for finding in judge(&claims, &core) {
            let held = wider.get(&(finding.outcome, finding.subject, finding.other));
            prop_assert!(held.is_some_and(|objects| finding.objects.is_subset(objects)));
        }
    }
}

/// The claims of an image as large as the office gateway's root, 18 701
/// paths (measurement 0019), with what a person adds beside them: every
/// path atomos's, in directories as deep as Debian's; 2 000 copies of the
/// person's, of which every hundredth names a path atomos holds and every
/// two-hundredth of those takes it over; 20 mounts and the kernel's five
/// filesystems; 600 kernel parameters, 50 of them the person's at a later
/// rank; 200 sockets of atomos's and 20 of the person's on ports of their
/// own; 300 accounts; and with it how many findings it must give: the
/// copies on atomos's paths -- each a contradiction, or a displacement where
/// it takes the path over -- and the parameters set again, each a
/// displacement of atomos's.
fn a_full_image() -> (Vec<Claimed<String>>, usize) {
    let mut claims = Vec::new();
    let expected = an_image_s_paths(&mut claims) + an_image_s_settings(&mut claims);
    (claims, expected)
}

/// The paths of [`a_full_image`], pushed onto `claims`, and how many
/// findings they give.
fn an_image_s_paths(claims: &mut Vec<Claimed<String>>) -> usize {
    use Liveness::{AtBoot, Present};
    use Party::{Atomos, Person};
    let held = |path: String| {
        Object::Path(
            atomos_objects::NormalPath::read(&path)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        )
    };
    let atomos_path = |n: usize| format!("/usr/share/package-{}/part-{}/file-{n}", n % 900, n % 7);
    for n in 0..18_701 {
        claims.push(
            Claimed::new(
                format!("package-{}", n % 900),
                Atomos,
                Claim::Exclusive(held(atomos_path(n))),
                Present,
            )
            .valued(format!("content-{n}")),
        );
    }
    let mut expected = 0;
    for n in 0..2_000 {
        let on_atomos = n % 100 == 0;
        let path = if on_atomos {
            atomos_path(n * 7)
        } else {
            format!("/srv/site/{n}")
        };
        let copy = Claimed::new(
            format!("copy-{n}"),
            Person,
            Claim::Exclusive(held(path)),
            Present,
        );
        claims.push(if n % 200 == 0 {
            copy.taking_over()
        } else {
            copy
        });
        expected += usize::from(on_atomos);
    }
    for n in 0..20 {
        claims.push(Claimed::new(
            format!("mount-{n}"),
            Person,
            exclusive(&format!("path:/srv/data-{n}/")),
            AtBoot,
        ));
    }
    for root in ["/proc", "/sys", "/dev", "/run", "/tmp"] {
        claims.push(Claimed::new(
            format!("kernel{root}"),
            Atomos,
            exclusive(&format!("path:{root}/")),
            AtBoot,
        ));
    }
    expected
}

/// The kernel parameters, sockets and accounts of [`a_full_image`],
/// pushed onto `claims`, and how many findings they give.
fn an_image_s_settings(claims: &mut Vec<Claimed<String>>) -> usize {
    use Liveness::{AtBoot, Present, Running};
    use Party::{Atomos, Person};
    for n in 0..600 {
        let key = format!("sysctl:net.ipv4.conf.card{n}.rp_filter");
        claims.push(
            Claimed::new("hardening".to_owned(), Atomos, exclusive(&key), AtBoot)
                .valued("1")
                .ranked("90-atomos.conf"),
        );
        if n % 12 == 0 {
            claims.push(
                Claimed::new("person-sysctl".to_owned(), Person, exclusive(&key), AtBoot)
                    .valued("0")
                    .ranked("99-own.conf"),
            );
        }
    }
    for n in 0..200u16 {
        claims.push(Claimed::new(
            format!("daemon-{n}"),
            Atomos,
            exclusive(&format!("listen:inet:host:tcp/{}:[::]", 1000 + n)),
            Running,
        ));
    }
    for n in 0..20u16 {
        claims.push(Claimed::new(
            format!("service-{n}"),
            Person,
            exclusive(&format!("listen:inet:host:tcp/{}:[::]", 2000 + n)),
            Running,
        ));
    }
    for n in 0..300 {
        claims.push(
            Claimed::new(
                format!("account-{n}"),
                Atomos,
                Claim::Contributes {
                    to: Aggregate::Accounts,
                    at: object(&format!("account:service-{n}")),
                },
                Present,
            )
            .valued(format!("uid {n}")),
        );
    }
    // The 50 keys set again belong to one holder each side: one root cause.
    1
}

/// Verifies: REQ-RESOURCE-48. Technique: measurement (decision 0276's
/// research measured 76 judgements; the brief asks for a full image's).
/// Oracle: specification -- the findings an image of known claims must
/// give, counted as it is built; the time is printed, never judged.
#[test]
#[ignore = "a measurement: run it with --ignored when the judgement's index of candidates changes"]
fn the_judgement_of_a_full_image_s_claims_is_measured() {
    let (claims, expected) = a_full_image();
    let core = Core::default();
    let mut times = Vec::new();
    let mut findings = Vec::new();
    for _ in 0..21 {
        let started = std::time::Instant::now();
        findings = judge(&claims, &core);
        times.push(started.elapsed());
    }
    times.sort();
    assert_eq!(findings.len(), expected, "{findings:#?}");
    println!(
        "claims {}, findings {}, median {:?}, least {:?}, most {:?} of 21 runs",
        claims.len(),
        findings.len(),
        times[10],
        times[0],
        times[20]
    );
}

/// Verifies: REQ-RESOURCE-77 (the record's words of a judgement). Technique:
/// exhaustive over each enumeration. Oracle: invariant (one word, one sense:
/// a record read back names each variant by a word no other variant has,
/// lower-case and hyphenated as the record's keys are).
#[test]
fn each_party_liveness_outcome_and_way_out_has_a_word_of_its_own() {
    let words: Vec<Vec<&str>> = vec![
        [Party::Person, Party::Atomos].map(Party::word).to_vec(),
        [
            Liveness::Dormant,
            Liveness::Present,
            Liveness::AtBoot,
            Liveness::Activatable,
            Liveness::Running,
        ]
        .map(Liveness::word)
        .to_vec(),
        [
            Outcome::Contradiction,
            Outcome::Displacement,
            Outcome::Unknown,
            Outcome::DormantConflict,
        ]
        .map(Outcome::word)
        .to_vec(),
        [
            Resolution::GiveUp,
            Resolution::Rebind,
            Resolution::StandDown,
            Resolution::Share,
            Resolution::Acknowledge,
        ]
        .map(Resolution::word)
        .to_vec(),
    ];
    for of_one in words {
        let distinct: BTreeSet<&str> = of_one.iter().copied().collect();
        assert_eq!(distinct.len(), of_one.len(), "{of_one:?}");
        for word in of_one {
            assert!(
                !word.is_empty()
                    && word.split('-').all(|part| {
                        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_lowercase())
                    }),
                "{word}"
            );
        }
    }
    assert_eq!(Outcome::DormantConflict.word(), "dormant-conflict");
    assert_eq!(Liveness::AtBoot.word(), "at-boot");
}
