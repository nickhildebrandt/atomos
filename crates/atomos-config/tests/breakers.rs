// SPDX-License-Identifier: Apache-2.0

//! Every claim a module makes is shown able to fail (Q-230,
//! [breakers](../../../docs/planning/breakers.md)): broken as its kind is, by
//! its module's commands, or unbreakable and why -- for every module, in every
//! configuration its page shows and in every example.
//!
//! Which kinds the daemon breaks as they are, and which it does not break at
//! all, is the specification's to say (`docs/boot/testd.md`); the daemon is
//! held to the same lines.

mod common;

use std::collections::BTreeSet;

use atomos_config::expectations::{Breaker, Expectation, Guarded, Why, derive, wire};
use atomos_test_answer::Outcome;
use atomos_test_world::claim::Check;

use common::configurations;
use common::projects::on;

const SPECIFIED: &str = include_str!("../../../docs/boot/testd.md");

/// The words in backticks.
fn quoted(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// The kinds the daemon breaks as they are, from the specification's table,
/// and those it says it does not break.
fn needing_no_module() -> BTreeSet<&'static str> {
    let mut kinds: BTreeSet<&str> = SPECIFIED
        .lines()
        .skip_while(|line| *line != "| Kind | Broken by | Its claim meets |")
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .flat_map(|line| quoted(line.split('|').nth(1).unwrap_or_default()))
        .collect();
    let from = SPECIFIED
        .find("are not broken at all:")
        .expect("the specification says which kinds are not broken at all");
    let to = from + SPECIFIED[from..].find(".\n").expect("a sentence");
    kinds.extend(quoted(&SPECIFIED[from..to]));
    kinds
}

#[test]
fn every_claim_of_every_module_is_broken_by_its_kind_by_its_module_or_says_why_not() {
    let by_the_daemon = needing_no_module();
    let configurations = configurations();
    assert!(configurations.len() > 50, "{}", configurations.len());
    let mut wanting = BTreeSet::new();
    for (name, config) in &configurations {
        for claim in derive(config) {
            if !matches!(claim.breaker, Breaker::OfItsKind) {
                continue;
            }
            let line = wire::write(std::slice::from_ref(&claim));
            let fields: Vec<&str> = line.trim_end().split('\t').collect();
            // A claim about what is not built, or one asked once a unit's
            // start is over, is broken as the claim inside it.
            let kind = match fields[3] {
                "unbuilt" => fields[5],
                "once-started" => fields[6],
                kind => kind,
            };
            // A file the kernel keeps is not one anything writes: its kind
            // says how to break it, and that cannot work.
            let kept_by_the_kernel =
                (kind.starts_with("file-") || kind == "path-is" || kind == "symlink-ends-with")
                    && ["/proc/", "/sys/"]
                        .iter()
                        .any(|kernel| fields[fields.len() - 2].starts_with(kernel));
            if kept_by_the_kernel {
                wanting.insert(format!(
                    "{} ({kind} of a file the kernel keeps), as {name} makes it",
                    claim.id
                ));
                continue;
            }
            if by_the_daemon.contains(kind) {
                continue;
            }
            wanting.insert(format!("{} ({kind}), as {name} makes it", claim.id));
        }
    }
    assert!(
        wanting.is_empty(),
        "{} claim(s) whose kind the daemon does not break and whose module says nothing:\n{}",
        wanting.len(),
        wanting.into_iter().collect::<Vec<_>>().join("\n")
    );
}

/// The outcomes a claim's check can fail with, as the daemon answers it
/// (docs/boot/testd.md, "What it says"): a command's -- the operator's
/// tests among them -- as another answer, or as no answer where it overran
/// its patience; a claim about the machine's ingress or its clock as any of
/// the four, a unit of theirs found stopped among them; and every other kind
/// as another answer, a refusal -- an address, or a file, turned away -- or
/// no answer, never as a stopped unit. A new kind is a decision here.
fn reachable(check: &Check) -> &'static [Outcome] {
    use Outcome::{Otherwise, Refused, Silent, Stopped};
    match check {
        // A wait that is not over fails as another answer, as the claim
        // inside it may.
        Check::Unbuilt { claim, .. } => reachable(claim),
        Check::Provoking { claim, .. } | Check::OnceStarted { claim, .. } => reachable(claim),
        Check::CommandOutputContains { .. }
        | Check::CommandOutputExcludes { .. }
        | Check::CommandSucceeds { .. }
        | Check::CommandRefused { .. }
        | Check::AnswersAnew { .. } => &[Otherwise, Silent],
        Check::IngressVerdicts
        | Check::IngressAttached { .. }
        | Check::IngressJudged { .. }
        | Check::IngressServed { .. }
        | Check::DhcpRestarted { .. }
        | Check::IngressUncarried { .. }
        | Check::IsolationLeakSaid { .. }
        | Check::IngressLatePort { .. }
        | Check::IngressVlanRemade { .. }
        | Check::IngressPrivilegeUnheld
        | Check::ClockAnswers { .. }
        | Check::NtsServed { .. }
        | Check::Clocked { .. } => &[Otherwise, Refused, Silent, Stopped],
        // Asked over a network, or of how the machine meets one.
        Check::Attack { .. }
        | Check::PortReachableFrom { .. }
        | Check::PortNotReachableFrom { .. }
        | Check::RoutesFrom { .. }
        | Check::ForwardsPort { .. }
        | Check::EchoAnswered { .. }
        | Check::Echoed { .. }
        | Check::Synproxied { .. }
        | Check::WindowScaled { .. }
        | Check::Unspoofed { .. }
        | Check::BogonRefused { .. }
        | Check::DhcpFloodWithstood { .. }
        | Check::Reflected { .. }
        | Check::ReflectedUnderFlood { .. }
        | Check::AnsweredAfar { .. }
        | Check::Proven { .. }
        | Check::Resolves { .. }
        | Check::ResolvedHere(..)
        | Check::Page { .. }
        | Check::Certified { .. }
        | Check::Logged { .. }
        | Check::Apart { .. }
        | Check::NameRefused { .. }
        | Check::NamesReloaded { .. }
        | Check::Leased { .. }
        | Check::ProxyUntold { .. }
        | Check::Exposed { .. }
        | Check::Encrypted { .. }
        | Check::Audited { .. }
        | Check::SshAudited { .. }
        | Check::TlsAudited { .. }
        | Check::Latency { .. }
        | Check::JoinedAs { .. }
        | Check::LogsIn { .. }
        | Check::Kept { .. }
        | Check::AnswersFor { .. }
        | Check::ReachedApart { .. }
        | Check::DoesNotRouteFrom { .. }
        | Check::WiresEncrypted { .. }
        | Check::DhcpAlone { .. }
        | Check::Greets { .. }
        | Check::NeighbourTold { .. }
        | Check::Routed { .. }
        | Check::SentRefused { .. }
        | Check::LeaseAside(..)
        | Check::SshIdentified { .. }
        | Check::Translated { .. }
        | Check::WireguardKeyed { .. }
        | Check::WireguardListens { .. }
        | Check::WireguardPeer { .. } => &[Otherwise, Refused, Silent],
        other => of_the_machine(other),
    }
}

/// [`reachable`] of a check read on the machine itself -- a file, a unit,
/// what the machine holds or did: another answer, a refusal or none. A
/// kind neither names fails the test, until its outcomes are decided.
fn of_the_machine(check: &Check) -> &'static [Outcome] {
    use Outcome::{Otherwise, Refused, Silent};
    match check {
        Check::FileEquals { .. }
        | Check::MemoryAvailable { .. }
        | Check::SpaceAvailable { .. }
        | Check::ArcLimits { .. }
        | Check::FileContains { .. }
        | Check::PathIs { .. }
        | Check::PathAbsent { .. }
        | Check::AddressFamilyUnsupported { .. }
        | Check::SymlinkTargetEndsWith { .. }
        | Check::FileMode { .. }
        | Check::FileAcl { .. }
        | Check::FileModeFromSource { .. }
        | Check::FileOwner { .. }
        | Check::FileGroup { .. }
        | Check::PasswordLocked { .. }
        | Check::TreeMatchesSource { .. }
        | Check::FileMatchesSource { .. }
        | Check::HardwareSeen { .. }
        | Check::MemoryPeak { .. }
        | Check::PodsTasks { .. }
        | Check::SliceUnitsHold(..)
        | Check::ArtefactExists { .. }
        | Check::TimeZoneIs { .. }
        | Check::ConsoleKeymapIs { .. }
        | Check::MachineIdKept
        | Check::UdfMountedReadOnly { .. }
        | Check::NoPrivateKeyMaterial { .. }
        | Check::NoLogFiles { .. }
        | Check::Act(..)
        | Check::Steps(..)
        | Check::DevicesTranslated
        | Check::ListenersDeclared { .. }
        | Check::MountOption { .. }
        | Check::NothingRefused
        | Check::RunWatched { .. }
        | Check::PoolServiceRuns { .. }
        | Check::ProfileEnforced { .. }
        | Check::WriteXorExecuteHeld(..)
        | Check::SocketsAttributed { .. }
        | Check::UnitActive { .. }
        | Check::UnitInactive { .. }
        | Check::UnitListens { .. }
        | Check::UnitSteady { .. }
        | Check::WritesDeclared { .. }
        | Check::DefaultApplication { .. }
        | Check::ManualPage { .. }
        | Check::FontScripts { .. }
        | Check::UnitCapabilities { .. }
        | Check::FullyNamed { .. }
        | Check::KeaServesNot { .. }
        | Check::LinkHeld { .. }
        | Check::MemoryShare { .. }
        | Check::MountsHeld { .. }
        | Check::NothingRaised { .. }
        | Check::SshdReads { .. }
        | Check::TimeSourceAnswers { .. }
        | Check::KernelSetting { .. } => &[Otherwise, Refused, Silent],
        other => panic!("no outcome is decided for a kind of its own: {other:?}"),
    }
}

/// What is wrong with the outcome `claim`'s module plants, where its check
/// cannot fail so: said with the outcomes it can fail with.
fn misplanted(claim: &Expectation) -> Option<String> {
    let planted = match &claim.breaker {
        Breaker::Commands { outcome, .. }
        | Breaker::TakesAVoter(Guarded::Commands { outcome, .. })
        | Breaker::WireguardPeerRemoved { outcome, .. }
        | Breaker::WireguardPresharedChanged { outcome, .. }
        | Breaker::Refusing { outcome, .. } => *outcome,
        Breaker::Stopped(stopped) | Breaker::TakesAVoter(Guarded::Stopped(stopped)) => {
            stopped.outcome
        }
        Breaker::OfItsKind | Breaker::Unbreakable(..) => return None,
    };
    let can = reachable(&claim.check);
    (!can.contains(&planted)).then(|| {
        format!(
            "{} plants {}, where its check fails only as {}",
            claim.id,
            planted.word(),
            can.iter()
                .map(|outcome| outcome.word())
                .collect::<Vec<_>>()
                .join(", ")
        )
    })
}

#[test]
fn every_module_s_breaker_plants_an_outcome_its_claim_s_check_can_fail_with() {
    // Requirement: M3.226 -- a breaker's outcome is one its claim's check
    // can answer with, or the claim is unproven on every breaking run
    // (breakreason's review, finding 3). Technique: the whole corpus, every
    // configuration a module's page shows and every example, each claim's
    // planted outcome against what its kind can fail with; and one planted
    // wrong. Oracle: the daemon's answers by kind (`reachable`).
    let mut wrong = BTreeSet::new();
    for (name, config) in &configurations() {
        for claim in derive(config) {
            if let Some(why) = misplanted(&claim) {
                wrong.insert(format!("{why}, as {name} makes it"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} breaker(s) plant an outcome their claim cannot fail with:\n{}",
        wrong.len(),
        wrong.into_iter().collect::<Vec<_>>().join("\n")
    );
    // A refusal planted on a command's claim, which fails only as another
    // answer or no answer, is said; another answer is not.
    let mut claim = derive(&configurations()[0].1)
        .into_iter()
        .next()
        .expect("a claim");
    claim.check = Check::CommandSucceeds {
        argv: atomos_test_world::claim::Argv::from(["true"]),
    };
    claim.breaker = Breaker::Commands {
        breaks: "false".to_owned(),
        mends: "true".to_owned(),
        outcome: Outcome::Refused,
    };
    assert_eq!(
        misplanted(&claim),
        Some(format!(
            "{} plants refused, where its check fails only as otherwise, silent",
            claim.id
        ))
    );
    claim.breaker = Breaker::Commands {
        breaks: "false".to_owned(),
        mends: "true".to_owned(),
        outcome: Outcome::Otherwise,
    };
    assert_eq!(misplanted(&claim), None);
}

#[test]
fn a_kernel_setting_s_claim_is_broken_as_its_kind_is_or_not_at_all_with_why() {
    // Requirement: a kernel setting is broken by the daemon, as its kind
    // says -- another value the kernel takes, one less or one more for a
    // number, a word of its own for a text -- and never by a module's own
    // script, which would ask a program for it; a setting that latches, an
    // operator's, or one whose other values stop the machine (the kubelet's
    // `vm.panic_on_oom`), is unbreakable and says why. Technique: every claim of
    // every configuration. Oracle: the kinds of breaker the specification
    // names, and the values the daemon turns into others (atomos-testd's
    // `setting::another`, whose test holds each shape).
    let mut held = BTreeSet::new();
    for (from, config) in configurations() {
        for claim in derive(&config) {
            let Check::KernelSetting { name, value, .. } = &claim.check else {
                continue;
            };
            match &claim.breaker {
                Breaker::OfItsKind => {}
                Breaker::Unbreakable(Why::OneWay | Why::Operators | Why::StoodOn, why) => {
                    assert!(!why.is_empty(), "{} in {from}", claim.id);
                }
                other => panic!("{} in {from} ({name}) is broken by {other:?}", claim.id),
            }
            held.insert(value.clone());
        }
    }
    let shapes: BTreeSet<&str> = held
        .iter()
        .map(|value| {
            if value.parse::<u64>().is_ok() {
                "number"
            } else {
                value.as_str()
            }
        })
        .collect();
    assert_eq!(
        shapes,
        BTreeSet::from(["number", "|/bin/false"]),
        "{held:?}"
    );
}

#[test]
fn a_profile_s_breaker_keeps_and_puts_back_that_profile_s_own_keyfile() {
    // NetworkManager keeps a profile as `<name>.nmconnection` under
    // /etc/NetworkManager/system-connections: a breaker that changes one
    // saves that file first and mends by loading it again, and a file of
    // another name would be nothing to load -- the profile left broken.
    let mut seen = 0;
    for (from, config) in configurations() {
        for claim in derive(&config) {
            let Breaker::Commands {
                breaks,
                mends,
                outcome,
            } = &claim.breaker
            else {
                continue;
            };
            let profile = if let Some(rest) = breaks.split("nmcli connection modify '").nth(1) {
                rest.split('\'').next().unwrap_or_default()
            } else if breaks.starts_with("mv '/etc/NetworkManager/") {
                let Some(rest) = mends.split("nmcli connection up '").nth(1) else {
                    panic!("{} in {from}: {mends}", claim.id);
                };
                rest.split('\'').next().unwrap_or_default()
            } else {
                continue;
            };
            seen += 1;
            assert_eq!(*outcome, Outcome::Otherwise, "{} in {from}", claim.id);
            let file = format!("'/etc/NetworkManager/system-connections/{profile}.nmconnection'");
            assert!(
                breaks.contains(&file) && mends.contains(&format!("nmcli connection load {file}")),
                "{} in {from}: {breaks} / {mends}",
                claim.id
            );
        }
    }
    assert!(seen > 10, "{seen}");
}

#[test]
fn an_account_s_breakers_do_to_the_account_database_what_they_say() {
    // Run as they are written, against a copy of the four files: the account
    // gone, or its id or its home made another -- and every file put back
    // byte for byte. Nothing but the account named is touched.
    let config =
        common::projects::alone("users:\n  - name: keeper\n    service: true\n").expect("accepted");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-accounts-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let files = [
        (
            "passwd",
            "root:x:0:0:root:/root:/bin/bash\nkeeper:x:998:998::/nonexistent:/usr/sbin/nologin\n",
        ),
        (
            "shadow",
            "root:*:20000:0:99999:7:::\nkeeper:!:20000::::::\n",
        ),
        ("group", "root:x:0:\nkeeper:x:998:\n"),
        ("gshadow", "root:*::\nkeeper:!::\n"),
    ];
    let run = |command: &str| {
        let command = command
            .replace("/etc/", &format!("{}/etc/", at.display()))
            .replace("/run/", &format!("{}/run/", at.display()));
        let status = atomos_testkit::run::command("sh")
            .args(["-c", &command])
            .status()
            .expect("sh runs");
        assert!(status.success(), "{command}");
    };
    let passwd = || std::fs::read_to_string(at.join("etc/passwd")).expect("readable");
    let mut seen = BTreeSet::new();
    for claim in derive(&config) {
        let Breaker::Commands {
            breaks,
            mends,
            outcome,
        } = &claim.breaker
        else {
            continue;
        };
        if !breaks.contains("/etc/passwd") {
            continue;
        }
        assert_eq!(*outcome, Outcome::Otherwise, "{}", claim.id);
        let _ = std::fs::remove_dir_all(at.join("etc"));
        let _ = std::fs::remove_dir_all(at.join("run"));
        std::fs::create_dir_all(at.join("etc")).expect("made");
        std::fs::create_dir_all(at.join("run")).expect("made");
        for (name, text) in files {
            std::fs::write(at.join("etc").join(name), text).expect("written");
        }
        run(breaks);
        let keeper = passwd()
            .lines()
            .find(|line| line.starts_with("keeper:"))
            .map(str::to_owned);
        let expected = match claim.id.as_str() {
            "users:exists/keeper" | "users:runs_as/keeper" => None,
            "users:service_id/keeper" => {
                Some("keeper:x:4242:998::/nonexistent:/usr/sbin/nologin".to_owned())
            }
            "users:service_home/keeper" => {
                Some("keeper:x:998:998::/broken:/usr/sbin/nologin".to_owned())
            }
            other => panic!("{other} breaks the account database: {breaks}"),
        };
        assert_eq!(keeper, expected, "{}", claim.id);
        assert!(
            passwd().starts_with("root:x:0:0:root:/root:/bin/bash\n"),
            "{}",
            claim.id
        );
        run(mends);
        for (name, text) in files {
            assert_eq!(
                std::fs::read_to_string(at.join("etc").join(name)).expect("readable"),
                text,
                "{}: {name} put back",
                claim.id
            );
        }
        seen.insert(claim.id);
    }
    assert_eq!(seen.len(), 4, "{seen:?}");
}

/// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
#[test]
fn a_group_s_breaker_takes_the_account_out_of_its_members_and_its_mend_puts_it_back() {
    // `gpasswd` is on no image (decision 0325): the breaker writes
    // `/etc/group` itself, the account's name out of the group's members
    // and every other member, line and file as it was.
    let config = common::projects::alone(
        "users:\n  - name: keeper\n    service: true\n    groups: [adm, users]\n",
    )
    .expect("accepted");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-members-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let group = "root:x:0:\nadm:x:4:ada,keeper,bob\nusers:x:100:keeper\nkeeper:x:998:\n";
    let files = [
        (
            "passwd",
            "keeper:x:998:998::/nonexistent:/usr/sbin/nologin\n",
        ),
        ("shadow", "keeper:!:20000::::::\n"),
        ("group", group),
        ("gshadow", "keeper:!::\n"),
    ];
    let run = |command: &str| {
        let command = command
            .replace("/etc/", &format!("{}/etc/", at.display()))
            .replace("/run/", &format!("{}/run/", at.display()));
        let status = atomos_testkit::run::command("sh")
            .args(["-c", &command])
            .status()
            .expect("sh runs");
        assert!(status.success(), "{command}");
    };
    let mut seen = BTreeSet::new();
    for claim in derive(&config) {
        let expected = match claim.id.as_str() {
            "users:group/keeper/adm" => {
                "root:x:0:\nadm:x:4:ada,bob\nusers:x:100:keeper\nkeeper:x:998:\n"
            }
            "users:group/keeper/users" => {
                "root:x:0:\nadm:x:4:ada,keeper,bob\nusers:x:100:\nkeeper:x:998:\n"
            }
            _ => continue,
        };
        let Breaker::Commands {
            breaks,
            mends,
            outcome,
        } = &claim.breaker
        else {
            panic!("{}: a breaker of commands", claim.id);
        };
        assert_eq!(*outcome, Outcome::Otherwise, "{}", claim.id);
        let _ = std::fs::remove_dir_all(at.join("etc"));
        let _ = std::fs::remove_dir_all(at.join("run"));
        std::fs::create_dir_all(at.join("etc")).expect("made");
        std::fs::create_dir_all(at.join("run")).expect("made");
        for (name, text) in files {
            std::fs::write(at.join("etc").join(name), text).expect("written");
        }
        run(breaks);
        assert_eq!(
            std::fs::read_to_string(at.join("etc/group")).expect("readable"),
            expected,
            "{}",
            claim.id
        );
        run(mends);
        for (name, text) in files {
            assert_eq!(
                std::fs::read_to_string(at.join("etc").join(name)).expect("readable"),
                text,
                "{}: {name} put back",
                claim.id
            );
        }
        seen.insert(claim.id);
    }
    assert_eq!(seen.len(), 2, "{seen:?}");
}

/// Verifies: REQ-PERM-282. Technique: partition. Oracle: specification.
///
/// The breaker of an account's refusal of the machine's disks adds the
/// account to `disk`'s members in `/etc/group` -- first of none, or after
/// those it has -- and its mend puts every file back byte for byte
/// (decision 0300, point 4 as amended 2026-12-28): a `disk` group with no
/// member and with one, the breaker and the mend run as written against
/// copies of the four files.
#[test]
fn a_disk_refusal_s_breaker_adds_the_account_to_disk_and_its_mend_takes_it_back() {
    let config =
        common::projects::alone("users:\n  - name: keeper\n    service: true\n").expect("accepted");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-disk-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let run = |command: &str| {
        let command = command
            .replace("/etc/", &format!("{}/etc/", at.display()))
            .replace("/run/", &format!("{}/run/", at.display()));
        let status = atomos_testkit::run::command("sh")
            .args(["-c", &command])
            .status()
            .expect("sh runs");
        assert!(status.success(), "{command}");
    };
    let claim = derive(&config)
        .into_iter()
        .find(|claim| claim.id == "users:disks_refused/keeper")
        .expect("keeper's disks are claimed refused");
    let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
        panic!("{}: a breaker of commands", claim.id);
    };
    for (members, broken) in [("", "keeper"), ("ada", "ada,keeper")] {
        let group = format!("root:x:0:\ndisk:x:6:{members}\nkeeper:x:998:\n");
        let files = [
            (
                "passwd",
                "keeper:x:998:998::/nonexistent:/usr/sbin/nologin\n".to_owned(),
            ),
            ("shadow", "keeper:!:20000::::::\n".to_owned()),
            ("group", group),
            ("gshadow", "keeper:!::\n".to_owned()),
        ];
        let _ = std::fs::remove_dir_all(at.join("etc"));
        let _ = std::fs::remove_dir_all(at.join("run"));
        std::fs::create_dir_all(at.join("etc")).expect("made");
        std::fs::create_dir_all(at.join("run")).expect("made");
        for (name, text) in &files {
            std::fs::write(at.join("etc").join(name), text).expect("written");
        }
        run(breaks);
        assert_eq!(
            std::fs::read_to_string(at.join("etc/group")).expect("readable"),
            format!("root:x:0:\ndisk:x:6:{broken}\nkeeper:x:998:\n"),
            "{members:?}"
        );
        run(mends);
        for (name, text) in &files {
            assert_eq!(
                &std::fs::read_to_string(at.join("etc").join(name)).expect("readable"),
                text,
                "{name} put back"
            );
        }
    }
}

/// Verifies: REQ-PERM-295. Technique: scenario -- Debian's sessions as
/// `pam-auth-update(8)` writes them with atomos's part, broken and mended.
/// Oracle: `pam_umask(8)`'s `umask=`: the broken sessions give a person's
/// login systemd's default, the mended ones the person's mask, and nothing
/// else of them changes.
#[test]
fn a_person_s_mask_breaker_sets_another_mask_and_its_mend_puts_the_person_s_back() {
    let config =
        common::projects::alone("users:\n  - name: ada\n    service: false\n").expect("accepted");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-mask-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let run = |command: &str| {
        let command = command.replace("/etc/", &format!("{}/etc/", at.display()));
        let status = atomos_testkit::run::command("sh")
            .args(["-c", &command])
            .status()
            .expect("sh runs");
        assert!(status.success(), "{command}");
    };
    let claim = derive(&config)
        .into_iter()
        .find(|claim| claim.id == "users:mask/ada")
        .expect("ada's mask is claimed");
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &claim.breaker
    else {
        panic!("{}: a breaker of commands", claim.id);
    };
    // The shell runs, and says another mask.
    assert_eq!(*outcome, Outcome::Otherwise, "{}", claim.id);
    let mut sessions = "session\trequired\tpam_permit.so\n".to_owned();
    for line in atomos_config::accounts::persons_mask_in_a_session().lines() {
        sessions.push_str("session");
        sessions.push_str(line);
        sessions.push('\n');
    }
    std::fs::create_dir_all(at.join("etc/pam.d")).expect("made");
    for name in ["common-session", "common-session-noninteractive"] {
        std::fs::write(at.join("etc/pam.d").join(name), &sessions).expect("written");
    }
    run(breaks);
    for name in ["common-session", "common-session-noninteractive"] {
        assert_eq!(
            std::fs::read_to_string(at.join("etc/pam.d").join(name)).expect("readable"),
            sessions.replace("umask=0077 ", "umask=0022 "),
            "{name} broken"
        );
    }
    run(mends);
    for name in ["common-session", "common-session-noninteractive"] {
        assert_eq!(
            std::fs::read_to_string(at.join("etc/pam.d").join(name)).expect("readable"),
            sessions,
            "{name} mended"
        );
    }
}

/// A project's network a session is dialled on, the internet reaching in.
const DIALLED: &str = "networks:\n  - name: external\n    internet: exposed\n";

/// The machine's file that dials it.
const SESSION: &str = "networks:\n  - network: external\n    pppoe:\n      username: ISP-user\n      \
                       password: vault:isp\nvault:\n  unlock: passphrase\n";

/// What a profile's mend asks of a NetworkManager written here, and whether
/// it held: one that brings the profile up as it is loaded, where
/// `autoconnects`, one that brings it up when asked, where `answers`, and
/// one that is not running at all, where neither and `running` is not.
/// `mv` and `sleep` stand in too, the one moving nothing, the other not
/// waiting.
fn mended_on(
    mends: &str,
    (autoconnects, answers, running): (bool, bool, bool),
) -> (Vec<String>, bool) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-mended-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let at = temporary.path();
    let yes = |on: bool| if on { "yes" } else { "no" };
    for (program, body) in [
        (
            "nmcli",
            format!(
                "echo \"$*\" >> '{at}/asked'\ncase \"$*\" in\n  'general status') [ {running} = \
                 yes ] || exit 8 ;;\n  'connection load '*) [ {auto} = yes ] && touch '{at}/up' \
                 ;;\n  'connection up '*) [ {answers} = yes ] && touch \
                 '{at}/up' ;;\n  '-g GENERAL.STATE connection show '*) [ -f '{at}/up' ] && echo \
                 activated ;;\nesac\nexit 0\n",
                at = at.display(),
                auto = yes(autoconnects),
                answers = yes(answers),
                running = yes(running)
            ),
        ),
        ("mv", String::new()),
        ("sleep", String::new()),
    ] {
        atomos_testkit::executable::write(at.join(program), format!("#!/bin/sh\n{body}"), 0o755);
    }
    let held = atomos_testkit::run::command("sh")
        .args(["-c", mends])
        .env("PATH", format!("{}:/usr/bin:/bin", at.display()))
        .status()
        .expect("sh runs")
        .success();
    let asked = std::fs::read_to_string(at.join("asked"))
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.starts_with("-g GENERAL.STATE"))
        .map(str::to_owned)
        .collect();
    (asked, held)
}

#[test]
fn a_profile_put_back_comes_up_by_itself_and_is_asked_for_only_late() {
    // A PPPoE session's profile taken away is put back, loaded and let dial,
    // which NetworkManager brings up by itself: asked for at once besides, it raced
    // the activation already begun -- two of one session, both lost.
    let config = on(DIALLED, SESSION).expect("it assembles");
    let claims = derive(&config);
    let Breaker::Commands { mends, outcome, .. } = &claims
        .iter()
        .find(|claim| claim.id == "networks:configured/external")
        .expect("the profile's claim")
        .breaker
    else {
        panic!("a breaker of its own");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    // As the stand-in is handed them, the shell's quotes taken off: once
    // NetworkManager answers, a profile of the name that is not this one
    // taken away, then this one put back.
    let first = ["general status", "connection delete external"].map(str::to_owned);
    let load = "connection load /etc/NetworkManager/system-connections/external.nmconnection";
    let asked = |then: &[&str]| -> Vec<String> {
        first
            .iter()
            .cloned()
            .chain(then.iter().map(|call| (*call).to_owned()))
            .collect()
    };
    // Let dial as the keyring lets it once its password is there -- the
    // profile written not to dial by itself (decision 0032, amended
    // 2026-12-25) -- in NetworkManager's memory alone.
    let let_dial = "connection modify --temporary external connection.autoconnect yes";
    // Up by itself: loaded, let dial, and nothing asked for.
    assert_eq!(
        mended_on(mends, (true, true, true)),
        (asked(&[load, let_dial]), true)
    );
    // Not by itself: asked for once, twenty seconds on.
    assert_eq!(
        mended_on(mends, (false, true, true)),
        (asked(&[load, let_dial, "connection up external"]), true)
    );
    // Never: the mend fails, saying the machine was not given it back.
    let (said, held) = mended_on(mends, (false, false, true));
    assert!(!held, "{said:?}");
    // NetworkManager not running: asked for a minute, nothing put back.
    let (said, held) = mended_on(mends, (true, true, false));
    assert!(!held, "{said:?}");
    assert_eq!(said, vec!["general status".to_owned(); 60]);
}

/// What a profile's break asks of a NetworkManager written here, whether it
/// held, and what it said: one that lets the profile go as it is deleted,
/// or, where it `lingers`, keeps one of its name.
fn broken_on(breaks: &str, lingers: bool) -> (Vec<String>, bool, String) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-broken-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let at = temporary.path();
    for (program, body) in [
        (
            "nmcli",
            format!(
                "echo \"$*\" >> '{at}/asked'\ncase \"$*\" in\n  'connection delete '*) [ \
                 {lingers} = true ] || touch '{at}/gone' ;;\n  '-g connection.id connection \
                 show '*) [ -f '{at}/gone' ] && exit 10; echo external ;;\n  '-f '*) echo \
                 'external  0-1  ppp  external' ;;\nesac\nexit 0\n",
                at = at.display()
            ),
        ),
        ("cp", String::new()),
        ("sleep", String::new()),
    ] {
        atomos_testkit::executable::write(at.join(program), format!("#!/bin/sh\n{body}"), 0o755);
    }
    let ran = atomos_testkit::run::command("sh")
        .args(["-c", breaks])
        .env("PATH", format!("{}:/usr/bin:/bin", at.display()))
        .output()
        .expect("sh runs");
    let asked = std::fs::read_to_string(at.join("asked"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect();
    (
        asked,
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
    )
}

#[test]
fn a_profile_is_taken_away_only_once_none_of_its_name_is_left() {
    let config = on(DIALLED, SESSION).expect("it assembles");
    let Breaker::Commands {
        breaks, outcome, ..
    } = &derive(&config)
        .into_iter()
        .find(|claim| claim.id == "networks:configured/external")
        .expect("the profile's claim")
        .breaker
    else {
        panic!("a breaker of its own");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    // Taken down, then gone as it is deleted: broken, once asked whether
    // it is.
    let (asked, held, _) = broken_on(breaks, false);
    assert!(held, "{asked:?}");
    assert_eq!(
        asked,
        [
            "--wait 15 connection down external",
            "connection delete external",
            "-g connection.id connection show external"
        ]
    );
    // One of its name left for ten seconds: not broken, and what is left
    // said -- inside the half minute the daemon gives a breaker.
    let (asked, held, said) = broken_on(breaks, true);
    assert!(!held);
    assert_eq!(
        asked
            .iter()
            .filter(|call| call.starts_with("-g connection.id"))
            .count(),
        10
    );
    assert!(said.contains("external  0-1  ppp  external"), "{said}");
}
