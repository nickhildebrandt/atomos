// SPDX-License-Identifier: Apache-2.0

//! `atomos test` from the command line: every claim an image carries
//! answered and an untrue one failed (Q-144); `atomos build --test` placing
//! what ships, then testing it (Q-185); a test's files placed on the pool's
//! dataset just before it is asked (roadmap M3.151); a copy of the vault
//! opened, never the operator's (Q-170). And a machine dialling a provider
//! the test stands for (Q-157): booted by itself, the provider hanging up
//! and its line dying, and by `atomos test`, which stands the provider in
//! front of the network the image dials. And an image a build made tested
//! as the help's example shows, its vault opened from the project's with
//! the administrator's key (realuse-r17-4).

use std::path::Path;

use atomos_provider_simulator::Proof;
use atomos_qemu::machine::{self, Card};
use atomos_testkit::qemu::{
    self, Machine, Machines, booted_from, credential, described, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{
    DIALLING_CONFIGURATION, FIREWALL_ANSWERS, KEPT_TESTS, LOSES_ITS_POWER, TESTED_CONFIGURATION,
    THE_FLAGSHIP_ATTACKS, THE_FLAGSHIP_BREAKS, a_boot_of_atomos_test, atomos_test,
    atomos_test_told, broken_and_mended, declined_for, hung_up, image_at_most, left_unbroken,
    names_in, only_the_flagship_s_attacks_not_asked, prober, provider_saw, release_tier,
    tested_elsewhere_it_places_nothing, the_prober_held_its_own_claims,
    the_test_image_is_kept_for_the_image_placed, zfs_loaded_under_secure_boot,
};
use crate::acceptance::building::{
    atomos_build, built_answering, enrolled_firmware, every_machine_keyed, its_raw_disk,
    machine_keys, output, setup_credential, signing_keys, started_from, tampered_copy,
};
use crate::acceptance::kept::{kept_in_its_project, machine_own, machine_vault_file};
use crate::acceptance::prober::{BROKEN_WITH_THE_FEEDS, gateway_as_it_ships};
use crate::acceptance::projects::PLACED;
use crate::acceptance::record::every_file_is_the_one_the_record_names;
use crate::acceptance::vaulted::{
    PASSPHRASE, administrator_key_file, admitted, atomos_stored, atomos_typed, its_provider,
    vaulted_card,
};
use crate::acceptance::vm::{assembled, changed_in_its_project};
use crate::common;
use crate::common::summary::report_line;

/// The memory the machine that runs the project's Management Plane is
/// given: the plane's floor, which its image carries and `atomos test`
/// raises it to (Q-513).
const THE_PLANE_S: std::num::NonZeroU64 = crate::acceptance::atomos_test::PLANE;

/// The memory the dialling machine is booted with by itself, in mebibytes:
/// what the test that boots it so declares it at.
const DIALLING_MEMORY: std::num::NonZeroU64 = machine::mebibytes(2048);

/// The gateway's claims whose breaking is named: the two whose breakers no
/// boot without a world can bite (stage 3 at 0ee0371e) -- the world's
/// forged answer refused, which must first come through with checking
/// disabled, and Kea serving nothing on the network the gateway only joins,
/// while it serves the others -- and
/// the two layers of a helper's confinement only the kernel lays, each
/// broken by a drop-in that takes the call from the claim's process
/// (decision 0139), and the same two laid under the walls a program whose
/// helpers confine themselves is compiled to, each broken by a drop-in that
/// refuses its unit the calls that lay them (decision 0323) -- and the
/// kernel's refusal of `io_uring` to each kind of process it tells apart
/// (REQ-SEC-251), and the reflector's and TR-03148-P's of the resolver and
/// the IP layer, which the prober asks while they are broken -- and the
/// protected list's (decision 0354).
const BITTEN: &[&str] = &[
    "dns:refuses_forgeries",
    // And its reason in the answer (roadmap M5.199), which only a forgery
    // that reached the resolver is refused with.
    "dns:explains_refusals",
    "networks:serves_nothing/uplink",
    "hardening:confinement/landlock",
    "hardening:confinement/seccomp",
    "hardening:confined_helpers/landlock",
    "hardening:confined_helpers/seccomp",
    // io_uring refused by the kernel's switch, to root's process and to
    // one without privileges (D-20261227-1555-9), each broken by the
    // switch set to 0, under which the kernel makes both an instance.
    "hardening:io_uring/refused/privileged",
    "hardening:io_uring/refused/unprivileged",
    // The reflector's (roadmap M5.68), each broken by its table laid over
    // without what it announces -- or with the pair the other way -- while
    // the prober asks it.
    "reflect:mdns/dmz/private",
    "reflect:one_way/dmz/private",
    "reflect:ssdp/dmz/private",
    "reflect:rate/dmz",
    // A lease's name the prober's client keeps, answered still once the
    // gateway reloaded its resolver (decision 0076): broken by the service
    // that names the leases deaf to the reload systemd propagates, asked of
    // both machines in turn while it is.
    "networks:lease_names_reloaded/private",
    // A sender's ceiling spent by nothing sent in its name (attack-r9-1):
    // SYNs from the prober's own address it never completes keep its SSH
    // client out no more -- broken by the count line before, each SYN
    // counted.
    "firewall:proven/private/tcp/22",
    // What a shortage of the whole machine's memory leaves (speed-r8's
    // D-R8-1 (a), decision 0354): the vault, sshd's host key and logind
    // out of the kernel's killer's reach, each broken by its main process
    // weighed as any process's; a connection to sshd -- what a person's
    // shell inherits -- at any process's weight, broken by sshd's unit out
    // of reach; sshd running on past a killed connection, broken by
    // systemd's own policy; and the machine run out of memory whole by
    // root's hog, broken by logind weighed as any process's, which the
    // killer then takes and the claim names; and the bus, out of reach,
    // keeping an account that reads nothing within its limits, broken by
    // the limits set aside.
    "memory:protected/atomos-keyring.service",
    "memory:bus_bounded",
    "memory:protected/atomos-ssh-host-key-agent.service",
    "memory:protected/systemd-logind.service",
    "ssh:connection_weighed",
    "ssh:outlives_a_killed_connection",
    "exhaustion:out_of_memory",
    // TR-03148-P's of the resolver and the IP layer (roadmap M3.384): a
    // signed name and DANE's TLSA passed on unauthenticated without the
    // validator, and one more IP protocol answering where it is let in.
    "dns:authenticated/private/A",
    "dns:authenticated/private/TLSA",
    "firewall:protocols/private",
    "firewall:protocols/uplink",
];

/// The gateway's clock served over NTS on each network it runs (R18-25 c),
/// asked by the prober's own client: broken by the time service stopped and
/// its status record taken away, which `atomos-time serve` answers with the
/// alarm, LI 3 at stratum 0, and the client refuses.
const SERVED_TIME: &[&str] = &[
    "time:nts_served/private",
    "time:nts_served/dmz",
    "time:nts_served/voice",
];

/// The leases' names held across the reload of the gateway's resolver,
/// which atomos's own client, atomos-unbound-reload, does (decision 0076):
/// the claim held in what `atomos test` said, its breaker refused.
fn names_held_across_the_reload(said: &str) {
    let reloader = "atomos-unbound-reload";
    assert!(
        said.contains("\u{2713} networks:lease_names_reloaded/private ["),
        "the leases' names were not held across {reloader}'s reload:\n{said}"
    );
}

#[test]
fn atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one() {
    // The gateway, which runs the plane, and the prober, booted by `atomos
    // test` once at a time.
    let _machines =
        qemu::declared(Machines::of(1, THE_PLANE_S, machine::Display::OF_A_MACHINE).and(prober()));
    // Q-144 from the command line: the gateway's image as it ships, handed to
    // `atomos test` as a file, is booted -- as the image made from it for a
    // test, its own disk beside it (Q-184) -- beside the prober the command
    // builds for itself, a card on each wire, in the slots the image's
    // bindings name, and every claim it carries is answered, by the daemon
    // laid over it or from its networks.
    // The file is the UKI its build wrote, its system beside it: its vault
    // opens at boot, whose disk every installer refuses until atomos Setup
    // makes the device's own key (`unbuilt-tpm-staging`), and the disk its
    // build here lays out is laid around its test image -- an image made
    // for a test already, which `atomos test` boots as it is and breaks
    // nothing of (REQ-CLI-105).
    let at = workspace();
    let (gateway, own) = gateway_as_it_ships(&at);
    let image = output(&at, "efi");
    // What the image was is its length and the moment it was last written.
    let written = |image: &Path| {
        let metadata = std::fs::metadata(image).expect("the image");
        (metadata.len(), metadata.modified().expect("a moment"))
    };
    let before = written(&image);
    // Tested as an image is (Q-170): the vault it was built with named, a
    // copy of which it is handed, opened by the machine's own passphrase,
    // and the keys directory the instance's root is in, which the sites of
    // the internal CA's are asked by -- the db certificate the image was
    // signed under beside it ([`gateway_as_it_ships`]).
    let (vault, keys) = (
        machine_vault_file(&at, "gateway", &at),
        at.join("atomos.project.keys").display().to_string(),
    );
    let its_vault = ["--yes", "--vault", &vault, "--keys", &keys];
    // Not disturbed: a machine that dials its provider is, with its domain
    // kept and devices joining, in the vaulted machine's test, and this one
    // is about every claim answered and broken -- but the floods, the lease
    // names and the scans of every port, which the threat feed's router test
    // breaks on a gateway that makes them alike ([`BROKEN_WITH_THE_FEEDS`]).
    let mut told = [&its_vault[..], &["--leave-out", "disturbing"]].concat();
    for family in BROKEN_WITH_THE_FEEDS.iter().copied() {
        told.extend(["--unbroken", family]);
    }
    let (said, passed) = atomos_test_told(&image, &at, &told, &[&own]);
    assert!(passed, "the gateway's claims did not all hold:\n{said}");
    assert!(said.contains("Test passed"), "{said}");
    the_prober_held_its_own_claims(&said);
    // And booted again to break each, with the prober as its world (Q-239):
    // every claim that held fails while broken and holds once mended --
    // among them those [`BITTEN`] names, and the clock it serves over NTS
    // ([`SERVED_TIME`]).
    broken_and_mended(&said, &[BITTEN, SERVED_TIME].concat());
    left_to_the_threat_feed_s_test(&said);
    assert!(
        said.contains("from inside, by its daemon, and from its 4 networks"),
        "{said}"
    );
    assert!(
        said.contains("Not asked  0"),
        "every claim was asked by one of the two:\n{said}"
    );
    names_held_across_the_reload(&said);
    // And the operator's own tests from outside, asked on the prober's line
    // once the gateway had answered (Q-186).
    for test in [
        "ssh-from-private",
        "no-telnet-from-private",
        "no-ssh-at-private-from-dmz",
        "private-goes-out",
        "private-reaches-dmz-on-https",
        "dmz-stays-out-of-private",
        "private-pings-out",
        "voice-pings-nothing-out",
        "the-world-is-found",
        "a-shop-at-its-address",
        "no-rebinding",
        "the-time-is-told",
        "the-dmz-is-not-told-the-time",
        "private-clients-get-addresses",
        "the-dmz-hands-out-none",
        "the-internet-reaches-nothing",
        "no-remote-desktop",
        "ssh-holds-up",
    ] {
        assert!(
            said.contains(&format!("\u{2713} tests:{test} [")),
            "tests:{test} did not hold:\n{said}"
        );
    }
    assert!(
        said.contains("Ask the prober the operator's tests it asks, once each"),
        "{said}"
    );
    assert_eq!(
        written(&image),
        before,
        "the image under test is never written to"
    );

    // The same image with one claim made untrue on the way: SSH said to
    // answer on a port it does not. Only the claims the UKI carries change --
    // the machine is the same machine -- so the prober asks the untrue one,
    // and the command fails naming it.
    // The claims as the build wrote them: of the machine of the project it
    // was built from, each said of its file's line.
    let config = assembled(&gateway);
    let claims =
        atomos_config::expectations::wire::write(&atomos_config::expectations::derive(&config));
    // The SSH module's own claim, not the operator's test of the same port,
    // which a merge leaves out below.
    let line = claims
        .lines()
        .find(|line| line.starts_with("ssh:") && line.contains("\tport-open\tprivate\ttcp/22\t"))
        .expect("a claim that SSH answers on the private network");
    let id = line.split('\t').next().expect("an id");
    let untrue = line.replace("\ttcp/22\t", "\ttcp/23\t");
    let tampered_at = at.join("tampered.efi");
    tampered_copy(&image, &tampered_at, (line.as_bytes(), untrue.as_bytes()));
    // Every other kind of claim, which the same machine answered above, is
    // not asked of it again outside the release tier: what is asked is that
    // the untrue claim fails, and only it of the claims of its kind.
    let others = every_kind_but(&claims, id);
    let mut leaving = its_vault.to_vec();
    leaving.extend(["--leave-out", "breaking", "--leave-out", "disk"]);
    if !release_tier() {
        for other in &others {
            leaving.extend(["--leave-out", other.as_str()]);
        }
    }
    assert!(
        !leaving.iter().any(|selector| id.starts_with(selector)),
        "the untrue claim, {id}, is one the run asks"
    );
    let (said, passed) = atomos_test_told(&tampered_at, &at, &leaving, &[&own]);
    assert!(!passed, "a claim that does not hold passed:\n{said}");
    assert!(said.contains("Test FAILED"), "{said}");
    assert!(
        said.lines()
            .any(|line| line.contains(id) && line.contains("tcp/23")),
        "the untrue claim, {id}, is named with what was found:\n{said}"
    );
    only_it_failed(&said, id);
}

/// That the run `said` failed one claim, and it `id`: the count its summary
/// gives, and the id of every claim it told failing.
fn only_it_failed(said: &str, id: &str) {
    let counted = said.lines().find_map(|line| {
        let mut words = line.trim_start_matches('\u{2502}').split_whitespace();
        (words.next() == Some("Failed"))
            .then(|| words.next())
            .flatten()
    });
    assert_eq!(
        counted,
        Some("1"),
        "one claim failed, and only one:\n{said}"
    );
    let told_failing: std::collections::BTreeSet<&str> = said
        .lines()
        .filter_map(|line| line.split_once("\u{2717} ")?.1.split(" [").next())
        .collect();
    assert_eq!(
        told_failing,
        std::collections::BTreeSet::from([id]),
        "the claims told failing:\n{said}"
    );
}

/// That outside the release tier, which breaks them here too, the run of
/// `said` answered and left unbroken the floods, the lease names and the
/// scans of every port, each by its family ([`BROKEN_WITH_THE_FEEDS`]), and
/// nothing else.
fn left_to_the_threat_feed_s_test(said: &str) {
    if release_tier() {
        return;
    }
    let unbroken = left_unbroken(said);
    assert!(
        !unbroken.is_empty()
            && unbroken.iter().all(|(id, family)| {
                BROKEN_WITH_THE_FEEDS.contains(&family.as_str()) && id.starts_with(family)
            }),
        "left unbroken: {unbroken:?}"
    );
}

/// The selectors of every kind of claim the wire form `claims` carries but
/// the kind of the claim `id` -- `ssh:` of `ssh:reachable/private` -- each
/// a kind's prefix: what a run that asks one claim's kind alone leaves out,
/// the operator's tests and the scans of every port among them.
fn every_kind_but(claims: &str, id: &str) -> std::collections::BTreeSet<String> {
    let kind = |line: &str| line.split_once(':').map(|(kind, _)| format!("{kind}:"));
    let its = kind(id).expect("a claim's id names its kind");
    claims
        .lines()
        .filter_map(kind)
        .filter(|other| *other != its)
        .collect()
}

#[test]
fn a_build_with_test_places_what_ships_and_then_tests_it() {
    // The image alone: a machine on no network has no prober beside it.
    let _machines = qemu::declared(Machines::of(
        1,
        image_at_most(),
        machine::Display::OF_A_MACHINE,
    ));
    // Q-185: `atomos build --test` is a build, then `atomos test` of the
    // first file it placed. What it places is the image that ships -- no
    // daemon in it, no test's command line -- every file the one its record
    // names; the image the test boots is made from it and kept in the cache.
    // And `atomos test` of the configuration builds the same image and tests
    // it, placing nothing beside the configuration.
    let at = workspace();
    let configuration = changed_in_its_project(&at, TESTED_CONFIGURATION, |fixture| fixture);
    // Every machine is tested under Secure Boot (M0.47): the build's keys
    // hold a db key.
    signing_keys(&at.join("keys"));
    let report = at.join("report.xml");
    // A build and a test of what it built: `atomos test`'s time.
    let out = atomos_build(&at, &configuration.display().to_string(), None)
        .args(["--test"])
        // Its claims broken by the tests that boot it as it ships; a degraded
        // link's rounds are the project test's to prove
        // (`atomos_test_boots_a_project_s_machines_beside_each_other`).
        .args(["--leave-out", "breaking"])
        .args(["--leave-out", "delay", "--leave-out", "loss"])
        .args(["--report".into(), format!("junit={}", report.display())])
        .timeout(Timeout::Acceptance)
        .output()
        .expect("atomos runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "the build or its test failed:\n{said}"
    );
    assert!(
        said.contains("Build complete") && said.contains("Test passed"),
        "{said}"
    );
    assert!(said.contains("from inside, by its daemon"), "{said}");
    assert!(
        said.contains("Not asked  0"),
        "every file the build placed is there, the UKI tested on a disk around it:\n{said}"
    );
    assert!(!said.contains("warning[not-tested]"), "{said}");
    // Each claim as its answer arrived, counted against how many the run
    // said there are (round 15's 3.2) -- the last told the last of them --
    // and the report a CI reads.
    assert!(
        said.contains("     \u{2713} hardening:ptrace [hardening:-] "),
        "{said}"
    );
    let total = said
        .lines()
        .find_map(|line| {
            line.strip_prefix("note: ")?
                .strip_suffix(" claims, each said as it is answered")
        })
        .expect("how many claims there are, said first");
    assert!(
        said.lines()
            .any(|line| line.ends_with(&format!(" {total} of {total}"))),
        "{said}"
    );
    let report = std::fs::read_to_string(&report).expect("the JUnit report");
    assert!(
        report.contains("<testsuites name=\"atomos test\"") && report.contains(" failures=\"0\" "),
        "{report}"
    );

    let uki = std::fs::read(output(&at, "efi")).expect("the UKI");
    let cmdline =
        atomos_image::uki::carried(&uki, atomos_image::uki::Section::Cmdline).expect("its cmdline");
    assert!(
        !atomos_image_names::fitted_for_a_test(std::str::from_utf8(cmdline).expect("text")),
        "the UKI placed is the one that ships"
    );
    let layer = format!(
        "{}/usr/lib/atomos/atomos-testd",
        atomos_engine::deliver::TEST_LAYER
    );
    assert!(
        !uki.windows(layer.len())
            .any(|window| window == layer.as_bytes()),
        "no test's parts in what ships"
    );
    // Neither written to by the test, nor anything else beside them: what an
    // update into the other slot is made of -- the UKI, the system, its
    // verity and the boot loader (decision 0061) -- and no disk, which is the
    // installer's to write (decision 0141).
    let record = std::fs::read_to_string(at.join("image.manifest.json")).expect("the record");
    every_file_is_the_one_the_record_names(&record, &at, &said);
    crate::acceptance::concordance::joined_to_its_run(&at, &at.join("keys"), &record);
    assert_eq!(
        names_in(&at)
            .into_iter()
            .filter(|name| name.starts_with("image."))
            .collect::<Vec<_>>(),
        [
            "image.cdx.json",
            "image.efi",
            "image.loader.efi",
            "image.manifest.json",
            "image.root-verity.raw",
            "image.root.raw"
        ]
    );
    the_test_image_is_kept_for_the_image_placed(&at.join("cache"), &output(&at, "efi"), &uki);

    tested_elsewhere_it_places_nothing(&at, &configuration);
}

#[test]
fn a_test_s_files_are_placed_on_the_pool_s_dataset_just_before_it_is_asked() {
    // The image alone: a machine on no network has no prober beside it.
    let _machines = qemu::declared(Machines::of(
        1,
        image_at_most(),
        machine::Display::OF_A_MACHINE,
    ));
    // Roadmap M3.151, decision 0277 section 4 -- requirement: a test's files
    // are read where the configuration names them, laid in the test's own
    // layer, and placed by the daemon just before each ask of the test,
    // below a pool's dataset mounted after the root was laid, with their
    // mode and owner; and taken away after it. Technique: an end-to-end test
    // of `atomos test` on a machine built for it, whose test uses its file
    // up -- an import that moves the readings into its store -- and is asked
    // again after each disturbance. Oracles: the machine's own `sha256sum`,
    // which finds each file whole at the place the test names as the test
    // is asked, and `stat`, which finds the mode and owner written for it
    // and root's group, at every ask; `test`, asked as the next test, which
    // finds nothing left there, not even the directory made for the files;
    // and what the run said it placed, from where, with which mode and
    // owner.
    let at = workspace();
    let project = at.join("placed");
    std::fs::create_dir_all(project.join("tests")).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "placed.atomos.yaml",
        "copied.txt",
        "tests/readings.csv",
        "tests/readings.sha256",
    ] {
        std::fs::copy(Path::new(PLACED).join(file), project.join(file)).expect("the fixture");
    }
    let (said, passed) = atomos_test(&project.join("placed.atomos.yaml"), &at);
    assert!(passed, "the claims did not all hold:\n{said}");
    // A copy below /var reaches the running machine (roadmap M3.167; the
    // review of block conflictalgebra, finding 4): the root is one overlay
    // over the image, /var no mount point of its own -- measured here on
    // the booted machine, not read from atomos-init's code.
    assert!(
        said.contains("\u{2713} files:present/var/lib/placed/copied.txt ["),
        "the copy below /var was not found on the running machine:\n{said}"
    );
    // And again after each disturbance -- every claim held again -- each
    // ask of the import finding the readings the one before used up placed
    // anew: a reset just after the files were taken away finds them gone,
    // their removal written to the pool before it was said.
    assert!(said.contains("Disturbing passed"), "{said}");
    for test in ["readings-are-imported", "the-import-is-taken-away"] {
        assert!(
            said.contains(&format!("\u{2713} tests:{test} [")),
            "tests:{test} did not hold:\n{said}"
        );
    }
    for placed in [
        "tests:readings-are-imported places /srv/import/readings.csv (0640, owned by readings), \
         from tests/readings.csv",
        "tests:readings-are-imported places /srv/import/readings.sha256 (0644, owned by root), \
         from tests/readings.sha256",
    ] {
        assert!(said.contains(placed), "{placed}:\n{said}");
    }
}

#[test]
fn atomos_test_opens_a_copy_of_the_vault_and_never_the_operator_s() {
    // Each way of unlocking booted after the other.
    let _machines = qemu::declared(a_boot_of_atomos_test());
    // Q-170 from the command line: a machine whose vault opens at boot,
    // tested as `atomos test` tests a configuration -- the vault's passphrase
    // asked for once, given on standard input here, and the machine handed a
    // copy of the vault under a passphrase of the run's own: as its
    // hypervisor's credential, or typed at its console when it asks. The
    // operator's vault is the same file afterwards, and its passphrase is in
    // nothing that was said.
    //
    // A machine of a project (round 15): the project's vault's passphrase is
    // asked once, by the build, which makes the machine's own vault from it;
    // the test opens a copy of that one by the passphrase the build had.
    let at = workspace();
    for unlock in ["hypervisor", "passphrase"] {
        let project = at.join(unlock);
        let configuration = kept_in_its_project(&project, |fixture| {
            common::fixtures::kept_unlocked_by(&fixture, unlock)
        });
        let vault = project.join("atomos.project.vault");
        let before = std::fs::read(&vault).expect("the vault");
        // Booted twice, the second time to break what it claims: handed the
        // copy again, its pools and the keyring's claims broken and mended.
        // Its power lost once, with the pool mounted and its journal on it
        // -- the fault the pool and the journal are to come back from --
        // where its hypervisor hands it the copy
        // again; the rest of the world is the vaulted machine's to disturb.
        let disturbed: &[&str] = if unlock == "hypervisor" {
            LOSES_ITS_POWER
        } else {
            &["--leave-out", "disturbing"]
        };
        let (said, passed) = atomos_test_told(
            &configuration,
            &at,
            &[
                &[
                    "--yes",
                    "--unbroken",
                    FIREWALL_ANSWERS,
                    "--unbroken",
                    THE_FLAGSHIP_BREAKS,
                    "--leave-out",
                    THE_FLAGSHIP_ATTACKS,
                ],
                disturbed,
            ]
            .concat(),
            &[PASSPHRASE],
        );
        assert!(passed, "{unlock}: the claims did not all hold:\n{said}");
        assert!(said.contains("Breaking passed"), "{unlock}: {said}");
        zfs_loaded_under_secure_boot(&said);
        if unlock == "hypervisor" {
            assert!(said.contains("Disturbing passed"), "{said}");
            assert!(said.contains("its reset button pressed"), "{said}");
            // Its pool filled and emptied (Q-265), the journal whole after
            // it (Q-287): the journal's room is its own, and journald writes
            // this boot to the kept journal still -- asked again after the
            // disturbance, and holding, or the run would not have passed.
            assert!(
                said.contains("Fill its writable layer and each pool"),
                "{said}"
            );
            // Each filled -- the pool through the dataset its configuration
            // declares, its room watch failing with its warning while it
            // was full and passing again once it was emptied (Q-296) -- as
            // the summary's row says it, read down its column wherever the
            // frame wrapped it.
            assert_eq!(
                report_line(&said, "its writable layer and each pool filled and emptied"),
                "filled: upper, pool data at /srv/home; room watch warned full and passed \
                 emptied: data; every claim held again",
                "{said}"
            );
            assert!(said.contains("journal:boot_kept"), "{said}");
            assert!(said.contains("storage:reserved/data"), "{said}");
        }
        for claim in ["vault:held_open", "vault:opened_by"] {
            assert!(
                said.contains(&format!("\u{2713} {claim}/{unlock} [")),
                "{unlock}: {claim} was not answered:\n{said}"
            );
        }
        // And root, from the network SSH answers on, with the key the build
        // made it and kept beside the configuration (Q-159).
        assert!(
            said.contains("\u{2713} ssh:logs_in/root ["),
            "{unlock}: root did not log in:\n{said}"
        );
        // And the name service switch's accounts systemd makes up (Q-232).
        for claim in ["nss:installed", "nss:asked"] {
            assert!(
                said.contains(&format!("\u{2713} {claim} [")),
                "{unlock}: {claim} did not hold:\n{said}"
            );
        }
        // And the operator's own tests, each asked once (Q-186).
        for test in KEPT_TESTS {
            assert!(
                said.contains(&format!("\u{2713} tests:{test} [")),
                "{unlock}: tests:{test} did not hold:\n{said}"
            );
        }
        // The operator's vault gained, the first time it was built, the
        // machine's passphrase, the key its receiver of pushed versions
        // answers with -- a project with an administrator pushes versions
        // (decision 0098) -- and the project's SSH host authority, as SSH
        // answers on the machine (decision 0268) -- and nothing else, and
        // the machine's own vault in its compartment (Q-489).
        assert_ne!(std::fs::read(&vault).expect("the vault"), before);
        let listed = atomos_typed(
            &["vault".as_ref(), "list".as_ref(), project.as_os_str()],
            &[],
        );
        let receiver = atomos_config::schema::vault::receiver_entry("kept");
        assert!(
            listed.contains("machines/kept")
                && listed.contains(&receiver)
                && listed.contains(atomos_vault::ssh::ENTRY)
                && listed.lines().any(|line| line
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|words| words == ["Entries", "2"])),
            "{unlock}: {listed}"
        );
        assert!(
            !said.contains(PASSPHRASE),
            "{unlock}: the passphrase was said"
        );
    }
}

/// Verifies: REQ-VAULT-361, REQ-CLI-295. Technique: scenario. Oracle: observation.
///
/// realuse-r17-4 from the command line: the administrator builds a machine
/// whose vault opens at boot, in its project's directory, and tests the
/// image the build made as the help's example shows -- the `.efi`, its
/// machine's keys -- naming the project's vault it was built from. Her own
/// key's passphrase is the one thing asked, the secret it opens said by its
/// name: the machine's passphrase, which the build made and nobody was
/// told, is opened from the project's vault, the machine started with a
/// copy of its vault and its claims asked.
#[test]
fn an_image_a_build_made_is_tested_as_the_help_shows_its_vault_opened_from_the_project_s() {
    let _machines = qemu::declared(a_boot_of_atomos_test());
    let at = workspace();
    let project = at.join("project");
    kept_in_its_project(&project, |fixture| {
        common::fixtures::kept_unlocked_by(&fixture, "passphrase")
    });
    every_machine_keyed(&project);
    let cache = at.join("cache");
    crate::acceptance::atomos_test::shared_with_every_test(&cache);
    let built = common::atomos()
        .env("ATOMOS_ADMIN_KEY", administrator_key_file())
        .current_dir(&project)
        .args(["--yes", "build", "kept.atomos.yaml"])
        .args(common::released::programs())
        .args(["--cache".as_ref(), cache.as_os_str()])
        .stdin(format!("{PASSPHRASE}\n"))
        .timeout(Timeout::Build)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    // The help's example, for this machine: its file and its keys.
    let example = atomos_cli::examples::of(&["atomos".to_owned(), "test".to_owned()])[0]
        .line
        .replace("first-image", "kept");
    let words: Vec<&str> = example.split_whitespace().collect();
    let [_, _, image, "--keys", keys] = words.as_slice() else {
        panic!("the help's example of a built image: {example}")
    };
    let (image, keys) = (project.join(image), project.join(keys));
    assert_eq!(keys, machine_keys(&project, "kept"));
    let vault = project.join("atomos.project.vault");
    let (said, passed) = atomos_test_told(
        &image,
        &at,
        &[
            "--yes",
            "--keys",
            &keys.display().to_string(),
            "--vault",
            &vault.display().to_string(),
            "--leave-out",
            "breaking",
            "--leave-out",
            "disturbing",
            "--leave-out",
            THE_FLAGSHIP_ATTACKS,
        ],
        // The administrator key's passphrase alone: a second question would
        // find nothing more to read and fail the test.
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(
        said.contains(
            "kept's vault passphrase (kept in the project's vault as \
             machines/kept/passphrase): opened with your key"
        ),
        "{said}"
    );
    for claim in ["vault:held_open", "vault:opened_by"] {
        assert!(
            said.contains(&format!("\u{2713} {claim}/passphrase [")),
            "{claim} was not answered:\n{said}"
        );
    }
    let (_, own) = machine_own(&project, "kept");
    assert!(!said.contains(PASSPHRASE), "the passphrase was said");
    assert!(
        !said.contains(own.trim_end()),
        "the machine's passphrase was said"
    );
}

#[test]
fn a_machine_dials_again_when_its_provider_hangs_up_or_its_line_dies() {
    let _machines = qemu::declared(Machines::of(
        1,
        DIALLING_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    // Q-157's ugly cases on a booted machine: a provider that asks for
    // EAP-MD5 first -- which the machine declines, negotiating, as it
    // declines it always (the cryptography standard of 2026-12-13) -- then
    // CHAP, hangs up, and whose line goes dead and comes back. Each time the
    // machine dials again, and each session after the first has the next
    // address, as a provider's do.
    let at = workspace();
    let configuration = changed_in_its_project(&at, DIALLING_CONFIGURATION, |fixture| fixture);
    let named = configuration.as_os_str();
    admitted(named);
    atomos_stored((named, "isp"), "the ISP's password");
    // A machine of a project whose vault its hypervisor opens: built with
    // the project's passphrase, its own vault opened by its own.
    built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let (vault, own) = machine_own(&at, "dialing");
    its_raw_disk(&at);

    let provider = its_provider(&at, Proof::EapMd5);
    let _machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            memory: DIALLING_MEMORY,
            disks: vec![booted_from(&started_from(&at))],
            cards: vec![Card {
                network: provider.card().clone(),
                ..vaulted_card()
            }],
            // Beside its passphrase, the image's key the stand-in for atomos
            // Setup installs its vault with at the first start
            // (D-20261224-0120).
            credentials: vec![
                credential("atomos.vault", &own),
                setup_credential(&at, &vault, &own),
            ],
            ..described(&at)
        },
    );
    let session = |address: &str| format!("IPCP up, the machine at {address}");
    provider_saw(
        &provider,
        &session("203.0.113.2"),
        Timeout::Scenario.duration(),
    );
    assert!(
        provider.seen().contains(&"CHAP accepted".to_owned()),
        "it proved who it is by CHAP: {:?}",
        provider.seen()
    );
    declined_for(&provider.seen(), Proof::EapMd5, Proof::Chap);

    // Hung up: dialled again at once, and handed the next address -- the
    // provider now asking MS-CHAPv1 first, which the machine -- admitting
    // CHAP alone, the standard -- declines as it declined EAP-MD5, for CHAP.
    provider.hang_up_asking(Proof::MsChapV1);
    provider_saw(
        &provider,
        &session("203.0.113.3"),
        Timeout::Scenario.duration(),
    );
    declined_for(&hung_up(&provider.seen()), Proof::MsChapV1, Proof::Chap);

    // A dead line: noticed by the machine within its keepalive's half a
    // minute -- without one it never was -- which goes looking for a
    // provider again, and once the line is back, dials it.
    provider.go_silent();
    provider_saw(&provider, "unanswered: PADI", Timeout::Scenario.duration());
    provider.speak_again();
    provider_saw(
        &provider,
        &session("203.0.113.4"),
        Timeout::Scenario.duration(),
    );
}

#[test]
fn atomos_test_stands_a_provider_in_front_of_a_network_the_image_dials() {
    let _machines = qemu::declared(a_boot_of_atomos_test());
    // Q-157 from the command line: the provider in front of the uplink is
    // the test's, letting in the account the image's world names with the
    // password its vault holds -- read from the test's copy of it -- and the
    // prober is the world beyond it. Every claim the machine makes holds,
    // from inside and from beyond its provider.
    let at = workspace();
    let configuration = changed_in_its_project(&at, DIALLING_CONFIGURATION, |fixture| fixture);
    admitted(configuration.as_os_str());
    atomos_stored((configuration.as_os_str(), "isp"), "the ISP's password");
    // Not disturbed: the provider hanging up on a dead line is the vaulted
    // machine's disturbance, and this test is about the provider standing.
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--unbroken",
            FIREWALL_ANSWERS,
            "--unbroken",
            THE_FLAGSHIP_BREAKS,
            "--leave-out",
            THE_FLAGSHIP_ATTACKS,
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(
        said.contains("from inside, by its daemon, and from its 1 networks"),
        "{said}"
    );
    // The machine and the prober each started from its own disk: the
    // prober's claims about itself, `updates:blessed` among them, held.
    the_prober_held_its_own_claims(&said);
    // And booted again to break each, the provider in front of it again:
    // the session taken down fails its claims, and is dialled again.
    assert!(said.contains("Breaking passed"), "{said}");
    only_the_flagship_s_attacks_not_asked(&said);
    // The session up with what the vault holds; asked from beyond the
    // provider once it is; and the machine told to ask names of the name
    // server the provider handed out.
    for claim in [
        "networks:pppoe_session/uplink",
        "ssh:closed/uplink",
        "dns:the_machine_is_told_where_to_ask",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
    assert!(
        !said.contains("the ISP's password") && !said.contains(PASSPHRASE),
        "a secret was said"
    );
}
