// SPDX-License-Identifier: Apache-2.0

//! The tests of a boot beside the prober: its wires, its providers, both
//! machines started and asked, and the round after it.

use std::path::{Path, PathBuf};

use atomos_qemu::machine::{Card, Network};
use atomos_secret::{Buffer, SecretBox};
use atomos_test_world::answer::Speaker;

use super::super::daemon_line::tests::say;
use super::super::qemu::tests::heard_on_a_stand_in;
use super::super::tests::{wire, wired};
use super::AfterTheRound;
use crate::testing::disturbing::tests::Scripted;
use crate::testing::flooding::{COUNTING, FLOODING};
use crate::testing::reloading::RELOADING;

/// A claims file of a flood and of a name kept through a reload.
const AFTER: &str = "firewall:synproxy/fibre/22\t4\tnetworks.internet:9\tsynproxied\tfibre\t\
                         tcp/22\t7\n\
                         networks:lease_names_reloaded/lan\t3\tnetworks.dhcp.range:14\t\
                         names-reloaded\tlan\tatomos-reloaded.lan.office.example.com\t\
                         02:00:00:00:4e:06\n";

/// What the prober said of its round where it held both.
const ROUND: &str = "TESTD probed ok firewall:synproxy/fibre/22 [networks.internet:9]\n\
                         TESTD probed ok networks:lease_names_reloaded/lan \
                         [networks.dhcp.range:14]\n\
                         TESTD probed summary 2 answered, 0 failed\n";

#[test]
fn after_the_round_the_floods_and_the_reload_are_steps_of_their_own_each_failure_told_as_it_comes()
{
    // Requirement: CONTRIBUTING §6b, the route first and a failed claim
    // said where it fails -- the floods counted and each lease's name
    // asked again once the machine reloaded its resolver are each a
    // step on the route, and a claim the prober's round told as held
    // is told again, as it failed there, and heard by the run's record.
    // Technique: state transition over a scripted machine and prober,
    // each step failing its claim. Oracle: docs/cli.md, a test's route
    // and its timeline; docs/boot/testd.md, `tracked` and `reloaded`.
    let output = atomos_output::Output::new(false);
    let route = output.route("Test gw");
    let after = AfterTheRound::planned(&route, AFTER, true).expect("planned");
    assert_eq!((after.flooding, after.reloading), (Some(0), Some(1)));
    route.plan();
    let run = tempfile::Builder::new()
        .prefix("atomos-cli-test-")
        .tempdir()
        .expect("a directory of the test's own");
    let subject =
        crate::testing::record::Subject::new("gw", (Path::new("gw.efi"), None, None), run.path());
    let file = run.path().join("events.jsonl");
    let recording = crate::testing::record::Recording::new(
        &[crate::command_line::arguments::Report {
            format: crate::command_line::arguments::ReportFormat::Events,
            file: file.clone(),
        }],
        std::time::SystemTime::now(),
    )
    .expect("begun");
    let kinds = std::collections::BTreeMap::new();
    let listening = Some(crate::testing::record::Listening {
        recording: &recording,
        subject: &subject,
        phase: crate::testing::record::Phase::First,
        kinds: &kinds,
    });
    let mut image = Scripted::saying(&[
        "TESTD tracked 212 167772",
        "TESTD tracked 31000 167772",
        "TESTD reloaded atomos-reloaded.lan.office.example.com\tanswered with nothing",
    ])
    .within(|line| {
        if line == "tracked" {
            COUNTING
        } else {
            RELOADING
        }
    });
    let mut prober =
        Scripted::saying(&["TESTD probed ok firewall:synproxy/fibre/22 [networks.internet:9]"])
            .within(|_| FLOODING);
    let said = after
        .ran(
            (&route, &output, listening),
            (&mut image, Some(&mut prober)),
            (AFTER, ROUND.to_owned()),
        )
        .expect("asked");
    assert_eq!(
        said,
        format!(
            "{ROUND}TESTD probed failed firewall:synproxy/fibre/22 [networks.internet:9]\tthe \
                 flood left 30788 more entries in the connection table, from 212 to 31000, where \
                 the SYN proxy's thresholds keep a flood to 10485, a 16th of its 167772\n\
                 TESTD probed failed networks:lease_names_reloaded/lan [networks.dhcp.range:14]\t\
                 the name is not answered as before once the machine reloaded its resolver: \
                 answered with nothing\n"
        )
    );
    assert_eq!(
        image.done,
        [
            "tracked",
            "tracked",
            "reloaded atomos-reloaded.lan.office.example.com"
        ]
    );
    assert_eq!(prober.done, ["ask firewall:synproxy/fibre/22"]);
    // Each failure told as its step added it, and heard once.
    let stream = std::fs::read_to_string(&file).expect("written");
    assert_eq!(stream.matches("\"event\":\"attempt.finished\"").count(), 2);
}

#[test]
fn no_step_comes_after_the_round_where_no_prober_asks_or_nothing_is_claimed_of_it() {
    // Requirement: a step is on the route only where it asks something
    // -- a prober, and a claim of its kind --, a claims file whose name
    // is short of its fields refused before any machine starts, and a
    // run without a prober asks nothing. Technique: partition -- no
    // prober, no such claim, a claim short of a field. Oracle:
    // docs/cli.md, a test's route.
    let output = atomos_output::Output::new(false);
    let route = output.route("Test gw");
    for (claims, probed) in [(AFTER, false), ("", true)] {
        let after = AfterTheRound::planned(&route, claims, probed).expect("planned");
        assert_eq!((after.flooding, after.reloading), (None, None));
    }
    let short = "networks:lease_names_reloaded/lan\t3\tnetworks.dhcp.range:14\t\
                     names-reloaded\tlan\t02:00:00:00:4e:06\n";
    let refused = AfterTheRound::planned(&route, short, true)
        .err()
        .expect("refused");
    assert!(
        atomos_error::said(refused.as_ref()).starts_with("a claim of the kind names-reloaded "),
        "{}",
        atomos_error::said(refused.as_ref())
    );
    let after = AfterTheRound::planned(&route, AFTER, false).expect("planned");
    let mut image = Scripted::saying(&[]);
    let said = after
        .ran(
            (&route, &output, None),
            (&mut image, None),
            (AFTER, ROUND.to_owned()),
        )
        .expect("nothing asked");
    assert_eq!(said, ROUND);
    assert!(image.done.is_empty(), "{:?}", image.done);
    // A prober, and nothing claimed of it: neither machine is asked.
    let after = AfterTheRound::planned(&route, "", true).expect("planned");
    let mut prober = Scripted::saying(&[]);
    let said = after
        .ran(
            (&route, &output, None),
            (&mut image, Some(&mut prober)),
            ("", ROUND.to_owned()),
        )
        .expect("nothing asked");
    assert_eq!(said, ROUND);
    assert!(image.done.is_empty(), "{:?}", image.done);
    assert!(prober.done.is_empty(), "{:?}", prober.done);
}

#[test]
fn a_running_prober_is_asked_as_any_machine_and_none_is_asked_nothing() {
    // Requirement: the steps after the round and the disturbances ask
    // the prober as they ask any machine ([`super::Asked`]). Technique:
    // partition -- a prober running, none. Oracle: the cast's own type.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let mut prober = crate::testing::qemu::tests::unaskable(temporary.path());
    assert!(super::as_asked(Some(&mut prober)).is_some());
    assert!(super::as_asked(None).is_none());
}

/// Verifies: REQ-TPM-19. Technique: partition. Oracle: specification.
/// The stand-in for atomos Setup is laid, with the way it installs, into
/// every machine whose vault opens at boot (D-20261224-0120) and into
/// no other; none is laid where there is none to lay.
#[test]
fn the_stand_in_is_laid_only_where_the_vault_opens_at_boot() {
    use atomos_config::schema::vault::Unlock;
    let program = &b"the stand-in"[..];
    for way in [Unlock::Tpm, Unlock::Passphrase, Unlock::Hypervisor] {
        assert_eq!(
            super::laid_for(Some(program), Some(way)),
            Some((program, way))
        );
        assert_eq!(super::laid_for(None, Some(way)), None);
    }
    assert_eq!(super::laid_for(Some(program), None), None);
}

/// Verifies: REQ-TPM-22. Technique: partition -- a machine that takes
/// updates and one that takes none; a UKI that names a version of a
/// day, one that names none. Oracle: specification: Setup's definition
/// of the NV indices is stood in for only where the machine takes
/// updates, the minimum counted to its version's own day.
#[test]
fn setup_s_nv_indices_are_stood_in_for_only_where_the_machine_takes_updates() {
    use atomos_config::schema::vault::Unlock;
    let setup = Some(&b"the stand-in"[..]);
    let updated = "base:hostname\tgw\nupdates:floor\tthe minimum\n";
    let uki = crate::testing::enrolling::tests::an_image_released(
        "ID=atomos\nIMAGE_VERSION=20261226t1200z\n",
        "quiet",
    );
    let day = atomos_update::floor::day_of("20261226t1200z").expect("a day");
    assert_eq!(
        super::provisioned_for(setup, (updated, &uki)),
        Some((
            &b"the stand-in"[..],
            atomos_image::floor::count(day.number())
        ))
    );
    assert_eq!(
        super::provisioned_for(setup, ("base:hostname\tgw\n", &uki)),
        None
    );
    assert_eq!(super::provisioned_for(None, (updated, &uki)), None);
    let unversioned = crate::testing::enrolling::tests::an_image_released("ID=atomos\n", "quiet");
    assert_eq!(super::provisioned_for(setup, (updated, &unversioned)), None);
    // Both stand-ins, each where the machine needs it: the device's own
    // key where its vault opens at boot, the NV indices where it takes
    // updates.
    let mut carried = wired("", updated, Vec::new());
    carried.image.uki = uki;
    let provisioning = super::provisioned_for(setup, (updated, &carried.image.uki));
    assert!(provisioning.is_some());
    assert_eq!(
        super::stand_ins_for(setup, Some(Unlock::Passphrase), &carried),
        (setup.zip(Some(Unlock::Passphrase)), provisioning)
    );
    assert_eq!(
        super::stand_ins_for(setup, None, &carried),
        (None, provisioning)
    );
    carried.claims = String::from("base:hostname\tgw\n");
    assert_eq!(super::stand_ins_for(setup, None, &carried), (None, None));
}

/// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (docs/boot/testd.md's `probing` and `probed nothing` lines, read on the daemon's line).
#[test]
fn the_prober_stands_once_it_says_so_and_one_that_can_ask_nothing_is_an_error() {
    // Partition: the prober standing on its wires, and one that could
    // stand on none. Oracle: docs/boot/testd.md's `probing` and
    // `probed nothing` lines, read on its daemon's line.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    say(&at.join("testd.log"), &["TESTD probing: on every wire"]);
    let mut standing =
        super::standing_on_its_wires(heard_on_a_stand_in(at, &at.join("serial.log")))
            .expect("standing");
    assert_eq!(
        standing.said().expect("read whole"),
        "TESTD probing: on every wire\n"
    );
    drop(standing);
    let other = tempfile::tempdir().expect("a directory of the test's own");
    let at = other.path();
    say(
        &at.join("testd.log"),
        &["TESTD probed nothing\tprivate: no card has the address 52:54:00:a1:00:01"],
    );
    let refused = super::standing_on_its_wires(heard_on_a_stand_in(at, &at.join("serial.log")))
        .expect_err("it can ask nothing");
    assert_eq!(
        atomos_error::said(refused.as_ref()),
        "the prober could ask nothing: private: no card has the address 52:54:00:a1:00:01"
    );
}

#[test]
fn the_answers_are_waited_for_past_the_longest_a_claim_is_given() {
    // QA's effect of 2026-12-26 on build17: exhaustion:fork_bomb was
    // given 612 seconds by the test daemon, 25 seconds after boot, and
    // the harness stopped waiting for the summary at ten minutes.
    // Requirement (the coordinator's of that day): the harness waits
    // for the answers its round's ten minutes and the longest the
    // daemon gives any one claim besides, read as the daemon reads it.
    // Partitions: a claim under a timeout of its own, beside claims
    // under none; claims under none alone. Oracle: timeout(1)'s
    // duration and `--kill-after`, and the daemon's ten seconds more.
    let attack = "exhaustion:fork_bomb\t3\texhaustion:-\tattack\tworkload\tunwatched\ttimeout\t\
                      --kill-after=20\t642\tbash\t-c\ttrue";
    let plain = "system:hostname/file\t1\tatomos.project.yaml: machines.name:20\tfile\t\
                     /etc/hostname\tgw";
    let given = atomos_test_world::patience::patience_of(&attack.split('\t').collect::<Vec<_>>());
    assert_eq!(given.as_secs(), 642 + 20 + 10);
    assert_eq!(
        super::super::tests::wired("", &format!("{plain}\n{attack}\n{plain}\n"), Vec::new())
            .answering(),
        super::super::ANSWERING + given
    );
    assert_eq!(
        super::super::tests::wired("", &format!("{plain}\n"), Vec::new()).answering(),
        super::super::ANSWERING + atomos_test_world::patience::PATIENCE
    );
    assert_eq!(
        super::super::tests::wired("", "", Vec::new()).answering(),
        super::super::ANSWERING + atomos_test_world::patience::PATIENCE
    );
}

#[test]
fn a_machine_beside_the_image_is_started_with_its_own_memory_and_display_and_nothing_handed() {
    // Technique: one machine of the project, described from what its
    // image carries. Oracle: docs/boot/testd.md, a screen line -- the
    // machine started with a display adapter, beside the image as under
    // test -- and the manual's "How a machine is tested", the
    // project's other machines started as their own tests boot them,
    // with no line to the harness.
    let mut carried = wired("", "", Vec::new());
    carried.display = atomos_qemu::machine::Display::Vga;
    let firmware = super::qemu::Firmware::enforcing_unread(Vec::new());
    let disk = Path::new("/run/files.disk.qcow2");
    let stood_in = vec![PathBuf::from("/run/files.data.raw")];
    let nvme = Some(PathBuf::from("/run/files.nvme.raw"));
    let card = Card {
        address: "52:54:00:00:10:02".parse().expect("a hardware address"),
        slot: None,
        network: Network::Stream {
            socket: PathBuf::from("/run/office.wire"),
            listens: false,
        },
        capture: None,
    };
    let machine = super::beside_it(
        ("files", &carried),
        &firmware,
        (disk, atomos_image::sector::Size::Bytes512),
        vec![card],
        (
            None,
            super::qemu::Beside {
                stood_in: stood_in.clone(),
                nvme: nvme.clone(),
            },
        ),
    );
    assert_eq!(machine.name, "files");
    assert_eq!(machine.disk, disk);
    assert_eq!(machine.sector, atomos_image::sector::Size::Bytes512);
    assert_eq!(machine.memory, carried.memory);
    assert_eq!(machine.display, atomos_qemu::machine::Display::Vga);
    assert_eq!(machine.clock, super::qemu::Clock::under_test());
    assert_eq!(machine.cards.len(), 1);
    assert_eq!(machine.beside.stood_in, stood_in);
    assert_eq!(machine.beside.nvme, nvme);
    assert!(machine.vault.is_none());
    assert!(machine.handed.is_empty() && machine.credentials.is_empty());
    assert!(!machine.lines.asked && machine.lines.timekeeping.is_none());
}

#[test]
fn the_image_is_handed_the_claims_left_out_and_those_left_unbroken_as_credentials() {
    // Technique: equivalence partition -- neither named, both, and a
    // place that cannot be written. Oracle: docs/boot/testd.md and
    // docs/cli.md, the system credentials `atomos.attacks` (decision
    // 0152: every run asks the attack round), `atomos.left-out` and
    // `atomos.unbroken` the daemon reads (atomos-testd's `ATTACKING`
    // and `UNBROKEN`), an id a line, as SMBIOS's
    // `io.systemd.credential:<name>=<value>`.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let read = |file: &Path| std::fs::read_to_string(file).expect("written");
    let attacks = super::credentials(at, (None, None), false).expect("the attack round's alone");
    assert_eq!(attacks, [at.join("attacks.credential")]);
    assert_eq!(
        read(&attacks[0]),
        "io.systemd.credential:atomos.attacks=asked"
    );
    let handed = super::credentials(at, (Some("a:one\n"), Some("b:two\nb:three\n")), false)
        .expect("both written");
    assert_eq!(
        handed,
        [
            at.join("attacks.credential"),
            at.join("left-out.credential"),
            at.join("unbroken.credential")
        ]
    );
    assert_eq!(
        read(&handed[1]),
        "io.systemd.credential:atomos.left-out=a:one\n"
    );
    assert_eq!(
        read(&handed[2]),
        "io.systemd.credential:atomos.unbroken=b:two\nb:three\n"
    );
    let nowhere = at.join("nowhere");
    let why = super::credentials(&nowhere, (None, Some("b:two\n")), false).expect_err("unwritten");
    assert_eq!(
        format!("{why:#}"),
        format!(
            "writing {}: No such file or directory (os error 2)",
            nowhere.join("attacks.credential").display()
        )
    );
}

#[test]
fn a_way_out_is_a_consumer_network_with_an_address_of_its_own() {
    // Technique: partition -- an exposed and an outbound way out, one
    // dialled over PPPoE, another network's. Oracle: the networks file's
    // columns, as the build writes them.
    let networks = "fibre\tconsumer\t192.0.2.2/24\t-\texposed\t-\t-\t-\t-\t-\n\
                        lte\tconsumer\t198.51.100.2/24\t-\toutbound\t-\t-\t-\t-\t-\n\
                        dsl\tconsumer\tpppoe\t-\texposed\t-\t-\t-\t-\t-\n";
    let out = |network| super::way_out(networks, network).expect("networks");
    assert_eq!(
        out("fibre").as_deref(),
        Some("fibre\tconsumer\t192.0.2.2/24\t-\texposed\t-\t-\t-\t-\t-")
    );
    assert!(out("lte").is_some());
    assert_eq!(out("dsl"), None);
    assert_eq!(out("lan"), None);
    // A line of another form is said by its number, never passed over.
    let refused =
        super::way_out(&format!("{networks}lan\tprovider\n"), "fibre").expect_err("no network");
    assert_eq!(
        atomos_error::said(&*refused),
        "line 4 has no column `address`: write it, a tab before it"
    );
}

#[test]
fn a_provider_is_stood_on_a_wire_of_its_own_and_its_password_is_the_vault_s() {
    // Technique: error guessing -- each way a provider cannot be stood
    // in front of its network. Oracle: Q-157's rule, one provider a
    // wire, its password from the vault the test opens.
    let run = Path::new("/var/tmp/run");
    let provider = |network: &str| atomos_config::expectations::wire::Provider {
        network: network.to_owned(),
        account: "gw@isp".to_owned(),
        entry: "isp".to_owned(),
    };
    let said = |carried: &super::Carried| {
        format!(
            "{:#}",
            super::providers(carried, None, run).expect_err("refused")
        )
    };
    let mut nowhere = wired("", "", vec![wire("52:54:00:00:00:02", "lan")]);
    nowhere.providers = vec![provider("fibre")];
    assert_eq!(said(&nowhere), "fibre dials a provider, and is on no wire");
    let mut shared = wired("", "", vec![wire("52:54:00:00:00:02", "fibre")]);
    shared.wires[0].carries.push(("lan".to_owned(), false));
    shared.providers = vec![provider("fibre")];
    assert_eq!(
        said(&shared),
        "fibre dials a provider on a wire that carries 1 more network(s): the provider \
             stands on a wire of its own"
    );
    let mut unopened = wired("", "", vec![wire("52:54:00:00:00:02", "fibre")]);
    unopened.providers = vec![provider("fibre")];
    assert_eq!(
        said(&unopened),
        "fibre dials a provider whose password is in a vault the test does not open: one \
             a TPM opens, or an image fitted for a test already"
    );
}

#[test]
fn the_member_beside_the_image_is_the_first_neighbour_of_its_cluster_but_its_hub() {
    // Technique: partition -- members of the cluster in another order
    // than the neighbours, the hub among them, none beside it, and no
    // cluster. Oracle: decision 0148, a member stopped a while while the
    // hub that pulls the image is asked meanwhile.
    let cluster = ["node2".to_owned(), "node3".to_owned()];
    assert_eq!(
        super::member_of(["gw", "node3", "node2"], &cluster, None),
        Some(1)
    );
    assert_eq!(
        super::member_of(["gw", "node3", "node2"], &cluster, Some("node3")),
        Some(2)
    );
    assert_eq!(super::member_of(["gw", "desk"], &cluster, None), None);
    assert_eq!(super::member_of(["node2"], &[], None), None);
}

#[test]
fn the_project_s_machines_keep_their_files_apart_from_the_image_and_the_prober() {
    use std::os::unix::fs::PermissionsExt as _;
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let beside = super::beside(at).expect("made");
    assert_eq!(beside, at.join("beside"));
    let mode = std::fs::metadata(&beside)
        .expect("there")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700, "{mode:o}");
    // A machine of the project called as the image is: its TPM is not
    // the image's, which the image's start would take away.
    let tpm = |at: &Path| atomos_qemu::tpm::Tpm::named(at, "image.tpm").expect("a name");
    assert_ne!(tpm(&beside).state(), tpm(at).state());
    // Made already: the same.
    assert_eq!(super::beside(at).expect("there"), beside);
    // A run whose directory is a file: said.
    let file = at.join("file");
    std::fs::write(&file, b"").expect("written");
    let refused = atomos_error::said(super::beside(&file).expect_err("no directory").as_ref());
    assert!(refused.starts_with("making "), "{refused}");
}

#[test]
fn every_wire_of_the_image_s_is_on_a_switch_whose_links_its_disturbances_degrade() {
    // Requirement: M3.175 -- every wired segment the image is on runs through
    // a switch of the test's: a wire of its own a switch of two ports, a
    // shared one the segment's, a provider's one patched into the
    // provider's end with the prober beyond it. Technique: scenario over
    // the wire kinds and the refusals; oracle: the sockets' names as the
    // switch names its ports, and the provider's own networks.
    use std::sync::Arc;

    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let carried = wired(
        "",
        "",
        vec![
            wire("52:54:00:00:00:02", "wan"),
            wire("52:54:00:00:00:04", "lan"),
            wire("52:54:00:00:00:06", "dsl"),
        ],
    );
    // Each in a directory of its own below the run's, as a run lays
    // them out.
    let provider = |beyond: bool| {
        let own = at.join(if beyond { "provider2" } else { "provider0" });
        std::fs::create_dir(&own).expect("the provider's directory");
        atomos_provider_simulator::Concentrator::start(
            &own,
            atomos_provider_simulator::Terms {
                account: "home".to_owned(),
                password: SecretBox::new(Box::from(b"its password".as_slice())),
                proof: atomos_provider_simulator::Proof::Pap,
                beyond,
            },
        )
        .expect("a provider")
    };
    let shared_ends = (
        Network::Datagram {
            local: at.join("lan-0.card.sock"),
            remote: at.join("lan-0.switch.sock"),
        },
        Network::Datagram {
            local: at.join("lan-2.card.sock"),
            remote: at.join("lan-2.switch.sock"),
        },
    );
    let shared = std::collections::BTreeMap::from([(1, shared_ends.clone())]);
    let providers = [(2, provider(true))];
    let conditions = Arc::new(super::Conditions::default());
    let (own, plugged) = super::plugged(&carried, (&providers, &shared), at, &conditions)
        .expect("every wire plugged");
    assert_eq!(own.len(), 2, "the wan's and the dsl's");
    let port = |name: &str, end: &str| at.join(format!("{name}.{end}.sock"));
    let ends = |name: &str| Network::Datagram {
        local: port(name, "card"),
        remote: port(name, "switch"),
    };
    assert_eq!(plugged[0], (ends("wire.0-0"), ends("wire.0-1")));
    assert_eq!(plugged[1], shared_ends);
    assert_eq!(
        plugged[2],
        (
            ends("wire.2-0"),
            providers[0].1.beyond().expect("a world beyond").clone()
        )
    );
    // The provider's end is the switch's to bind: where it sends.
    let atomos_qemu::machine::Network::Datagram { local, .. } = providers[0].1.card() else {
        unreachable!("a provider's card is a datagram end");
    };
    assert!(local.exists(), "{}", local.display());
    drop(own);

    // A provider that stands for no world beyond it, and a run with no
    // directory: refused, saying which wire.
    let lonely = [(0, provider(false))];
    let one = wired("", "", vec![wire("52:54:00:00:00:02", "dsl")]);
    let refused =
        super::plugged(&one, (&lonely, &shared), at, &conditions).expect_err("no world beyond");
    assert_eq!(
        refused.to_string(),
        "the provider on its wire 0 stands for no world"
    );
    let refused = super::plugged(
        &one,
        (&[], &std::collections::BTreeMap::new()),
        &at.join("missing"),
        &conditions,
    )
    .expect_err("no directory");
    assert_eq!(refused.to_string(), "starting the switch on its wire 0");
}

#[test]
fn the_prober_has_a_card_on_each_of_the_image_s_wires_and_beyond_them() {
    // On each wire, the prober's card at the address the wire names,
    // plugged where the wire's switch has its port -- or beyond a
    // provider -- and after them the cards beyond the image's wires, as
    // they are.
    let carried = wired(
        "",
        "",
        vec![
            wire("52:54:00:00:00:02", "wan"),
            wire("52:54:00:00:00:04", "lan"),
        ],
    );
    let switched = |port: &str| Network::Datagram {
        local: PathBuf::from(format!("/run/{port}.card.sock")),
        remote: PathBuf::from(format!("/run/{port}.switch.sock")),
    };
    let plugged = [
        (switched("wan-0"), switched("wan-1")),
        (switched("ours"), switched("theirs")),
    ];
    let beyond = [Card {
        address: super::address("52:54:00:00:00:06").expect("an address"),
        slot: None,
        network: switched("beyond"),
        capture: None,
    }];
    let cards = super::probers_cards(
        &carried,
        &super::Wiring {
            plugged: &plugged,
            beyond: &beyond,
        },
    )
    .expect("the plan's addresses");
    let seen: Vec<(String, &Network)> = cards
        .iter()
        .map(|card| (card.address.to_string(), &card.network))
        .collect();
    assert_eq!(
        seen,
        [
            ("52:54:00:00:00:02".to_owned(), &switched("wan-1")),
            ("52:54:00:00:00:04".to_owned(), &switched("theirs")),
            ("52:54:00:00:00:06".to_owned(), &switched("beyond")),
        ]
    );
    assert!(
        cards
            .iter()
            .all(|card| card.slot.is_none() && card.capture.is_none())
    );
    // A plan of another rule than the description's: said.
    let refused = atomos_error::said(
        super::address("52:54:00:00:00:0G")
            .expect_err("no address")
            .as_ref(),
    );
    assert!(
        refused.starts_with("\"52:54:00:00:00:0G\" is no hardware address"),
        "{refused}"
    );
}

/// What `machine` tells QEMU, one argument a line and its run's
/// directory `run` said as `<run>`, held to the golden copy `case` in
/// `tests/golden/machine/`; `ATOMOS_BLESS=1` writes it again, for its
/// diff to be read. What each copy changed of the command lines before
/// the description is in that directory's README.
#[track_caller]
fn golden(case: &str, run: &Path, machine: &atomos_qemu::machine::Machine) {
    let run = run.display().to_string();
    let mut written = machine
        .arguments()
        .expect("a machine QEMU can be told of")
        .join("\n")
        .replace(&run, "<run>");
    written.push('\n');
    atomos_testkit::golden::held(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/machine")
            .join(case),
        written,
    );
}

/// Requirement decision 0277 §3 with the coordinator's ruling of
/// 2026-12-26 (a step's world held to the main world's record): each
/// machine named by the SHA-256 of the UKI it started from, and a boot
/// held to the record only where every one is the main world's -- the
/// same bytes, the main world's own boot with no record, and an image of
/// other bytes. Technique: partition. Oracle: FIPS 180-2's test vector
/// for "abc", and the record's own lines.
#[test]
fn a_boot_is_named_by_its_images_digests_and_held_to_the_record_only_of_the_same() {
    let abc = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    let beside = vec![("files".to_owned(), abc)];
    let claims = "dns:asks/lan\t4\tnetworks.role:4\tresolves\tlan\n";
    let main_world = super::begun(
        (b"abc".as_slice(), Some(b"prober".as_slice())),
        beside.clone(),
        (None, claims),
    );
    assert_eq!(main_world.images.image, abc);
    assert_eq!(
        main_world.images.prober,
        Some(atomos_cryptography::digest::content(b"prober"))
    );
    assert_eq!(main_world.images.beside, beside);
    assert!(main_world.held.is_none(), "the main world asks its round");
    let main = super::steps::Main::new(
        main_world.images,
        ("TESTD ok dns:asks/lan [networks.role:4]\n", ""),
    );
    let again = super::begun(
        (b"abc".as_slice(), Some(b"prober".as_slice())),
        beside.clone(),
        (Some(&main), claims),
    );
    assert!(again.held.is_some(), "the main world's machines");
    let other = super::begun(
        (b"abd".as_slice(), Some(b"prober".as_slice())),
        beside,
        (Some(&main), claims),
    );
    assert!(other.held.is_none(), "an image of other bytes");
}

/// Requirement decision 0152 (the attack round asked of a test's
/// machine), Q-187 (the claims left out, handed to the daemon) and
/// decision 0277 §3 with the coordinator's ruling of 2026-12-26 (a
/// step's world held to the main world's record leaves its daemon's
/// round unasked): the attack round always, the claims left out only
/// where there are any, the round left unasked only on a boot the record
/// holds, in that order. Technique: decision table over the two
/// conditions, and a directory nothing can be written in. Oracle:
/// systemd's credential of SMBIOS type 11,
/// `io.systemd.credential:<name>=<value>` (smbios-type-11(7)), and
/// docs/boot/testd.md (`atomos.unasked`, whatever it holds).
#[test]
fn the_daemon_is_handed_the_attack_round_and_what_is_left_out_or_unasked_only_where_it_is() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let at = directory.path();
    let handed = |left: Option<&str>, held: bool| {
        let files = super::credentials(at, (left, None), held).expect("written");
        assert!(files.iter().all(|file| file.parent() == Some(at)));
        files
            .iter()
            .map(|file| std::fs::read_to_string(file).expect("written"))
            .collect::<Vec<_>>()
    };
    let attacks = "io.systemd.credential:atomos.attacks=asked";
    let left = "io.systemd.credential:atomos.left-out=base:hostname\n";
    let unasked = "io.systemd.credential:atomos.unasked=main";
    assert_eq!(handed(None, false), [attacks]);
    assert_eq!(handed(Some("base:hostname\n"), false), [attacks, left]);
    assert_eq!(handed(None, true), [attacks, unasked]);
    assert_eq!(
        handed(Some("base:hostname\n"), true),
        [attacks, left, unasked]
    );
    let nowhere = at.join("not made");
    let refused = super::credentials(&nowhere, (None, None), true).expect_err("nowhere to write");
    assert!(
        atomos_error::said(refused.as_ref()).starts_with(&format!(
            "writing {}: ",
            nowhere.join("attacks.credential").display()
        )),
        "{}",
        atomos_error::said(refused.as_ref())
    );
}

/// Requirement decision 0277 §3, F2 (b), with the coordinator's ruling
/// of 2026-12-26: a step's world held to the main world's record settles
/// on what held there, its machines having asked no round of their own
/// yet; one the record does not hold settles on what held once both
/// answered in the world itself. Technique: partition -- held by the
/// record, and not. Oracle: [`super::disturbing::Held::derived`] of the
/// main world's lines and of the world's own, which differ.
#[test]
fn a_world_settles_on_the_record_where_it_holds_it_and_else_on_its_own_answers() {
    use super::disturbing::Held;
    let claims = "dns:asks/lan\t4\tnetworks.role:4\tresolves\tlan\n";
    let there = "TESTD ok dns:asks/lan [networks.role:4]\n";
    let here = "TESTD summary 0 answered, 0 failed\n";
    let recorded = format!("{:?}", Held::derived(there, "", claims));
    let own = format!("{:?}", Held::derived(here, "", claims));
    assert_ne!(recorded, own, "the partitions differ");
    let (held, unasked) =
        super::held_in_its_world(Some(Held::derived(there, "", claims)), (here, ""), claims);
    assert_eq!(format!("{held:?}"), recorded);
    assert!(unasked, "held to the record, they asked none");
    let (held, unasked) = super::held_in_its_world(None, (here, ""), claims);
    assert_eq!(format!("{held:?}"), own);
    assert!(!unasked, "they asked their round in the world");
}

/// The claims of the image [`booted_in`] boots.
const CLAIMED: &str = "dns:asks/lan\t4\tnetworks.role:4\tresolves\tlan\n";

/// A machine of the image under test, fitted for a test already, built
/// in `root`'s directory `name` as a build writes it: its UKI there and
/// what it carries.
fn fitted_in(root: &Path, name: &str) -> (PathBuf, super::Carried) {
    let at = root.join(name);
    let (uki_of, _) = super::super::tests::an_image_carrying(&at, CLAIMED);
    let path = at.join("image.efi");
    std::fs::write(&path, uki_of("")).expect("written");
    let mut carried = super::super::carried(&path).expect("carried");
    carried.fitted = true;
    (path, carried)
}

/// What `boot` handed its machines, booted in `at` as `asked` says --
/// breaking, and by which record of the main world -- up to the start
/// of its machines, which `atomos test`'s wait would start: each
/// credential of the image's by what it holds, the names of what the
/// prober is handed, and how the machines were begun.
fn booted_in(
    boot: &super::Boot<'_>,
    at: &Path,
    asked: (bool, Option<&super::steps::Main>),
) -> (Vec<String>, Vec<&'static str>, super::Begun) {
    std::fs::create_dir(at).expect("made");
    boot.booted(at, asked, |image, prober, (dialled, _, member), begun| {
        assert!(dialled.is_empty() && member.is_none(), "nothing beside");
        let credentials = image
            .credentials
            .iter()
            .map(|file| std::fs::read_to_string(file).expect("written"))
            .collect();
        let given = prober.map_or_else(Vec::new, |prober| {
            prober.handed.iter().map(|(name, _)| *name).collect()
        });
        Ok((credentials, given, begun))
    })
    .expect("booted")
}

/// Requirement decision 0277 §3 with the coordinator's ruling of
/// 2026-12-26 (a step's world held to the main world's record) and
/// Q-239 (the breaking run): a boot names its machines by the SHA-256
/// of the UKIs they start from, and only one whose machines are the
/// main world's, by its record, is held to it -- the image's daemon
/// handed the round left unasked, the prober its `unasked`; the main
/// world's own boot and a world of another image ask in full, and the
/// breaking boot leaves the prober's round alone unasked. Technique:
/// state transition over a run's boots -- the main world, a step's
/// world of the same machines, one of another image, the breaking
/// boot -- each booted as `atomos test` boots it up to its machines'
/// start, which the test's wait stands in for. Oracle: the UKIs'
/// digests computed apart (FIPS 180-4 SHA-256), systemd's credential of
/// SMBIOS type 11 and docs/boot/testd.md.
#[test]
fn a_boot_is_held_to_the_main_world_s_record_only_where_its_machines_are_the_main_world_s() {
    use atomos_cryptography::digest::content;
    let directory = super::super::tests::a_project_s_directory(&["image", "prober"]);
    let root = directory.path();
    let keys = root.join("keys");
    let (path, carried) = fitted_in(root, "image");
    let (_, probers) = fitted_in(root, "prober");
    let prober = super::super::building::Prober {
        system: probers.system.expect("its system beside it"),
        uki: probers.image.uki,
        enrolled: crate::testing::enrolling::enrolled(Some(&keys), "the prober").expect("enrolled"),
    };
    let own = crate::testing::enrolling::enrolled(Some(&keys), "gw").expect("enrolled");
    let recorder = crate::testing::record::Recorder::new(
        None,
        crate::testing::record::Subject::new("gw", (&path, None, None), root),
        "",
    );
    let unbroken = std::collections::BTreeMap::new();
    let boot = super::Boot {
        path: &path,
        display: "gw.efi",
        carried: &carried,
        root,
        testd: super::super::fixtures::Daemon::of(&[], &[]),
        shadow: None,
        setup: None,
        prober: Some(&prober),
        keys: super::Beside::default(),
        enrolled: &own,
        memory: None,
        capture: false,
        neighbours: &[],
        found: super::super::Found::default(),
        unbroken: &unbroken,
        recorder: &recorder,
        launcher: &super::super::Qemu,
    };
    let attacks = "io.systemd.credential:atomos.attacks=asked";
    let unasked = "io.systemd.credential:atomos.unasked=main";
    // The main world's: every machine by its image, nothing held.
    let (handed, given, first) = booted_in(&boot, &root.join("main"), (false, None));
    assert_eq!(first.images.image, content(&carried.image.uki));
    assert_eq!(first.images.prober, Some(content(&prober.uki)));
    assert!(first.images.beside.is_empty(), "no machine beside it");
    assert!(first.held.is_none(), "the main world asks its round");
    assert_eq!(handed, [attacks]);
    assert!(!given.contains(&"unasked"), "{given:?}");
    let said = ("TESTD ok dns:asks/lan [networks.role:4]\n", "");
    let main = super::steps::Main::new(first.images.clone(), said);
    // A step's world of the same machines: held, neither daemon asks.
    let (handed, given, world) = booted_in(&boot, &root.join("world"), (false, Some(&main)));
    assert_eq!(world.images, first.images);
    assert!(world.held.is_some(), "held to the main world's record");
    assert_eq!(handed, [attacks, unasked]);
    assert!(given.contains(&"unasked"), "{given:?}");
    // A record of another image: the world asks in full.
    let another = super::steps::Images {
        image: content(b"another image"),
        ..first.images.clone()
    };
    let other = super::steps::Main::new(another, said);
    let (handed, given, elsewhere) =
        booted_in(&boot, &root.join("elsewhere"), (false, Some(&other)));
    assert!(elsewhere.held.is_none(), "not the main world's machines");
    assert_eq!(handed, [attacks]);
    assert!(!given.contains(&"unasked"), "{given:?}");
    // The breaking boot: the prober asks no round of its own, the image's
    // daemon does.
    let (handed, given, broken) = booted_in(&boot, &root.join("broken"), (true, None));
    assert!(broken.held.is_none());
    assert_eq!(handed, [attacks]);
    assert!(given.contains(&"unasked"), "{given:?}");
    // And as a test's world is booted: its claims, its name, what the
    // run leaves unbroken, and its steps -- the prober's among them.
    assert_eq!(super::super::steps::Boots::claims(&boot), CLAIMED);
    assert_eq!(super::super::steps::Boots::display(&boot), "gw.efi");
    assert!(super::super::steps::Boots::unbroken(&boot).is_empty());
    let output = atomos_output::Output::new(false);
    let route = output.route("Take tests:t in a world of its own");
    let again = super::super::steps::Boots::planned(&boot, &route);
    assert!(again.standing.is_some() && again.probing.is_some());
}

#[test]
fn the_prober_s_start_names_its_wires_in_the_singular_or_the_plural() {
    assert_eq!(super::starting_the_prober(1), "Start the prober on 1 wire");
    assert_eq!(super::starting_the_prober(3), "Start the prober on 3 wires");
}

#[test]
fn the_image_alone_is_started_from_its_disk_in_the_sectors_it_is_laid_out_in() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = temporary.path();
    let carried = wired("", "", vec![wire("52:54:00:a1:00:00", "wan")]);
    let switched = |port: &str| Network::Datagram {
        local: run.join(format!("wire.0-{port}.card.sock")),
        remote: run.join(format!("wire.0-{port}.switch.sock")),
    };
    let plugged = [(switched("0"), switched("1"))];
    let firmware = super::qemu::Firmware::enforcing_unread(Vec::new());
    let image_disk = run.join("image.disk.qcow2");
    // Without a prober, the image alone, from a disk laid out in
    // 4096-byte sectors and presented in them (decision 0133).
    let (alone, none) = super::machines(
        &carried,
        (run, &firmware),
        (
            (&image_disk, atomos_image::sector::Size::Bytes4096),
            None,
            Vec::new(),
        ),
        None,
        (
            super::Wiring {
                plugged: &plugged,
                beyond: &[],
            },
            None,
            false,
        ),
    )
    .expect("the image alone");
    assert!(none.is_none(), "no prober");
    assert_eq!(alone.sector, atomos_image::sector::Size::Bytes4096);
    assert_eq!(
        alone.cards[0].network,
        switched("0"),
        "on its wire's switch"
    );
    // A card whose address is no hardware address: no machine is told
    // to QEMU -- the plan holds another rule than the description's.
    let garbled = wired(
        "",
        "",
        vec![super::plan::Wire {
            card: "52:54:00".to_owned(),
            ..wire("52:54:00:a1:00:00", "wan")
        }],
    );
    assert!(
        super::machines(
            &garbled,
            (run, &firmware),
            (
                (&image_disk, atomos_image::sector::Size::Bytes4096),
                None,
                Vec::new(),
            ),
            None,
            (
                super::Wiring {
                    plugged: &plugged,
                    beyond: &[],
                },
                None,
                false,
            ),
        )
        .is_err(),
        "a card of no hardware address"
    );
}

#[test]
fn the_image_and_the_prober_are_told_to_qemu_as_their_golden_copies_say() {
    // As a run describes them: the image on a wire it is bound to by
    // its card's address, through a switch of its own, and one bound to
    // a slot, which another machine shares through a switch; every frame
    // of its cards kept; its vault
    // opened by a credential, the claims left out another; a line to its
    // daemon; a disk stood in for a file system it mounts. And the
    // prober on the other end of each wire, handed what it asks by.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = temporary.path();
    let mut carried = wired(
        "",
        "",
        vec![
            wire("52:54:00:a1:00:00", "wan"),
            super::plan::Wire {
                placed: super::plan::Placed::Slot(0x10),
                card: "52:54:00:a0:00:00".to_owned(),
                ..wire("52:54:00:a1:00:01", "lan")
            },
        ],
    );
    carried.mounts = vec![atomos_config::expectations::wire::StandIn {
        by_uuid: false,
        name: "atomos-work".to_owned(),
        subvolume: None,
        path: "/srv/work".to_owned(),
    }];
    let switched = |name: &str, port: &str| Network::Datagram {
        local: run.join(format!("{name}-{port}.card.sock")),
        remote: run.join(format!("{name}-{port}.switch.sock")),
    };
    let plugged = [
        (switched("wire.0", "0"), switched("wire.0", "1")),
        (switched("lan", "0"), switched("lan", "1")),
    ];
    let firmware = super::qemu::Firmware::enforcing_unread(Vec::new());
    let (image_disk, prober_disk) = (run.join("image.disk.qcow2"), run.join("prober.disk.qcow2"));
    let (installed, credential) = (run.join("setup.credential"), run.join("vault.credential"));
    let (image, prober) = super::machines(
        &carried,
        (run, &firmware),
        (
            (&image_disk, atomos_image::sector::Size::Bytes512),
            Some(super::qemu::Opened {
                installed: &installed,
                by: super::qemu::By::Credential(&credential),
            }),
            vec![run.join("left-out.credential")],
        ),
        Some((&prober_disk, &firmware, "image", super::Beside::default())),
        (
            super::Wiring {
                plugged: &plugged,
                beyond: &[],
            },
            None,
            true,
        ),
    )
    .expect("both machines");
    let mut image = image;
    image.clock = super::qemu::Clock::Real;
    image.beside = carried
        .disks(run, "image", "the image")
        .expect("its stand-in, and no floor");
    // Started in the run's directory, its files in `at`: the run's own,
    // or the directory beside it of the project's other machines.
    let described = |machine: &super::qemu::Machine<'_>, at: &Path| {
        let tpm =
            atomos_qemu::tpm::Tpm::named(at, &format!("{}.tpm", machine.name)).expect("a name");
        machine.described(run, at, &at.join(format!("{}.vars.fd", machine.name)), &tpm)
    };
    golden("image-under-test", run, &described(&image, run));
    golden("prober", run, &described(&prober.expect("a prober"), run));
    // A machine of the project's beside it is told as the image is,
    // from what it is: on the virtual clock, its passphrase typed at its
    // console, nothing of its frames kept, and no line to its daemon.
    let line = SecretBox::new(Box::from("its passphrase"));
    let neighbour = super::qemu::Machine {
        name: "files",
        clock: super::qemu::Clock::Virtual,
        vault: Some(super::qemu::Opened {
            installed: &installed,
            by: super::qemu::By::Typed(&line),
        }),
        credentials: Vec::new(),
        lines: super::qemu::Lines::default(),
        cards: vec![Card {
            capture: None,
            ..image.cards[1].clone()
        }],
        ..image
    };
    golden(
        "neighbour",
        run,
        &described(&neighbour, &run.join("beside")),
    );
}

#[test]
fn a_neighbour_s_way_out_is_a_network_the_internet_is_behind_that_it_joins() {
    let networks = "lan\tprovider\t192.168.42.1/24\t42\t-\t-\t52:54:00:00:42:03\ttagged\t-\t-\n\
                        fibre\tconsumer\tdhcp\t-\texposed\t-\t52:54:00:00:41:01\tuntagged\t-\t1\n\
                        dsl\tconsumer\tpppoe\t-\texposed\t-\t52:54:00:00:41:02\tuntagged\t-\t2\n\
                        office\tconsumer\tdhcp\t-\t-\t-\t52:54:00:00:41:03\tuntagged\t-\t-\n";
    assert_eq!(
        super::way_out(networks, "fibre")
            .expect("networks")
            .as_deref(),
        networks.lines().nth(1),
        "joined by DHCP"
    );
    // A session it dials is not stood for beside it; a network the
    // internet is not behind is no way out; a network it runs neither.
    for network in ["dsl", "office", "lan", "lte"] {
        assert_eq!(
            super::way_out(networks, network).expect("networks"),
            None,
            "{network}"
        );
    }
}

/// Verifies: REQ-CI-6087. Technique: partition over the machines beside
/// the image -- none, one whose networks file reads, one with a line of
/// another form. Oracle: specification (docs/boot/testd.md, "The
/// networks beside it": a provider's network is the machine's own; a
/// line of another form is said with its machine and number, never
/// passed over).
#[test]
fn the_networks_beside_it_are_those_its_neighbours_run_and_a_wrong_line_is_said() {
    let directory = crate::testing::tests::a_project_s_directory(&["db2"]);
    let at = directory.path();
    let mut neighbour =
        crate::testing::tests::a_machine_beside(&at.join("db2"), &at.join("keys"), "db2");
    assert_eq!(
        super::run_beside(&[]).expect("none beside"),
        std::collections::BTreeSet::new()
    );
    neighbour.carried.networks = "lan\tprovider\t192.168.42.1/24\t-\t-\t-\t-\t-\t-\t-\n\
                                      fibre\tconsumer\tdhcp\t-\texposed\t-\t-\t-\t-\t1\n"
        .to_owned();
    assert_eq!(
        super::run_beside(std::slice::from_ref(&neighbour)).expect("read"),
        std::collections::BTreeSet::from(["lan"])
    );
    neighbour.carried.networks.push_str("lte\tconsumer\tdhcp\n");
    let refused = super::run_beside(std::slice::from_ref(&neighbour)).expect_err("a wrong line");
    assert_eq!(
        refused.to_string(),
        "db2: its networks, line 3 has no column `vlan`: write it, a tab before it"
    );
}

#[test]
fn the_world_answers_what_its_neighbours_ask_of_it_once_and_certifies_their_servers() {
    // The desk behind the router: its clocks and its page, beside the
    // router's own world; the vault and the keeper are the desk's own
    // test's to stand for, and a line the router's world has is its.
    let own = "resolver\t9.9.9.9\tdns.quad9.net\nclock\tptbtime1.ptb.de\n";
    let desk = "resolver\t9.9.9.9\tdns.quad9.net\nclock\tptbtime1.ptb.de\nclock\tsth1.nts.netnod.se\n\
                    page\tstatus.example.net\t443\t/health\t200\tall well\n\
                    gateway\tuplink\t198.51.100.1\nvault\thypervisor\n";
    let other = "clock\tsth1.nts.netnod.se\npage\tstatus.example.net\t8443\t/\t204\t\n";
    let (world, certified) = super::beside_worlds(own, [desk, other].into_iter());
    assert_eq!(
        world,
        "clock\tsth1.nts.netnod.se\npage\tstatus.example.net\t443\t/health\t200\tall well\n\
             gateway\tuplink\t198.51.100.1\npage\tstatus.example.net\t8443\t/\t204\t\n"
    );
    assert_eq!(certified, ["sth1.nts.netnod.se", "status.example.net"]);
    assert_eq!(
        super::beside_worlds(own, std::iter::empty()),
        (String::new(), Vec::new())
    );
}

#[test]
fn a_neighbour_s_threat_feed_without_a_key_is_served_as_a_page_of_the_world() {
    // Decision 0089: Feodo Tracker needs no key, and the world serves it
    // for the router behind the image; URLhaus's key is in the
    // neighbour's vault, which is not the test's to open. Its TAXII 2.1
    // collection (roadmap M5.175) is served too: the world asks no
    // credentials, so none of the vault's is needed.
    let url = "https://cti.example.org/taxii2/api1/collections/\
                   91a7b528-80eb-42ed-a74d-c6fbd5a26116/";
    let router = format!(
        "resolver\t9.9.9.9\tdns.quad9.net\nfeed\tfeodo\t-\t-\nfeed\turlhaus\tabuse-ch\t-\n\
             feed\tcollection\tcti\t{url}\n"
    );
    let (world, certified) = super::beside_worlds("", [router.as_str()].into_iter());
    let collected = atomos_config::expectations::wire::Fed {
        feed: atomos_feeds::feed::Feed::Collection,
        entry: Some("cti".to_owned()),
        collection: Some(url.to_owned()),
    }
    .page("");
    assert!(
        collected.starts_with(
            "page\tcti.example.org\t443\t/taxii2/api1/collections/\
                 91a7b528-80eb-42ed-a74d-c6fbd5a26116/objects/?match%5Btype%5D=indicator\t200\t{"
        ),
        "{collected}"
    );
    assert_eq!(
        world,
        format!(
            "page\tfeodotracker.abuse.ch\t443\t/downloads/ipblocklist_recommended.txt\t200\t\
                 # The test world's list.\\n192.88.99.66\\n\n{collected}\
                 resolver\t9.9.9.9\tdns.quad9.net\n"
        )
    );
    assert_eq!(certified, ["feodotracker.abuse.ch", "cti.example.org"]);
}

#[test]
fn a_machine_is_disturbed_only_once_every_claim_of_its_held() {
    let held = "TESTD ok system:hostname/live [hostname:4]\n\
                    TESTD probed failed services:ntp/dmz [networks.role:31]\tno answer\n";
    assert!(!super::failed(held, Speaker::Machine));
    assert!(super::failed(held, Speaker::Prober));
    assert!(!super::failed("", Speaker::Machine));
    // Not judged is no pass either: nothing is disturbed after it.
    let unjudged = "TESTD ok system:hostname/live [hostname:4]\n\
                        TESTD unjudged exhaustion:log_flood [exhaustion:-]\tnot made\n";
    assert!(super::failed(unjudged, Speaker::Machine));
    let time = [super::Disturbance::Time];
    let all_held = "TESTD ok system:hostname/live [hostname:4]\n";
    assert!(super::disturbs(&time, (all_held, "")));
    let failed = "TESTD failed system:hostname/live [hostname:4]\tno\n";
    assert!(!super::disturbs(&time, (failed, "")));
    assert!(!super::disturbs(&time, (all_held, held)));
    assert!(!super::disturbs(&[], (all_held, "")));
}

#[test]
fn a_provider_stands_alone_on_a_wire_with_a_password_the_test_opens() {
    let provider = |network: &str| atomos_config::expectations::wire::Provider {
        network: network.to_owned(),
        account: "ada".to_owned(),
        entry: "dsl_password".to_owned(),
    };
    let refused = |carried: &super::Carried| {
        let error = super::providers(carried, None, Path::new("/nonexistent"))
            .expect_err("no provider stands");
        atomos_error::said(error.as_ref())
    };
    let mut carried = wired("", "", vec![wire("52:54:00:00:00:02", "wan")]);
    assert!(
        super::providers(&carried, None, Path::new("/nonexistent"))
            .is_ok_and(|stood| stood.is_empty()),
        "none dialled, none stands"
    );
    carried.providers = vec![provider("dsl")];
    assert!(
        refused(&carried).contains("dsl dials a provider, and is on no wire"),
        "{}",
        refused(&carried)
    );
    carried.providers = vec![provider("wan")];
    assert!(
        refused(&carried).contains("does not open"),
        "{}",
        refused(&carried)
    );
    // A vault the test opens: without the provider's password, and
    // with it -- the provider standing in front of the wire, in a
    // directory of its own in the run's.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let passphrase: SecretBox<str> = SecretBox::from(String::from("a test's own"));
    let vault =
        atomos_vault::Vault::create(&passphrase, atomos_cryptography::password::Cost::FLOOR)
            .expect("a vault");
    let mut shadow = super::Shadow {
        copy: super::super::VaultCopy::new(String::new(), passphrase),
        way: atomos_config::schema::vault::Unlock::Hypervisor,
        vault,
    };
    let missing = super::providers(&carried, Some(&shadow), temporary.path())
        .expect_err("no password in the vault");
    assert!(
        atomos_error::said(missing.as_ref())
            .contains("the password of wan's provider, \"dsl_password\" in the vault"),
        "{}",
        atomos_error::said(missing.as_ref())
    );
    shadow
        .vault
        .put("dsl_password", &Buffer::from(&b"sesame"[..]))
        .expect("kept");
    let stood =
        super::providers(&carried, Some(&shadow), temporary.path()).expect("a provider stands");
    assert_eq!(
        stood.iter().map(|(wire, _)| *wire).collect::<Vec<_>>(),
        [0],
        "in front of the wire that carries wan"
    );
    assert!(temporary.path().join("provider0").is_dir());
    drop(stood);
    carried.wires[0].carries.push(("lan".to_owned(), false));
    assert!(
        refused(&carried).contains("on a wire that carries 1 more network(s)"),
        "{}",
        refused(&carried)
    );
}

/// The image a test boots made of `image`, a carried image at `path`
/// in `run`, with nothing broken and no shadow: its build's record keeps
/// every package `testd` is linked against, as every image's does
/// ([`atomos_test_image::LINKS`]).
fn made_of(
    image: &super::super::Carried,
    path: &Path,
    run: &Path,
) -> Result<Vec<u8>, anyhow::Error> {
    let at = path.with_extension("manifest.json");
    let mut record: atomos_json::Value =
        atomos_json::from_str(&std::fs::read_to_string(&at).expect("the record beside it"))
            .expect("a record");
    let packages: Vec<atomos_engine::manifest::Package> = atomos_test_image::LINKS
        .iter()
        .map(|(_, name)| atomos_engine::manifest::Package {
            name: (*name).to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: None,
            path: None,
            built_from: None,
            source: None,
            built_using: Vec::new(),
            static_built_using: Vec::new(),
        })
        .collect();
    record["packages"] = atomos_json::to_value(packages).expect("packages written");
    std::fs::write(&at, record.to_string()).expect("the record kept");
    let unbroken = std::collections::BTreeMap::new();
    let keys = tempfile::tempdir().expect("a keys directory");
    crate::testing::enrolling::tests::a_db_key(keys.path());
    let own = super::super::enrolling::enrolled(Some(keys.path()), "gw").expect("enrolled");
    let recorder = crate::testing::record::Recorder::new(
        None,
        crate::testing::record::Subject::new("gw", (path, None, None), run),
        "",
    );
    let boot = super::Boot {
        path,
        display: "gw.efi",
        carried: image,
        root: run,
        testd: super::super::fixtures::Daemon::of(&[], &[]),
        shadow: None,
        setup: None,
        prober: None,
        keys: super::Beside::default(),
        enrolled: &own,
        memory: None,
        capture: false,
        neighbours: &[],
        found: super::super::Found::default(),
        unbroken: &unbroken,
        recorder: &recorder,
        launcher: &super::super::Qemu,
    };
    boot.made(None, false)
}

#[test]
fn the_image_a_test_boots_holds_new_usb_devices_as_its_image_s_own_line_says() {
    // Verifies: decision 0310 (item 8: `atomos test` fits the image as it
    // ships, its USB holding the image's own line's; nothing `atomos
    // test` runs holds new USB devices). Technique: equivalence
    // partitioning -- an image whose line says nothing of USB. Oracle:
    // the line of the UKI made, read by `atomos_image::uki::carried`:
    // the image's own words and the test's fitting, and no holding
    // `atomos test` added.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = temporary.path();
    let (uki_of, _) = super::super::tests::an_image_carrying(run, "");
    let path = run.join("image.efi");
    std::fs::write(&path, uki_of("")).expect("written");
    let mut image = super::super::carried(&path).expect("carried");
    // Every section an image of this atomos carries, its line its own.
    image.image.uki = crate::testing::enrolling::tests::an_image_saying("quiet lockdown=integrity");
    let made = made_of(&image, &path, run).expect("made");
    let line =
        atomos_image::uki::carried(&made, atomos_image::uki::Section::Cmdline).expect("a line");
    let line = String::from_utf8_lossy(line);
    assert!(line.starts_with("quiet lockdown=integrity "), "{line}");
    assert!(
        !line
            .split_whitespace()
            .any(|word| word == atomos_config::expectations::USB_HOLDING),
        "{line}"
    );
}

#[test]
fn an_image_whose_uki_is_no_uki_is_refused_as_the_image_a_test_boots() {
    // Verifies: the fitting's refusal of an image it cannot fit.
    // Technique: error guessing -- the image the test is to be made from
    // is no PE image. Oracle: `atomos_image::uki::stub_of`: the fitting
    // refuses it, said under what the boot was making.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = temporary.path();
    let (uki_of, _) = super::super::tests::an_image_carrying(run, "");
    let path = run.join("image.efi");
    std::fs::write(&path, uki_of("")).expect("written");
    let mut image = super::super::carried(&path).expect("carried");
    image.image.uki = b"no UKI".to_vec();
    let refused = made_of(&image, &path, run).expect_err("refused");
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.starts_with("making the image a test boots: "),
        "{said}"
    );
}

#[test]
fn a_neighbour_that_opens_its_vault_at_boot_with_no_passphrase_beside_it_never_starts() {
    // A machine of the project whose vault is opened at boot -- by its
    // TPM, or typed -- with nothing beside it that has its passphrase:
    // refused, naming it, before it is started, and no credential is
    // written for it.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = temporary.path();
    let (uki_of, _) = super::super::tests::an_image_carrying(run, "storage:imported/data\n");
    let path = run.join("image.efi");
    std::fs::write(&path, uki_of("")).expect("written");
    let mut carried = super::super::carried(&path).expect("carried");
    carried.fitted = true;
    carried.vault = Some(atomos_config::schema::vault::Unlock::Tpm);
    let keys = tempfile::tempdir().expect("a keys directory");
    crate::testing::enrolling::tests::a_db_key(keys.path());
    let enrolled =
        || super::super::enrolling::enrolled(Some(keys.path()), "keeper").expect("enrolled");
    let neighbours = [super::super::Neighbour {
        name: "keeper".to_owned(),
        carried,
        path: path.clone(),
        vault: None,
        another: false,
        fixtures: Vec::new(),
        enrolled: enrolled(),
    }];
    let image = wired("", "", Vec::new());
    let unbroken = std::collections::BTreeMap::new();
    let own = enrolled();
    let recorder = crate::testing::record::Recorder::new(
        None,
        crate::testing::record::Subject::new("gw", (&path, None, None), run),
        "",
    );
    let boot = super::Boot {
        path: &path,
        display: "gw.efi",
        carried: &image,
        root: run,
        testd: super::super::fixtures::Daemon::of(&[], &[]),
        shadow: None,
        setup: None,
        prober: None,
        keys: super::Beside::default(),
        enrolled: &own,
        memory: None,
        capture: false,
        neighbours: &neighbours,
        found: super::super::Found::default(),
        unbroken: &unbroken,
        recorder: &recorder,
        launcher: &super::super::Qemu,
    };
    let at = super::beside(run).expect("made");
    let besides = super::Besides {
        cards: vec![Vec::new()],
        ..super::Besides::default()
    };
    let refused = boot
        .neighbours_started(run, &at, &besides)
        .expect_err("refused");
    assert_eq!(
        atomos_error::said(refused.as_ref()),
        "keeper opens its vault at boot, and nothing beside it has its passphrase"
    );
    assert!(
        !at.join("keeper.vault.credential").exists(),
        "no credential written"
    );
}

#[test]
fn the_world_beside_the_image_answers_its_neighbours_in_their_order() {
    // `Boot::worlds`: the world the prober stands for beside the image's
    // own answers what each neighbour's asks of it, in their order, a
    // line the image's world has left to the image's, and is certified
    // for their servers. Technique: two neighbours, one of whose lines
    // the image's world has. Oracle: `beside_worlds`'s documentation, as
    // its own test holds it.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = temporary.path();
    let path = run.join("image.efi");
    let keys = tempfile::tempdir().expect("a keys directory");
    crate::testing::enrolling::tests::a_db_key(keys.path());
    let enrolled =
        |name: &str| super::super::enrolling::enrolled(Some(keys.path()), name).expect("enrolled");
    let neighbour = |name: &str, world: &str| {
        let mut carried = wired("", "", Vec::new());
        carried.world = world.to_owned();
        super::super::Neighbour {
            name: name.to_owned(),
            carried,
            path: run.join(format!("{name}.efi")),
            vault: None,
            another: false,
            fixtures: Vec::new(),
            enrolled: enrolled(name),
        }
    };
    let neighbours = [
        neighbour(
            "desk",
            "clock\tptbtime1.ptb.de\nclock\tsth1.nts.netnod.se\n",
        ),
        neighbour("nas", "page\tstatus.example.net\t443\t/\t200\t\n"),
    ];
    let mut image = wired("", "", Vec::new());
    image.world = "clock\tptbtime1.ptb.de\n".to_owned();
    let unbroken = std::collections::BTreeMap::new();
    let own = enrolled("gw");
    let recorder = crate::testing::record::Recorder::new(
        None,
        crate::testing::record::Subject::new("gw", (&path, None, None), run),
        "",
    );
    let boot = super::Boot {
        path: &path,
        display: "gw.efi",
        carried: &image,
        root: run,
        testd: super::super::fixtures::Daemon::of(&[], &[]),
        shadow: None,
        setup: None,
        prober: None,
        keys: super::Beside::default(),
        enrolled: &own,
        memory: None,
        capture: false,
        neighbours: &neighbours,
        found: super::super::Found::default(),
        unbroken: &unbroken,
        recorder: &recorder,
        launcher: &super::super::Qemu,
    };
    let (world, certified) = boot.worlds();
    assert_eq!(
        world,
        "clock\tsth1.nts.netnod.se\npage\tstatus.example.net\t443\t/\t200\t\n"
    );
    assert_eq!(certified, ["sth1.nts.netnod.se", "status.example.net"]);
}

/// A broker of the host's memory at `socket` that answers the first
/// request `answer` and keeps the connection until its other side
/// closes it; it says the request it read.
fn a_broker(socket: &Path, answer: &'static [u8]) -> std::thread::JoinHandle<String> {
    use std::io::{BufRead as _, Read as _, Write as _};
    let listener = std::os::unix::net::UnixListener::bind(socket).expect("a socket");
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("asked");
        let mut reader = std::io::BufReader::new(&stream);
        let mut request = String::new();
        reader.read_line(&mut request).expect("a request");
        (&stream).write_all(answer).expect("answered");
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).expect("held until its end");
        request
    })
}

/// Verifies: REQ-CI-641. Technique: partition over the machines a boot
/// starts. Oracle: specification: `atomos test` reserves the memory of
/// every machine of a boot in one request before the first starts,
/// under the account its run names.
#[test]
fn a_boot_reserves_the_memory_of_all_its_machines_in_one_request() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = temporary.path();
    let (uki_of, _) = super::super::tests::an_image_carrying(run, "storage:imported/data\n");
    let path = run.join("image.efi");
    std::fs::write(&path, uki_of("")).expect("written");
    let mut neighbour = super::super::carried(&path).expect("carried");
    neighbour.memory = atomos_qemu::machine::mebibytes(2048);
    let keys = tempfile::tempdir().expect("a keys directory");
    crate::testing::enrolling::tests::a_db_key(keys.path());
    let enrolled =
        || super::super::enrolling::enrolled(Some(keys.path()), "keeper").expect("enrolled");
    let neighbours = [super::super::Neighbour {
        name: "keeper".to_owned(),
        carried: neighbour,
        path: path.clone(),
        vault: None,
        another: false,
        fixtures: Vec::new(),
        enrolled: enrolled(),
    }];
    let mut image = wired("", "", Vec::new());
    image.memory = atomos_qemu::machine::mebibytes(4096);
    let unbroken = std::collections::BTreeMap::new();
    let own = enrolled();
    let recorder = crate::testing::record::Recorder::new(
        None,
        crate::testing::record::Subject::new("gw", (&path, None, None), run),
        "",
    );
    let alone = super::Boot {
        path: &path,
        display: "gw.efi",
        carried: &image,
        root: run,
        testd: super::super::fixtures::Daemon::of(&[], &[]),
        shadow: None,
        setup: None,
        prober: None,
        keys: super::Beside::default(),
        enrolled: &own,
        memory: None,
        capture: false,
        neighbours: &[],
        found: super::super::Found::default(),
        unbroken: &unbroken,
        recorder: &recorder,
        launcher: &super::super::Qemu,
    };
    // The image alone, as it carries its memory, and its QEMU's own.
    let needed = atomos_qemu::reservation::needed;
    let none = atomos_qemu::machine::Display::None;
    assert_eq!(image.display, none);
    assert_eq!(alone.planned(), needed(image.memory, none));
    // Beside the prober and a neighbour, the image's memory as the run
    // asks it: all three together.
    let built = tempfile::tempdir().expect("the prober's directory");
    let prober = crate::testing::building::tests::a_prober(built.path());
    let beside = super::Boot {
        prober: Some(&prober),
        memory: Some(atomos_qemu::machine::mebibytes(8192)),
        neighbours: &neighbours,
        ..alone
    };
    assert_eq!(neighbours[0].carried.display, none);
    let all = 2048 + 8192 + 1536 + 3 * atomos_qemu::reservation::OWN;
    assert_eq!(beside.planned(), all);
    // Asked of the run's broker once, under its account, and held until
    // the reservation is dropped.
    let environment = |broker: &'static str| {
        let socket = run.join(broker);
        move |name: &str| match name {
            atomos_qemu::reservation::BROKER => Some(socket.clone().into_os_string()),
            atomos_qemu::reservation::ACCOUNT => Some(std::ffi::OsString::from("5")),
            _ => None,
        }
    };
    let granting = a_broker(&run.join("granting"), b"granted\n");
    let reserved = beside.reserved(environment("granting")).expect("granted");
    assert!(reserved.held());
    drop(reserved);
    assert_eq!(
        granting.join().expect("it ran"),
        format!("reserve 5 {all}\n")
    );
    // A refusal ends the boot before any machine starts, naming each
    // machine and saying why.
    let refusing = a_broker(&run.join("refusing"), b"refused nothing will free\n");
    let refused = beside
        .reserved(environment("refusing"))
        .expect_err("refused");
    assert_eq!(
        refusing.join().expect("it ran"),
        format!("reserve 5 {all}\n")
    );
    assert_eq!(
        atomos_error::said(refused.as_ref()),
        format!(
            "reserving the memory of the machines it boots (keeper 2048 MiB, gw.efi 8192 MiB, \
                 the prober 1536 MiB, each with its QEMU's own): the broker of the host's memory \
                 refused {all} MiB: nothing will free"
        )
    );
}

/// What starts a stand-in machine: one that has said `said` as it came
/// up, each start remembered by the directory it was given.
struct Saying {
    said: &'static str,
    started: std::cell::RefCell<Vec<PathBuf>>,
}

impl Saying {
    fn new(said: &'static str) -> Self {
        Self {
            said,
            started: std::cell::RefCell::new(Vec::new()),
        }
    }
}

impl super::Starts for Saying {
    type Running = crate::testing::disturbing::tests::Scripted;

    fn started(&self, run: &Path) -> Result<Self::Running, anyhow::Error> {
        self.started.borrow_mut().push(run.to_owned());
        Ok(crate::testing::disturbing::tests::Scripted::having_said(
            self.said,
        ))
    }
}

/// Requirement decision 0277 §3 and Q-239 (a boot after the first, a
/// test's world's or the breaking run's): state transition -- the
/// prober started first and standing on its wires, then the image, each
/// waited for until it said its summary; a prober that could stand on
/// nothing, and an image of no prober. Oracle: the daemons' lines
/// (docs/boot/testd.md).
#[test]
fn a_boot_after_the_first_starts_the_prober_then_the_image_and_waits_for_each_summary() {
    let output = atomos_output::Output::new(false);
    let run = Path::new("/run/steps/t");
    let image = Saying::new("TESTD ok a:one [a:1]\nTESTD summary 1 answered, 0 failed\n");
    let prober = Saying::new(
        "TESTD probing on 1 wire\nTESTD probed ok b:two [b:2]\nTESTD probed summary 1 \
             answered, 0 failed\n",
    );
    let route = output.route("Take tests:t in a world of its own");
    let again = super::Again::planned(&route, ("gw", 1), true);
    route.plan();
    let started = again
        .ran(
            &route,
            ("gw", super::super::ANSWERING),
            (&image, Some(&prober)),
            run,
        )
        .expect("both answered");
    assert_eq!(started.image_said, image.said);
    assert_eq!(started.prober_said, prober.said);
    assert!(started.prober.is_some());
    assert_eq!(*image.started.borrow(), [run]);
    assert_eq!(*prober.started.borrow(), [run]);
    // A prober that could stand on nothing ends the boot, saying why.
    let lost = Saying::new("TESTD probed nothing\tno wire\n");
    let route = output.route("Take tests:t in a world of its own");
    let again = super::Again::planned(&route, ("gw", 1), true);
    route.plan();
    let Err(refused) = again.ran(
        &route,
        ("gw", super::super::ANSWERING),
        (&image, Some(&lost)),
        run,
    ) else {
        panic!("the prober stood on nothing");
    };
    assert_eq!(
        atomos_error::said(refused.as_ref()),
        "the prober could ask nothing: no wire"
    );
    // An image of no prober: its own answers alone.
    let route = output.route("Take tests:t in a world of its own");
    let again = super::Again::planned(&route, ("gw", 0), false);
    route.plan();
    let started = again
        .ran(&route, ("gw", super::super::ANSWERING), (&image, None), run)
        .expect("answered");
    assert!(started.prober.is_none());
    assert_eq!(started.prober_said, "");
}

/// `then` handed the boot of `image`, called `gw.efi` at `path`, beside
/// `neighbours`, found by the prober as `found`, its keys `own`, its run
/// in `run` and its machines started by `launcher`.
fn booting<T>(
    (image, path): (&super::Carried, &Path),
    (neighbours, found, own): (
        &[super::super::Neighbour],
        super::super::Found<'_>,
        &super::super::enrolling::Enrolled,
    ),
    (run, launcher): (&Path, &dyn super::qemu::Launcher),
    then: impl FnOnce(&super::Boot<'_>) -> T,
) -> T {
    let unbroken = std::collections::BTreeMap::new();
    let recorder = crate::testing::record::Recorder::new(
        None,
        crate::testing::record::Subject::new("gw", (path, None, None), run),
        "",
    );
    then(&super::Boot {
        path,
        display: "gw.efi",
        carried: image,
        root: run,
        testd: super::super::fixtures::Daemon::of(&[], &[]),
        shadow: None,
        setup: None,
        prober: None,
        keys: super::Beside::default(),
        enrolled: own,
        memory: None,
        capture: false,
        neighbours,
        found,
        unbroken: &unbroken,
        recorder: &recorder,
        launcher,
    })
}

/// Verifies: REQ-TEST-872. Technique: scenario. Oracle: specification.
/// The project's test world (docs/planning/the-project-test-world.md, step
/// 3) and Q-170 -- each of the project's other machines is started beside
/// the image as its own test boots it: made for a test where it ships,
/// booted as it is where it is made for one already; one that cannot be
/// started is said by its name. Technique: scenario -- a machine of each
/// kind, standing in on its line -- and error guessing. Oracle: the
/// machines started, by name and in their order, and the refusal's
/// sentence.
#[test]
fn the_project_s_other_machines_start_beside_the_image_as_their_own_tests_boot_them() {
    use super::super::qemu::tests::StandIns;
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = temporary.path();
    let (uki_of, _) = super::super::tests::an_image_carrying(run, "");
    let path = run.join("image.efi");
    std::fs::write(&path, uki_of("")).expect("written");
    // Its build's record, keeping what the daemon links: the image that
    // ships is made into one a test boots.
    super::super::building::tests::recorded_keeping(
        &path,
        &super::super::building::tests::KEEPING,
        &[],
    );
    let keys = run.join("keys");
    std::fs::create_dir(&keys).expect("a keys directory");
    crate::testing::enrolling::tests::a_db_key(&keys);
    let enrolled =
        |name: &str| super::super::enrolling::enrolled(Some(&keys), name).expect("enrolled");
    let beside = |name: &str, fitted: bool| {
        let mut carried = super::super::carried(&path).expect("carried");
        carried.fitted = fitted;
        carried.image.uki =
            crate::testing::enrolling::tests::an_image_saying("quiet lockdown=integrity");
        super::super::Neighbour {
            name: name.to_owned(),
            carried,
            path: path.clone(),
            vault: None,
            another: false,
            fixtures: Vec::new(),
            enrolled: enrolled(name),
        }
    };
    let neighbours = [beside("keeper", true), beside("files", false)];
    let image = wired("", "", Vec::new());
    let besides = super::Besides {
        cards: vec![Vec::new(), Vec::new()],
        ..super::Besides::default()
    };
    let at = super::beside(run).expect("made");
    let both = StandIns::new()
        .with("keeper", &[], |_| Vec::new())
        .with("files", &[], |_| Vec::new());
    let (_, started, digests) = booting(
        (&image, &path),
        (&neighbours, super::super::Found::default(), &enrolled("gw")),
        (run, &both),
        |boot| boot.neighbours_started(run, &at, &besides),
    )
    .expect("both started");
    assert_eq!(started.len(), 2);
    drop(started);
    assert_eq!(both.starts(), ["keeper", "files"]);
    let names: Vec<&str> = digests.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["keeper", "files"]);
    // One nothing can start: said by its name, as the run says it.
    let again = run.join("again");
    std::fs::create_dir(&again).expect("made");
    let at = super::beside(&again).expect("made");
    let keeper_alone = StandIns::new().with("keeper", &[], |_| Vec::new());
    let refused = booting(
        (&image, &path),
        (&neighbours, super::super::Found::default(), &enrolled("gw")),
        (&again, &keeper_alone),
        |boot| boot.neighbours_started(&again, &at, &besides).map(drop),
    )
    .expect_err("files has no stand-in");
    assert_eq!(keeper_alone.starts(), ["keeper"]);
    assert_eq!(
        atomos_error::said(refused.as_ref()),
        "starting files beside it: no machine stands in for files"
    );
}

/// The machine `name` as a run describes it, with `cards` cards: what a
/// stand-in is started for.
fn described<'f>(
    name: &'f str,
    cards: usize,
    firmware: &'f super::qemu::Firmware,
) -> super::qemu::Machine<'f> {
    super::qemu::Machine {
        name,
        cards: (0..cards)
            .map(|index| Card {
                address: format!("52:54:00:00:00:{index:02x}")
                    .parse()
                    .expect("a hardware address"),
                slot: None,
                network: Network::Stream {
                    socket: PathBuf::from(format!("/run/{name}-{index}.sock")),
                    listens: false,
                },
                capture: None,
            })
            .collect(),
        ..super::super::qemu::tests::gateway(firmware)
    }
}

/// What both machines said of a boot of `carried` in `run`, started by
/// `machines`: the image, and the prober `with_prober`, each with `cards`
/// cards, asked as a run of `atomos test` asks them, nothing disturbed and
/// nothing measured.
fn asked_of(
    carried: &super::Carried,
    run: &Path,
    machines: &dyn super::qemu::Launcher,
    (cards, with_prober): (usize, bool),
) -> super::Said {
    let firmware = super::qemu::Firmware::enforcing_unread(Vec::new());
    let (image, prober) = (
        described("image", cards, &firmware),
        described("prober", cards, &firmware),
    );
    let output = atomos_output::Output::new(false);
    let mut windows = super::Windows::default();
    super::asked_by_both(
        &output,
        ("gw.efi", &[], &std::collections::BTreeMap::new(), None),
        carried,
        (run, &mut windows),
        (machines, &image, with_prober.then_some(&prober)),
        (&[], &super::Conditions::default(), None),
        None,
    )
    .expect("asked")
}

/// Verifies: REQ-TEST-870, STD-SEC-38. Technique: scenario. Oracle:
/// specification. The Manual's "How a machine is tested" and STD-SEC-38 --
/// an image tested alone is started, its answers waited for to its
/// summary, and asked at the end whether `AppArmor` refused anything in
/// its boot. Technique: scenario against a machine standing in on its
/// daemon's line. Oracle: the daemon's protocol (docs/boot/testd.md,
/// "Asked on its line"): its round, then the one claim asked of it, and
/// nothing of a prober.
#[test]
fn an_image_tested_alone_is_asked_its_round_and_at_the_end_what_apparmor_refused() {
    use super::super::qemu::tests::StandIns;
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let claims = format!(
        "system:hostname/live\t4\thostname:4\tcommand-contains\tgw\thostname\n\
         {}\t1\thardening:-\tapparmor-quiet\n",
        atomos_config::expectations::NOTHING_DENIED
    );
    let carried = wired("", &claims, Vec::new());
    let round = [
        "TESTD ok system:hostname/live [hostname:4]",
        &format!(
            "TESTD ok {} [hardening:-]",
            atomos_config::expectations::NOTHING_DENIED
        ),
        "TESTD summary 2 answered",
    ];
    let first: Vec<&str> = round.iter().map(|line| &**line).collect();
    let machines = StandIns::new().with("image", &first, |line| {
        vec![format!(
            "TESTD ok {} [hardening:-]",
            line.trim_start_matches("ask ")
        )]
    });
    let (image_said, prober_said, disturbed, answers) =
        asked_of(&carried, temporary.path(), &machines, (0, false));
    assert_eq!(
        image_said,
        format!(
            "{}\n{}\n{}\nTESTD ok {} [hardening:-]\n",
            round[0],
            round[1],
            round[2],
            atomos_config::expectations::NOTHING_DENIED
        )
    );
    assert_eq!(prober_said, "");
    assert!(disturbed.is_empty() && answers.is_empty());
    assert_eq!(machines.starts(), ["image"]);
    assert_eq!(
        machines.heard("image"),
        [format!(
            "ask {}",
            atomos_config::expectations::NOTHING_DENIED
        )]
    );
}

/// Verifies: REQ-TEST-870. Technique: scenario. Oracle: specification.
/// The Manual's "How a machine is tested", Q-186 and the SYN proxy's
/// floods (roadmap M5.175) -- the prober is started first and stands on
/// its wires, the image answers its round, the prober its own, then the
/// operator's tests the image left to it, once each, and each flood it
/// held asked again between two counts of the image's connection table.
/// Technique: scenario against both machines standing in on their daemons'
/// lines. Oracle: the daemon's protocol: what each was told, in order, and
/// the prober's lines the run keeps -- its round, then its answers.
#[test]
fn the_prober_stands_first_and_asks_its_round_the_operator_s_tests_and_each_flood() {
    use super::super::qemu::tests::StandIns;
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let claims = "system:hostname/live\t4\thostname:4\tcommand-contains\tgw\thostname\n\
                  tests:page\t4\ttests.page:15\thttp\tlan\tlan\thttp://x/\t200\t10\tGET\t-\t-\t-\n\
                  firewall:syn/lan\t4\tfirewall:9\tsynproxied\tlan\ttcp/22\t7\n";
    let carried = wired("", claims, vec![wire("52:54:00:00:00:02", "lan")]);
    let round = [
        "TESTD probing: on every wire",
        "TESTD probed ok firewall:syn/lan [firewall:9]",
        "TESTD probed summary 1 answered",
    ];
    let machines = StandIns::new()
        .with(
            "image",
            &[
                "TESTD ok system:hostname/live [hostname:4]",
                "TESTD elsewhere tests:page [tests.page:15]\tthe prober asks it",
                "TESTD elsewhere firewall:syn/lan [firewall:9]\ta port is answered from a network",
                "TESTD summary 1 answered, 2 elsewhere",
            ],
            |_| vec!["TESTD tracked 10 65536".to_owned()],
        )
        .with("prober", &round, |line| {
            let id = line.trim_start_matches("ask ");
            let origin = if id == "tests:page" {
                "tests.page:15"
            } else {
                "firewall:9"
            };
            vec![format!("TESTD probed ok {id} [{origin}]")]
        });
    let (_, prober_said, disturbed, _) = asked_of(&carried, temporary.path(), &machines, (1, true));
    assert!(
        prober_said.starts_with(&format!(
            "{}\n{}\n{}\nTESTD probed ok tests:page [tests.page:15]\n",
            round[0], round[1], round[2]
        )),
        "{prober_said}"
    );
    assert!(disturbed.is_empty());
    assert_eq!(machines.starts(), ["prober", "image"], "the prober first");
    assert_eq!(machines.heard("image"), ["tracked", "tracked"]);
    assert_eq!(
        machines.heard("prober"),
        ["ask tests:page", "ask firewall:syn/lan"]
    );
}
