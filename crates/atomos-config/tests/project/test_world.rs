// SPDX-License-Identifier: Apache-2.0

//! Machines of the test world alone (`target: test_world`, decision 0277
//! §5, roadmap M3.153): a client that runs a person's suites against the
//! machines under test, asking the project's tests it is named to ask as
//! its own -- and nothing of the project that ships resting on it.

use atomos_config::expectations::Check;

use super::{DESK, KIOSK, OFFICE, ROUTER, SERVER, office_of};

/// The office with a machine of its test world alone, `client`, on `lan`,
/// and `more` after the machines' list -- with each machine's file, the
/// client's `client` and `files`'s `files`.
fn with_a_client(
    more: &str,
    (client, files): (&str, &str),
) -> Result<Vec<atomos_config::schema::Config>, atomos_config::error::Error> {
    office_of(
        &format!("{OFFICE}  - name: client\n    instances: one\n{more}"),
        &[
            ("gw", ROUTER),
            ("files", files),
            ("desk", DESK),
            ("kiosk", KIOSK),
            ("client", client),
        ],
    )
}

/// The client's file: of the test world alone, on `lan` by DHCP.
const CLIENT: &str = "target: test_world\nnetworks:\n  - network: lan\n    role: consumer\n    \
                      address: dhcp\n";

/// A suite the client runs against the file server, its report imported:
/// the command stands for what runs it, a person's suite coming as its own
/// image, run as a workload of the test world (roadmap M3.302).
const SUITE: &str = "tests:\n  - name: suite\n    by: client\n    on: files\n    command: \
                     [/usr/bin/wiki-suite, --junit, /var/tmp/suite.xml]\n    report: \
                     /var/tmp/suite.xml\n";

#[test]
fn a_test_a_machine_of_the_test_world_asks_is_its_own_of_every_kind_its_file_could_ask() {
    // Requirement: decision 0277 §5 (F3) -- a test asked `by:` a machine of
    // the test world alone may be any kind its own file could ask, a
    // person's suite among them. Technique: example of the partition "asked
    // by the test world" beside "asked by a machine of the field" (the
    // second refused a command, `a_test_asked_from_a_machine_is_refused_what
    // _no_client_asks`). Oracle: the decision's words; the claims file's
    // `command-reports` (docs/boot/testd.md).
    let machines = with_a_client(SUITE, (CLIENT, SERVER)).expect("the office assembles");
    let client = machines
        .iter()
        .find(|machine| machine.target.value == atomos_config::schema::Target::TestWorld)
        .expect("the client");
    assert!(client.asks.is_empty(), "{:?}", client.asks);
    let claim = atomos_config::expectations::derive(client)
        .into_iter()
        .find(|claim| claim.id == "tests:suite")
        .expect("the client's own claim");
    assert!(
        matches!(&claim.check, Check::CommandReports { report, .. } if report == "/var/tmp/suite.xml"),
        "{:?}",
        claim.check
    );
    assert_eq!(claim.origin.file(), "atomos.project.yaml: ");
    // Nobody else's: the file server it is of asks it not.
    assert_eq!(
        machines
            .iter()
            .filter(|machine| machine.tests.iter().any(|test| test.name.value == "suite"))
            .count(),
        1
    );
}

#[test]
fn a_machine_of_the_field_still_asks_another_only_what_a_client_asks() {
    // Requirement: round 15's tests a machine asks (validate_asked), held
    // where the asker ships. Technique: the other partition of the asker's
    // target. Oracle: docs/schema/README.md, "Where your own assertions
    // fit".
    let refused = with_a_client(&SUITE.replace("by: client", "by: desk"), (CLIENT, SERVER))
        .expect_err("refused")
        .to_string();
    assert!(
        refused.contains("tests.by: a field of another kind"),
        "{refused}"
    );
}

/// The project's administrators: an owner, `tester`, and `carl`, whom the
/// owner admitted with the right `rollout` on the client alone -- each key
/// made anew, each admission signed.
fn a_right_on_the_client() -> String {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;

    use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope};
    use atomos_vault::administrator::{Administrator, Appointment, Day, PrivateKey};

    let owner = PrivateKey::generate().expect("a key of the test's own");
    let created = Day::of(std::time::SystemTime::now());
    let rollout = Grants::new(vec![Grant {
        right: Right::Rollout,
        scope: Scope::Machines(BTreeSet::from(["client".to_owned()])),
    }])
    .expect("a grant");
    let mut lines = "administrators:\n".to_owned();
    for (name, mail, key, rights) in [
        ("tester", "tester@example.org", &owner, Grants::full()),
        (
            "carl",
            "carl@example.org",
            &PrivateKey::generate().expect("another"),
            rollout,
        ),
    ] {
        let entry = Administrator {
            name: name.to_owned(),
            key: key.public().expect("its public half"),
            created,
            expires: created.years_later(1),
        };
        let granted = if rights.is_full() {
            "      - right: full\n".to_owned()
        } else {
            "      - right: rollout\n        machines: [client]\n".to_owned()
        };
        let signature = entry
            .admitted_by(
                &owner,
                &Appointment {
                    mail: mail.to_owned(),
                    external: false,
                    rights,
                },
            )
            .expect("signed")
            .to_string();
        write!(
            lines,
            "  - name: {name}\n    mail: {mail}\n    key: {}\n    created: {created}\n    \
             expires: {}\n    rights:\n{granted}    admitted:\n      by: tester\n      \
             signature: |\n",
            entry.key, entry.expires
        )
        .expect("a string takes every write");
        for line in signature.lines() {
            writeln!(lines, "        {line}").expect("a string takes every write");
        }
    }
    lines
}

#[test]
fn nothing_that_ships_rests_on_a_machine_of_the_test_world() {
    // Requirement: decision 0277 §5 -- `validate` refuses a reference to a
    // machine of the test world alone from anything that ships. Technique:
    // equivalence partition over the ways a machine of the field depends on
    // another -- a network it provides, the backups or the project's tests
    // it holds, the plane, a link, a recorded host key and an
    // administrator's right -- one refusal each. Oracle: the decision's
    // "never delivered", and each relation's own text in
    // docs/schema/README.md.
    let refusal = |more: &str, client: &str, field: &str| {
        let refused = with_a_client(more, (client, SERVER))
            .expect_err("refused")
            .to_string();
        assert!(
            refused.contains(field)
                && refused.contains("\"client\", `target: test_world`")
                && refused.contains("decision 0277 §5"),
            "{field}: {refused}"
        );
    };
    refusal(
        "",
        &format!("{CLIENT}  - network: uplink\n    role: provider\n"),
        "networks.role",
    );
    // The pool's words in a managed project, its plane written on the
    // router: an image project refuses `tests` before any machine's target
    // is asked (D-20261229-2348-3).
    for holds in ["backups", "tests"] {
        refusal(
            "plane: gw\n",
            &format!(
                "{CLIENT}pools:\n  - name: data\n    disks: 2\n    holds: [{holds}]\n    \
                 datasets:\n      - name: srv\n        path: /srv\n"
            ),
            "pools.holds",
        );
    }
    refusal("plane: client\n", CLIENT, "plane");
    refusal(
        "links:\n  - name: tun\n    between: [gw, client]\n",
        CLIENT,
        "links.between",
    );
    refusal(
        "host_keys:\n  - machine: client\n    key: ssh-ed25519 \
         AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs\n",
        CLIENT,
        "host_keys.machine",
    );
    refusal(
        &a_right_on_the_client(),
        CLIENT,
        "administrators.rights.machines",
    );
}

#[test]
fn a_machine_of_the_test_world_is_a_virtual_machine_never_delivered() {
    // Requirement: decision 0277 §5 -- built like every machine and booted
    // in the test's QEMU alone. Technique: decision table over the three
    // targets and the two properties. Oracle: the decision (never
    // delivered) and decision 0141 (a `vm`'s disk is written, an
    // installation installed).
    use atomos_config::schema::Target;
    assert_eq!(
        Target::ALL.map(|target| (target.word(), target.virtual_machine(), target.delivered())),
        [
            ("installation", false, true),
            ("vm", true, true),
            ("test_world", true, false),
        ]
    );
    let machines = with_a_client("", (CLIENT, SERVER)).expect("the office assembles");
    let client = machines
        .iter()
        .find(|machine| machine.target.value == Target::TestWorld)
        .expect("the client");
    // It records its target, and its console is the serial line, as a
    // virtual machine's is.
    let claims = atomos_config::expectations::derive(client);
    let check = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .map(|claim| claim.check.clone())
    };
    assert_eq!(
        check("target:recorded"),
        Some(Check::FileEquals {
            path: "/etc/atomos/target".to_owned(),
            content: "test_world".to_owned(),
        })
    );
    assert_eq!(
        check("target:vm/serial_console"),
        Some(Check::FileContains {
            path: "/proc/cmdline".to_owned(),
            needle: "console=ttyS0".to_owned(),
        })
    );
}

#[test]
fn no_version_is_pushed_to_a_machine_of_the_test_world() {
    // Requirement: decision 0277 §5 (never delivered) and decision 0100's
    // rule that a choice is refused where it does not apply. Technique:
    // the partition of `updates` written and unwritten on such a machine.
    // Oracle: the decision -- nothing reaches it in the field to push to.
    let refused = with_a_client(
        "",
        (
            &format!("{CLIENT}updates: {{ reachable_from: [lan] }}\n"),
            SERVER,
        ),
    )
    .expect_err("refused")
    .to_string();
    assert!(
        refused.contains("how versions reach a machine no version is pushed to")
            && refused.contains("a machine of the test world alone is never delivered"),
        "{refused}"
    );
}

#[test]
fn a_machine_of_the_field_is_assembled_the_same_beside_a_machine_of_the_test_world() {
    // Requirement: decision 0277 §5 -- a machine of the test world alone is
    // never delivered, so nothing that ships is told of it: no neighbour
    // introduced, no address of the field's moved by it. Technique:
    // comparison of the project's machines of the field assembled with the
    // client and without it. Oracle: the decision's "never delivered" --
    // an image of the field is the same whether the test world holds a
    // client or not.
    let without = office_of(
        OFFICE,
        &[
            ("gw", ROUTER),
            ("files", SERVER),
            ("desk", DESK),
            ("kiosk", KIOSK),
        ],
    )
    .expect("the office assembles");
    let with = with_a_client("", (CLIENT, SERVER)).expect("the office assembles");
    let field: Vec<String> = with
        .iter()
        .filter(|machine| machine.target.value.delivered())
        .map(|machine| format!("{machine:#?}"))
        .collect();
    assert_eq!(field.len(), without.len());
    for (with, without) in field.iter().zip(&without) {
        assert_eq!(with, &format!("{without:#?}"));
    }
}
