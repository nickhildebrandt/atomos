// SPDX-License-Identifier: Apache-2.0

//! `dyndns` (Q-135): what the build writes for `atomos-dyndns`, run against
//! an in-memory image with a stand-in for the sandbox -- and read back by the
//! program's own reader, so that what the build writes is what the program
//! reads, and what the program then says is what the machine's claims ask.
//! Whether the record is kept is the prober's question, on a booted machine.

mod common;

use atomos_config::expectations::{self, Breaker, Check};
use atomos_config::schema::dyndns::{PROGRAM, UNIT};
use atomos_config::schema::vault::GIVE;
use atomos_dyndns::CREDENTIAL;
use atomos_dyndns::settings::FILE as SETTINGS;
use atomos_modulekit::sources::Sources;
use atomos_test_world::answer::Outcome;

use common::files::text;
use common::sandboxes::Recording;

/// A gateway that keeps its domain by RFC 2136, its address its public
/// network's own.
const KEYED: common::Case<'static> = (
    "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: exposed\n",
    "networks:\n  - network: uplink\nvault:\n  unlock: passphrase\n\
     dyndns:\n  rfc2136: ns1.example.net:5353\n  \
     key_name: office-update.example.net\n  key: vault:tsig\n",
);

/// One behind somebody else's NAT that keeps it by dyndns2, asking where its
/// address is every five minutes, atomos's standard.
const BEHIND: common::Case<'static> = (
    "domain: office.example.com\nnetworks:\n  - name: lan\n    internet: outbound\n",
    "networks:\n  - network: lan\nvault:\n  unlock: passphrase\n\
     dyndns:\n  dyndns2: https://dyndns.example.net/nic/update\n  \
     username: office\n  password: vault:dyndns\n  address_from: https://checkip.example.net\n",
);

#[test]
fn what_the_build_writes_is_what_the_program_reads_and_says() {
    for source in [KEYED, BEHIND] {
        let image = common::build_case(source, &Recording::default());
        let read = atomos_dyndns::settings::read(text(&image, SETTINGS).as_bytes())
            .unwrap_or_else(|why| panic!("the program reads its settings: {why}"));
        let said = read.said();
        // Every claim the configuration makes of what the program read is
        // in what it says it read.
        let config = common::assembled_case(source);
        let claims: Vec<_> = expectations::derive(&config)
            .into_iter()
            .filter(|claim| claim.id.starts_with("dyndns:reads/"))
            .collect();
        assert!(claims.len() >= 4, "{claims:?}");
        for claim in claims {
            let Check::CommandOutputContains { needle, .. } = &claim.check else {
                panic!("{claim:?}");
            };
            assert!(
                said.contains(needle.as_str()),
                "{}: {needle:?} in {said:?}",
                claim.id
            );
        }
    }
}

#[test]
fn the_address_learned_is_asked_as_the_program_says_it() {
    let image = common::build_case(KEYED, &Recording::default());
    let read = atomos_dyndns::settings::read(text(&image, SETTINGS).as_bytes()).expect("read");
    let config = common::assembled_case(KEYED);
    let claim = expectations::derive(&config)
        .into_iter()
        .find(|claim| claim.id == "dyndns:learns/uplink")
        .expect("claimed of the public network");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("{claim:?}");
    };
    // The shell's `$a` is the interface's address as the kernel answers it.
    let line = format!("atomos-dyndns: {}", read.source.learned("$a"));
    assert!(
        argv[2].contains(&format!("--line \"{line}\"")),
        "{line:?} in {argv:?}"
    );
    // Behind somebody else's NAT the address is the prober's to say.
    let behind = common::assembled_case(BEHIND);
    assert!(
        !expectations::derive(&behind)
            .iter()
            .any(|claim| claim.id.starts_with("dyndns:learns/"))
    );
}

#[test]
fn the_record_is_broken_by_an_address_the_program_says_it_kept() {
    // The breaker waits for the program to say it kept the other address,
    // in the words it says it in: a breaker waiting for words the program
    // never says would never be done, and one that did not wait would have
    // the record asked before it was broken.
    for source in [KEYED, BEHIND] {
        let config = common::assembled_case(source);
        let claim = expectations::derive(&config)
            .into_iter()
            .find(|claim| claim.id == "dyndns:kept")
            .expect("claimed");
        assert_eq!(
            claim.check,
            Check::Kept {
                domain: "office.example.com".to_owned()
            }
        );
        let Breaker::Commands {
            breaks,
            mends,
            outcome,
        } = &claim.breaker
        else {
            panic!("{claim:?}");
        };
        // The record kept says another address: another answer.
        assert_eq!(*outcome, Outcome::Otherwise);
        let said = format!(
            "atomos-dyndns: {}",
            atomos_dyndns::kept("office.example.com", "192.0.2.200")
        );
        assert!(breaks.contains(&format!("--line '{said}'")), "{breaks}");
        // Learnt from the loopback, whatever it was learnt from before.
        assert!(breaks.contains("echo 'interface lo'"), "{breaks}");
        assert!(
            mends.contains("systemctl restart atomos-dyndns.service"),
            "{mends}"
        );
    }
}

#[test]
fn a_claim_of_another_setting_is_not_in_what_the_program_says() {
    // A claim that held whatever the program read would prove nothing: the
    // keyed gateway's claims are not in what the other one says.
    let behind = common::build_case(BEHIND, &Recording::default());
    let said = atomos_dyndns::settings::read(text(&behind, SETTINGS).as_bytes())
        .expect("read")
        .said();
    let keyed = common::assembled_case(KEYED);
    for claim in expectations::derive(&keyed)
        .into_iter()
        .filter(|claim| claim.id.starts_with("dyndns:reads/"))
    {
        let Check::CommandOutputContains { needle, .. } = &claim.check else {
            panic!("{claim:?}");
        };
        assert!(!said.contains(needle.as_str()), "{}: {needle:?}", claim.id);
    }
}

#[test]
fn the_unit_is_given_the_secret_and_reaches_what_it_needs_to() {
    let image = common::build_case(KEYED, &Recording::default());
    let unit = text(&image, &format!("/etc/systemd/system/{UNIT}"));
    for line in [
        format!("ExecStart={PROGRAM}"),
        format!("LoadCredential={CREDENTIAL}:{GIVE}"),
        "DynamicUser=yes".to_owned(),
        // The provider, and the kernel's announcements of the interface.
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK".to_owned(),
        // Once the provider's name can be asked, found in a booted machine
        // whose first update failed for a resolver that was not up yet;
        // never after the network, which the boot would wait for with it.
        "After=nss-lookup.target".to_owned(),
        // Given the vault's secret: the vault opened waited for, and never
        // started without it (Q-499).
        "Requires=atomos-vault-opened.service".to_owned(),
        "After=atomos-vault-opened.service".to_owned(),
        "ConditionPathExists=/run/atomos-keyring/give".to_owned(),
        "ProtectSystem=strict".to_owned(),
    ] {
        assert!(
            unit.lines().any(|written| written == line),
            "{line} in:\n{unit}"
        );
    }
    assert!(image.exists(&format!(
        "/etc/systemd/system/multi-user.target.wants/{UNIT}"
    )));
    // With an address asked for, there is nothing of the kernel's to ask.
    let behind = text(
        &common::build_case(BEHIND, &Recording::default()),
        &format!("/etc/systemd/system/{UNIT}"),
    );
    assert!(
        behind
            .lines()
            .any(|line| line == "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"),
        "{behind}"
    );
}

#[test]
fn the_keyring_gives_the_unit_the_entry_the_block_names_and_nothing_else() {
    let keyed = common::build_case(KEYED, &Recording::default());
    let table = text(&keyed, "/etc/atomos/credentials.d/dyndns");
    let lines: Vec<&str> = table
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(lines, [format!("give\t{UNIT}\t{CREDENTIAL}\ttsig")]);
    let mode = keyed
        .entries()
        .get("etc/atomos/credentials.d/dyndns")
        .map(|entry| entry.mode);
    assert_eq!(mode, Some(0o600), "root's alone, as the rest of the table");
}

#[test]
fn openssl_and_the_certificates_tls_is_checked_against_come_always() {
    // Whether the program then starts -- every library it needs in the image
    // -- the build checks of the binary it puts there, and the booted machine
    // runs it; this is the half the module decides.
    // What the step that installs the program's library asked for: every
    // image has the authorities for its clock's sake (the time module), the
    // library for Setup's install program (the setup module, whose step
    // asks for its links alone) and atomos-node's (the telemetry module,
    // whose step asks for its links alone), and what is asked here is
    // whether this module needs them.
    let asked = |source: common::Case<'_>, package: &str| {
        let sandbox = Recording::default();
        common::build_case(source, &sandbox);
        let asked = sandbox.installs();
        asked
            .iter()
            .filter(|step| {
                !step.iter().all(|word| {
                    atomos_modules::setup::LINKS.contains(&word.as_str())
                        || atomos_modules::telemetry::LINKS.contains(&word.as_str())
                })
            })
            .find(|step| step.iter().any(|word| word == "libssl3t64"))
            .is_some_and(|step| step.contains(&package.to_owned()))
    };
    for source in [BEHIND, KEYED] {
        assert!(
            asked(source, "libssl3t64"),
            "the program is linked against it"
        );
        // dyndns2 and address_from speak HTTPS, and RFC 2136 DNS over TLS:
        // every server is checked against the machine's trust store.
        assert!(
            asked(source, "ca-certificates"),
            "every server it asks over TLS is checked against them"
        );
    }
}

#[test]
fn a_machine_that_keeps_no_domain_has_none_of_it() {
    let image = common::build_case(
        (
            "networks:\n  - name: uplink\n    internet: exposed\n",
            "networks:\n  - network: uplink\n",
        ),
        &Recording::default(),
    );
    assert!(!image.exists(SETTINGS));
    assert!(!image.exists(&format!("/etc/systemd/system/{UNIT}")));
    assert!(!image.exists("/etc/atomos/credentials.d/dyndns"));
}

#[test]
fn under_a_vault_a_tpm_opens_it_is_written_and_claimed_as_under_any_other() {
    // An installation whose vault its TPM opens at boot (decision 0258): the
    // keyring gives the program its secret as under any other way.
    let machine = format!(
        "target: installation\n{}",
        KEYED.1.replace("unlock: passphrase", "unlock: tpm")
    );
    let source = (KEYED.0, machine.as_str());
    let image = common::build_case(source, &Recording::default());
    assert!(image.exists(SETTINGS));
    assert!(image.exists(&format!("/etc/systemd/system/{UNIT}")));
    assert!(image.exists("/etc/atomos/credentials.d/dyndns"));
    let config = common::assembled_case(source);
    let claims = expectations::derive(&config);
    let of_it: Vec<&expectations::Expectation> = claims
        .iter()
        .filter(|claim| claim.id.starts_with("dyndns:") || claim.id.ends_with(UNIT))
        .collect();
    assert!(of_it.len() >= 6, "{of_it:?}");
    for claim in of_it {
        assert!(
            !matches!(claim.check, Check::Unbuilt { .. }),
            "{} is said to be not built",
            claim.id
        );
    }
    // And a provider for a test to stand for.
    assert!(
        expectations::wire::world(&config)
            .lines()
            .any(|line| line.starts_with("dyndns"))
    );
}

#[test]
fn a_step_the_planner_does_not_write_is_refused_with_its_reason() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;
    let sandbox = Recording::default();
    let mut image = common::image();
    let written = atomos_modulekit::written::Written::default();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &written,
    };
    // The settings the program's own writer wrote, and the vault's entry:
    // what the planner puts in every step that keeps a domain.
    let step = Step::new(
        atomos_modules::dyndns::ID,
        "Keep a domain",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with(
        "settings",
        "protocol rfc2136\nserver ns1.example.net\nkey_name k\ndomain office.example.com\n\
         interface uplink\n",
    )
    .with("entry", "tsig");
    for missing in ["settings", "entry"] {
        let mut without = step.clone();
        without.inputs.remove(missing);
        let refused = atomos_modules::dyndns::Dyndns
            .run(&without, &mut build)
            .expect_err("refused");
        assert!(
            refused.to_string().contains(&format!(
                "a step with no {missing} in it, which the planner does not produce"
            )),
            "{}",
            atomos_error::said(&refused)
        );
    }
    // Settings the program would refuse, which the planner's writer never
    // writes: refused with the program's own reason.
    let unread = Step::new(
        atomos_modules::dyndns::ID,
        "Keep a domain",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("settings", "protocol nsupdate\nserver ns1.example.net\n")
    .with("entry", "tsig");
    let refused = atomos_modules::dyndns::Dyndns
        .run(&unread, &mut build)
        .expect_err("refused");
    assert_eq!(
        refused.to_string(),
        format!(
            "dyndns: a step whose settings do not read, which the planner does not produce: \
             {}, line 1: \"nsupdate\" is no protocol",
            atomos_dyndns::settings::FILE
        )
    );
}

#[test]
fn a_block_without_a_way_to_the_address_plans_nothing() {
    // The schema refuses it (`address_from` or an exposed network); a
    // configuration made in a program without its reader is planned as no
    // record kept, never as a unit with nothing to keep it by. Partition:
    // the lack, beside the whole block's two steps.
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::Legacy as _;
    let planned = |config: &atomos_config::schema::Config| {
        atomos_modules::dyndns::Dyndns
            .steps(config, &Generated::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .len()
    };
    let behind = common::assembled_case(BEHIND);
    assert_eq!(planned(&behind), 2);
    let mut nowhere = behind;
    nowhere.dyndns.as_mut().expect("the block").address_from = None;
    assert_eq!(planned(&nowhere), 0);
}

/// What the module answers to its own step for `source`, run on `image`.
fn own_step_answered(
    source: common::Case<'_>,
    mut image: atomos_modulekit::rootfs::Rootfs,
) -> Result<(), atomos_modulekit::module::Error> {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::Legacy as _;
    let config = common::assembled_case(source);
    let steps = atomos_modules::dyndns::Dyndns
        .steps(&config, &Generated::default())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let step = steps
        .iter()
        .find(|step| step.installs.is_empty())
        .expect("the program's own step");
    atomos_modules::dyndns::Dyndns.run(
        step,
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::written::Written::default(),
        },
    )
}

#[test]
fn a_file_the_tree_cannot_hold_fails_the_build_by_what_was_being_written() {
    // Partition of where the tree refuses: /etc/atomos, where the settings
    // go, and the keyring's table's directory, each a file. Oracle: the
    // module's contract, the tree's error under what was being written.
    let mut image = common::image();
    image
        .write("/etc/atomos", b"a file\n", 0o644)
        .expect("written");
    let refused = own_step_answered(KEYED, image).expect_err("no /etc/atomos");
    assert_eq!(
        refused.to_string(),
        format!("{}: writing {SETTINGS}", atomos_modules::systemfile::ID)
    );

    let mut image = common::image();
    image
        .write("/etc/atomos/credentials.d", b"a file\n", 0o644)
        .expect("written");
    let refused = own_step_answered(KEYED, image).expect_err("no table's directory");
    assert_eq!(
        refused.to_string(),
        "dyndns: its part of the keyring's table"
    );
    assert!(
        own_step_answered(KEYED, common::image()).is_ok(),
        "and on an image that holds them"
    );
}

/// Verifies: a public network whose name is no interface's -- `all`, which
/// the kernel reserves for every interface's settings -- is refused by
/// name, never written for the program to read. Technique: error guessing
/// on the network's name. Oracle: the one reader of a network card's name,
/// as the program reads its settings.
#[test]
fn a_public_network_whose_name_is_no_interface_s_is_refused_by_name() {
    use atomos_modulekit::module::Legacy as _;

    let mut config = common::assembled_case(KEYED);
    for network in &mut config.networks {
        if network.name.value == "uplink" {
            network.name.value = "all".to_owned();
        }
    }
    let refused = atomos_modules::dyndns::Dyndns
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains(
            "\"all\", the network the address is kept for, is no interface's name: `all`"
        ),
        "{said}"
    );
}
