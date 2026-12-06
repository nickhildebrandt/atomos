// SPDX-License-Identifier: Apache-2.0

//! `dyndns` (Q-135): what the build writes for `atomos-dyndns`, run against
//! an in-memory image with a stand-in for the sandbox -- and read back by the
//! program's own reader, so that what the build writes is what the program
//! reads, and what the program then says is what the machine's claims ask.
//! Whether the record is kept is the prober's question, on a booted machine.

mod base;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::expectations::{self, Breaker, Check};
use atomos_config::parse;
use atomos_config::schema::dyndns::{CREDENTIAL, PROGRAM, SETTINGS, UNIT};
use atomos_config::schema::vault::GIVE;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Rootfs, Sources};

/// A sandbox that installs nothing and remembers what it was asked for, each
/// step's words apart.
#[derive(Default)]
struct Recording {
    asked: Mutex<Vec<Vec<String>>>,
}

impl Sandbox for Recording {
    fn run(
        &self,
        _: &mut Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        self.asked
            .lock()
            .expect("nothing else holds it")
            .push(commands.iter().flatten().cloned().collect());
        Ok(())
    }
}

fn build(source: &str, sandbox: &Recording) -> Rootfs {
    let config = parse("dyndns.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        sandbox,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

fn text(image: &Rootfs, path: &str) -> String {
    String::from_utf8(
        image
            .read(path)
            .unwrap_or_else(|| panic!("{path} is written"))
            .to_vec(),
    )
    .expect("text")
}

/// A gateway that keeps its domain by RFC 2136, its address its public
/// network's own.
const KEYED: &str = "name: gw\ndomain: office.example.com\nnetworks:\n  - name: uplink\n    \
     role: consumer\n    address: dhcp\n    public: true\nvault:\n  unlock: passphrase\n\
     dyndns:\n  protocol: rfc2136\n  server: ns1.example.net:5353\n  \
     key_name: office-update.example.net\n  key: vault:tsig\n";

/// One behind somebody else's NAT that keeps it by dyndns2, asking where its
/// address is every ten minutes.
const BEHIND: &str = "name: gw\ndomain: office.example.com\nnetworks:\n  - name: lan\n    \
     role: consumer\n    address: dhcp\nvault:\n  unlock: passphrase\n\
     dyndns:\n  protocol: dyndns2\n  server: https://dyndns.example.net/nic/update\n  \
     username: office\n  password: vault:dyndns\n  address_from: https://checkip.example.net\n  \
     every: 10min\n";

#[test]
fn the_program_and_the_build_agree_on_every_name() {
    assert_eq!(SETTINGS, atomos_dyndns::settings::FILE);
    assert_eq!(CREDENTIAL, atomos_dyndns::CREDENTIAL);
}

#[test]
fn what_the_build_writes_is_what_the_program_reads_and_says() {
    for source in [KEYED, BEHIND] {
        let image = build(source, &Recording::default());
        let read = atomos_dyndns::settings::read(&text(&image, SETTINGS))
            .unwrap_or_else(|why| panic!("the program reads its settings: {why}"));
        let said = read.said();
        // Every claim the configuration makes of what the program read is
        // in what it says it read.
        let config = parse("dyndns.yaml", source).expect("parses");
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
    let image = build(KEYED, &Recording::default());
    let read = atomos_dyndns::settings::read(&text(&image, SETTINGS)).expect("read");
    let config = parse("dyndns.yaml", KEYED).expect("parses");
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
        argv[2].contains(&format!("grep -qxF \"{line}\"")),
        "{line:?} in {argv:?}"
    );
    // Behind somebody else's NAT the address is the prober's to say.
    let behind = parse("dyndns.yaml", BEHIND).expect("parses");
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
        let config = parse("dyndns.yaml", source).expect("parses");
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
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            panic!("{claim:?}");
        };
        let said = format!(
            "atomos-dyndns: {}",
            atomos_dyndns::kept("office.example.com", "192.0.2.200")
        );
        assert!(breaks.contains(&format!("grep -qxF '{said}'")), "{breaks}");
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
    let behind = build(BEHIND, &Recording::default());
    let said = atomos_dyndns::settings::read(&text(&behind, SETTINGS))
        .expect("read")
        .said();
    let keyed = parse("dyndns.yaml", KEYED).expect("parses");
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
    let image = build(KEYED, &Recording::default());
    let unit = text(&image, &format!("/etc/systemd/system/{UNIT}"));
    for line in [
        format!("ExecStart={PROGRAM}"),
        format!("LoadCredential={CREDENTIAL}:{GIVE}"),
        "DynamicUser=yes".to_owned(),
        // The provider, and the kernel's announcements of the interface.
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK".to_owned(),
        // Once the provider's name can be asked, found in a booted machine
        // whose first update failed for a resolver that was not up yet.
        "After=network-online.target nss-lookup.target atomos-keyring.service".to_owned(),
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
        &build(BEHIND, &Recording::default()),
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
    let keyed = build(KEYED, &Recording::default());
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
fn openssl_comes_always_and_certificates_with_https_alone() {
    // Whether the program then starts -- every library it needs in the image
    // -- the build checks of the binary it puts there, and the booted machine
    // runs it; this is the half the module decides.
    // What the step that installs the program's library asked for: every
    // image has the authorities for its clock's sake (the time module), and
    // what is asked here is whether this module needs them.
    let asked = |source: &str, package: &str| {
        let sandbox = Recording::default();
        build(source, &sandbox);
        let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
        asked
            .iter()
            .find(|step| step.iter().any(|word| word == "libssl3t64"))
            .is_some_and(|step| step.contains(&package.to_owned()))
    };
    for source in [BEHIND, KEYED] {
        assert!(
            asked(source, "libssl3t64"),
            "the program is linked against it"
        );
    }
    assert!(
        asked(BEHIND, "ca-certificates"),
        "dyndns2 and address_from speak HTTPS"
    );
    assert!(
        !asked(KEYED, "ca-certificates"),
        "TSIG is all the trust RFC 2136 needs"
    );
}

#[test]
fn a_machine_that_keeps_no_domain_has_none_of_it() {
    let image = build(
        "name: gw\nnetworks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
         public: true\n",
        &Recording::default(),
    );
    assert!(!image.exists(SETTINGS));
    assert!(!image.exists(&format!("/etc/systemd/system/{UNIT}")));
    assert!(!image.exists("/etc/atomos/credentials.d/dyndns"));
}

#[test]
fn under_a_vault_a_tpm_opens_none_of_it_is_written_and_it_is_said_to_be_not_built() {
    // An installation, whose vault the installer seals to its TPM: not
    // opened at boot until the installer is built, so nothing would give
    // the program its secret.
    let source = KEYED.replace("unlock: passphrase", "unlock: tpm").replacen(
        "name: gw\n",
        "name: gw\ntarget: installation\n",
        1,
    );
    let image = build(&source, &Recording::default());
    assert!(!image.exists(SETTINGS));
    assert!(!image.exists(&format!("/etc/systemd/system/{UNIT}")));
    assert!(!image.exists("/etc/atomos/credentials.d/dyndns"));
    // Each of its claims, and that it runs confined, said to be not built --
    // and no provider for a test to stand for.
    let config = parse("dyndns.yaml", &source).expect("the fixture parses");
    let claims = expectations::derive(&config);
    let of_it: Vec<&expectations::Expectation> = claims
        .iter()
        .filter(|claim| claim.id.starts_with("dyndns:") || claim.id.ends_with(UNIT))
        .collect();
    assert!(of_it.len() >= 6, "{of_it:?}");
    for claim in of_it {
        assert!(
            matches!(claim.check, Check::Unbuilt { .. }),
            "{} is asked as if it were built",
            claim.id
        );
    }
    let provider = |config: &atomos_config::Config| {
        expectations::wire::world(config)
            .lines()
            .any(|line| line.starts_with("dyndns"))
    };
    assert!(!provider(&config));
    // Where the vault opens at boot, there is one.
    assert!(provider(
        &parse("dyndns.yaml", KEYED).expect("the fixture parses")
    ));
}

#[test]
fn a_step_that_does_not_say_where_the_address_comes_from_is_refused() {
    use atomos_modulekit::{Build, Module as _, Step};
    let sandbox = Recording::default();
    let mut image = base::image();
    let written = atomos_modulekit::Written::default();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &written,
        images: &atomos_modulekit::images::NoImages,
        builds: &atomos_modulekit::builds::NoBuilds,
    };
    let step = Step::new(
        atomos_modules::dyndns::ID,
        "Keep a domain",
        atomos_modulekit::Limit::minutes(1),
    )
    .with("protocol", "rfc2136")
    .with("server", "ns1.example.net")
    .with("account", "k")
    .with("entry", "tsig")
    .with("domain", "office.example.com");
    let refused = atomos_modules::dyndns::Dyndns
        .run(&step, &mut build)
        .expect_err("nowhere to learn the address");
    assert!(refused.to_string().contains("nowhere"), "{refused}");
    let other = step.with("protocol", "dyndns3").with("interface", "uplink");
    let refused = atomos_modules::dyndns::Dyndns
        .run(&other, &mut build)
        .expect_err("no such protocol");
    assert!(refused.to_string().contains("dyndns3"), "{refused}");
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_unit_under_its_ceiling() {
    // The ceiling the booted machine is held to
    // (`hardening:confined/atomos-dyndns.service`), asked of both shapes the
    // unit takes: watching the interface over netlink, and not.
    use atomos_config::expectations::DYNDNS_EXPOSURE;
    for (name, source) in [("keyed", KEYED), ("behind", BEHIND)] {
        let image = build(source, &Recording::default());
        let root =
            std::env::temp_dir().join(format!("atomos-dyndns-unit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let units = root.join("etc/systemd/system");
        std::fs::create_dir_all(&units).expect("made");
        std::fs::write(
            units.join(UNIT),
            text(&image, &format!("/etc/systemd/system/{UNIT}")),
        )
        .expect("the unit");
        let program = root.join(&PROGRAM[1..]);
        std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
        std::fs::write(&program, b"").expect("the program");
        let out = std::process::Command::new("systemd-analyze")
            .arg("security")
            .arg("--offline=true")
            .arg(format!("--root={}", root.display()))
            .arg(format!("--threshold={DYNDNS_EXPOSURE}"))
            .arg(UNIT)
            .env("LANG", "C")
            .output()
            .expect("systemd-analyze runs");
        let _ = std::fs::remove_dir_all(&root);
        let said = String::from_utf8_lossy(&out.stdout);
        let score = said
            .lines()
            .find(|line| line.contains("Overall exposure level"))
            .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
        assert!(
            out.status.success(),
            "{name}: over {DYNDNS_EXPOSURE}: {score}"
        );
        eprintln!("{name}: {score}");
    }
}
