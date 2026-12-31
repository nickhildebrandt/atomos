// SPDX-License-Identifier: Apache-2.0

//! Who backs up where (Q-454, decision 0058): a pool that `holds: [backups]`
//! makes its machine its site's hub, which pulls every single machine of the
//! site with a pool -- derived, never written -- the project's `backup` says
//! how often, and its `retention` how long (the owner's answer of 2026-12-22
//! to evening item 15.3).

mod common;

use atomos_config::error::Error;
use atomos_config::expectations::Breaker;
use atomos_config::expectations::fresh_run;
use atomos_config::project;
use atomos_config::schema::Config;
use atomos_config::schema::backup::{
    Source, host_entry, pull_entry, pull_unit, restore_entry, signer_entry, snapshot_unit,
};
use atomos_config::schema::units::Duration;
use atomos_test_world::answer::Outcome;

use common::places::written;

/// A project of one site: a hub, `keeper`, a machine it pulls, `files`, a
/// class, `desks`, and `blocks` -- the project's `backup`, say -- before
/// its machines.
fn site_project(blocks: &str) -> String {
    format!(
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  - \
         name: lan\n    range: 192.168.10.0/24\n    internet: none\n{blocks}machines:\n  - name: \
         keeper\n    instances: one\n  - name: files\n    instances: one\n  - name: desks\n    \
         instances: many\n"
    )
}

/// A machine's file: on `lan` at `address`, its vault opened as `unlock` --
/// none where that is empty --
/// and a pool `data` -- encrypted unless `plain` -- with `extra` after its
/// datasets.
fn file(address: &str, unlock: &str, plain: bool, extra: &str) -> String {
    let encrypted = if plain { "" } else { "    encrypted: true\n" };
    let vault = if unlock.is_empty() {
        String::new()
    } else {
        format!("vault:\n  unlock: {unlock}\n")
    };
    format!(
        "networks:\n  - network: lan\n    address: {address}\n{vault}pools:\n  \
         - name: data\n    disks: 1\n{encrypted}    datasets:\n      - name: \
         srv\n        path: /srv\n{extra}"
    )
}

/// The hub's file: its pool holds the backups.
fn keeper() -> String {
    file(
        "192.168.10.2",
        "passphrase",
        false,
        "    holds: [backups]\n",
    )
}

/// The machine it pulls.
fn files() -> String {
    file("192.168.10.20", "passphrase", false, "")
}

/// Every machine of `project_source`, each read from its text in
/// `sources` -- empty where it is not there -- and assembled.
fn site_assembled(project_source: &str, sources: &[(&str, &str)]) -> Result<Vec<Config>, Error> {
    atomos_config::recommended::by_name(project_source, sources)
}

/// The machine named `name` of `machines`.
fn machine_named<'a>(machines: &'a [Config], name: &str) -> &'a Config {
    machines
        .iter()
        .find(|config| config.name.value == name)
        .unwrap_or_else(|| panic!("no machine {name}"))
}

/// The refusal `result` is: its field and its problem.
fn refusal_said<T: std::fmt::Debug>(result: Result<T, Error>) -> (String, String) {
    match result {
        Err(Error::Invalid(invalid)) => (invalid.field, invalid.problem),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn a_pool_that_holds_the_backups_makes_its_machine_the_hub_that_pulls_its_site() {
    let keeper = keeper();
    let files = files();
    let machines = site_assembled(&site_project(""), &[("keeper", &keeper), ("files", &files)])
        .expect("the project assembles");
    // The machine pulled: by the hub, at the hub's address on their network,
    // every day, kept for ninety, unless the project says otherwise.
    let sent = machine_named(&machines, "files")
        .backup
        .as_ref()
        .expect("backed up");
    let hub = sent.to.as_ref().expect("to a hub");
    assert_eq!(
        (hub.name.as_str(), hub.address.as_str()),
        ("keeper", "192.168.10.2")
    );
    assert_eq!(
        (
            sent.schedule.days(),
            sent.keep,
            sent.schedule.snapshot().on_calendar().as_str()
        ),
        (1, 90, "*-*-* 00:00:00 UTC")
    );
    assert!(sent.holding.is_none());
    // The hub: what it holds, and whom it pulls, at which address -- a class
    // never, and its own data never to itself.
    let held = machine_named(&machines, "keeper")
        .backup
        .as_ref()
        .expect("a hub");
    assert!(held.to.is_none(), "a hub's own data never goes to itself");
    let holding = held.holding.as_ref().expect("holding");
    assert_eq!(holding.pool, "data");
    assert_eq!(
        holding.sources,
        [Source {
            name: "files".to_owned(),
            account: "atomos-receive-1".to_owned(),
            address: "192.168.10.20".to_owned(),
            network: "lan".to_owned(),
            pools: vec!["data".to_owned()],
            // Each dataset its backup takes, from its own configuration.
            datasets: machine_named(&machines, "files")
                .backed_up("data")
                .into_iter()
                .map(|(name, _)| format!("data/{name}"))
                .collect(),
            host_key: None,
            key: None,
        }]
    );
    assert!(
        holding.sources[0]
            .datasets
            .contains(&"data/atomos-journal".to_owned()),
        "{:?}",
        holding.sources[0].datasets
    );
    assert!(
        machine_named(&machines, "desks").backup.is_none(),
        "a class is not pulled"
    );
    // The keys each machine's units are given: atomos's own entries, which
    // the build makes where the vault lacks them.
    let entries = |config: &Config| -> Vec<String> {
        config
            .references()
            .iter()
            .map(|reference| reference.entry.to_string())
            .collect()
    };
    assert_eq!(
        entries(machine_named(&machines, "files")),
        [
            host_entry("files"),
            restore_entry("files"),
            signer_entry("files")
        ]
    );
    assert_eq!(
        entries(machine_named(&machines, "keeper")),
        [host_entry("keeper"), pull_entry("keeper")]
    );
    // Said among the decisions, each with its reason.
    let decided: Vec<String> = atomos_config::decisions::derive(machine_named(&machines, "files"))
        .into_iter()
        .filter(|decision| decision.about == "backup")
        .map(|decision| decision.decided)
        .collect();
    assert_eq!(
        decided,
        ["pulled by keeper every 1 d, as ZFS raw sends of its encrypted pools; kept there 90 d"]
    );
    let decided: Vec<String> = atomos_config::decisions::derive(machine_named(&machines, "keeper"))
        .into_iter()
        .filter(|decision| decision.about == "backup")
        .map(|decision| decision.decided)
        .collect();
    assert_eq!(
        decided,
        ["the pool data holds the site's backups, pulled from files"]
    );
}

/// Verifies: REQ-CONFIG-728, REQ-CONFIG-104. Technique: state. Oracle: specification.
#[test]
fn the_project_s_backup_says_how_often_and_its_retention_how_long() {
    // The backups' days have one home each: `backup.every`, and the
    // backups' period beside decision 0160's classes in the project's
    // `retention` (evening item 15.3), which is what the hub keeps by.
    // Technique: state -- both written, each alone; oracle: the written
    // lines.
    let keeper = keeper();
    let files = files();
    let machines = site_assembled(
        &site_project("backup:\n  every: 7d\nretention:\n  backups: 365d\n"),
        &[("keeper", &keeper), ("files", &files)],
    )
    .expect("the project assembles");
    let sent = machine_named(&machines, "files")
        .backup
        .as_ref()
        .expect("backed up");
    assert_eq!(
        (
            sent.schedule.days(),
            sent.keep,
            sent.schedule.snapshot().on_calendar().as_str()
        ),
        (7, 365, "Mon *-*-* 00:00:00 UTC")
    );
    assert_eq!((sent.every_at.line, sent.keep_at.line), (10, 12));
    // The hub keeps by the same line.
    let held = machine_named(&machines, "keeper")
        .backup
        .as_ref()
        .expect("a hub");
    assert_eq!((held.keep, held.keep_at.line), (365, 12));
    // Either written alone, the tests' helper writes the other as atomos
    // recommends it, and the one written is kept.
    for (written, said) in [
        ("backup:\n  every: 7d\n", (7, 90)),
        ("retention:\n  backups: 365d\n", (1, 365)),
    ] {
        let machines = site_assembled(
            &site_project(written),
            &[("keeper", &keeper), ("files", &files)],
        )
        .expect("the project assembles");
        let sent = machine_named(&machines, "files")
            .backup
            .as_ref()
            .expect("backed up");
        assert_eq!((sent.schedule.days(), sent.keep), said, "{written}");
    }
}

/// Verifies: REQ-BACKUP-213. Technique: partition. Oracle: specification
/// -- the assembly takes the backup's schedule from the one check
/// `validate` runs (`schema::backup::scheduled`), so a project whose
/// `backup.every` is no interval a timer can say is refused at that field
/// where it is assembled too: `assemble_every` takes any project, one
/// changed after its check among them, and no machine is told a backup on
/// such an interval.
#[test]
fn an_interval_no_timer_can_say_is_refused_where_the_project_is_assembled() {
    let mut read = project::read(
        project::FILE,
        &site_project("backup:\n  every: 7d\nretention:\n  backups: 365d\n"),
    )
    .expect("the project reads");
    let mut files: Vec<_> = read
        .machines
        .iter()
        .zip([keeper(), files(), String::new()])
        .enumerate()
        .map(|(index, (entry, text))| {
            let file = project::image(&entry.file(), &text).expect("the machine reads");
            (index, entry.file(), file)
        })
        .collect();
    atomos_config::recommended::fill(&mut read, project::FILE, &mut files)
        .expect("every other choice written as recommended");
    let settings = &mut read.backup.as_mut().expect("its backup").value;
    let written = settings.every.as_ref().expect("its interval").defined;
    settings.every = Some(atomos_yaml::Spanned::new(Duration::of_days(31), written));
    let machines = files
        .into_iter()
        .map(|(index, path, file)| (&read.machines[index], path, file))
        .collect();
    assert_eq!(
        refusal_said(project::assemble_every(&read, project::FILE, machines)),
        (
            "backup.every".to_owned(),
            "not an interval a backup is made at".to_owned()
        )
    );
}

/// Verifies: REQ-CONFIG-728. Technique: boundary. Oracle: specification.
#[test]
fn an_interval_or_a_keeping_that_is_no_whole_days_in_bounds_is_refused() {
    // Boundary values of both periods: `every` from 1d to 30d, the backups'
    // from `every`'s days -- a day where it is not written -- to 3650d, each
    // in whole days. Technique: boundary values; oracle: the bounds the
    // backup's own text states (a hub keeping less than the time to the
    // next backup holds none in between).
    for (written, field) in [
        ("backup:\n  every: 12h", "backup.every"),
        ("backup:\n  every: 31d", "backup.every"),
        (
            "backup:\n  every: 7d\nretention:\n  backups: 6d",
            "retention.backups",
        ),
        ("retention:\n  backups: 3651d", "retention.backups"),
        ("retention:\n  backups: 36h", "retention.backups"),
    ] {
        let source = site_project(&format!("{written}\n"));
        assert_eq!(
            refusal_said(project::read(project::FILE, &source)).0,
            field,
            "{written}"
        );
    }
    for taken in [
        "backup:\n  every: 1d",
        "backup:\n  every: 30d",
        "backup:\n  every: 7d\nretention:\n  backups: 7d",
        "retention:\n  backups: 1d",
        "backup:\n  every: 30d\nretention:\n  backups: 3650d",
    ] {
        let source = site_project(&format!("{taken}\n"));
        assert!(
            project::read(project::FILE, &source).is_ok(),
            "{taken} refused"
        );
    }
}

/// Verifies: REQ-CONFIG-729. Technique: decision-table. Oracle: specification.
///
/// The coordinator's ruling of 2026-12-31 on decision 0160: until the hub
/// ages each dataset by its class (roadmap M10.12), a short security
/// evidence's warning says where the hub keeps a machine's journal longer,
/// with the days -- on a machine pulled, while the hub keeps longer, and
/// never on the hub, whose own data never goes to itself -- and the one
/// acknowledgement still answers every machine.
#[test]
fn a_short_security_evidence_says_where_the_hub_keeps_the_journal_s_copies_longer() {
    let keeper = keeper();
    let files = files();
    let warned = |backups: u64| {
        let machines = site_assembled(
            &site_project(&format!(
                "backup:\n  every: 1d\nretention:\n  security_evidence: 30d\n  backups: \
                 {backups}d\n"
            )),
            &[("keeper", &keeper), ("files", &files)],
        )
        .expect("the project assembles");
        ["files", "keeper"].map(|name| {
            atomos_config::caveats::derive(machine_named(&machines, name))
                .into_iter()
                .find(|warning| warning.id() == "security-evidence-kept-short")
                .unwrap_or_else(|| panic!("{name} warned"))
        })
    };
    let [pulled, hub] = warned(90);
    for words in [
        "the backup server keeps its copies of this machine's journal for 90d",
        "retention.backups, line 13 of its file",
        "60 days longer",
        "roadmap M10.12",
    ] {
        assert!(
            pulled.text.contains(words),
            "{words} not in {}",
            pulled.text
        );
    }
    assert!(!hub.text.contains("backup server"), "{}", hub.text);
    // One acknowledgement answers both: the facts are the project's.
    assert!(pulled.digest().is_some());
    assert_eq!(pulled.digest(), hub.digest());
    // Kept no longer than the evidence -- the same days, or fewer -- the
    // hub's copies go with it, and nothing more is said.
    for backups in [30, 7] {
        let [pulled, _] = warned(backups);
        assert!(!pulled.text.contains("backup server"), "{}", pulled.text);
    }
}

/// Verifies: REQ-CONFIG-729. Technique: state-transition. Oracle: specification.
///
/// An acknowledgement answers the facts it was given for (warnings.rs: a
/// change of the facts lapses every one): given while the hub keeps
/// backups no longer than the security evidence, it lapses once the hub
/// keeps them longer -- a month's agreement never covers a year -- on
/// every machine alike, and stands while they stay no longer. Its breaker:
/// the facts without the backups' days.
#[test]
fn an_acknowledgement_of_a_short_evidence_lapses_once_the_hub_keeps_the_journal_longer() {
    const KEPT_SHORT: &str = "security-evidence-kept-short";
    let keeper = keeper();
    let files = files();
    let project = |backups: u64, acknowledge: &str| {
        site_project(&format!(
            "backup:\n  every: 1d\nretention:\n  security_evidence: 30d\n  backups: \
             {backups}d\n{acknowledge}"
        ))
    };
    let machines = |source: &str| {
        site_assembled(source, &[("keeper", &keeper), ("files", &files)])
            .expect("the project assembles")
    };
    // The digest the warning asks for while the hub keeps a month.
    let digest =
        atomos_config::caveats::derive(machine_named(&machines(&project(30, "")), "files"))
            .into_iter()
            .find(|warning| warning.id() == KEPT_SHORT)
            .and_then(|warning| warning.digest())
            .expect("warned, with facts");
    let acknowledge = format!(
        "acknowledge:\n  - warning: {KEPT_SHORT}\n    digest: {digest}\n    because: the works \
         agreement keeps the journal for a month\n"
    );
    let held = |backups: u64| {
        let read = machines(&project(backups, &acknowledge));
        ["files", "keeper"].map(|name| {
            match atomos_config::warnings::acknowledged(
                &format!("{name}.atomos.yaml"),
                &machine_named(&read, name).clone().into(),
            ) {
                Ok(()) => false,
                Err(Error::Unacknowledged(unacknowledged)) => unacknowledged
                    .findings
                    .iter()
                    .any(|stopped| stopped.warning.id() == KEPT_SHORT),
                Err(other) => panic!("{other:?}"),
            }
        })
    };
    assert_eq!(held(30), [false, false], "acknowledged as given");
    assert_eq!(held(7), [false, false], "the hub keeps no longer");
    assert_eq!(held(90), [true, true], "the hub keeps the journal longer");
}

/// Verifies: REQ-CONFIG-728. Technique: state. Oracle: specification.
#[test]
fn a_keeping_written_in_the_backup_is_refused_at_its_line_with_its_home() {
    // Decision 0082: the backups' days moved to the project's `retention`
    // (evening item 15.3), and the old spelling is refused as the file is
    // read, at its key, naming the decisions and the home -- never read as
    // the new one. Technique: state -- the removed key beside `every` and
    // alone; oracle: the removal's text.
    for (written, line) in [
        ("backup:\n  every: 1d\n  keep: 90d\n", 11),
        ("backup:\n  keep: 90d\n", 10),
    ] {
        let Err(Error::Parse {
            location, message, ..
        }) = project::read(project::FILE, &site_project(written))
        else {
            panic!("{written:?} taken");
        };
        assert_eq!(location.map(|at| at.line), Some(line), "{message}");
        for words in [
            "backup.keep is no key any more",
            "`retention: { backups: 90d }` in atomos.project.yaml",
            "decision 0160",
            "evening item 15.3",
            "decision 0082",
        ] {
            assert!(message.contains(words), "{words} not in {message}");
        }
    }
}

/// Verifies: REQ-CONFIG-728. Technique: partition. Oracle: specification.
#[test]
fn the_settings_of_a_backup_no_pool_holds_are_refused() {
    let files = files();
    let other = file("192.168.10.3", "passphrase", false, "");
    let (field, problem) = refusal_said(site_assembled(
        &site_project("backup:\n  every: 7d\n"),
        &[("keeper", &other), ("files", &files)],
    ));
    assert_eq!(
        (field.as_str(), problem.as_str()),
        ("backup", "the settings of a backup no machine holds")
    );
    // The backups' period, too, where nothing keeps backups by it.
    let (field, problem) = refusal_said(site_assembled(
        &site_project("retention:\n  backups: 90d\n"),
        &[("keeper", &other), ("files", &files)],
    ));
    assert_eq!(
        (field.as_str(), problem.as_str()),
        ("retention.backups", "a period for backups no machine holds")
    );
    // And without them, nobody is backed up, and nothing is refused.
    let machines =
        site_assembled(&site_project(""), &[("files", &files)]).expect("the project assembles");
    assert!(machines.iter().all(|config| config.backup.is_none()));
}

#[test]
fn a_class_s_data_no_hub_pulls_is_said_as_what_a_device_lost_takes() {
    // The hub pulls `files`, and never `desks`, a class: its devices have no
    // fixed address it reaches them at, and nothing else copies their pools
    // -- so a class's finding says what a device lost takes, the homes its
    // pools hold by their paths, and names no act (D-20261229-1348-3).
    let said = |people: &str, datasets: &str| {
        let desks = format!(
            "{people}{}",
            file("dhcp", "passphrase", false, datasets).replace("    address: dhcp\n", "")
        );
        let machines = site_assembled(
            &site_project(""),
            &[
                ("keeper", &keeper()),
                ("files", &files()),
                ("desks", &desks),
            ],
        )
        .expect("the project assembles");
        let lost = |name: &str| {
            atomos_config::caveats::derive(machine_named(&machines, name))
                .into_iter()
                .find(|warning| warning.id() == "data-without-backup")
                .map(|warning| {
                    (
                        warning.text.clone(),
                        warning.facts.clone(),
                        warning.digest(),
                    )
                })
        };
        assert_eq!(lost("files"), None, "pulled by its hub");
        lost("desks").expect("raised for the class")
    };
    let class = |among: &str| {
        format!(
            "it keeps the pool data, and nothing backs it up: a disk lost, a theft, a mistake or \
             ransomware takes what is on it for good -- this is a class, whose devices no hub \
             pulls, as they have no fixed address a hub reaches them at: nothing holds a copy of \
             a device's pools, and a device lost takes what they hold{among}"
        )
    };
    let person =
        |name: &str| format!("  - name: {name}\n    shell: /bin/bash\n    service: false\n");
    let (homeless, facts, digest) = said("", "");
    assert_eq!(homeless, class(""));
    // The class's clause is the one `atomos restore` says too.
    assert!(
        homeless.contains(&format!(
            "this is a class, {}:",
            atomos_config::risk::CLASS_UNPULLED
        )),
        "{homeless}"
    );
    // The homes its pools hold, by their paths: a dataset at a home, and
    // one above the homes, which holds each; a service account has none.
    let (a_home, a_home_facts, a_home_digest) = said(
        &format!("users:\n{}", person("team")),
        "      - name: team\n        path: /home/team\n",
    );
    assert_eq!(a_home, class(", the home /home/team too"));
    let (homes, homes_facts, homes_digest) = said(
        &format!(
            "users:\n{}{}  - name: svc\n    service: true\n",
            person("ada"),
            person("team")
        ),
        "      - name: home\n        path: /home\n",
    );
    assert_eq!(homes, class(", the homes /home/ada, /home/team too"));
    // Its facts, and so its digest and every acknowledgement of it, are the
    // pools alone.
    assert_eq!(facts.as_deref(), Some("pools: data; backed up: no"));
    assert_eq!((a_home_facts, homes_facts), (facts.clone(), facts));
    assert_eq!((a_home_digest, homes_digest), (digest.clone(), digest));
}

#[test]
fn a_class_a_second_hub_a_plain_pool_and_a_machine_out_of_reach_are_refused() {
    let keeper = keeper();
    let files = files();
    // A class holds no backups: it has no fixed address.
    let class = file("dhcp", "passphrase", false, "    holds: [backups]\n")
        .replace("    address: dhcp\n", "");
    assert_eq!(
        refusal_said(site_assembled(&site_project(""), &[("desks", &class)])),
        (
            "pools.holds".to_owned(),
            "a class that holds the backups".to_owned()
        )
    );
    // One hub to a site.
    let second = file(
        "192.168.10.20",
        "passphrase",
        false,
        "    holds: [backups]\n",
    );
    assert_eq!(
        refusal_said(site_assembled(
            &site_project(""),
            &[("keeper", &keeper), ("files", &second)]
        ))
        .1,
        "a second pool that holds the backups of one site"
    );
    // A pool a hub pulls is encrypted: it holds ciphertext alone.
    let plain = file("192.168.10.20", "", true, "");
    assert_eq!(
        refusal_said(site_assembled(
            &site_project(""),
            &[("keeper", &keeper), ("files", &plain)]
        )),
        (
            "pools.encrypted".to_owned(),
            "a pool its site's backup hub pulls, and not encrypted".to_owned()
        )
    );
    // A machine the hub reaches on no network at a fixed address.
    let away = files.replace("    address: 192.168.10.20\n", "");
    let unaddressed = away.replace(
        "  - network: lan\n",
        "  - network: lan\n    address: dhcp\n",
    );
    assert_eq!(
        refusal_said(site_assembled(
            &site_project(""),
            &[("keeper", &keeper), ("files", &unaddressed)]
        )),
        (
            "machines.site".to_owned(),
            "a machine its site's backup hub reaches on no network".to_owned()
        )
    );
    // Refused where the project says the machine is of that site: at its
    // `site` where its entry writes one, else -- the project's one site --
    // at its name.
    let refused_at = |project: &str| match site_assembled(
        project,
        &[("keeper", &keeper), ("files", &unaddressed)],
    ) {
        Err(Error::Invalid(invalid)) => invalid.location,
        other => panic!("expected a refusal, got {other:?}"),
    };
    let unsited = site_project("");
    assert_eq!(refused_at(&unsited), written(&unsited, "name:", "files"));
    let sited = unsited.replace(
        "  - name: files\n    instances: one\n",
        "  - name: files\n    instances: one\n    site: berlin\n",
    );
    assert_eq!(refused_at(&sited), written(&sited, "site:", "berlin"));
}

#[test]
fn a_machine_whose_vault_a_tpm_opens_is_pulled_as_every_other_is() {
    // The TPM opens the vault at boot (decision 0258), and with it the
    // backup's keys: the hub pulls the machine, and it claims what one whose
    // passphrase opens its vault claims; on either way the keys are the
    // installation's own (D-20261224-0120), said alike.
    let keeper = keeper();
    let backup_claims = |unlock: &str| {
        let source = file("192.168.10.20", unlock, false, "");
        let machines = site_assembled(
            &site_project(""),
            &[("keeper", &keeper), ("files", &source)],
        )
        .expect("the project assembles");
        let holding = machine_named(&machines, "keeper")
            .backup
            .as_ref()
            .and_then(|backup| backup.holding.as_ref())
            .expect("a hub");
        assert_eq!(holding.sources.len(), 1, "{unlock}: the one it pulls");
        let files = machine_named(&machines, "files");
        // Nothing left unbuilt but its network, bound to no socket, and its
        // journal's seal, which journald no longer makes (Q-439 as amended,
        // M4.123) -- each either way -- and, on every way, the device's own
        // key atomos Setup alone makes (the coordinator's ruling of
        // 2026-12-28). No notice stands for the keys its backups open with,
        // its installation's own on every way (D-20261224-0120): no notice
        // for a part not built (D-20261229-1348-3), the manual's backups
        // page says which key opens a backup and where it lies.
        let unbuilt: Vec<&str> = atomos_config::unbuilt::derive(files)
            .into_iter()
            .map(|part| part.about)
            .collect();
        let staged = format!("vault: unlock: {unlock}");
        assert_eq!(
            unbuilt,
            [
                &["networks"],
                &[staged.as_str()][..],
                &["the journal's seal"]
            ]
            .concat(),
            "{unlock}"
        );
        atomos_config::expectations::derive(files)
            .into_iter()
            .map(|claim| claim.id)
            .filter(|id| id.starts_with("backup:"))
            .collect::<Vec<_>>()
    };
    let sealed = backup_claims("tpm");
    assert!(sealed.contains(&"backup:endpoint".to_owned()), "{sealed:?}");
    assert_eq!(sealed, backup_claims("passphrase"));
}

/// Verifies: REQ-BACKUP-162, REQ-BACKUP-214. Requirement: a restore is
/// claimed only of a pool it has something to put back on -- a dataset of
/// the pool's own key -- and the rest of the backup of every pool.
/// Technique: partition -- a pool of the early key's datasets alone (a
/// router's), beside one of a dataset of its own key.
/// Oracle: specification (REQ-BACKUP-162: a restore never puts back a
/// dataset of the early key).
#[test]
fn a_restore_is_claimed_only_where_the_pool_has_something_to_put_back() {
    let keeper = keeper();
    let router = "networks:\n  - network: lan\n    address: 192.168.10.20\nvault:\n  unlock: \
                  passphrase\npools:\n  - name: data\n    disks: 1\n    encrypted: true\n    \
                  holds: [state]\n  - name: tank\n    disks: 1\n    encrypted: true\n    \
                  datasets:\n      - name: srv\n        path: /srv\n";
    let machines = site_assembled(&site_project(""), &[("keeper", &keeper), ("files", router)])
        .expect("the project assembles");
    let router = machine_named(&machines, "files");
    assert_eq!(router.restored("data"), Vec::<&str>::new());
    assert_eq!(router.restored("tank"), ["srv"]);
    let ids: Vec<String> = atomos_config::expectations::derive(router)
        .into_iter()
        .map(|claim| claim.id)
        .filter(|id| id.starts_with("backup:"))
        .collect();
    assert_eq!(
        ids,
        [
            "backup:endpoint",
            "backup:scheduled/data",
            "backup:snapshotted/data",
            "backup:raw_only/data",
            "backup:headroom/data",
            "backup:scheduled/tank",
            "backup:snapshotted/tank",
            "backup:raw_only/tank",
            "backup:restorable/tank",
            "backup:moment/tank",
            "backup:headroom/tank",
        ]
    );
}

#[test]
fn a_machine_backed_up_and_its_hub_claim_what_each_does() {
    let keeper = keeper();
    let files = files();
    let machines = site_assembled(&site_project(""), &[("keeper", &keeper), ("files", &files)])
        .expect("the project assembles");
    let ids = |name: &str| -> Vec<String> {
        atomos_config::expectations::derive(machine_named(&machines, name))
            .into_iter()
            .map(|claim| claim.id)
            .filter(|id| id.starts_with("backup:"))
            .collect()
    };
    assert_eq!(
        ids("files"),
        [
            "backup:endpoint",
            "backup:scheduled/data",
            "backup:snapshotted/data",
            "backup:raw_only/data",
            "backup:restorable/data",
            "backup:moment/data",
            "backup:headroom/data",
        ]
    );
    let claimed = |name: &str, id: &str| {
        atomos_config::expectations::derive(machine_named(&machines, name))
            .into_iter()
            .find(|claim| claim.id == id)
            .expect("claimed")
    };
    let script = |claim: &atomos_config::expectations::Expectation| match &claim.check {
        atomos_config::expectations::Check::CommandSucceeds { argv } => argv.clone(),
        other => panic!("a script: {other:?}"),
    };
    // The moment asked, as the marker says it -- fetched once the hub, which
    // pulls on its own clock, holds the moment the pool was just
    // snapshotted at, under a timeout of the claim's own; broken by the
    // oldest snapshot handed to the hub under the newest's name, as a hub
    // that renames one would hand it back.
    // Snapshotted by a run of its own, judged by its unit's lines after the
    // cursor the step took once any run its timer began had ended.
    let snapshotted = script(&claimed("files", "backup:snapshotted/data")).join(" ");
    assert!(
        snapshotted.starts_with(&format!(
            "timeout 120 sh -c {} && ",
            fresh_run::started("atomos-backup-snapshot-data.service", 60)
        )) && snapshotted.contains(
            "_SYSTEMD_UNIT=atomos-backup-snapshot-data.service --after-cursor=\"$cursor\""
        ),
        "{snapshotted}"
    );
    let moment = claimed("files", "backup:moment/data");
    let argv = script(&moment);
    // The hub's catching up, the check's run of its own, the lines of
    // three runs and the rest.
    assert_eq!(argv[..2], ["timeout", "510"], "{argv:?}");
    let text = argv.last().expect("a script");
    for needle in [
        "its moment marker names it",
        "systemctl start atomos-backup-snapshot-data.service",
        "systemctl start atomos-restore-fetch-data.service",
        "zfs get -H -o value -s local atomos:restore-moment data/atomos-restore",
        "the hub held no backup of data as of %s within 240 s",
        // Nothing to fetch yet, or an older moment fetched, is waited out;
        // a unit that failed before its program ran is refused, as its
        // result says, though its program's status is 0.
        "status=\"$(systemctl show --property=Result --value atomos-restore-fetch-data.service) \
         $(systemctl show --property=ExecMainStatus --value atomos-restore-fetch-data.service)\"",
        "case $status in 'success '*|'exit-code 75') ;;",
        // A check that refuses says why, in its own word: its own error,
        // waited for, never systemd's that it failed. Its run is one of its
        // own, begun after the fetch (`service-manager run`), its lines read
        // after the cursor the step took; where the step named no run that
        // ended, it said why, and the claim fails at once.
        "{ { step=$(/usr/lib/atomos/atomos-testd service-manager run \
         atomos-restore-check-data.service 60); stepped=$?; case $step in *Cursor=*) \
         cursor=${step#*Cursor=}; cursor=${cursor%%[[:space:]]*} ;; *) cursor= ;; esac; [ \
         $stepped = 0 ]; } || { case $step in *InvocationID=*) ;; *) exit 1 ;; esac; \
         /usr/lib/atomos/atomos-testd journal-says --within",
        "--contains '' -- --quiet --output=cat \
         _SYSTEMD_UNIT=atomos-restore-check-data.service --after-cursor=\"$cursor\" \
         --priority=err 2>/dev/null; printf 'the check refused it: %s\\n' \
         \"$(/usr/lib/atomos/atomos-testd read-journal -- --quiet --output=cat \
         _SYSTEMD_UNIT=atomos-restore-check-data.service --after-cursor=\"$cursor\" \
         --priority=err | head -n 1)\"",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    let Breaker::Commands { breaks, mends, .. } = &moment.breaker else {
        panic!("commands: {:?}", moment.breaker);
    };
    for needle in [
        "ExecStartPre=+/usr/bin/systemctl stop atomos-backup-endpoint.service",
        "ExecStartPost=+/bin/sh /run/atomos-replayed/replay",
        "ExecStopPost=+/usr/bin/systemctl start atomos-backup-endpoint.service",
        "zfs rename \"$oldest\" \"$newest\"",
        // The machine's own chain made to confirm it: its bookmarks all
        // destroyed, and one made of it under the newest's name.
        "zfs destroy \"$mark\"",
        "zfs bookmark \"$newest\" \"$dataset#${newest#*@}\"",
        "/etc/atomos/backup/datasets/data",
    ] {
        assert!(breaks.contains(needle), "{needle}: {breaks}");
    }
    assert!(
        mends.starts_with("rm -f /run/atomos-replayed/replay && rm '/run/systemd/system/")
            && mends.ends_with(".d/atomos-replayed.conf' && systemctl daemon-reload"),
        "{mends}"
    );
    assert_eq!(
        ids("keeper"),
        [
            "backup:endpoint",
            "backup:thinned/data",
            "backup:append_only/files",
            "backup:bounded/files",
            "backup:pulled/files",
            "backup:current/files",
        ]
    );
}

#[test]
fn a_machine_backed_up_claims_each_dataset_bounded_below_the_pool_s_headroom() {
    // Q-454, decision 0058 as amended 2026-12-30 (restorecheckshape's
    // review, finding 1). Technique: state-based check of the claim's
    // script and breaker; oracle: docs/modules/backup.md.
    let keeper = keeper();
    let files = files();
    let machines = site_assembled(&site_project(""), &[("keeper", &keeper), ("files", &files)])
        .expect("the project assembles");
    let headroom = atomos_config::expectations::derive(machine_named(&machines, "files"))
        .into_iter()
        .find(|claim| claim.id == "backup:headroom/data")
        .expect("claimed");
    let atomos_config::expectations::Check::CommandSucceeds { argv } = &headroom.check else {
        panic!("a script: {:?}", headroom.check);
    };
    let text = argv.join(" ");
    // Each dataset backed up bounded by a quota that leaves the pool its
    // headroom; broken by taking the first one's away, mended by the
    // delegation's start, which sets it anew.
    for needle in [
        format!(
            "is bounded by no quota that leaves the pool of $size bytes {} free",
            atomos_config::schema::backup::HEADROOM
        ),
        "done < /etc/atomos/backup/datasets/data".to_owned(),
    ] {
        assert!(text.contains(&needle), "{needle}: {text}");
    }
    let atomos_config::expectations::Breaker::Commands { breaks, mends, .. } = &headroom.breaker
    else {
        panic!("commands: {:?}", headroom.breaker);
    };
    assert!(
        breaks.starts_with("zfs set quota=none data/$(awk"),
        "{breaks}"
    );
    assert_eq!(mends, "systemctl restart atomos-backup-delegation.service");
}

#[test]
fn a_hub_claims_its_pull_its_append_only_receiving_and_its_current_backups() {
    // Q-454, the hub's side. Technique: partition of the hub's claims;
    // oracle: what each claim is to ask and break, as docs/modules/backup.md
    // states it.
    let keeper = keeper();
    let files = files();
    let machines = site_assembled(&site_project(""), &[("keeper", &keeper), ("files", &files)])
        .expect("the project assembles");
    let claimed = |id: &str| {
        atomos_config::expectations::derive(machine_named(&machines, "keeper"))
            .into_iter()
            .find(|claim| claim.id == id)
            .expect("claimed")
    };
    let script = |claim: &atomos_config::expectations::Expectation| match &claim.check {
        atomos_config::expectations::Check::CommandSucceeds { argv } => argv.clone(),
        other => panic!("a script: {other:?}"),
    };
    // The hub's: pulled as its run says it, by the claim a test asks each
    // time the hub is to pull; append-only as the kernel refuses a rollback
    // by the receiving account, broken by the powers to roll back and
    // destroy; current broken by its newest made stale and set back.
    let pulled = claimed(&atomos_config::schema::backup::pulled_claim("files"));
    let text = script(&pulled).join(" ");
    assert!(
        text.starts_with("timeout 120 sh -c was=$(systemctl show ")
            && text.contains(
                "systemctl reset-failed atomos-backup-pull-files.service && { \
                 step=$(/usr/lib/atomos/atomos-testd service-manager run \
                 atomos-backup-pull-files.service 60); stepped=$?; case $step in *Cursor=*) \
                 cursor=${step#*Cursor=}; cursor=${cursor%%[[:space:]]*} ;; *) cursor= ;; esac; \
                 [ $stepped = 0 ]; } || "
            )
            && text.contains(
                "_SYSTEMD_UNIT=atomos-backup-pull-files.service --after-cursor=\"$cursor\""
            )
            && text.contains("--contains 'is backed up as of'"),
        "{text}"
    );
    let append_only = claimed("backup:append_only/files");
    let text = script(&append_only).join(" ");
    assert!(
        text.contains("runuser -u atomos-receive-1 -- zfs rollback \"$newest\"")
            && text.contains("*'permission denied'*"),
        "{text}"
    );
    let Breaker::Commands {
        breaks, outcome, ..
    } = &append_only.breaker
    else {
        panic!("commands: {:?}", append_only.breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.contains("zfs allow -u atomos-receive-1 rollback,destroy"),
        "{breaks}"
    );
    let current = claimed("backup:current/files");
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &current.breaker
    else {
        panic!("commands: {:?}", current.breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.contains("atomos:backup-received=1") && breaks.contains("> /run/atomos-stale-files"),
        "{breaks}"
    );
    assert!(
        mends.contains("zfs set \"atomos:backup-received=$received\""),
        "{mends}"
    );
}

#[test]
fn the_pull_s_claim_resets_its_starts_but_never_a_failure_the_product_had_by_itself() {
    // Q-454, the hub's pull asked back to back by a test. Technique:
    // partition of the unit's state before an ask -- hit its start limit
    // before the first ask of a start, failed before a later ask, hit its
    // limit by the asks -- against a stand-in `systemctl` that answers the
    // unit's state and records what it is asked; oracle: docs/modules/backup.md.
    let keeper = keeper();
    let files = files();
    let machines = site_assembled(&site_project(""), &[("keeper", &keeper), ("files", &files)])
        .expect("the project assembles");
    let claim = atomos_config::expectations::derive(machine_named(&machines, "keeper"))
        .into_iter()
        .find(|claim| claim.id == atomos_config::schema::backup::pulled_claim("files"))
        .expect("claimed");
    let atomos_config::expectations::Check::CommandSucceeds { argv } = claim.check else {
        panic!("a script: {:?}", claim.check);
    };
    let asked = |state: &str, result: &str, first: bool| {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-pulled-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        std::fs::create_dir(at.join("run")).expect("a /run of its own");
        if !first {
            std::fs::write(at.join("run/atomos-pulled-files"), b"").expect("marked");
        }
        // The unit's state and last result as asked; every other question
        // recorded, and a start that fails, so that nothing after it runs.
        let fake = format!(
            "#!/bin/sh\n\
             echo \"$*\" >> {asked}\n\
             case \"$*\" in\n\
             'show --property=ActiveState --value '*) echo {state} ;;\n\
             'show --property=Result --value '*) echo {result} ;;\n\
             'reset-failed '*) ;;\n\
             *) exit 1 ;;\n\
             esac\n",
            asked = at.join("asked").display(),
        );
        atomos_testkit::executable::write(at.join("systemctl"), fake, 0o755);
        // The test daemon's run of the unit, which takes the journal's
        // cursor before its start: recorded, and failed.
        let daemon = format!(
            "#!/bin/sh\n\
             echo \"testd $*\" >> {asked}\n\
             exit 1\n",
            asked = at.join("asked").display(),
        );
        atomos_testkit::executable::write(at.join("atomos-testd"), daemon, 0o755);
        let out = atomos_testkit::run::command("/bin/sh")
            .args([
                "-c",
                &argv[4]
                    .replace("/run/", &format!("{}/run/", at.display()))
                    .replace(
                        atomos_config::expectations::reading::TESTD,
                        &at.join("atomos-testd").display().to_string(),
                    ),
            ])
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    at.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .expect("sh runs");
        let asked = std::fs::read_to_string(at.join("asked")).unwrap_or_default();
        // A reset is asked before the daemon's run, which takes the
        // journal's cursor once the unit is at rest, so that the run's
        // lines are read after it.
        let reset = asked
            .split_once("reset-failed atomos-backup-pull-files.service\n")
            .is_some_and(|(_, after)| {
                after == "testd service-manager run atomos-backup-pull-files.service 60\n"
            });
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            reset,
            at.join("run/atomos-pulled-files").exists(),
        )
    };
    // Hit its start limit before the first ask of a start: the product's
    // own, refused, said, and never reset.
    let (passed, said, reset, marked) = asked("failed", "start-limit-hit", true);
    assert!(!passed && !reset && marked, "{said}");
    assert!(
        said.contains(
            "atomos-backup-pull-files.service hit its start limit before this start's first \
             ask of the claim, by itself: failed, its last result start-limit-hit"
        ),
        "{said}"
    );
    // Failed before a later ask, by itself or by the asks: reset, and what
    // it was said where the pull then fails.
    for result in ["exit-code", "start-limit-hit"] {
        let (passed, said, reset, _) = asked("failed", result, false);
        assert!(!passed && reset, "{result}: {said}");
        assert!(
            said.contains(&format!(
                "atomos-backup-pull-files.service did not pull; before the ask it was failed, \
                 its last result {result}"
            )),
            "{said}"
        );
    }
    // The first ask of a start, the unit as a start leaves it: reset and
    // asked, and the start marked.
    let (passed, said, reset, marked) = asked("inactive", "success", true);
    assert!(!passed && reset && marked, "{said}");
    assert!(
        said.contains("before the ask it was inactive, its last result success"),
        "{said}"
    );
}

#[test]
fn a_hub_s_quota_and_its_newest_backups_say_why_they_fail() {
    // Q-454, the hub's bounds and currency. Technique: partition of how
    // each fails -- no quota below the pool, a backup too old, a dataset
    // listed and not held, no list; oracle: docs/modules/backup.md, each
    // failure said with what was found, which the breaking run says of its
    // breaker. The script itself is run against the model of `zfs` in
    // atomos-modules (`backup::programs::tests::sent`).
    let keeper = keeper();
    let files = files();
    let machines = site_assembled(&site_project(""), &[("keeper", &keeper), ("files", &files)])
        .expect("the project assembles");
    let text = |id: &str| {
        let claim = atomos_config::expectations::derive(machine_named(&machines, "keeper"))
            .into_iter()
            .find(|claim| claim.id == id)
            .expect("claimed");
        let atomos_config::expectations::Check::CommandSucceeds { argv } = claim.check else {
            panic!("a script: {:?}", claim.check);
        };
        argv.join(" ")
    };
    let bounded = text("backup:bounded/files");
    assert!(
        bounded.contains("is bounded by no quota below the pool's $size bytes: $quota"),
        "{bounded}"
    );
    let current = text("backup:current/files");
    for needle in [
        "the newest backup of data/atomos-backups/files/$dataset was received $((now - \
         received)) s ago",
        "files lists $dataset, of which the hub holds no backup",
        "is dated by a trusted time yet: its age cannot be judged",
        "the hub holds no list of the datasets files sends",
    ] {
        assert!(current.contains(needle), "{needle}: {current}");
    }
}

#[test]
fn a_hub_s_thinning_must_remove_what_is_past_keeping_in_a_part_of_the_claim_s_own() {
    // Q-454, the hub's keeping. Technique: state-based check of the claim's
    // script against the THIN program's rule (crates/atomos-modules,
    // programs.rs); oracle: docs/modules/backup.md -- an earlier generation
    // past keeping is removed whole, the current one's newest stays, one
    // received with no time is dated and stays, and nothing a machine sent
    // is touched -- the part named as no machine can
    // be, its name outside the endpoint's `[a-z0-9-]`; broken by a thinning
    // that runs and removes nothing.
    let keeper = keeper();
    let files = files();
    let machines = site_assembled(&site_project(""), &[("keeper", &keeper), ("files", &files)])
        .expect("the project assembles");
    let claim = atomos_config::expectations::derive(machine_named(&machines, "keeper"))
        .into_iter()
        .find(|claim| claim.id == "backup:thinned/data")
        .expect("claimed");
    let atomos_config::expectations::Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a script: {:?}", claim.check);
    };
    let text = argv.join(" ");
    // Under a timeout of its own: the step's deadline, the lines' and the
    // rest.
    assert!(text.starts_with("timeout 120 sh -c "), "{text}");
    for needle in [
        // The earlier generation made first under the later name, and the
        // current one's newest made last under the earliest: the chain's
        // order, never a name's, is the thinning's. Each generation sealed
        // as a pull leaves it: its own raw key.
        "head -c 32 /dev/urandom > /run/atomos_thinning.key && zfs create -u -p \
         data/atomos-backups/atomos_thinning/pool/data && zfs create -u -o encryption=on -o \
         keyformat=raw -o keylocation=file:///run/atomos_thinning.key \
         data/atomos-backups/atomos_thinning/pool/data/atomos-2",
        "zfs create -u -o encryption=on -o keyformat=raw -o \
         keylocation=file:///run/atomos_thinning.key \
         data/atomos-backups/atomos_thinning/pool/data/atomos-1",
        "zfs set atomos:backup-received=1 data/atomos-backups/atomos_thinning/pool/data/atomos-2@atomos-1",
        // A run of its own, begun after the generations were laid.
        "{ step=$(/usr/lib/atomos/atomos-testd service-manager run 'atomos-backup-thin.service' \
         60); stepped=$?; case $step in *Cursor=*) cursor=${step#*Cursor=}; \
         cursor=${cursor%%[[:space:]]*} ;; *) cursor= ;; esac; [ $stepped = 0 ]; }; ran=$?",
        "zfs destroy -r data/atomos-backups/atomos_thinning; rm -f /run/atomos_thinning.key; [ \"$ran\" = 0 ]",
        "*data/atomos-backups/atomos_thinning/pool/data/atomos-2*) echo \"the thinning left what is past keeping",
        "*data/atomos-backups/atomos_thinning/pool/data/atomos-1@atomos-0*) ;;",
        // One the hub received with no time: dated by the thinning, by the
        // power to set a property it is given, and kept.
        "zfs snapshot data/atomos-backups/atomos_thinning/pool/data/atomos-1@atomos-2 && zfs snapshot",
        "dated=$(zfs get -H -p -o value -s local atomos:backup-received \
         data/atomos-backups/atomos_thinning/pool/data/atomos-1@atomos-2 2>/dev/null)",
        "case $dated in ''|*[!0-9]*) echo \"the thinning dated nothing it received with no time",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &claim.breaker
    else {
        panic!("commands: {:?}", claim.breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.contains("atomos-backup-thin.service.d")
            && breaks.contains("ExecStart=/bin/true")
            && mends.contains("atomos-backup-thin.service.d"),
        "{breaks}\n{mends}"
    );
    // And a fetch that brings back a moment taken after the one the claim
    // took -- the pool's own timer's -- is as good as that one: after it by
    // the order of the machine's own bookmarks, never by a name.
    let moment = atomos_config::expectations::derive(machine_named(&machines, "files"))
        .into_iter()
        .find(|claim| claim.id == "backup:moment/data")
        .expect("claimed");
    let atomos_config::expectations::Check::CommandSucceeds { argv } = &moment.check else {
        panic!("a script: {:?}", moment.check);
    };
    let text = argv.join(" ");
    assert!(
        text.contains(
            "marks=$(zfs list -H -o name -t bookmark -s createtxg -d 1 data/$first) && \
             at=$(printf '%s\\n' \"$marks\" | grep -nxF \"data/$first#$fetched\" | cut -d: -f1) \
             && since=$(printf '%s\\n' \"$marks\" | grep -nxF \"data/$first#$taken\" | cut -d: \
             -f1) && [ -n \"$at\" ] && [ -n \"$since\" ] && [ \"$at\" -ge \"$since\" ]; do"
        ),
        "{text}"
    );
}

#[test]
fn a_hub_with_no_machine_to_pull_says_so() {
    let keeper = keeper();
    let machines =
        site_assembled(&site_project(""), &[("keeper", &keeper)]).expect("the project assembles");
    let decided: Vec<String> = atomos_config::decisions::derive(machine_named(&machines, "keeper"))
        .into_iter()
        .filter(|decision| decision.about == "backup")
        .map(|decision| decision.decided)
        .collect();
    assert_eq!(
        decided,
        ["the pool data holds the site's backups, and pulls no machine"]
    );
}

#[test]
fn a_service_on_the_backup_s_port_of_a_hub_is_refused_naming_its_pool() {
    let keeper = format!(
        "{}services:\n  - name: echo\n    command: [/usr/bin/socat, \"TCP-LISTEN:2022,fork\", \
         \"EXEC:/usr/bin/cat\"]\n    speaks: [tcp/2022]\n    reachable_from: [lan]\n",
        keeper()
    );
    let files = files();
    let machines = site_assembled(&site_project(""), &[("keeper", &keeper), ("files", &files)])
        .expect("the project assembles");
    let hub = machine_named(&machines, "keeper");
    let Err(Error::Contradiction(refused)) = hub.validate("keeper.atomos.yaml") else {
        panic!("a service on the endpoint's port taken");
    };
    assert!(
        refused
            .problem
            .contains(" both claim listen:inet:host:tcp/2022:[::]"),
        "{}",
        refused.problem
    );
    assert_eq!(refused.related.len(), 1, "{:?}", refused.related);
    assert_eq!(refused.related[0].field, "pools.holds");
    assert_eq!(
        refused.related[0].note,
        "the backup's endpoint answers on 2022"
    );
}

#[test]
fn the_world_of_a_machine_pulled_names_its_hub_which_a_test_boots_beside_it() {
    // Q-454: a machine's world names the machine of its project that pulls
    // it, and itself -- what a test pulls it as -- and the hub's own world
    // names none: nobody pulls a hub. Technique: partition (pulled, hub);
    // oracle: the world file's `hub` line as docs/boot/testd.md specifies it,
    // read back by the same reader the harness uses.
    use atomos_config::expectations::wire::{Pulling, world, world_read};
    let keeper = keeper();
    let files = files();
    let machines = site_assembled(&site_project(""), &[("keeper", &keeper), ("files", &files)])
        .expect("the project assembles");
    let written = world(machine_named(&machines, "files"));
    assert!(
        written.lines().any(|line| line == "hub\tkeeper\tfiles"),
        "{written}"
    );
    assert_eq!(
        world_read(&written).map(|read| read.hub),
        Ok(Some(Pulling {
            name: "keeper".to_owned(),
            pulled: "files".to_owned(),
        }))
    );
    assert!(!world(machine_named(&machines, "keeper")).contains("hub\t"));
}

/// Verifies: M21.33 (research pppoe-experience section 4.2). Technique:
/// partition -- the hub, a machine it pulls, and that machine without a
/// vault. Oracle: the backup's unit names (`schema::backup`): a renewal
/// waits for the hub's pull of each machine and for each pool's snapshot
/// of a machine backed up, and for nothing of a backup no vault gives its
/// keys, which carries none ([`Config::backup_carried`]).
#[test]
fn a_renewal_waits_for_the_backup_s_units_only_where_the_backup_is_carried() {
    let mut machines = site_assembled(
        &site_project(""),
        &[("keeper", &keeper()), ("files", &files())],
    )
    .expect("the project assembles");
    let units = |config: &Config| -> Vec<String> {
        config.vetoes().into_iter().map(|veto| veto.unit).collect()
    };
    let keeper = machine_named(&machines, "keeper");
    assert!(keeper.backup_carried().is_some());
    assert_eq!(units(keeper), [pull_unit("files")]);
    let files = machine_named(&machines, "files");
    assert!(files.backup_carried().is_some());
    assert_eq!(units(files), [snapshot_unit("data")]);
    let at = machines
        .iter()
        .position(|config| config.name.value == "files")
        .expect("files");
    let mut locked = machines.swap_remove(at);
    locked.vault = None;
    assert!(locked.backup.is_some() && locked.backup_carried().is_none());
    assert_eq!(units(&locked), [] as [String; 0]);
}

/// A site whose cluster is one member, `node`, beside a machine that runs
/// none, `desk`.
const CLUSTERED: &str = "\
name: lab
sites:
  - name: lab
    timezone: UTC
    people: 10
    cluster:
      machines: [node]
networks:
  - name: lab
    range: 10.9.1.0/24
    internet: none
machines:
  - name: node
    instances: one
  - name: desk
    instances: one
";

/// A service of the project's, whose state is a dataset named by it.
const NOTES: &str = "services:\n  - name: notes\n    command: [/usr/bin/true]\n";

/// The member's file: its one pool encrypted, holding its state and a
/// declared dataset, its vault opened by the hypervisor, and [`NOTES`].
fn node() -> String {
    format!(
        "target: vm\nnetworks:\n  - network: lab\n    address: 10.9.1.11\npools:\n  - name: \
         data\n    capacity: 8GiB\n    disks: 1\n    encrypted: true\n    datasets:\n      - \
         name: srv\n        path: /srv\nvault:\n  unlock: \
         hypervisor\nacknowledge:\n  - warning: pool-without-integrity\n    subject: data\n    \
         because: the hypervisor keeps the disk on redundant storage\n{NOTES}"
    )
}

/// The machine beside it: its first pool encrypted, holding its state and a
/// declared dataset, a second pool of its own declared dataset, its vault
/// opened by a passphrase, and [`NOTES`].
fn desk() -> String {
    format!(
        "networks:\n  - network: lab\n    address: 10.9.1.50\nvault:\n  unlock: \
         passphrase\npools:\n  - name: data\n    disks: 1\n    encrypted: true\n    holds: \
         [state]\n    datasets:\n      - name: srv\n        path: /srv\n  - name: tank\n    \
         disks: 1\n    encrypted: true\n    datasets:\n      - name: more\n        path: \
         /more\n{NOTES}"
    )
}

/// Verifies: REQ-STORAGE-57, REQ-BACKUP-162, M10.24. Technique: partition. Oracle: specification.
///
/// What `Config::backed_up` gives the backup of each pool, by the kind of
/// each dataset atomos makes -- declared, the journal's, a cluster member's
/// k3s's, a project service's, a place of the machine's own state, the
/// device vault's -- over a machine with no cluster whose first pool holds
/// its state and its device vault, a member of a cluster, a second pool, and
/// a pool the configuration does not declare. The specification is the
/// coordinator's K7 (a) (D-20261230-0806-14) and its confirmation for the
/// device vault (D-20261230-0900): each pool sends the datasets declared on
/// it and, where they are on it, the journal's, k3s's and each service's;
/// never a place of the machine's state and never the device vault -- each
/// list asserted whole, so that either taken back into it turns this red.
#[test]
fn a_pool_sends_its_declared_datasets_the_journal_k3s_and_the_services_and_never_the_machine_s_own_state()
 {
    use atomos_config::schema::journal;
    use atomos_config::schema::storage::Kept;
    let machines = site_assembled(CLUSTERED, &[("node", &node()), ("desk", &desk())])
        .unwrap_or_else(|error| panic!("the site assembles:\n{}", atomos_error::said(&error)));
    let sent = |config: &Config, pool: &str| -> Vec<(String, String)> {
        config
            .backed_up(pool)
            .into_iter()
            .map(|(name, path)| (name.to_owned(), path.into_owned()))
            .collect()
    };
    let pair = |name: &str, path: &str| (name.to_owned(), path.to_owned());
    for name in ["desk", "node"] {
        let config = machine_named(&machines, name);
        // What is left out is there to be left out: the machine keeps the
        // places of its own state and its device vault, each a dataset of
        // its first pool.
        let state = config.state_holder().expect("a pool holds the state");
        assert_eq!(state.name.value, "data", "{name}");
        assert!(
            config
                .kept()
                .into_iter()
                .any(|kept| matches!(kept, Kept::Place(_))),
            "{name} keeps no place of its own state"
        );
        assert_eq!(
            config
                .device_vault_pool()
                .map(|pool| pool.name.value.as_str()),
            Some("data"),
            "{name}"
        );
        // A pool the configuration does not declare sends nothing.
        assert_eq!(sent(config, "elsewhere"), Vec::new(), "{name}");
    }
    let desk = machine_named(&machines, "desk");
    assert!(desk.cluster.is_none());
    assert_eq!(
        sent(desk, "data"),
        [
            pair("srv", "/srv"),
            pair(journal::DATASET, journal::DIRECTORY),
            pair("notes", "/var/lib/notes"),
        ]
    );
    // A second pool: exactly its declared datasets.
    assert_eq!(sent(desk, "tank"), [pair("more", "/more")]);
    let node = machine_named(&machines, "node");
    assert!(node.cluster.is_some());
    assert_eq!(
        sent(node, "data"),
        [
            pair("srv", "/srv"),
            pair(journal::DATASET, journal::DIRECTORY),
            pair(project::CLUSTER_DATASET, project::CLUSTER_DATA),
            pair("notes", "/var/lib/notes"),
        ]
    );
}

/// Verifies: M19.76. Technique: partition -- the machine's part in the
/// backup: pulled, the hub, and a pooled machine of the same project
/// without one (`desks`, a class no hub pulls). Oracle: specification --
/// the coordinator's ruling of 2026-12-31 (about 00:55) on attack-r35-1:
/// "no mode that breaks a backup, no group as an interim".
///
/// On a machine whose backup's accounts act on its pools as themselves,
/// ZFS's device stays as OpenZFS's rule leaves it until those accounts act
/// through a service of root's (00-backupzfsright), and every command and
/// the machine's report say so: `zfs-device-open`, never held, and the
/// claim `storage:zfs_device` not built, naming the block that takes it
/// away.
#[test]
fn a_machine_backed_up_and_its_hub_leave_zfs_s_device_open_and_say_so() {
    use atomos_config::expectations::Check;
    use atomos_config::schema::storage::ZfsDevice;
    let desks = file("dhcp", "passphrase", false, "").replace("    address: dhcp\n", "");
    let machines = site_assembled(
        &site_project(""),
        &[
            ("keeper", &keeper()),
            ("files", &files()),
            ("desks", &desks),
        ],
    )
    .expect("the project assembles");
    let device = |name: &str, id: &str| {
        atomos_config::expectations::derive(machine_named(&machines, name))
            .into_iter()
            .find(|claim| claim.id == id)
            .expect("claimed on a machine with a pool")
            .check
    };
    let said = |name: &str| {
        atomos_config::caveats::derive(machine_named(&machines, name))
            .into_iter()
            .filter(|warning| warning.id() == "zfs-device-open")
            .map(|warning| (warning.entry.kind, warning.text))
            .collect::<Vec<_>>()
    };
    for name in ["keeper", "files"] {
        assert_eq!(
            machine_named(&machines, name).zfs_device(),
            Some(ZfsDevice::OpenForTheBackup),
            "{name}"
        );
        let Check::Unbuilt { why, claim } = device(name, "storage:zfs_device") else {
            panic!("{name}: not built");
        };
        assert!(
            why.contains("00-backupzfsright") && why.contains("zfs-device-open"),
            "{why}"
        );
        assert!(
            matches!(*claim, Check::FileMode { bits: 0o600, .. }),
            "{claim:?}"
        );
        // Its owner, group and kind OpenZFS's rule leaves as atomos's does:
        // asked as built.
        for id in [
            "storage:zfs_device_owner",
            "storage:zfs_device_group",
            "storage:zfs_device_kind",
        ] {
            assert!(
                !matches!(device(name, id), Check::Unbuilt { .. }),
                "{name}: {id}"
            );
        }
        let [(kind, text)] = said(name).try_into().expect("said once");
        assert_eq!(kind, atomos_catalogue::Kind::Operational);
        assert!(
            text.starts_with("/dev/zfs stays open to every account on this machine")
                && text.contains("00-backupzfsright"),
            "{text}"
        );
    }
    // The class beside them has a pool and no backup: the device root's
    // alone, asked as built, and nothing said.
    assert_eq!(
        machine_named(&machines, "desks").zfs_device(),
        Some(ZfsDevice::RootsAlone)
    );
    assert!(matches!(
        device("desks", "storage:zfs_device"),
        Check::FileMode { bits: 0o600, .. }
    ));
    assert_eq!(said("desks"), []);
}

/// Verifies: REQ-CRYPTO-157. Technique: partition -- a machine whose
/// backup is carried, and the same without a vault to carry it. Oracle:
/// specification (the backup reaches the endpoints by OpenSSH's client,
/// `openssh-client` among its packages).
///
/// A machine backed up carries OpenSSH's client, whose configuration the
/// ssh module then writes whole, as one with an `ssh` block does; one
/// whose backup no vault carries does not.
#[test]
fn a_machine_whose_backup_is_carried_carries_openssh_s_client() {
    use atomos_config::expectations::ssh_client_carried;
    let mut machines = site_assembled(
        &site_project(""),
        &[("keeper", &keeper()), ("files", &files())],
    )
    .expect("the project assembles");
    let at = machines
        .iter()
        .position(|config| config.name.value == "files")
        .expect("files");
    let mut files = machines.swap_remove(at);
    assert!(files.ssh.is_none() && files.packages.is_empty());
    assert!(ssh_client_carried(&files));
    files.vault = None;
    assert!(!ssh_client_carried(&files));
}
