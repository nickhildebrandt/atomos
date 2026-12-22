// SPDX-License-Identifier: Apache-2.0

//! Who backs up where (Q-454, decision 0058): a pool that `holds: backups`
//! makes its machine its site's hub, which pulls every single machine of the
//! site with a pool -- derived, never written -- and the project's `backup`
//! says how often and how long.

use atomos_config::error::Error;
use atomos_config::project;
use atomos_config::schema::Config;
use atomos_config::schema::backup::{Source, host_entry, pull_entry, restore_entry, signer_entry};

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
         - name: data\n    disks: 1\n    mirrored: false\n{encrypted}    datasets:\n      - name: \
         srv\n        path: /srv\n{extra}"
    )
}

/// The hub's file: its pool holds the backups.
fn keeper() -> String {
    file("192.168.10.2", "passphrase", false, "    holds: backups\n")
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
        (sent.every, sent.keep, sent.calendar().as_str()),
        (1, 90, "daily")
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
            host_key: None,
            key: None,
        }]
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

#[test]
fn the_project_s_backup_says_how_often_and_how_long() {
    let keeper = keeper();
    let files = files();
    let machines = site_assembled(
        &site_project("backup:\n  every: 7d\n  keep: 365d\n"),
        &[("keeper", &keeper), ("files", &files)],
    )
    .expect("the project assembles");
    let sent = machine_named(&machines, "files")
        .backup
        .as_ref()
        .expect("backed up");
    assert_eq!(
        (sent.every, sent.keep, sent.calendar().as_str()),
        (7, 365, "weekly")
    );
    assert_eq!((sent.every_at.line, sent.keep_at.line), (10, 11));
    // Either written alone, the tests' helper writes the other as atomos
    // recommends it, and the one written is kept.
    for (written, said) in [("every: 7d", (7, 90)), ("keep: 365d", (1, 365))] {
        let machines = site_assembled(
            &site_project(&format!("backup:\n  {written}\n")),
            &[("keeper", &keeper), ("files", &files)],
        )
        .expect("the project assembles");
        let sent = machine_named(&machines, "files")
            .backup
            .as_ref()
            .expect("backed up");
        assert_eq!((sent.every, sent.keep), said, "{written}");
    }
}

#[test]
fn an_interval_or_a_keeping_that_is_no_whole_days_in_bounds_is_refused() {
    for (written, field) in [
        ("every: 12h", "backup.every"),
        ("every: 31d", "backup.every"),
        ("every: 7d\n  keep: 3d", "backup.keep"),
        ("keep: 3651d", "backup.keep"),
        ("keep: 36h", "backup.keep"),
    ] {
        let source = site_project(&format!("backup:\n  {written}\n"));
        assert_eq!(
            refusal_said(project::read(project::FILE, &source)).0,
            field,
            "{written}"
        );
    }
}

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
    // And without them, nobody is backed up, and nothing is refused.
    let machines =
        site_assembled(&site_project(""), &[("files", &files)]).expect("the project assembles");
    assert!(machines.iter().all(|config| config.backup.is_none()));
}

#[test]
fn a_class_s_data_no_hub_pulls_is_said_with_where_it_goes_instead() {
    // The hub pulls `files`, and never `desks`, a class: its devices have no
    // fixed address it reaches them at -- so a class's pool is said with a
    // remedy of its own, not with the hub that would never pull it.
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
    let lost = |name: &str| {
        atomos_config::caveats::derive(machine_named(&machines, name))
            .into_iter()
            .find(|warning| warning.id() == "data-without-backup")
            .map(|warning| warning.text)
    };
    assert_eq!(lost("files"), None, "pulled by its hub");
    let class = lost("desks").expect("raised for the class");
    assert!(
        class.starts_with("it keeps the pool data, and nothing backs it up")
            && class.contains("this is a class, whose devices no hub pulls")
            && class.contains("keep what matters on a single machine of the site its hub pulls")
            && !class.contains("makes that machine the site's hub"),
        "{class}"
    );
}

#[test]
fn a_class_a_second_hub_a_plain_pool_and_a_machine_out_of_reach_are_refused() {
    let keeper = keeper();
    let files = files();
    // A class holds no backups: it has no fixed address.
    let class = file("dhcp", "passphrase", false, "    holds: backups\n")
        .replace("    address: dhcp\n", "");
    assert_eq!(
        refusal_said(site_assembled(&site_project(""), &[("desks", &class)])),
        (
            "pools.holds".to_owned(),
            "a class that holds the backups".to_owned()
        )
    );
    // One hub to a site.
    let second = file("192.168.10.20", "passphrase", false, "    holds: backups\n");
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
}

#[test]
fn a_machine_whose_vault_a_tpm_opens_is_pulled_as_every_other_is() {
    // The TPM opens the vault at boot (decision 0258), and with it the
    // backup's keys: the hub pulls the machine, and it claims what one whose
    // passphrase opens its vault claims.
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
        // journal, unsealed for want of anybody to escrow its key to -- each
        // either way -- and, the TPM's way, the seal atomos Setup alone
        // stages, which holds the installation and nothing of the backup.
        let unbuilt: Vec<&str> = atomos_config::unbuilt::derive(files)
            .into_iter()
            .map(|part| part.about)
            .collect();
        let staged: &[&str] = if unlock == "tpm" {
            &["vault: unlock: tpm"]
        } else {
            &[]
        };
        assert_eq!(
            unbuilt,
            [&["networks"], staged, &["journal: sealing"]].concat(),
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
        ]
    );
    // The moment asked, as the marker says it; broken by a snapshot handed
    // back under the newest's name, as a hub that renames one would.
    let moment = atomos_config::expectations::derive(machine_named(&machines, "files"))
        .into_iter()
        .find(|claim| claim.id == "backup:moment/data")
        .expect("claimed");
    let atomos_config::expectations::Check::CommandSucceeds { argv } = &moment.check else {
        panic!("a script: {:?}", moment.check);
    };
    assert!(
        argv[2].contains("its moment marker names it")
            && argv[2].contains("systemctl start atomos-restore-fetch-data.service"),
        "{argv:?}"
    );
    let atomos_config::expectations::Breaker::Commands { breaks, mends } = &moment.breaker else {
        panic!("commands: {:?}", moment.breaker);
    };
    for needle in [
        "ExecStartPost=+/bin/sh /run/atomos-replayed/replay",
        "zfs rename \"$1\" \"$2\"",
        "/etc/atomos/backup/datasets/data",
    ] {
        assert!(breaks.contains(needle), "{needle}: {breaks}");
    }
    assert!(mends.contains("rm -f /run/systemd/system/"), "{mends}");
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
fn a_machine_backed_up_that_seals_its_journal_holds_its_backup_s_list_to_leaving_the_key_out() {
    // Q-439, Q-454: what the pool's list names is all its snapshots, sends
    // and restores take; the sealing key's dataset is never among it, and
    // the machine is held to its list being there and not naming it.
    let keeper = keeper();
    let files = files();
    let mut config = site_assembled(&site_project(""), &[("keeper", &keeper), ("files", &files)])
        .expect("the project assembles")
        .into_iter()
        .find(|config| config.name.value == "files")
        .expect("files");
    config.recipients = vec![
        atomos_vault::administrator::PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a key"),
    ];
    assert!(config.seals_its_journal());
    assert_eq!(config.never_snapshotted(), ["data/atomos-journal-sealing"]);
    let listed: Vec<&str> = config
        .backed_up("data")
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert!(listed.contains(&"atomos-journal"), "{listed:?}");
    assert!(!listed.contains(&"atomos-journal-sealing"), "{listed:?}");
    let claim = atomos_config::expectations::derive(&config)
        .into_iter()
        .find(|claim| claim.id == "journal:sealing_key_never_snapshotted")
        .expect("claimed");
    let atomos_config::expectations::Check::CommandSucceeds { argv } = &claim.check else {
        panic!("built: {:?}", claim.check);
    };
    assert!(
        argv[2].ends_with(
            " && test -f '/etc/atomos/backup/datasets/data' && { ! grep -q \
             '^atomos-journal-sealing ' '/etc/atomos/backup/datasets/data' || { echo \"the \
             backup lists data/atomos-journal-sealing\" >&2; exit 1; }; }"
        ),
        "{argv:?}"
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
         \"EXEC:/usr/bin/cat\"]\n    ports: [tcp/2022]\n    reachable_from: [lan]\n",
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
        refused.problem.contains("answers on tcp/2022"),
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
fn the_world_of_a_machine_pulled_names_its_hub_which_a_test_stands_for() {
    use atomos_config::expectations::wire::{Pulling, world, world_read};
    let keeper = keeper();
    let files = files();
    let machines = site_assembled(&site_project(""), &[("keeper", &keeper), ("files", &files)])
        .expect("the project assembles");
    let written = world(machine_named(&machines, "files"));
    assert!(
        written
            .lines()
            .any(|line| line == "hub\tlan\tkeeper\t192.168.10.2\t192.168.10.20\tfiles"),
        "{written}"
    );
    assert_eq!(
        world_read(&written).map(|read| read.hub),
        Ok(Some(Pulling {
            network: "lan".to_owned(),
            name: "keeper".to_owned(),
            address: "192.168.10.2".to_owned(),
            machine: "192.168.10.20".to_owned(),
            pulled: "files".to_owned(),
        }))
    );
    // The hub's own world names none: nobody pulls it.
    assert!(!world(machine_named(&machines, "keeper")).contains("hub\t"));
    // Nor one whose hub is on a network it has no address on: there is no
    // address of its own the prober could pull it at.
    let mut again = site_assembled(&site_project(""), &[("keeper", &keeper), ("files", &files)])
        .expect("the project assembles");
    let apart = again
        .iter_mut()
        .find(|config| config.name.value == "files")
        .expect("files");
    apart.networks.clear();
    assert!(!world(apart).contains("hub\t"), "{}", world(apart));
}
