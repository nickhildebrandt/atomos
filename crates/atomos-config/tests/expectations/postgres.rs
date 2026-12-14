// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL: its socket, its databases, its clients and its settings.

use atomos_config::expectations::{Breaker, Check, Speaks, TlsFrom, derive};

use super::common::claims::claims_on;
use super::common::projects::on;

/// The project blocks of the office's server, which provides `lan`, its
/// names under `lan.office.example.com`, and is on the internet by `wan`.
const OFFICE: &str = "domain: office.example.com\nnetworks:\n  - name: lan\n    vlan: 10\n    \
                      range: 192.168.10.0/24\n    subdomain: lan\n  - name: wan\n    internet: \
                      exposed\n";

/// A server of [`OFFICE`]'s, its PostgreSQL's block after it.
const SERVER: &str = "networks:\n  - network: lan\n    role: provider\n  - network: wan\ndns:\n  \
                      upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n";

#[test]
fn postgres_is_asked_of_its_socket_and_each_database_of_its_owner() {
    // Q-141, Q-257: what the server says over its socket, as its superuser.
    let claims = claims_on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: \
         192.168.10.0/24\n  - name: wan\n    internet: exposed\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n  - \
         network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\npostgres:\n  databases:\n    \
         - name: wiki\n",
    );
    let claim = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} is claimed"))
    };
    let owned = claim("postgres:database/wiki");
    assert_eq!(owned.origin.field, "postgres.databases.name");
    let Check::CommandOutputContains { argv, needle } = &owned.check else {
        panic!("{owned:?}");
    };
    assert_eq!(needle, "wiki_owner\n");
    assert_eq!(&argv[..4], ["runuser", "-u", "postgres", "--"]);
    assert!(
        matches!(&owned.breaker, Breaker::Commands { breaks, mends }
            if breaks.contains("RENAME TO wiki_broken") && mends.contains("RENAME TO wiki'")),
        "{owned:?}"
    );
    assert!(matches!(
        claim("postgres:no_port/lan").check,
        Check::PortNotReachableFrom { .. }
    ));
    // Kept on no pool: nothing claims the data is mounted.
    assert!(claims.iter().all(|claim| claim.id != "postgres:kept"));
    for id in [
        "postgres:installed",
        "postgres:socket_only",
        "postgres:peer_only",
        "postgres:answers",
        "postgres:closed/wiki",
    ] {
        claim(id);
    }
}

#[test]
fn a_network_two_postgresql_clients_reach_the_server_from_is_named_and_audited_once() {
    // Q-264: the certificate is for the machine's name on each network a
    // client reaches it from, once however many clients are there.
    let declared = format!(
        "{SERVER}postgres:\n  databases:\n    - name: wiki\n  clients:\n    - name: \
         reporting\n      reachable_from: [lan]\n      databases:\n        - database: wiki\n    \
         - name: audit\n      reachable_from: [lan]\n      databases:\n        - database: \
         wiki\n"
    );
    let config = on(OFFICE, &declared)
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_journal::said(&error)));
    assert_eq!(
        atomos_config::schema::postgres::served_names(&config),
        Some(vec![
            "gw.office.example.com".to_owned(),
            "gw.lan.office.example.com".to_owned()
        ])
    );
    // Each client reaches it, and the server is audited there once.
    let claims = derive(&config);
    let count = |id: &str| claims.iter().filter(|claim| claim.id == id).count();
    assert_eq!(count("postgres:reached/reporting/lan"), 1);
    assert_eq!(count("postgres:reached/audit/lan"), 1);
    assert_eq!(count("postgres:audited/lan"), 1);
    assert_eq!(count("postgres:strangers_refused/lan"), 1);
}

#[test]
fn a_postgresql_client_over_a_network_is_claimed_from_it_and_nowhere_else() {
    // Q-264: TLS 1.3 alone, by certificate alone, in its files; from the
    // client's network, the server audited over its direct TLS for the
    // machine's name there, and a stranger refused; its port shut on every
    // other network; and the client's role given what it uses.
    let claims = claims_on(
        OFFICE,
        &format!(
            "{SERVER}postgres:\n  databases:\n    - name: wiki\n    - name: shop\n  clients:\n    \
             - name: reporting\n      reachable_from: [lan]\n      databases:\n        - \
             database: wiki\n          access: read\n        - database: shop\n          \
             access: write\n"
        ),
    );
    let claim = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} is claimed"))
    };
    for gone in [
        "postgres:socket_only",
        "postgres:peer_only",
        "postgres:no_port/lan",
    ] {
        assert!(claims.iter().all(|claim| claim.id != gone), "{gone}");
    }
    claim("postgres:no_port/wan");
    let Check::FileContains { needle, .. } = &claim("postgres:tls_only").check else {
        panic!("a file's");
    };
    assert!(
        needle.contains("ssl_min_protocol_version = 'TLSv1.3'\nssl_ecdh_curve = 'secp384r1'\n"),
        "{needle}"
    );
    let Check::CommandSucceeds { argv } = &claim("postgres:certificate_only").check else {
        panic!("a command's");
    };
    assert!(argv[2].contains("cert$)"), "{argv:?}");
    assert_eq!(
        claim("postgres:audited/lan").check,
        Check::TlsAudited(TlsFrom {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            name: "gw.lan.office.example.com".to_owned(),
            port: 5432,
            speaks: Speaks::Postgres,
        })
    );
    let refused = claim("postgres:strangers_refused/lan");
    assert_eq!(
        refused.check,
        Check::PostgresRefused {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            name: "gw.lan.office.example.com".to_owned(),
            port: 5432,
            role: "reporting".to_owned(),
            database: "wiki".to_owned(),
        }
    );
    assert_eq!(refused.origin.field, "postgres.clients.databases.database");
    let Breaker::Commands { breaks, mends } = &refused.breaker else {
        panic!("{refused:?}");
    };
    assert!(
        breaks.contains("s/\\tcert$/\\ttrust/") && breaks.contains("--signal=HUP"),
        "{breaks}"
    );
    assert!(mends.contains("--signal=HUP"), "{mends}");
    // The client itself, with the certificate the test issues it.
    let reached = claim("postgres:reached/reporting/lan");
    assert_eq!(
        reached.check,
        Check::PostgresConnects {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            name: "gw.lan.office.example.com".to_owned(),
            port: 5432,
            role: "reporting".to_owned(),
            database: "wiki".to_owned(),
        }
    );
    assert!(
        matches!(&reached.breaker, Breaker::Commands { breaks, mends }
            if breaks.contains("ALTER ROLE \"reporting\" NOLOGIN")
                && mends.contains("ALTER ROLE \"reporting\" LOGIN")),
        "{reached:?}"
    );
    // The role given what it uses, as every client's is.
    assert_eq!(
        claim("postgres:reads/reporting/wiki").origin.field,
        "postgres.clients.databases.access"
    );
    claim("postgres:writes/reporting/shop");
    assert!(
        claims
            .iter()
            .all(|claim| !claim.id.starts_with("postgres:connects/reporting")),
        "no account of the machine's connects as it"
    );
}

#[test]
fn postgresql_s_settings_are_asked_of_the_running_server() {
    // Q-258: each as the server holds it, by its line or as the default --
    // its share of the memory worked out as the server's start works it out.
    let declared = |settings: &str| {
        claims_on(
            "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: \
             192.168.10.0/24\n",
            &format!(
                "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: \
                 provider\npostgres:\n  databases:\n    - name: wiki\n{settings}"
            ),
        )
    };
    let shown = |claims: &[atomos_config::expectations::Expectation], id: &str| {
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} is claimed"));
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{claim:?}");
        };
        (
            argv[2].clone(),
            claim.origin.field.clone(),
            claim.origin.line,
        )
    };
    let defaults = declared("");
    let (memory, field, line) = shown(&defaults, "postgres:memory");
    assert!(memory.contains("name = $$shared_buffers$$"), "{memory}");
    assert!(
        memory.contains(
            "wanted=$(( $(getconf _PHYS_PAGES) * ($(getconf PAGESIZE) / 1024) * 12 / 100 / 8 ));"
        ),
        "{memory}"
    );
    assert_eq!((field.as_str(), line), ("postgres.memory", None));
    for (id, value) in [
        ("postgres:connections", "100"),
        ("postgres:timeout", "0"),
        ("postgres:logged_after", "-1"),
    ] {
        let (asked, _, line) = shown(&defaults, id);
        assert!(asked.contains(&format!("wanted={value};")), "{id}: {asked}");
        assert_eq!(line, None, "{id}");
    }
    let given = declared(
        "  memory: 512MiB\n  connections: {concurrent: 40}\n  timeout: 30s\n  logged_after: 500ms\n",
    );
    for (id, value, written, at) in [
        ("postgres:memory", "65536", "postgres.memory", 9),
        (
            "postgres:connections",
            "40",
            "postgres.connections.concurrent",
            10,
        ),
        ("postgres:timeout", "30000", "postgres.timeout", 11),
        ("postgres:logged_after", "500", "postgres.logged_after", 12),
    ] {
        let (asked, field, line) = shown(&given, id);
        assert!(asked.contains(&format!("wanted={value};")), "{id}: {asked}");
        assert_eq!((field.as_str(), line), (written, Some(at)), "{id}");
    }
    // Broken by another set where the server keeps its own: started anew for
    // what it reads only when it starts.
    let claim = |id: &str| {
        defaults
            .iter()
            .find(|claim| claim.id == id)
            .expect("claimed")
            .breaker
            .clone()
    };
    let Breaker::Commands { breaks, mends } = claim("postgres:connections") else {
        panic!("its own breaker");
    };
    assert!(
        breaks.contains("alter system set max_connections = 7"),
        "{breaks}"
    );
    assert!(
        mends.contains("alter system reset max_connections"),
        "{mends}"
    );
    assert!(
        breaks.ends_with("systemctl restart atomos-postgresql.service"),
        "{breaks}"
    );
    let Breaker::Commands { breaks, .. } = claim("postgres:timeout") else {
        panic!("its own breaker");
    };
    assert!(breaks.contains("pg_reload_conf()"), "{breaks}");
}
