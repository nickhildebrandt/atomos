// SPDX-License-Identifier: Apache-2.0

//! What a configuration may say and should not, said every time it is built.
//!
//! Not a refusal: the owner of the machine decided it, in so many words, for a
//! reason this project cannot see. But not silence either (§6a): `validate`
//! and `build` both say it as a warning, and the record of every build keeps
//! it.

use crate::schema::{Artefact, Config, Target};
use crate::warnings::{self, Warning};

/// Every caveat this configuration carries, in a settled order.
#[must_use]
pub fn derive(config: &Config) -> Vec<Warning> {
    let mut out = Vec::new();
    // Isolated clients on a wire are apart only where they pass this machine
    // (Q-199): the switch between them is nobody's configuration here.
    for network in &config.networks {
        if let Some(clients) = &network.clients
            && clients.value == crate::schema::Clients::Isolated
            && !config.is_tunnel(network)
        {
            out.push(Warning::new(
                &warnings::CLIENTS_ISOLATED_ON_A_WIRE,
                format!(
                    "the clients of {:?} are isolated (networks.clients, line {}), and this \
                     machine keeps apart only what passes through it: the hosts on its wire \
                     reach each other through the switch, unless the switch keeps them apart",
                    network.name.value,
                    clients.defined.line()
                ),
            ));
        }
    }
    out.extend(pools_without_integrity(config));
    out.extend(on_the_internet(config));
    out.extend(root_over_ssh(config));
    out.extend(writable_roots(config));
    out.extend(node_without_pnpm(config));
    out.extend(not_kept(config));
    // A site's certificate is the internal CA's (Q-202): a device that has
    // not been told to trust its root warns its user at every visit.
    if let Some(domain) = &config.domain {
        for site in config.served().iter().filter(|served| {
            served.site() && served.certificate() == crate::schema::Certificate::Internal
        }) {
            out.push(Warning::new(
                &warnings::INTERNAL_CERTIFICATE,
                format!(
                    "{} is served with a certificate of the internal CA ({}, line {}): every \
                     device that reaches it has to trust the CA's root, ca-root.crt beside \
                     the configuration's keys, or it warns its user",
                    site.site_name(&domain.value),
                    site.field("port"),
                    site.port.map_or(0, |port| port.defined.line())
                ),
            ));
        }
    }
    out.extend(unproved(config));
    // The project's machines trust its own root, and it is not made.
    if let Some(trust) = config.trust.as_ref().filter(|trust| trust.root.is_none()) {
        out.push(Warning::new(
            &warnings::INSTANCE_ROOT_NOT_MADE,
            format!(
                "every machine of the project is to trust the internal CA's root, as {} {} \
                 served with a certificate of it -- and the root is not made: this image \
                 trusts it not, until `atomos vault ca` makes it and the image is built again",
                trust
                    .for_sites
                    .iter()
                    .map(|(machine, site)| format!("{machine}'s {site}"))
                    .collect::<Vec<_>>()
                    .join(", "),
                if trust.for_sites.len() == 1 {
                    "is"
                } else {
                    "are"
                },
            ),
        ));
    }
    // Two names that lead to one id (Q-125): the second by name is given
    // another, and keeps it only while the first is there.
    for (name, own, given, holder) in crate::accounts::displaced(&config.users) {
        out.push(Warning::new(
            &warnings::ACCOUNT_ID_DISPLACED,
            format!(
                "the account {name:?} has id {given} rather than {own}, the one its name leads \
                 to: {holder:?} comes before it by name and leads there too. It keeps {given} \
                 while {holder:?} is declared, and moves to {own} -- with its files on a pool now \
                 owned by a number nobody has -- if {holder:?} goes"
            ),
        ));
    }
    out.extend(databases_in_memory(config));
    // A raw disk of a machine that is not virtual holds its ESP alone, and
    // nobody may take it for an installed system (Q-085).
    if config.target_or_default() != Target::Vm && config.artefacts().contains(&Artefact::Raw) {
        out.push(Warning::new(
            &warnings::RAW_IMAGE_IS_ONLY_THE_ESP,
            "the raw image holds ONLY THE EFI SYSTEM PARTITION, with this system's UKI on it: a \
             boot stick, NOT AN INSTALLED SYSTEM. The installer, which lays out the pools on the \
             machine's own disks, is not on it",
        ));
    }
    out
}

/// Databases with nothing to keep them on (Q-172): the server runs, in
/// memory, and every reboot begins with them empty.
fn databases_in_memory(config: &Config) -> Option<Warning> {
    let postgres = config
        .postgres
        .as_ref()
        .filter(|_| config.postgres_pool().is_none())?;
    let names: Vec<&str> = postgres
        .value
        .databases
        .iter()
        .map(|database| database.name.value.as_str())
        .collect();
    Some(Warning::new(
        &warnings::DATABASES_IN_MEMORY,
        format!(
            "PostgreSQL keeps {} in memory (postgres, line {}), as this machine has no pool: \
             every reboot begins with them empty, and what was written to them is gone",
            names.join(", "),
            postgres.defined.line()
        ),
    ))
}

/// The certificates of Let's Encrypt's nothing on the machine keeps, which
/// it asks for again at every boot (Q-202): on a machine with no pool.
fn not_kept(config: &Config) -> Vec<Warning> {
    let Some(domain) = config
        .domain
        .as_ref()
        .filter(|_| config.sites_pool().is_none())
    else {
        return Vec::new();
    };
    config
        .served()
        .iter()
        .filter(|served| served.site())
        .filter_map(|served| {
            let certificate = served
                .certificate
                .filter(|certificate| certificate.value == crate::schema::Certificate::Public)?;
            Some(Warning::new(
                &warnings::CERTIFICATE_NOT_KEPT,
                format!(
                    "{} has a certificate of Let's Encrypt's ({}, line {}), and nothing on \
                     this machine keeps it: it is asked for again at every boot, and Let's \
                     Encrypt gives the same name five certificates a week -- a machine that \
                     boots more often goes without one until the week is over",
                    served.site_name(&domain.value),
                    served.field("certificate"),
                    certificate.defined.line()
                ),
            ))
        })
        .collect()
}

/// Names and time taken without proof of who gave them, which the
/// configuration has to say in so many words (Q-150, Q-151, Q-220).
fn unproved(config: &Config) -> Vec<Warning> {
    let mut out = Vec::new();
    // Answers passed on unchecked, which the configuration has to say in
    // so many words too (Q-151, Q-220).
    if let Some(dnssec) = config
        .dns
        .as_ref()
        .and_then(|dns| dns.value.dnssec.as_ref())
        .filter(|dnssec| !dnssec.value)
    {
        out.push(
            Warning::new(
                &warnings::DNS_WITHOUT_DNSSEC,
                format!(
                    "this machine passes every answer on without checking its signatures \
                 (dns.dnssec, line {}): a forged address reaches it and every client it \
                 serves as the true one would",
                    dnssec.defined.line()
                ),
            )
            .at("dns.dnssec", crate::schema::at(dnssec)),
        );
    }
    out
}

/// A pool that finds its checksum errors and does not repair them (§12):
/// what a second good copy would have mended is lost.
fn pools_without_integrity(config: &Config) -> Vec<Warning> {
    config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .filter(|pool| !pool.enforce_integrity.value)
        .map(|pool| {
            Warning::new(
                &warnings::POOL_WITHOUT_INTEGRITY,
                format!(
                    "the pool {:?} finds its checksum errors and does not repair them \
                     (storage.pools.enforce_integrity, line {}): a block that rots on its disk \
                     is read as an error, and what it held is gone unless a backup has it",
                    pool.name.value,
                    pool.enforce_integrity.defined.line()
                ),
            )
            .at(
                "storage.pools.enforce_integrity",
                crate::schema::at(&pool.enforce_integrity),
            )
        })
        .collect()
}

/// Root logging in over SSH (Q-178): allowed, by key alone, and said, as
/// CIS 5.1.20 has it off -- whoever holds the key holds the whole machine,
/// and the journal names no account of a person's for what was done.
fn root_over_ssh(config: &Config) -> Option<Warning> {
    let root = config
        .ssh
        .as_ref()?
        .users
        .value
        .iter()
        .find(|granted| granted.name.value == "root")?;
    // By the key the build made it, by the operator's own, or by both (Q-250).
    let by = match (root.generates(), root.declared().count()) {
        (true, 0) => "the key the build made for it".to_owned(),
        (false, 1) => "the key written for it".to_owned(),
        (false, keys) => format!("the {keys} keys written for it"),
        (true, 1) => "the key the build made for it and the one written for it".to_owned(),
        (true, keys) => format!("the key the build made for it and the {keys} written for it"),
    };
    Some(
        Warning::new(
            &warnings::ROOT_OVER_SSH,
            format!(
                "root may log in over SSH (ssh.users, line {}), by {by}: whoever holds such a \
                 key holds the whole machine, with no account of a person's in the journal for \
                 what was done -- an account of one's own and sudo say who it was",
                root.name.defined.line()
            ),
        )
        .at("ssh.users.name", crate::schema::at(&root.name)),
    )
}

/// A container whose root may be written (Q-261): what it writes there is
/// written over the image it was started from, where whatever runs in it --
/// an exploit among it -- can leave a program it runs again.
fn writable_roots(config: &Config) -> Vec<Warning> {
    config
        .containers
        .iter()
        .filter_map(|container| {
            let writable = container
                .writable
                .as_ref()
                .filter(|writable| writable.value)?;
            Some(
                Warning::new(
                    &warnings::WRITABLE_CONTAINER_ROOT,
                    format!(
                        "the container {:?} may write to its own root (containers.writable, \
                         line {}): whatever runs in it can change the programs it runs, until \
                         it is started again from its image",
                        container.name.value,
                        writable.defined.line()
                    ),
                )
                .at("containers.writable", crate::schema::at(writable)),
            )
        })
        .collect()
}

/// A web app built on Node by a command that runs no pnpm (Q-220): npm and
/// yarn run every dependency's install scripts as they come, and let the
/// app reach packages it never named.
fn node_without_pnpm(config: &Config) -> Vec<Warning> {
    config
        .apps
        .iter()
        .filter(|app| {
            app.preset.is_some()
                && app
                    .runtime
                    .as_ref()
                    .is_some_and(|runtime| runtime.value == crate::schema::Runtime::Node)
        })
        .filter_map(|app| {
            let build = app.build.as_ref()?;
            let pnpm = build
                .value
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .any(|word| word == "pnpm");
            (!pnpm).then(|| {
                Warning::new(
                    &warnings::NODE_WITHOUT_PNPM,
                    format!(
                        "{:?} is built on Node by a command that runs no pnpm (apps.build, line \
                         {}): npm and yarn run every dependency's install scripts as they \
                         come, and let the app reach packages it never named -- pnpm runs \
                         only the scripts the project allows, and keeps each package to its \
                         own",
                        app.name.value,
                        build.defined.line()
                    ),
                )
                .at("apps.build", crate::schema::at(build))
            })
        })
        .collect()
}

/// What the internet reaches besides `WireGuard` (Q-132): the user's own,
/// which the operator decided and this project cannot vouch for -- a site
/// behind Caddy, or a port with nothing in front of it (Q-200).
fn on_the_internet(config: &Config) -> Vec<Warning> {
    let mut out = Vec::new();
    for service in config.served() {
        let Some(exposed) = config.exposed(&service) else {
            continue;
        };
        let (entry, what) = match (&config.domain, service.site()) {
            (Some(domain), true) => (
                &warnings::PUBLIC_SITE,
                format!(
                    "{} is reachable from the internet",
                    service.site_name(&domain.value)
                ),
            ),
            _ => (
                &warnings::SERVICE_ON_THE_INTERNET,
                format!(
                    "{:?} is reachable from the internet on its own port, {}, with no proxy in \
                     front of it",
                    service.name.value,
                    service.port.map_or(0, |port| port.value)
                ),
            ),
        };
        out.push(
            Warning::new(
                entry,
                format!(
                    "{what} ({}, line {}): everybody can try it, and every flaw in it is one the \
                     internet finds",
                    service.exposure_field(),
                    exposed.defined.line()
                ),
            )
            .at(service.exposure_field(), crate::schema::at(exposed)),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn isolated_clients_on_a_wire_are_said_to_be_the_switch_s_as_well() {
        // Q-199: on a wire, isolation is the switch's job too, and the build
        // says so; a network of WireGuard's own has no wire to say it of.
        let wired = crate::parse(
            "w.yaml",
            "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
             address: 192.168.10.1/24\n    clients: isolated\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        )
        .expect("parses");
        let said = super::derive(&wired);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].text.contains("through the switch"),
            "{}",
            said[0].text
        );
        assert_eq!(said[0].id(), "clients-isolated-on-a-wire");
        let together = crate::parse(
            "w.yaml",
            "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
             address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        )
        .expect("parses");
        assert_eq!(super::derive(&together), Vec::new());
    }

    #[test]
    fn a_kiosk_as_its_account_is_nothing_to_say() {
        let account = crate::parse(
            "k.yaml",
            "name: k\nusers:\n  - name: kiosk\n    service: true\nkiosk:\n  user: \
             kiosk\n  command: [/usr/bin/app]\n",
        )
        .expect("parses");
        assert_eq!(super::derive(&account), Vec::new());
    }

    #[test]
    fn an_account_given_another_id_than_its_own_is_said() {
        let config = crate::parse(
            "u.yaml",
            "name: gw\nusers:\n  - name: svcaal\n    service: true\n  - name: svcaai\n    \
             service: true\n",
        )
        .expect("parses");
        let said = super::derive(&config);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0]
                .text
                .starts_with("the account \"svcaal\" has id 506 rather than 505"),
            "{}",
            said[0].text
        );
        assert!(said[0].text.contains("\"svcaai\" comes before it by name"));
        assert_eq!(said[0].id(), "account-id-displaced");
    }

    #[test]
    fn a_raw_disk_of_a_machine_that_is_not_virtual_is_said_to_be_only_its_esp() {
        let said = |source: &str| super::derive(&crate::parse("gw.yaml", source).expect("parses"));
        let raw = said("name: gw\noutputs: [uki, raw]\n");
        assert_eq!(raw.len(), 1, "{raw:?}");
        assert_eq!(raw[0].id(), "raw-image-is-only-the-esp");
        assert!(
            raw[0].text.contains("ONLY THE EFI SYSTEM PARTITION"),
            "{}",
            raw[0].text
        );
        assert!(
            raw[0].text.contains("NOT AN INSTALLED SYSTEM"),
            "{}",
            raw[0].text
        );
        // A virtual machine's raw disk is the whole machine, and the UKI alone
        // says nothing.
        for quiet in [
            "name: vm\ntarget: vm\noutputs: [qcow2, raw]\n",
            "name: gw\n",
        ] {
            assert_eq!(said(quiet), Vec::new(), "{quiet}");
        }
    }

    #[test]
    fn answers_passed_on_unchecked_are_said_at_every_build() {
        let said = |source: &str| super::derive(&crate::parse("gw.yaml", source).expect("parses"));
        let gateway = "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
                       address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";
        let unchecked = said(&format!("{gateway}  dnssec: false\n"));
        assert_eq!(unchecked.len(), 1, "{unchecked:?}");
        assert_eq!(unchecked[0].id(), "dns-without-dnssec");
        assert!(
            unchecked[0].text.contains("(dns.dnssec, line 13)"),
            "{}",
            unchecked[0].text
        );
        for quiet in [gateway.to_owned(), format!("{gateway}  dnssec: true\n")] {
            assert_eq!(said(&quiet), Vec::new(), "{quiet}");
        }
    }

    #[test]
    fn what_the_internet_reaches_besides_wireguard_is_said() {
        // Q-132, Q-200: a site of the user's own, and a port with no proxy
        // in front of it; what the block does not name, nothing.
        let config = crate::parse(
            "gw.yaml",
            "name: gw\ndomain: office.example.com\nnetworks:\n  - name: uplink\n    role: \
             consumer\n    address: dhcp\n    public: true\n  - name: lan\n    role: \
             provider\n    vlan: 10\n    address: 192.168.10.1/24\ndns:\n  upstream: \
             [9.9.9.9, 149.112.112.112]\napps:\n  - name: shop\n    description: A \
             thing\n    command: [/usr/bin/thing]\n    isolated: false\n    port: 8080\n    \
             reachable_from: [lan]\n  - name: mqtt\n    description: A thing\n    command: \
             [/usr/bin/thing]\n    isolated: false\n    port: 8883\n    proxied: false\n    \
             reachable_from: [lan]\n  - name: wiki\n    description: A thing\n    command: \
             [/usr/bin/thing]\n    isolated: false\n    port: 8081\n    reachable_from: [lan]\n\
             exposure:\n  apps: [shop, mqtt]\nvault:\n  unlock: passphrase\n",
        )
        .expect("parses");
        let said: Vec<(String, String)> = super::derive(&config)
            .into_iter()
            .filter(|warning| warning.id() != "internal-certificate")
            .map(|warning| (warning.id().to_owned(), warning.text))
            .collect();
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(said[0].0, "public-site");
        assert!(
            said[0].1.starts_with(
                "shop.office.example.com is reachable from the internet (exposure.apps, line 35)"
            ),
            "{}",
            said[0].1
        );
        assert_eq!(said[1].0, "service-on-the-internet");
        assert!(said[1].1.contains("on its own port, 8883"), "{}", said[1].1);
    }

    #[test]
    fn a_web_app_built_on_node_without_pnpm_is_said() {
        // Q-220: warned, never refused -- and only where atomos builds it.
        let app = |runtime: &str, build: &str| {
            crate::parse(
                "gw.yaml",
                &format!(
                    "name: gw\ndomain: office.example.com\nnetworks:\n  - name: lan\n    \
                     role: provider\n    vlan: 10\n    address: 192.168.10.1/24\n  - name: \
                     wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  \
                     upstream: [9.9.9.9, 149.112.112.112]\napps:\n  - name: shop\n    \
                     description: The shop\n    source: {{ path: shop }}\n    preset: web\n    \
                     runtime: {runtime}\n    build: {build}\n    artifact: dist\n    start: \
                     index.js\n    isolated: false\n    port: 3000\n    reachable_from: [lan]\n\
                     vault:\n  unlock: passphrase\n"
                ),
            )
            .expect("parses")
        };
        let said = |config: &crate::Config| -> Vec<crate::warnings::Warning> {
            super::derive(config)
                .into_iter()
                .filter(|warning| warning.id() == "node-without-pnpm")
                .collect()
        };
        let npm = said(&app("node", "npm ci && npm run build"));
        assert_eq!(npm.len(), 1, "{npm:?}");
        assert!(
            npm[0].text.starts_with(
                "\"shop\" is built on Node by a command that runs no pnpm (apps.build, line 20)"
            ),
            "{}",
            npm[0].text
        );
        assert_eq!(
            npm[0].at.as_ref().map(|(field, _)| field.as_str()),
            Some("apps.build")
        );
        for quiet in [
            app("node", "pnpm install --frozen-lockfile && pnpm build"),
            app("node", "corepack-free;pnpm run build"),
            app("bun", "bun build index.ts --outdir dist"),
        ] {
            assert_eq!(said(&quiet), Vec::new());
        }
        // A word that only holds pnpm is not pnpm.
        assert_eq!(said(&app("node", "npm run pnpm-like")).len(), 1);
        // Read without the check step, which refuses it: no build, nothing
        // built, nothing said.
        let unbuilt: crate::Config = serde_saphyr::from_str(
            "name: gw\napps:\n  - name: x\n    description: d\n    preset: web\n    \
             runtime: node\n    isolated: true\n",
        )
        .expect("read");
        assert_eq!(said(&unbuilt), Vec::new());
    }

    #[test]
    fn root_let_in_over_ssh_is_said_and_nobody_else_is() {
        // Q-178: allowed, by key alone, and said with the line that lets it.
        let rooted = |also: &str| {
            crate::parse(
                "gw.yaml",
                &format!(
                    "name: gw\nusers:\n  - name: nick\nnetworks:\n  - name: lan\n    role: \
                     provider\n    vlan: 10\n    address: 192.168.10.1/24\n  - name: wan\n    \
                     role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: \
                     [9.9.9.9, 149.112.112.112]\nssh:\n  reachable_from: [lan]\n  users:\n    \
                     - name: nick\n      keys: [generate]\n{also}"
                ),
            )
            .expect("parses")
        };
        let said = super::derive(&rooted("    - name: root\n      keys: [generate]\n"));
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].id(), "root-over-ssh");
        assert!(
            said[0]
                .text
                .starts_with("root may log in over SSH (ssh.users, line 20)"),
            "{}",
            said[0].text
        );
        let none = super::derive(&rooted(""));
        assert!(none.is_empty(), "{none:?}");
        // Q-250: by the key the build made it, by the operator's own, or by
        // both -- each said as it is.
        let own = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse root@desk";
        let other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAnotherKeyDoNotUse root@laptop";
        for (keys, by) in [
            ("[generate]", "by the key the build made for it:"),
            (
                &format!("[\"{own}\"]") as &str,
                "by the key written for it:",
            ),
            (
                &format!("[\"{own}\", \"{other}\"]"),
                "by the 2 keys written for it:",
            ),
            (
                &format!("[generate, \"{own}\"]"),
                "by the key the build made for it and the one written for it:",
            ),
            (
                &format!("[generate, \"{own}\", \"{other}\"]"),
                "by the key the build made for it and the 2 written for it:",
            ),
        ] {
            let said = super::derive(&rooted(&format!("    - name: root\n      keys: {keys}\n")));
            assert!(said[0].text.contains(by), "{keys}: {}", said[0].text);
        }
    }

    #[test]
    fn a_certificate_of_let_s_encrypt_s_nothing_keeps_is_said_and_needs_no_root() {
        let config = crate::parse(
            "gw.yaml",
            "name: gw\ndomain: office.example.com\nnetworks:\n  - name: uplink\n    role: \
             consumer\n    address: dhcp\n    public: true\napps:\n  - name: shop\n    \
             description: A thing\n    command: [/usr/bin/thing]\n    isolated: false\n    \
             port: 8080\n    certificate: public\nacme:\n  email: ops@office.example.com\nvault:\n  unlock: passphrase\n",
        )
        .expect("parses");
        let said = super::derive(&config);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].id(), "certificate-not-kept");
        assert!(
            said[0].text.starts_with(
                "shop.office.example.com has a certificate of Let's Encrypt's \
                 (apps.certificate, line 14)"
            ),
            "{}",
            said[0].text
        );
        assert!(
            said[0].text.contains("five certificates a week"),
            "{}",
            said[0].text
        );
        // A machine with a pool keeps it there, and asks for it once.
        let kept = crate::parse(
            "gw.yaml",
            "name: gw\ndomain: office.example.com\nnetworks:\n  - name: uplink\n    role: \
             consumer\n    address: dhcp\n    public: true\napps:\n  - name: shop\n    \
             description: A thing\n    command: [/usr/bin/thing]\n    isolated: false\n    \
             port: 8080\n    certificate: public\nacme:\n  email: ops@office.example.com\nvault:\n  unlock: passphrase\nstorage:\n  \
             pools:\n    - name: data\n      disks: 1\n      enforce_integrity: false\n      \
             subvolumes:\n        - name: srv\n          mount: /srv\n",
        )
        .expect("parses");
        assert!(
            !super::derive(&kept)
                .iter()
                .any(|warning| warning.id() == "certificate-not-kept")
        );
    }

    #[test]
    fn every_site_is_said_to_need_its_devices_to_trust_the_root() {
        // Q-202: a device that does not trust the internal CA's root warns
        // its user at every visit -- once a site, and a port that is no site
        // is nothing to say.
        let service = |name: &str, port: u16, proxied: &str| {
            format!(
                "  - name: {name}\n    description: A thing\n    command: [/usr/bin/thing]\n    \
                 isolated: false\n    port: {port}\n{proxied}"
            )
        };
        let config = crate::parse(
            "gw.yaml",
            &format!(
                "name: gw\ndomain: office.example.com\napps:\n{}{}{}vault:\n  unlock: \
                 passphrase\n",
                service("wiki", 8080, ""),
                service("books", 8081, "    proxied: true\n"),
                service("postgres", 5432, "    proxied: false\n")
            ),
        )
        .expect("parses");
        let said: Vec<(String, String)> = super::derive(&config)
            .into_iter()
            .map(|warning| (warning.id().to_owned(), warning.text))
            .collect();
        assert_eq!(said.len(), 2, "{said:?}");
        for ((id, text), (name, line)) in said.iter().zip([
            ("wiki.office.example.com", 8),
            ("books.office.example.com", 13),
        ]) {
            assert_eq!(id, "internal-certificate");
            assert!(
                text.starts_with(&format!(
                    "{name} is served with a certificate of the internal CA (apps.port, line \
                     {line})"
                )),
                "{text}"
            );
            assert!(text.contains("ca-root.crt"), "{text}");
        }
    }
}
