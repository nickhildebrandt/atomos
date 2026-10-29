// SPDX-License-Identifier: Apache-2.0

//! `caddy` — the sites (Q-161), served by Debian's Caddy.
//!
//! A service on a port speaks HTTP, and is a site: `<name>.<domain>` on 443,
//! from the networks that may reach it, Caddy proxying to its port on the
//! loopback -- which no network reaches itself -- and 80 redirecting to 443.
//! Its certificate is the internal CA's (Q-201): Caddy signs one for each site
//! with the servers' intermediate the keyring issued from the vault's root at
//! this boot, and renews it itself.
//!
//! ## What this module decides, and no caller can
//!
//! - **The whole Caddyfile is this module's.** Debian's serves a page of its
//!   own on 80, which no site of this machine is.
//! - **TLS 1.3 only** (Q-202), for every site.
//! - **The internal CA, given, not made** (Q-201): Caddy's `local` CA is the
//!   vault's root and the intermediate the keyring issued, read from Caddy's
//!   own credential directory. Caddy 2.6.2 reads a root's key with its
//!   certificate and signs with the intermediate alone, so the root's `key`
//!   names the intermediate's: the root's own never leaves the vault.
//! - **Each site to its own networks**: port 443 is open wherever any site may
//!   be reached, so a site refuses the clients of a network it may not be
//!   reached from, by their addresses -- which the firewall's arrival rule and
//!   the kernel's reverse-path filter keep honest. Where the machine does not
//!   know a network's addresses the configuration is refused instead
//!   (`atomos_config`'s coherence check).
//! - **Cut to atomos** (§12e): no admin endpoint, which would let every
//!   account on the machine reconfigure it; no attempt to install the root
//!   into the machine's trust store; no HTTP/3, whose UDP the firewall does
//!   not open; no `Server` header; a client that sends its request headers
//!   slowly is cut off after ten seconds; HSTS and `nosniff` on every answer.

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_config::schema::networks::subnet;
use atomos_config::schema::{Certificate, Served};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::apt::{self, Request};
use crate::systemd::{self, Changed};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "caddy";

/// What serves the sites.
const PACKAGE: &str = "caddy";

/// The unit that comes with the package.
const UNIT: &str = "caddy.service";

/// Where the package's unit reads its configuration: ours, whole.
const CADDYFILE: &str = "/etc/caddy/Caddyfile";

/// The keyring's table of what Caddy is given.
const TABLE: &str = "/etc/atomos/credentials.d/caddy";

/// Where Caddy keeps what it makes -- the sites' certificates, its copy of
/// its configuration -- by the variables it finds the places in: the
/// directory systemd makes for it under /run.
const RUNTIME: &str = "/run/caddy";
const DATA: &str = "XDG_DATA_HOME";

/// The mount of the pool's subvolume Caddy keeps what it is given on, as
/// systemd names it from its path.
const KEPT_MOUNT: &str = "var-lib-caddy.mount";
const CONFIGURATION: &str = "XDG_CONFIG_HOME";

/// The internal CA's three files, by the names Caddy's credential directory
/// holds them under, and the entries the keyring gives them from (Q-201).
const CREDENTIALS: [(&str, &str); 3] = [
    (
        "ca_root.pem",
        atomos_config::schema::vault::CA_ROOT_CERTIFICATE,
    ),
    (
        "ca_servers.pem",
        atomos_config::schema::vault::CA_SERVERS_CERTIFICATE,
    ),
    (
        "ca_servers.key",
        atomos_config::schema::vault::CA_SERVERS_KEY,
    ),
];

/// What Caddy can live with (Q-091): binding 443 and 80 as `caddy`, which
/// Debian's unit lets it with the one ambient capability, and writing what it
/// makes into the directory systemd makes for it under /run.
pub(crate) const HARDENED: systemd::Daemon<'static> = systemd::Daemon {
    unit: UNIT,
    because: &[
        "Caddy serves the sites, as the account caddy: it binds 443 and 80, which",
        "Debian's unit lets it with CAP_NET_BIND_SERVICE as its one ambient capability,",
        "and keeps the certificates it signs and renews in memory, under /run/caddy.",
        "Its administrator's endpoint is off, so nothing on the machine reconfigures it.",
    ],
    families: &["AF_UNIX", "AF_INET", "AF_INET6"],
    capabilities: &[systemd::Capability::BindPrivilegedPort],
    writes: &[],
    runtime: Some("caddy"),
    state: None,
    devices: &[],
    system_calls: &[],
    lifted: &[],
};

/// The same, where Caddy keeps what Let's Encrypt gives it on the first pool
/// (Q-202): its home, the subvolume mounted there, made its account's by
/// systemd at every start -- a subvolume the build or the installer makes is
/// root's -- and written by it.
const KEEPING: systemd::Daemon<'static> = systemd::Daemon {
    because: &[
        "Caddy serves the sites, as the account caddy: it binds 443 and 80, which",
        "Debian's unit lets it with CAP_NET_BIND_SERVICE as its one ambient capability,",
        "and keeps the certificates Let's Encrypt gives it, and the account it asks with,",
        "on the first pool, mounted at its home, /var/lib/caddy; the rest in memory, under",
        "/run/caddy. Its administrator's endpoint is off, so nothing on the machine",
        "reconfigures it.",
    ],
    state: Some("caddy"),
    ..HARDENED
};

/// The step's input that says Caddy keeps what it is given, on the pool it
/// names.
const KEPT: &str = "kept_on";

/// The module.
#[derive(Debug)]
pub struct Caddy;

impl Module for Caddy {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(domain) = config.domain.as_ref().map(|domain| domain.value.as_str()) else {
            return Ok(Vec::new());
        };
        let names: Vec<String> = config
            .served()
            .iter()
            .filter(|served| served.site())
            .map(|served| served.site_name(domain))
            .collect();
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let step = apt::installing(
            Step::new(ID, format!("Serve {} through Caddy", names.join(", "))),
            [PACKAGE],
        )
        .with("caddyfile", caddyfile(config, domain));
        Ok(vec![match config.sites_pool() {
            Some(pool) => step.with(KEPT, pool.name.value.clone()),
            None => step,
        }])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let Some(caddyfile) = step.inputs.get("caddyfile") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no Caddyfile in it, which the planner does not produce"
                    .to_owned(),
            });
        };
        apt::install(
            build,
            &Request {
                packages: vec![PACKAGE.to_owned()],
            },
        )?;
        systemd::enable(build.image, UNIT, "multi-user.target")?;
        let kept = step.inputs.contains_key(KEPT);
        systemd::harden(build.image, if kept { &KEEPING } else { &HARDENED })?;
        given_the_ca(build.image, kept)?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: CADDYFILE.to_owned(),
                contents: caddyfile.clone(),
                because: "services with a port, which are sites served as <name>.<domain> \
                          (Q-161)"
                    .to_owned(),
            },
        )
    }
}

/// Caddy given the internal CA: systemd asks the keyring for the root's
/// certificate and the servers' intermediate whenever Caddy starts, into its
/// own credential directory, in memory -- and the keyring's table lets it.
/// And where it keeps what it makes: in memory, or -- `kept` -- what Let's
/// Encrypt gives it on the first pool, which it waits for.
fn given_the_ca(image: &mut Rootfs, kept: bool) -> Result<(), Error> {
    use atomos_config::schema::vault::GIVE;
    let credentials: Vec<(&str, &str)> = CREDENTIALS
        .iter()
        .map(|(credential, _)| (*credential, GIVE))
        .collect();
    systemd::change(
        image,
        &Changed {
            unit: UNIT,
            name: "20-atomos-ca",
            because: if kept {
                &[
                    "The internal CA is the vault's (Q-201): systemd asks the keyring for its root's",
                    "certificate and the servers' intermediate it issued at this boot, into Caddy's",
                    "own credential directory, when Caddy starts. What Let's Encrypt gives Caddy,",
                    "and the account it asks with, it keeps on the first pool, mounted at its home",
                    "(Q-202): a boot finds what the last was given. Its copy of its configuration",
                    "it keeps in memory, under /run/caddy.",
                ]
            } else {
                &[
                    "The internal CA is the vault's (Q-201): systemd asks the keyring for its root's",
                    "certificate and the servers' intermediate it issued at this boot, into Caddy's",
                    "own credential directory, when Caddy starts. What Caddy makes of them -- a",
                    "certificate for each site, and its copy of its configuration -- it keeps in",
                    "memory, under /run/caddy, as it is made anew at every boot.",
                ]
            },
            description: None,
            requires: if kept {
                &["atomos-keyring.service", KEPT_MOUNT]
            } else {
                &["atomos-keyring.service"]
            },
            after: if kept {
                &["atomos-keyring.service", KEPT_MOUNT]
            } else {
                &["atomos-keyring.service"]
            },
            start: &[],
            then: &[],
            credentials: &credentials,
            environment: &[
                (
                    DATA,
                    if kept {
                        atomos_config::schema::sites::DIRECTORY
                    } else {
                        RUNTIME
                    },
                ),
                (CONFIGURATION, RUNTIME),
            ],
        },
    )?;
    let mut table = String::from(
        "# Written by atomos: Caddy is given the internal CA's root certificate and the\n\
         # servers' intermediate the keyring issues from it at every boot (Q-201).\n",
    );
    for (credential, entry) in CREDENTIALS {
        let _ = writeln!(table, "give\t{UNIT}\t{credential}\t{entry}");
    }
    image
        .write(TABLE, table.as_bytes(), 0o600)
        .map_err(|error| Error::tree(ID, "the table of the internal CA", error))
}

/// What every site shares: Caddy's global options, and the snippet each site
/// imports.
const SHARED: &str = "{\n\
         \t# Nothing on the machine reconfigures Caddy: the file is the configuration.\n\
         \tadmin off\n\
         \t# The root is the devices' to trust, not this machine's store's.\n\
         \tskip_install_trust\n\
         \t# The internal CA (Q-201): the vault's root, and the servers' intermediate the\n\
         \t# keyring issued from it at this boot. Caddy 2.6.2 reads a root's key with its\n\
         \t# certificate and signs with the intermediate alone, so the root's key here is\n\
         \t# the intermediate's: the root's own stays in the vault.\n\
         \tpki {\n\
         \t\tca local {\n\
         \t\t\troot {\n\
         \t\t\t\tformat pem_file\n\
         \t\t\t\tcert {$CREDENTIALS_DIRECTORY}/ca_root.pem\n\
         \t\t\t\tkey {$CREDENTIALS_DIRECTORY}/ca_servers.key\n\
         \t\t\t}\n\
         \t\t\tintermediate {\n\
         \t\t\t\tformat pem_file\n\
         \t\t\t\tcert {$CREDENTIALS_DIRECTORY}/ca_servers.pem\n\
         \t\t\t\tkey {$CREDENTIALS_DIRECTORY}/ca_servers.key\n\
         \t\t\t}\n\
         \t\t}\n\
         \t}\n\
         \t# HTTP/1.1 and HTTP/2, over TCP: the firewall opens no UDP for HTTP/3, and a\n\
         \t# client told it could use it would try in vain. A client that sends its\n\
         \t# request's headers slowly is cut off; one that keeps a connection open with\n\
         \t# nothing to say, after five minutes.\n\
         \tservers {\n\
         \t\tprotocols h1 h2\n\
         \t\ttimeouts {\n\
         \t\t\tread_header 10s\n\
         \t\t\tidle 5m\n\
         \t\t}\n\
         \t}\n\
         }\n\
         \n\
         # What every site has: no word of what serves it, and the two headers no site\n\
         # has a reason to lack.\n\
         (atomos) {\n\
         \theader {\n\
         \t\t-Server\n\
         \t\tStrict-Transport-Security \"max-age=31536000\"\n\
         \t\tX-Content-Type-Options nosniff\n\
         \t}\n\
         }\n\
         \n\
         # A certificate of the internal CA's, and TLS 1.3 alone.\n\
         (internal) {\n\
         \ttls {\n\
         \t\tissuer internal\n\
         \t\tprotocols tls1.3\n\
         \t}\n\
         }\n";

/// A certificate every browser trusts, Let's Encrypt's by ACME (Q-202), for a
/// site the internet reaches: the challenge answered on 443 or on 80. At
/// Let's Encrypt's directory, which the environment names only in a test,
/// whose world answers it at Pebble's -- and `ZeroSSL`'s where Let's Encrypt
/// does not issue (Q-247), whose account Caddy makes from the address.
const PUBLIC: &str = "\n\
     # A certificate of Let's Encrypt's, asked for by ACME, and TLS 1.3 alone. At\n\
     # Let's Encrypt's directory, unless the environment says otherwise -- which\n\
     # only a test's does, whose world answers it. ZeroSSL's where Let's Encrypt's\n\
     # does not come.\n\
     (public) {\n\
     \ttls {\n\
     \t\tissuer acme {\n\
     \t\t\tdir {$ATOMOS_ACME_DIRECTORY:https://acme-v02.api.letsencrypt.org/directory}\n\
     \t\t}\n\
     \t\tissuer zerossl\n\
     \t\tprotocols tls1.3\n\
     \t}\n\
     }\n";

/// The same for a site the internet does not reach: 443 is closed to it, so
/// the challenge is answered on 80 alone, which is open for it (§11d).
const PUBLIC_BY_80: &str = "\n\
     # The same, for a site the internet does not reach: the challenge on 80 alone.\n\
     (public_by_80) {\n\
     \ttls {\n\
     \t\tissuer acme {\n\
     \t\t\tdir {$ATOMOS_ACME_DIRECTORY:https://acme-v02.api.letsencrypt.org/directory}\n\
     \t\t\tdisable_tlsalpn_challenge\n\
     \t\t}\n\
     \t\tissuer zerossl {\n\
     \t\t\tdisable_tlsalpn_challenge\n\
     \t\t}\n\
     \t\tprotocols tls1.3\n\
     \t}\n\
     }\n";

/// The snippet a site's certificate is in: the internal CA's, or Let's
/// Encrypt's -- by its challenge on 80 alone where the internet does not
/// reach the site.
fn snippet(config: &Config, site: &Served<'_>) -> &'static str {
    match (site.certificate(), config.exposed(site)) {
        (Certificate::Internal, _) => "internal",
        (Certificate::Public, Some(_)) => "public",
        (Certificate::Public, None) => "public_by_80",
    }
}

/// The Caddyfile: what every site shares, then each site, kept to its own
/// networks.
fn caddyfile(config: &Config, domain: &str) -> String {
    let mut out = String::from(SHARED);
    // The address both issuers are told (Q-247), among the global options.
    if let Some(acme) = &config.acme {
        out = out.replacen(
            "\tskip_install_trust\n",
            &format!(
                "\tskip_install_trust\n\
                 \t# The address Let's Encrypt and ZeroSSL are told for the account (Q-247).\n\
                 \temail {}\n",
                acme.value.email.value
            ),
            1,
        );
    }
    // The snippet of each site's certificate, and only those a site imports.
    let served = config.served();
    let snippets: Vec<&str> = served
        .iter()
        .filter(|served| served.site())
        .map(|site| snippet(config, site))
        .collect();
    for (name, text) in [("public", PUBLIC), ("public_by_80", PUBLIC_BY_80)] {
        if snippets.contains(&name) {
            out.push_str(text);
        }
    }
    let sited = config.sited();
    let public = config
        .public_network()
        .map(|network| network.name.value.as_str());
    let range = |name: &str| {
        config
            .networks
            .iter()
            .find(|declared| declared.name.value == name)
            .and_then(|declared| subnet(&declared.address.value))
    };
    for site in served.iter().filter(|served| served.site()) {
        let Some(port) = site.port else {
            continue;
        };
        let own = config.reaching(site);
        let kept: Vec<&str> = sited
            .iter()
            .copied()
            .filter(|network| !own.contains(network))
            .collect();
        let _ = write!(
            out,
            "\n# {}, from {}.\n{} {{\n\timport atomos\n\timport {}\n",
            site.name.value,
            own.iter()
                .map(|network| if Some(*network) == public {
                    "the internet"
                } else {
                    network
                })
                .collect::<Vec<_>>()
                .join(", "),
            site.site_name(domain),
            snippet(config, site)
        );
        if public.is_some_and(|public| kept.contains(&public)) {
            // Kept from the internet, which 443 is open to for another site:
            // its own networks let in by their ranges, and the machine itself.
            let mut ranges: Vec<String> = own.iter().filter_map(|network| range(network)).collect();
            ranges.sort_unstable();
            ranges.push("127.0.0.0/8".to_owned());
            let _ = write!(
                out,
                "\t@elsewhere not remote_ip {}\n\tabort @elsewhere\n",
                ranges.join(" ")
            );
        } else if !kept.is_empty() {
            // Kept from networks of the machine's that 443 is open on for
            // another site: their clients refused by their ranges.
            let mut ranges: Vec<String> =
                kept.iter().filter_map(|network| range(network)).collect();
            ranges.sort_unstable();
            ranges.dedup();
            let _ = write!(
                out,
                "\t@elsewhere remote_ip {}\n\tabort @elsewhere\n",
                ranges.join(" ")
            );
        }
        // An app on the loopback; a container or a pod at its address on its
        // container network, which the machine is on (Q-219).
        let upstream = config
            .place_of(site)
            .and_then(|place| place.address_text())
            .unwrap_or_else(|| "127.0.0.1".to_owned());
        let _ = write!(out, "\treverse_proxy {upstream}:{}\n}}\n", port.value);
    }
    out
}
