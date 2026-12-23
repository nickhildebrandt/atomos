// SPDX-License-Identifier: Apache-2.0

//! What the configuration claims about the finished system.
//!
//! Every declaration is a claim, and every claim must be checkable (master
//! prompt section 23). Derivation is a pure function of the parsed model, so it
//! is unit-testable in milliseconds and runs inside every `cargo test` long
//! before an image exists.
//!
//! The derivation lives beside the schema on purpose: a field and the claim it
//! makes cannot then be changed independently, and the completeness check that
//! guards §7 has both in one crate to compare.
//!
//! **Negative expectations are derived as systematically as positive ones.** A
//! rule tested only from the side that should succeed is not tested.

mod asks;
mod backup;
mod base;
mod bus;
mod delivery;
mod desktop;
mod dns;
pub(crate) mod dyndns;
mod files;
mod firewall;
mod hardening;
mod hardware;
mod health;
mod ingress;
pub(crate) mod journal;
mod kiosk;
mod links;
mod manuals;
mod media;
mod memory;
mod mounts;
mod neighbours;
mod networks;
mod nss;
mod operator_tests;
mod packages;
pub mod reading;
mod services;
mod ssh;
mod state;
mod storage;
mod system;
mod telemetry;
pub(crate) mod time;
mod trust;
mod updates;
mod users;
mod vault;
pub mod wire;
mod wireguard;
pub mod world;

use atomos_test_world::claim::Argv;
use atomos_test_world::claim::{
    CertFrom, Check, Flood, Level, NameFrom, PageFrom, PathKind, Speaks, TlsFrom,
};

use crate::schema::Config;

pub use hardening::{
    AS_SHIPPED, BACKEND_EXPOSURE, BASELINE_AS_SYSTEMD_SHOWS, CLOCK_EXPOSURE, DHCP_EXPOSURE,
    DYNDNS_EXPOSURE, HARDENING_DROP_IN, INGRESS_ATTACH_EXPOSURE, INGRESS_CLIENTS_EXPOSURE,
    INGRESS_EXPOSURE, KERNEL_COMMAND_LINE, KEYRING_EXPOSURE, NAMING, NAMING_EXPOSURE,
    RESOLVER_EXPOSURE, SMART_EXPOSURE, SUPPLICANT_EXPOSURE, TELEMETRY_EXPOSURE, THREATS_EXPOSURE,
    THREATS_LOADER_EXPOSURE, THREATS_SETS_EXPOSURE, UDF_SIGNATURES, UDISKS_MOUNT_OPTIONS,
    ZED_EXPOSURE, udisks_mount_options,
};
pub use health::CRASH_STORE;
pub use networks::{
    ASKING, Asking, HELD, KEA_SUBNETS, LEASE_NAMES, NEVER_GIVEN, PUBLISHED, kea_configuration,
    kea_interfaces, kea_subnet_file, kea_unit, lease_names_file,
};
pub use services::SERVICE_EXPOSURE;
pub use ssh::{
    PCR_BARRIER, SSH_AUTHORISED_KEYS, SSH_CIPHERS, SSH_CLIENT_CONFIGURATION,
    SSH_DIAGNOSTICS_PROGRAM, SSH_HOST_CERTIFICATE, SSH_HOST_KEY, SSH_HOST_KEY_AGENT,
    SSH_HOST_KEY_AGENT_SOCKET, SSH_HOST_KEY_DIRECTORY, SSH_HOST_KEY_HANDED, SSH_HOST_KEY_NONE,
    SSH_HOST_KEY_OPEN, SSH_HOST_KEY_REFUSED, SSH_HOST_KEY_SEAL, SSH_HOST_KEY_SEALED, SSH_KEX,
    SSH_KNOWN_HOSTS, SSH_MACS, SSH_REVOKED_HOSTS, authorised_keys,
};
pub use system::{SLEEP_CONFIGURATION, SLEEP_LOGIND};

/// Where an expectation came from, so a failure can name the declaration
/// rather than only the symptom (§6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// The field path as the user wrote it, e.g. `hostname`.
    pub field: String,
    /// The line it was written on, when it was written at all. A defaulted
    /// value has no line, and saying so is better than pointing at a line the
    /// user never typed.
    pub line: Option<u64>,
    /// Its column, where the field is one a machine of a project and its
    /// project can both hold -- an address on a network -- and the line alone
    /// does not say which file it is a line of.
    pub column: Option<u64>,
    /// Whether that line is the project file's rather than the machine's own:
    /// a machine of a project takes its name, its domain, its clock and what
    /// is a network's own from there.
    pub in_project: bool,
}

impl Origin {
    /// An expectation derived from a declared value.
    #[must_use]
    pub fn declared(field: &str, line: u64) -> Self {
        Self {
            field: field.to_owned(),
            line: Some(line),
            column: None,
            in_project: false,
        }
    }

    /// An expectation derived from a default the user did not write.
    #[must_use]
    pub fn defaulted(field: &str) -> Self {
        Self {
            field: field.to_owned(),
            line: None,
            column: None,
            in_project: false,
        }
    }

    /// An expectation derived from a declaration that is written when it has
    /// a line — the first entry of a list, say — and a default when it does
    /// not.
    #[must_use]
    pub fn written(field: &str, line: Option<u64>) -> Self {
        Self {
            field: field.to_owned(),
            line,
            column: None,
            in_project: false,
        }
    }

    /// An expectation derived from a value a machine of a project takes from
    /// the project file, at its line there: its site's clock, a link, a
    /// backup target.
    #[must_use]
    pub fn in_the_project(field: &str, line: Option<u64>) -> Self {
        Self {
            field: field.to_owned(),
            line,
            column: None,
            in_project: true,
        }
    }

    /// An expectation derived from a declared value, by its place in the
    /// file: its line and its column.
    #[must_use]
    pub fn placed<T>(field: &str, value: &atomos_yaml::Spanned<T>) -> Self {
        Self {
            field: field.to_owned(),
            line: Some(value.defined.line()),
            column: Some(value.defined.column()),
            in_project: false,
        }
    }

    /// The file its line is in, said before it where that is not the
    /// machine's own: `atomos.project.yaml: domain:9`. By the project file's
    /// name, which is every project's, rather than by the path it was read
    /// at -- the claims are in the image, and an image does not depend on the
    /// directory it was built from.
    #[must_use]
    pub fn file(&self) -> String {
        if self.in_project {
            format!("{}: ", crate::project::FILE)
        } else {
            String::new()
        }
    }
}

/// One checkable claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expectation {
    /// Stable identifier, `<area>:<facet>`, used in reports and to skip one.
    pub id: String,
    /// How much passing it proves.
    pub level: Level,
    /// The declaration it came from.
    pub origin: Origin,
    /// What to verify.
    pub check: Check,
    /// How it is shown able to fail (Q-230).
    pub breaker: Breaker,
}

/// How a claim is shown able to fail on a running machine (Q-230,
/// [breakers](../../../../docs/planning/breakers.md)): a claim that holds
/// whatever the machine does proves nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Breaker {
    /// The daemon's own, for what the claim's kind is about: a file's content
    /// replaced, its mode or owner changed, a link pointed elsewhere, a path
    /// moved aside -- and put back as it was.
    OfItsKind,
    /// The module's, for what only it knows how to break: `breaks` makes the
    /// property untrue on a running machine and `mends` true again, each a
    /// script `sh -c` runs as root.
    Commands {
        /// What makes it untrue.
        breaks: String,
        /// What makes it true again.
        mends: String,
    },
    /// None: a property nothing on a running machine changes without harm,
    /// of one of the kinds [`Why`] lists, and said of this claim in a
    /// sentence a reviewer reads.
    Unbreakable(Why, &'static str),
}

/// The kinds of property a claim may be left unbroken for (M0.17): a fixed
/// list, so that a claim without a breaker is one of these or does not
/// compile, and a new kind is a variant here, which a reviewer reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Why {
    /// Set as the kernel, a daemon or a device started: only
    /// another start changes it.
    SetAtStart,
    /// A setting the kernel moves one way only: broken, it stays so until
    /// the machine starts again.
    OneWay,
    /// Said in this boot's journal, which keeps it until the machine starts
    /// again.
    Said,
    /// What the hardware says of itself, which nothing short of the hardware
    /// failing changes.
    Hardware,
    /// What other services stand on: broken, it would take them with it.
    StoodOn,
    /// Where data lies or how it is kept: broken, the data would be written
    /// again or lost.
    Data,
    /// An operator's own test, whose breaking nothing here knows to be
    /// harmless.
    Operators,
    /// A claim that something is not so, which nothing here can make so
    /// without doing it itself.
    TurnedRound,
    /// Shown able to fail by tests of its own, not on a running machine.
    Elsewhere,
}

/// A breaker for a kernel setting held at `value`: another value, and back
/// (Q-230). `key` as `sysctl` takes it, slashes between its parts where a
/// device's name may hold a dot.
fn reassigned(key: &str, value: &str) -> Breaker {
    let other = match value {
        "0" | "2" => "1",
        "1" => "0",
        "3" => "2",
        // A number of seconds, or another count: none of it.
        number if number.parse::<u32>().is_ok() => "0",
        _ => "core",
    };
    let assigned = |value: &str| format!("sysctl -q -w {}", quoted(&format!("{key}={value}")));
    Breaker::Commands {
        breaks: assigned(other),
        mends: assigned(value),
    }
}

/// A breaker that drops what this machine sends that `matched` -- an
/// `nftables` match -- in a table of its own beside atomos's, and takes the
/// table away again (Q-230): the firewall atomos wrote is never touched.
fn dropped_on_the_way_out(matched: &str) -> Breaker {
    dropped_on_the_way_out_and(matched, None)
}

/// [`dropped_on_the_way_out`], and `then` run once the table is there.
fn dropped_on_the_way_out_and(matched: &str, then: Option<&str>) -> Breaker {
    let then = then.map_or_else(String::new, |then| format!(" && {then}"));
    Breaker::Commands {
        breaks: format!(
            "nft add table inet atomos_broken && nft add chain inet atomos_broken out '{{ type \
             filter hook output priority 0; }}' && nft add rule inet atomos_broken out {matched} \
             drop{then}"
        ),
        mends: "nft delete table inet atomos_broken".to_owned(),
    }
}

/// Where a breaker tells the resolver something for a moment: read after
/// what atomos wrote, from the directory Unbound's configuration reads last.
const BROKEN_RESOLVER: &str = "/etc/unbound/atomos.d/zz-atomos-broken.conf";

/// The resolver of a machine that serves a network: Unbound's unit.
const RESOLVER: &str = "unbound.service";

/// A breaker that tells the resolver `lines` for a moment -- a fragment of
/// Unbound's configuration, read after what atomos wrote -- and takes them
/// back: read again each time (`systemctl reload`), which forgets what it
/// remembered and what it was told of the leases' names, told it again
/// within seconds by the service that reads Kea's leases. Readable by
/// all, whatever the breaker's mask: Unbound reads its configuration again as
/// its own user, and one it cannot read is a resolver that stops.
fn told_the_resolver(lines: &[&str]) -> Breaker {
    let words: Vec<String> = lines.iter().map(|line| quoted(line)).collect();
    Breaker::Commands {
        breaks: format!(
            "printf '%s\\n' {} > {BROKEN_RESOLVER} && chmod 0644 {BROKEN_RESOLVER} && systemctl \
             reload {RESOLVER}",
            words.join(" ")
        ),
        mends: format!("rm {BROKEN_RESOLVER} && systemctl reload {RESOLVER}"),
    }
}

/// A breaker that makes `address` one the machine has no way to, by a rule
/// asked before every table of routes, and takes the rule away again
/// (Q-230): no route is touched.
fn unreachable(address: &str) -> Breaker {
    let rule = format!("to {address}/32 unreachable priority 1");
    Breaker::Commands {
        breaks: format!("ip rule add {rule}"),
        mends: format!("ip rule del {rule}"),
    }
}

/// A breaker that lays an empty filesystem over `path`, which hides what is
/// mounted there from everything that looks, and takes it away again
/// (Q-230): what is underneath stays mounted, and whoever holds a file there
/// keeps it.
fn covered(path: &str) -> Breaker {
    let path = quoted(path);
    Breaker::Commands {
        breaks: format!("mount -t tmpfs atomos-broken {path}"),
        mends: format!("umount {path}"),
    }
}

/// The section of a unit a breaker's drop-in, or the unit it writes whole,
/// writes `lines` in.
#[derive(Debug, Clone, Copy)]
enum Section {
    Unit,
    Service,
    Socket,
    Timer,
    Install,
}

/// The script that holds the ingress program back from `interface`, which
/// `ingress:dhcp_held_back/<network>` hands the machine it asks to run
/// ([`Check::DhcpHeldBack`], decision 0086): a runtime drop-in of its own
/// name -- beside a breaker's, `atomos-broken.conf` -- has the network's
/// unit wait, in place of its attach, for as long as it is not stopped;
/// then the unit is started again without waiting for it: it stops as ever
/// -- the network's entries and statement taken away, its Kea, bound to it,
/// stopped first -- and stays in its start, attaching nothing, its Kea's
/// start waiting behind it. Written here beside the breakers' drop-ins, the
/// one place a unit's section is laid over a machine under test.
fn holding_back(interface: &str) -> String {
    let unit = atomos_ingress::program::instance(interface);
    let (laid, _) = drop_in(
        &unit,
        HELD_BACK_DROP_IN,
        &[(
            Section::Service,
            "ExecStart=\nExecStart=/usr/bin/sleep infinity\nTimeoutStartSec=infinity\n",
        )],
    );
    format!("{laid} && systemctl --no-block restart {}", quoted(&unit))
}

/// The script that releases the program again over `interface`: the
/// drop-in of [`holding_back`] taken away, whether it was laid or not, and
/// the network's unit started again -- its Kea with it.
fn releasing(interface: &str) -> String {
    let unit = atomos_ingress::program::instance(interface);
    format!(
        "rm -f {} && systemctl daemon-reload && systemctl restart {}",
        dropped_at(&unit, HELD_BACK_DROP_IN),
        quoted(&unit)
    )
}

/// What [`holding_back`]'s drop-in is named.
const HELD_BACK_DROP_IN: &str = "atomos-held-back";

/// A breaker that lays a drop-in over `unit`, `lines` in `section`, where
/// systemd reads it and nothing writes, and takes it away again (Q-230): the
/// unit keeps running, and what systemd says of it changes. The one place a
/// claim's breaker writes a unit's section, which no image carries: the
/// hardening check excepts it.
fn dropped_in(unit: &str, section: Section, lines: &str) -> Breaker {
    dropped_in_sections(unit, &[(section, lines)], None)
}

/// [`dropped_in`], with lines in more than one section of the unit, and what
/// is run after the drop-in is written and after it is taken away, if
/// anything: a unit started again over it.
fn dropped_in_sections(
    unit: &str,
    sections: &[(Section, &str)],
    then: Option<(&str, &str)>,
) -> Breaker {
    let (breaks, mends) = drop_in(unit, BROKEN_DROP_IN, sections);
    match then {
        None => Breaker::Commands { breaks, mends },
        Some((broken, mended)) => Breaker::Commands {
            breaks: format!("{breaks} && {broken}"),
            mends: format!("{mends} && {mended}"),
        },
    }
}

/// What a breaker's drop-in is named.
const BROKEN_DROP_IN: &str = "atomos-broken";

/// The commands that lay a drop-in `name` over `unit`, with lines in each of
/// `sections`, and that take it away again: what [`dropped_in`] breaks and
/// mends with, and what a claim asked inside a unit's own confinement
/// starts an instance of it with -- under a name of its own, as systemd
/// reads the instance's drop-in alone of two named alike, the template's
/// and its instance's, and a breaker's on the template would go unread.
fn drop_in(unit: &str, name: &str, sections: &[(Section, &str)]) -> (String, String) {
    let directory = quoted(&format!("{RUNTIME_UNITS}/{unit}.d"));
    let file = dropped_at(unit, name);
    (
        format!(
            "mkdir -p {directory} && printf %s {} > {file} && systemctl daemon-reload",
            quoted(&sections_written(sections))
        ),
        format!("rm {file} && systemctl daemon-reload"),
    )
}

/// The command that writes a whole unit to `path`, quoted for the shell
/// where it needs to be already, with `lines` in each of `sections`: a unit
/// a breaker puts where its package left none, as the timers of
/// `hardening:not_periodic/<timer>` are. Beside the drop-ins, the one place
/// a claim's breaker writes a unit's section.
fn unit_written(path: &str, sections: &[(Section, &str)]) -> String {
    format!(
        "printf '%s\\n' {} > {path}",
        quoted(&sections_written(sections))
    )
}

/// `sections` as a unit file writes them: each header on a line of its own,
/// its lines under it.
fn sections_written(sections: &[(Section, &str)]) -> String {
    sections
        .iter()
        .map(|(section, lines)| {
            let header = match section {
                Section::Unit => "[Unit]",
                Section::Service => "[Service]",
                Section::Socket => "[Socket]",
                Section::Timer => "[Timer]",
                Section::Install => "[Install]",
            };
            format!("{header}\n{lines}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Where systemd reads the units and drop-ins laid over a running machine,
/// which go with its next start.
const RUNTIME_UNITS: &str = "/run/systemd/system";

/// The drop-in `name` over `unit` that [`drop_in`] lays, its directory
/// quoted for the shell as [`drop_in`] writes it.
fn dropped_at(unit: &str, name: &str) -> String {
    format!(
        "{}/{name}.conf",
        quoted(&format!("{RUNTIME_UNITS}/{unit}.d"))
    )
}

/// That the fetcher's `request` for the loader `service` (decisions 0089
/// and 0092) is taken: no request is left in the fetcher's requests'
/// directory once the machine settled -- the loader's path unit starts it
/// while the request is there, and its first step takes it away. Claimed
/// as `id`, from `origin`. Broken by a request made while the path unit
/// is stopped, which sees nothing; mended by starting it again, which
/// starts the loader at once for a request already there -- what a path
/// unit that only watched a file being written would not do, and so not
/// what a list fetched while the loader ran would get either.
///
/// The directory is the fetcher's runtime directory, which systemd makes
/// at its first start -- the boot starts it -- and keeps past each run
/// (`RuntimeDirectoryPreserve=yes`). The breaker writes the request into
/// it and makes nothing: where the fetcher never started, there is no
/// directory, and the claim cannot be broken, which says so.
fn request_taken(service: &str, request: &str, id: &str, origin: Origin) -> Expectation {
    let path = format!("{}/{request}", atomos_feeds::program::REQUESTS);
    let place = quoted(&path);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("systemctl stop {service}.path && : > {place}"),
            mends: format!("systemctl start {service}.path"),
        },
        id: id.to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: Argv::new(
                "test".to_owned(),
                vec!["!".to_owned(), "-e".to_owned(), path],
            ),
        },
    }
}

/// A word as `sh` reads it back: in single quotes, each single quote in it
/// closed, escaped and opened again -- an address, a path or a network's name
/// may hold one.
fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// That a command, run by `sh`, answers `value` and nothing else: the whole of
/// what it prints, a line, so that a value cannot pass on a longer one
/// holding it, at either end. A line after it is compared too, since `sh`
/// drops every line break at the end of what a command says: `value` and an
/// empty line after it -- a second filesystem's label that has none -- is
/// not `value`. `command` is quoted where it needs to be already.
fn answers(command: &str, value: &str) -> Check {
    Check::CommandSucceeds {
        argv: Argv::new(
            "sh".to_owned(),
            vec![
                "-c".to_owned(),
                format!(
                    "test \"$({command}; echo .)\" = {}",
                    quoted(&format!("{value}\n."))
                ),
            ],
        ),
    }
}

/// A value as `nmcli -g` prints one: a backslash and a colon escaped, so that
/// a list of values can be told apart from one value holding a colon.
fn as_nmcli_prints(value: &str) -> String {
    value.replace('\\', "\\\\").replace(':', "\\:")
}

/// The image's list of the packages it carries, written by the build from
/// its record once the package tooling has gone (Q-402): a paragraph a
/// package, `Package:`, `Version:` and `Architecture:`, in the order of their
/// names, as dpkg's own database writes the same three fields. What asked
/// dpkg on a running machine asks this instead.
pub const PACKAGE_LIST: &str = "/usr/lib/atomos/packages";

/// A breaker that takes `package` off the image's list, and puts the list
/// back as it was (Q-230).
fn off_the_list(package: &str) -> Breaker {
    let stanza = package.replace('.', "\\.");
    Breaker::Commands {
        breaks: format!(
            "cp -p {PACKAGE_LIST} /run/atomos-broken-packages && sed -i {} {PACKAGE_LIST}",
            quoted(&format!("/^Package: {stanza}$/,/^$/d"))
        ),
        mends: format!("mv /run/atomos-broken-packages {PACKAGE_LIST}"),
    }
}

/// That the image carries a package: its paragraph in the image's list, by
/// the `Package:` line whole, so that `vim` cannot pass on `vim-common`.
fn installed(package: &str) -> Check {
    Check::FileContains {
        path: PACKAGE_LIST.to_owned(),
        needle: format!("Package: {package}\n"),
    }
}

/// Derive everything the configuration claims about the finished system.
///
/// The result is deterministic: the same configuration yields the same
/// expectations in the same order (§13).
#[must_use]
pub fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    out.extend(derive_identity(config));
    out.extend(system::derive(config));
    out.extend(packages::derive(&config.packages));
    out.extend(files::derive(&config.files));
    out.extend(users::derive(&config.users));
    out.extend(networks::derive(config));
    out.extend(neighbours::derive(config));
    out.extend(trust::derive(config));
    out.extend(dns::derive(config));
    out.extend(time::derive(config));
    let country = config
        .country
        .as_ref()
        .map(|country| system_or_site(config, ("country", "sites.country"), country));
    out.extend(hardware::derive(
        &config.hardware,
        crate::proprietary::parts(config).firmware,
        &crate::country::of(config).code,
        country.as_ref(),
    ));
    out.extend(media::derive(config));
    out.extend(firewall::derive(config));
    out.extend(ingress::derive(config));
    out.extend(operator_tests::derive(config));
    out.extend(asks::derive(config));
    out.extend(links::derive(config));
    out.extend(services::derive(config));
    out.extend(kiosk::derive(config));
    out.extend(desktop::derive(config));
    out.extend(ssh::derive(config));
    out.extend(wireguard::derive(config));
    out.extend(vault::derive(config));
    out.extend(dyndns::derive(config));
    out.extend(telemetry::derive(config));
    out.extend(storage::derive(config));
    out.extend(state::derive(config));
    out.extend(backup::derive(config));
    out.push(machine_id(config));
    out.extend(mounts::derive(config));
    out.extend(journal::derive(config));
    out.extend(delivery::derive(config));
    out.extend(updates::derive(config));
    out.extend(hardening::derive(config));
    out.extend(manuals::derive());
    out.extend(health::derive());
    out.extend(bus::derive());
    out.extend(memory::derive(config));
    out.extend(nss::derive());
    out.extend(base::derive(config));
    on_the_project_s_networks(
        config,
        in_the_project(config, sealed_pools(config, sealed_tunnels(config, out))),
    )
}

/// Whether `config` is a machine of a project, assembled from its own file
/// and the project file: a configuration of a single file takes nothing
/// from anywhere, and a machine of a project takes its name from its entry
/// at least.
fn of_a_project(config: &Config) -> bool {
    !config.from_the_project.is_empty()
}

/// Where a machine's clock or country is written, `value`: its own `system`
/// block -- `own` -- or, for a machine of a project, which takes both from
/// its site (round 15), the site's line in the project file, `site`.
fn system_or_site<T>(
    config: &Config,
    (own, site): (&str, &str),
    value: &atomos_yaml::Spanned<T>,
) -> Origin {
    let line = value.defined.line();
    if of_a_project(config) {
        Origin::in_the_project(site, Some(line))
    } else {
        Origin::declared(own, line)
    }
}

/// Every claim said of a network's line in a machine of a project's own
/// file, said of the field that file writes there: `network`, the project's
/// network it is on (round 15), where a configuration of a single file
/// writes the `name` of a network of its own.
fn on_the_project_s_networks(config: &Config, mut claims: Vec<Expectation>) -> Vec<Expectation> {
    if !of_a_project(config) {
        return claims;
    }
    for claim in &mut claims {
        if !claim.origin.in_project && claim.origin.field == "networks.name" {
            "networks.network".clone_into(&mut claim.origin.field);
        }
    }
    claims
}

/// Every claim whose line is the project file's said to be, by the field it
/// is written as there: a machine of a project is assembled from two files,
/// and a line number is a line of one of them.
fn in_the_project(config: &Config, mut claims: Vec<Expectation>) -> Vec<Expectation> {
    // `networks.dhcp` and `networks.dhcp.range` are one value: either path
    // within the other, a dot apart.
    let within = |longer: &str, shorter: &str| {
        longer
            .strip_prefix(shorter)
            .filter(|rest| rest.is_empty() || rest.starts_with('.'))
            .map(str::len)
    };
    for claim in &mut claims {
        let Some(line) = claim.origin.line else {
            continue;
        };
        let field = claim.origin.field.as_str();
        let written = config.from_the_project.iter().find_map(|owned| {
            if owned.at.line != line || claim.origin.column.is_some_and(|c| c != owned.at.column) {
                return None;
            }
            match within(field, owned.field) {
                Some(rest) => Some(format!("{}{}", owned.written, &field[field.len() - rest..])),
                None => within(owned.field, field).map(|_| owned.written.to_owned()),
            }
        });
        if let Some(written) = written {
            claim.origin.field = written;
            claim.origin.in_project = true;
        }
    }
    claims
}

/// Why an encrypted pool's datasets are not there, where its keys are in a
/// vault a TPM opens.
const SEALED_POOL: &str = "an encrypted pool's keys are derived from the vault, which a TPM \
                           opens once the installer seals it, and the installer is not built \
                           (M8.4)";

/// The claims of a machine with a pool that are about the machine, not about
/// a pool on it: they hold before any pool is made.
const NEEDS_NO_POOL: &[&str] = &["storage:hostid", "storage:arc", "storage:zed_said"];

/// Every claim a pool declares -- its own, and the journal's and the vault's
/// runtime half kept on it -- said to be not built where it does not hold: where
/// a pool is encrypted and the vault its keys are derived from is one a TPM
/// opens, which only the installer seals (`unbuilt-storage-pools`). The
/// machine creates its pools at its first start (Q-370), which is built.
fn sealed_pools(config: &Config, claims: Vec<Expectation>) -> Vec<Expectation> {
    let opens = config
        .vault
        .as_ref()
        .is_some_and(|vault| vault.value.unlock.value.opens_at_boot());
    if opens || !config.has_an_encrypted_pool() {
        return claims;
    }
    claims
        .into_iter()
        .map(|mut claim| {
            let on_the_pool = claim.origin.field.starts_with("pools")
                && !NEEDS_NO_POOL.contains(&claim.id.as_str());
            if on_the_pool {
                claim.check = Check::unbuilt(SEALED_POOL.to_owned(), claim.check);
            }
            claim
        })
        .collect()
}

/// Why `WireGuard` does not come up yet, where it cannot.
const SEALED_TUNNEL: &str = "WireGuard is given its server key from the vault, which a TPM \
                             opens, and the installer that seals it to the machine is not built";

/// Every claim of `WireGuard`'s, and every claim about a network of its
/// own, said to be not built where it does not hold, where its server key is
/// in a vault a TPM opens: nothing gives the interface its key until the
/// installer that seals the vault is built, so the tunnel does not come up.
/// A claim is about a network where its id names it --
/// `services:resolver/vpn`, `firewall:closed/vpn->lan`.
fn sealed_tunnels(config: &Config, claims: Vec<Expectation>) -> Vec<Expectation> {
    let sealed = config
        .vault
        .as_ref()
        .is_some_and(|vault| !vault.value.unlock.value.opens_at_boot());
    if !sealed || config.wireguard.is_empty() {
        return claims;
    }
    let tunnels: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| config.is_tunnel(network))
        .map(|network| network.name.value.as_str())
        .collect();
    claims
        .into_iter()
        .map(|mut claim| {
            let about_one = claim
                .id
                .split(['/', ':'])
                .flat_map(|part| part.split("->"))
                .any(|named| tunnels.contains(&named));
            if claim.id.starts_with("wireguard:") || about_one {
                claim.check = Check::unbuilt(SEALED_TUNNEL.to_owned(), claim.check);
            }
            claim
        })
        .collect()
}

/// That the machine runs with the ID `atomos-init` kept on the ESP it booted
/// from (Q-149).
fn machine_id(config: &Config) -> Expectation {
    Expectation {
        breaker: Breaker::OfItsKind,
        id: "boot:machine_id_kept".to_owned(),
        // What the machine's own init did, read back from the running machine.
        level: Level::Three,
        origin: Origin::declared("target", config.target.defined.line()),
        check: Check::MachineIdKept,
    }
}

/// `name` and `description` reach `os-release`, which is how an image that
/// nobody has the configuration for can still say what it is.
fn derive_identity(config: &Config) -> Vec<Expectation> {
    let mut out = vec![Expectation {
        breaker: Breaker::OfItsKind,
        id: "identity:image_id".to_owned(),
        // The file the module wrote, read back: nothing on the machine reports
        // it any other way without a bus to ask.
        level: Level::One,
        origin: Origin::declared("name", config.name.defined.line()),
        check: Check::FileContains {
            path: "/usr/lib/os-release".to_owned(),
            needle: format!("IMAGE_ID={}", config.name.value),
        },
    }];

    if let Some(description) = &config.description {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: "identity:pretty_name".to_owned(),
            level: Level::One,
            origin: Origin::declared("description", description.defined.line()),
            check: Check::FileContains {
                path: "/usr/lib/os-release".to_owned(),
                needle: format!(
                    "PRETTY_NAME={}",
                    crate::schema::os_release_quoted(&description.value)
                ),
            },
        });
    }
    out
}
