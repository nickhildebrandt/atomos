// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `vault` block: the machine opens its vault
//! the way the configuration says, holds it open, and has no other way to
//! fall back to (Q-115, Q-120, Q-123) -- what needs a secret does not start
//! without it, and the base runs on (decision 0152); and where a network's secret is the
//! vault's, NetworkManager knows the keyring that gives it (decision 0032).
//!
//! Its keyring is ordered after the system bus, which its NetworkManager
//! agent talks over: what the machine's systemd loaded, read back from it.
//!
//! A vault the TPM opens claims too that the ESP keeps its passphrase sealed
//! in full -- opened by that seal at this boot, or sealed so at this boot --
//! and that the moment its seal opens in is over (decisions 0065, 0258).

use super::{Breaker, Check, Expectation, Level, Origin, Section, Why, dropped_in};
use crate::schema::Config;
use crate::schema::vault::{
    CARRIED, DEVICE_VAULT_DATASET, DEVICE_VAULT_MOUNT, KEYBOARD_OPTION, KEYRING_UNIT, OPEN_UNIT,
    PROGRAM, REFUSED, SEAL_UNIT, SEALED, STAGED, Unlock,
};

/// The keyring's unit, as the build writes it.
const UNIT: &str = "/etc/systemd/system/atomos-keyring.service";

/// Where the keyring's unit is kept while a claim about it is broken.
const UNIT_ASIDE: &str = "/run/atomos-keyring.service.kept";

/// The units the network is up by, none of which the keyring may be
/// ordered before (decision 0152): the network never waits for the vault.
const NETWORK: [&str; 5] = [
    "NetworkManager.service",
    "network-pre.target",
    "network.target",
    "nss-lookup.target",
    "time-sync.target",
];

/// The claims of what the keyring's failure stops, and of what waits for
/// it (decision 0152, which replaced the halt of decision 0031): each one
/// property of its unit as systemd shows it, so that each breaker -- the
/// property changed back to what it was -- is seen to break its own claim
/// on the running machine.
///
/// - `vault:not_opened_stops_itself`: a vault that does not open is never
///   worked around -- what needs a secret does not start -- and the rest
///   of the machine runs on: no `FailureAction=`.
/// - `vault:not_opened_falls_back`, where an administrator signs versions
///   for the machine (`falls_back`, decision 0078) -- the one whose boots
///   are counted and whose updater keeps a fallback: a version on trial
///   whose vault does not open starts the version before (decision 0067),
///   `OnFailure=` names the fallback.
/// - `vault:network_never_waits`: the network never waits for a person at
///   the console: the keyring is ordered before none of the units the
///   network is up by ([`NETWORK`]).
fn not_opened(way: &str, origin: &dyn Fn() -> Origin, falls_back: bool) -> Vec<Expectation> {
    use crate::schema::update::FALLBACK;
    let claim = |id: &str, breaker: Breaker, script: String| Expectation {
        breaker,
        id: format!("vault:{id}/{way}"),
        level: Level::Two,
        origin: origin(),
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), script],
        },
    };
    let mut claims = vec![claim(
        "not_opened_stops_itself",
        dropped_in(KEYRING_UNIT, Section::Unit, "FailureAction=halt\n"),
        format!(
            "action=$(systemctl show -P FailureAction {KEYRING_UNIT}); [ \"$action\" = none ] || \
                 {{ echo \"{KEYRING_UNIT} says FailureAction=$action: a vault that does not open \
                 stops the base with it\"; exit 1; }}"
        ),
    )];
    if falls_back {
        claims.push(claim(
            "not_opened_falls_back",
            // A drop-in adds to a unit's dependencies and never takes one
            // away (an empty `OnFailure=` is ignored, as the QEMU run of
            // 2026-12-21 showed): the unit's own line taken out, and the
            // unit put back.
            Breaker::Commands {
                breaks: format!(
                    "cp {UNIT} {UNIT_ASIDE} && sed -i '/^OnFailure=/d' {UNIT} && systemctl \
                     daemon-reload"
                ),
                mends: format!("mv {UNIT_ASIDE} {UNIT} && systemctl daemon-reload"),
            },
            format!(
                "case \" $(systemctl show -P OnFailure {KEYRING_UNIT}) \" in *\" {FALLBACK} \"*) ;; \
                 *) echo \"{KEYRING_UNIT} does not start {FALLBACK} where it fails: a version on \
                 trial whose vault does not open is kept\"; exit 1;; esac"
            ),
        ));
    }
    claims.push(claim(
        "network_never_waits",
        dropped_in(
            KEYRING_UNIT,
            Section::Unit,
            "Before=NetworkManager.service\n",
        ),
        format!(
            "before=\" $(systemctl show -P Before {KEYRING_UNIT}) \"; for unit in {network}; do \
                 case \"$before\" in *\" $unit \"*) echo \"{KEYRING_UNIT} is ordered before $unit: \
                 the network waits for the vault\"; exit 1;; esac; done",
            network = NETWORK.join(" "),
        ),
    ));
    claims
}

/// The system bus's unit, as Debian ships it.
const BUS: &str = "dbus.service";

/// Why the keyring's order after the bus is not broken.
const ORDERED_ONCE: &str = "the order the keyring's unit file in the image declares: a drop-in \
                            adds to `After=` and takes nothing from it, so only another image \
                            changes it";

/// `vault:ordered_after_the_bus`: the keyring after the system bus, so that
/// it stops before it and its NetworkManager agent never outlives it
/// (systemd.unit(5): stopping is ordered in reverse) -- the directive in
/// force on the machine, as its systemd loaded the unit (decision 0032,
/// amended 2026-12-23).
fn ordered_after_the_bus(origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(Why::SetAtStart, ORDERED_ONCE),
        id: "vault:ordered_after_the_bus".to_owned(),
        level: Level::Two,
        origin,
        check: shows("After", BUS.to_owned()),
    }
}

/// What systemd shows of the keyring's `property`, holding `needle`.
fn shows(property: &str, needle: String) -> Check {
    Check::CommandOutputContains {
        argv: vec![
            "systemctl".to_owned(),
            "show".to_owned(),
            format!("--property={property}"),
            KEYRING_UNIT.to_owned(),
        ],
        needle,
    }
}

/// Why what the keyring says of itself is not broken.
const SAID_ONCE: &str = "what the keyring says once it opened the vault: stopped to break the \
                         claim, it would want the vault's passphrase again to say it, and \
                         nothing on the machine has it";

/// The vault is open, opened only the way the configuration says, and a vault
/// that does not open stops what needs a secret and nothing else.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(vault) = config.vault_opened_at_boot() else {
        return Vec::new();
    };
    let way = vault.value.unlock.value;
    let origin = || Origin::declared("vault.unlock", vault.value.unlock.defined.line());
    let mut claims = vec![
        Expectation {
            breaker: Breaker::Unbreakable(Why::Said, SAID_ONCE),
            id: format!("vault:held_open/{}", way.word()),
            // The keyring says so once the vault opened, and not before: what
            // waits for it waits for an open vault.
            level: Level::Three,
            origin: origin(),
            check: shows("StatusText", "StatusText=The vault is open,".to_owned()),
        },
        Expectation {
            breaker: dropped_in(
                KEYRING_UNIT,
                Section::Service,
                "ExecStart=\nExecStart=/bin/true broken\n",
            ),
            id: format!("vault:opened_by/{}", way.word()),
            level: Level::Two,
            origin: origin(),
            check: shows(
                "ExecStart",
                format!(
                    "argv[]={PROGRAM} {}{}{} ;",
                    // The layout a person types in, where one is asked,
                    // which the question names.
                    if way == Unlock::Passphrase {
                        format!("{KEYBOARD_OPTION} {} ", config.keyboard.value)
                    } else {
                        String::new()
                    },
                    way.word(),
                    if config.device_vault_pool().is_some() {
                        format!(" {DEVICE_VAULT_MOUNT}")
                    } else {
                        String::new()
                    }
                ),
            ),
        },
        ordered_after_the_bus(origin()),
    ];
    // The fallback where the version that runs may be on trial: a machine an
    // administrator signs versions for, as the keyring's unit says it
    // (decision 0078).
    claims.extend(not_opened(way.word(), &origin, config.published.is_some()));
    // Where a network's secret is the vault's, NetworkManager took the keyring
    // that gives it (decision 0032): the keyring says so once NetworkManager
    // accepted it, and not before.
    let secret = config
        .networks
        .iter()
        .find_map(|network| match (&network.pppoe, &network.wifi) {
            (Some(pppoe), _) => Some(("networks.pppoe.password", pppoe.password.defined.line())),
            (_, Some(wifi)) => Some(("networks.wifi.passphrase", wifi.passphrase.defined.line())),
            _ => None,
        });
    // What the machine keeps is kept on its state pool (Q-128): the keyring
    // says so once it opened the device vault there, and not where the pool
    // was not mounted -- and the pool's dataset is what is mounted there.
    if let Some(pool) = config.device_vault_pool() {
        let origin = || Origin::declared("pools", pool.name.defined.line());
        claims.push(Expectation {
            breaker: Breaker::Unbreakable(Why::Said, SAID_ONCE),
            id: "vault:device_vault_kept".to_owned(),
            level: Level::Three,
            origin: origin(),
            check: shows("StatusText", "kept on this machine".to_owned()),
        });
        claims.push(super::mounts::answered(
            "vault:device_vault_on_pool".to_owned(),
            origin(),
            DEVICE_VAULT_MOUNT,
            "FSTYPE",
            "zfs",
        ));
        claims.push(super::mounts::answered(
            "vault:device_vault_dataset".to_owned(),
            origin(),
            DEVICE_VAULT_MOUNT,
            "SOURCE",
            &crate::schema::storage::dataset(&pool.name.value, DEVICE_VAULT_DATASET),
        ));
    }
    if let Some((field, line)) = secret {
        claims.push(Expectation {
            breaker: Breaker::Unbreakable(Why::Said, SAID_ONCE),
            id: "vault:known_to_networkmanager".to_owned(),
            level: Level::Three,
            origin: Origin::declared(field, line),
            check: shows(
                "StatusText",
                "NetworkManager asks it for its networks' secrets".to_owned(),
            ),
        });
    }
    if way == Unlock::Tpm {
        claims.push(sealed_in_full(origin()));
        // The moment its seal opens in, claimed once a machine: the SSH host
        // key's claims ask it where the host key is sealed too.
        if !config.seals_its_host_key() {
            claims.push(super::ssh::moment_closed_claim(
                "vault:sealed_moment_closed",
                origin(),
            ));
        }
    }
    [claims, held(config, origin())].concat()
}

/// `vault:sealed_in_full/tpm` (decision 0258): the ESP keeps the vault's
/// passphrase sealed to the image's signed PCR policy and to PCR 7 and
/// PCR 12 -- opened by that seal at this boot, or, where the vault opened
/// from the seal atomos Setup staged, sealed so at this boot. Broken by the seal set aside.
fn sealed_in_full(origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mv {SEALED} {SEALED}.aside"),
            mends: format!("mv {SEALED}.aside {SEALED}"),
        },
        id: "vault:sealed_in_full/tpm".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), sealed_in_full_said()],
        },
    }
}

/// Whether the vault's passphrase is sealed in full on the ESP, each reason
/// said where it is not: no ESP, nothing sealed, a seal `atomos-init`
/// refused, one that did not open, a staged one or a passphrase typed and
/// not sealed again.
fn sealed_in_full_said() -> String {
    format!(
        "said=; mountpoint -q /efi || said=\" no ESP is mounted at /efi;\"; \
         test -s {SEALED} || said=\"$said nothing is sealed at {SEALED};\"; \
         if systemctl is-active -q {SEAL_UNIT}; then :; \
         elif test -e {REFUSED}; then \
         said=\"$said the seal was refused before it was opened, as $(cat {REFUSED}), and \
         not sealed again ($(systemctl show -P Result {SEAL_UNIT}));\"; \
         elif test -e {STAGED}; then \
         said=\"$said the vault opened by the credential Setup staged and was not sealed in \
         full ($(systemctl show -P Result {SEAL_UNIT}));\"; \
         elif ! systemctl is-active -q {OPEN_UNIT}; then \
         said=\"$said the vault did not open by its seal ($(systemctl show -P Result \
         {OPEN_UNIT})) and was not sealed again ($(systemctl show -P Result {SEAL_UNIT}));\"; \
         fi; \
         test -z \"$said\" || {{ echo \"the vault is not sealed in full to the TPM:$said\"; \
         exit 1; }}"
    )
}

/// Where the carried vault keeps an entry aside while a claim about it is
/// broken.
const ASIDE: &str = "/run/atomos-vault.kept";

/// What the vault the image carries holds: each entry the configuration
/// refers to -- by its name, which the file keeps in the clear -- and, for a
/// machine of a project, whose vault is its own (round 15), nothing else: no
/// other machine's secret is in it.
fn held(config: &Config, block: Origin) -> Vec<Expectation> {
    let mut wanted: Vec<(String, Origin)> = Vec::new();
    for reference in config.references() {
        if wanted.iter().all(|(entry, _)| *entry != reference.entry) {
            wanted.push((
                reference.entry.clone().into_owned(),
                Origin::declared(reference.field, reference.at.line),
            ));
        }
    }
    let aside = format!("cp {CARRIED} {ASIDE}");
    let back = format!("cp {ASIDE} {CARRIED}");
    let mut claims: Vec<Expectation> = wanted
        .iter()
        .map(|(entry, origin)| Expectation {
            id: format!("vault:holds/{entry}"),
            level: Level::One,
            origin: origin.clone(),
            // An entry's line is its name and a tab: only an entry has one.
            check: Check::CommandSucceeds {
                argv: vec![
                    "grep".to_owned(),
                    "-qP".to_owned(),
                    format!("^{entry}\\t"),
                    CARRIED.to_owned(),
                ],
            },
            breaker: Breaker::Commands {
                breaks: format!("{aside} && sed -i '/^{entry}\t/d' {CARRIED}"),
                mends: back.clone(),
            },
        })
        .collect();
    if super::of_a_project(config) {
        let mut names: Vec<&str> = wanted.iter().map(|(entry, _)| entry.as_str()).collect();
        names.sort_unstable();
        let listed: String = names.iter().flat_map(|name| [*name, " "]).collect();
        claims.push(Expectation {
            id: "vault:holds_only".to_owned(),
            level: Level::One,
            origin: block,
            // Its entries, in the order the file keeps them -- by name -- and
            // no other.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "test \"$(grep -P '\\t' {CARRIED} | cut -f1 | tr '\\n' ' ')\" = '{listed}'"
                    ),
                ],
            },
            breaker: Breaker::Commands {
                breaks: format!("{aside} && printf 'stranger\\tAAAA\\n' >> {CARRIED}"),
                mends: back,
            },
        });
    }
    claims
}
