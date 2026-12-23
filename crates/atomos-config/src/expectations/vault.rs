// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `vault` block: the machine opens its vault
//! the way the configuration says, holds it open, and has no other way to
//! fall back to (Q-115, Q-120, Q-123); and where a network's secret is the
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
    CARRIED, OPEN_UNIT, PROGRAM, REFUSED, RUNTIME_DATASET, RUNTIME_MOUNT, SEAL_UNIT, SEALED,
    STAGED, Unlock,
};

/// The unit that opens the vault and holds it.
const KEYRING: &str = "atomos-keyring.service";

/// What `vault:not_opened_halts` asks: the keyring's unit stops the machine
/// where it fails -- or, on a boot `atomos-init` was told is counted and
/// laid the trial's drop-in over it for, starts it again; anything else
/// said.
fn halts_or_tries_again() -> String {
    use crate::schema::update::ON_TRIAL_NAMED;
    format!(
        "action=$(systemctl show --property=FailureAction {KEYRING}); \
         case \"$action\" in \
         FailureAction=halt) ;; \
         FailureAction=reboot) [ -e /run/systemd/system/{KEYRING}.d/{ON_TRIAL_NAMED} ] || \
         {{ echo \"{KEYRING} starts the machine again where the vault does not open, and the \
         version is not on trial\"; exit 1; }};; \
         *) echo \"{KEYRING} says $action: a vault that does not open does not stop the \
         machine\"; exit 1;; \
         esac"
    )
}

/// `vault:not_opened_halts`: no other way to fall back to -- a vault that
/// does not open stops the machine, with the reason on its console (§6a),
/// or, on a version on trial, starts it again until the version before
/// starts ([`halts_or_tries_again`], decision 0067).
fn not_opened_halts(way: &str, origin: Origin) -> Expectation {
    Expectation {
        breaker: dropped_in(KEYRING, Section::Unit, "FailureAction=none\n"),
        id: format!("vault:not_opened_halts/{way}"),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), halts_or_tries_again()],
        },
    }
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
            KEYRING.to_owned(),
        ],
        needle,
    }
}

/// Why what the keyring says of itself is not broken.
const SAID_ONCE: &str = "what the keyring says once it opened the vault: stopped to break the \
                         claim, it would want the vault's passphrase again to say it, and \
                         nothing on the machine has it";

/// The vault is open, opened only the way the configuration says, and a vault
/// that does not open stops the machine.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(vault) = &config.vault else {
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
                KEYRING,
                Section::Service,
                "ExecStart=\nExecStart=/bin/true broken\n",
            ),
            id: format!("vault:opened_by/{}", way.word()),
            level: Level::Two,
            origin: origin(),
            check: shows(
                "ExecStart",
                format!(
                    "argv[]={PROGRAM} {}{} ;",
                    way.word(),
                    if config.runtime_vault_pool().is_some() {
                        format!(" {RUNTIME_MOUNT}")
                    } else {
                        String::new()
                    }
                ),
            ),
        },
        not_opened_halts(way.word(), origin()),
        ordered_after_the_bus(origin()),
    ];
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
    // says so once it opened the runtime vault there, and not where the pool
    // was not mounted -- and the pool's dataset is what is mounted there.
    if let Some(pool) = config.runtime_vault_pool() {
        let origin = || Origin::declared("pools", pool.name.defined.line());
        claims.push(Expectation {
            breaker: Breaker::Unbreakable(Why::Said, SAID_ONCE),
            id: "vault:runtime_kept".to_owned(),
            level: Level::Three,
            origin: origin(),
            check: shows("StatusText", "kept on this machine".to_owned()),
        });
        claims.push(super::mounts::answered(
            "vault:runtime_on_pool".to_owned(),
            origin(),
            RUNTIME_MOUNT,
            "FSTYPE",
            "zfs",
        ));
        claims.push(super::mounts::answered(
            "vault:runtime_dataset".to_owned(),
            origin(),
            RUNTIME_MOUNT,
            "SOURCE",
            &crate::schema::storage::dataset(&pool.name.value, RUNTIME_DATASET),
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
