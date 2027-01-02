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
//! A vault the TPM opens claims too that the ESP the machine started from
//! keeps its seal, and that the moment its seal opens in is over (decisions
//! 0065, 0258 as amended 2026-12-23).
//!
//! A vault a person opens by its passphrase on a machine whose kernel's
//! console is its screen is asked on the first serial line as well, by
//! systemd's agent there, which its path unit starts while a question is
//! there (decision 0031, Q-115).

use super::bus::BUS;
use super::{
    Argv, Breaker, Check, Expectation, Level, Origin, Outcome, Scripted, Section, Why, answers,
    covered, dropped_in, quoted,
};
use crate::machine::Subsystem;
use crate::schema::secret_floor::SecretField;
use crate::schema::vault::{
    BARRIER_UNIT, CARRIED, DEVICE_VAULT_DATASET, DEVICE_VAULT_MOUNT, EARLY_UNIT, KEYBOARD_OPTION,
    KEYRING_UNIT, OPENED_UNIT, POOLS_PHASE, PROGRAM, SEALED, Unlock,
};
use crate::schema::{Config, Target};

/// The vault's gate's unit, as the build writes it (Q-499).
const GATE: &str = "/etc/systemd/system/atomos-vault-opened.service";

/// Where the gate's unit is kept while a claim about it is broken.
const GATE_ASIDE: &str = "/run/atomos-vault-opened.service.kept";

/// The targets the network is up by, none of which the keyring may be
/// ordered before (decision 0152), beside the unit of what owns the links
/// ([`Subsystem::unit`]): the network never waits for the vault.
const NETWORK: [&str; 4] = [
    "network-pre.target",
    "network.target",
    "nss-lookup.target",
    "time-sync.target",
];

/// The claims of what a vault that does not open stops, and of what waits
/// for it (decision 0152, which replaced the halt of decision 0031, as
/// amended 2026-12-26 by Q-499): each one property of a unit as systemd
/// shows it, so that each breaker -- the property changed back to what it
/// was -- is seen to break its own claim on the running machine.
///
/// - `vault:not_opened_stops_itself`: a vault that does not open is never
///   worked around -- what needs a secret does not start -- and the rest
///   of the machine runs on: the keyring's unit has no `FailureAction=`.
/// - `vault:not_opened_falls_back`, where an administrator signs versions
///   for the machine (`falls_back`, decision 0078) -- the one whose boots
///   are counted and whose updater keeps a fallback: a version on trial
///   whose vault does not open for a cause of the version's starts the
///   version before (decision 0067) -- the vault's gate's `OnFailure=`
///   names the target that wants the fallback; the keyring stays up, and
///   fails no more.
/// - `vault:network_never_waits`: the network never waits for a person at
///   the console: the keyring is ordered before none of the units the
///   network is up by -- `links`, the unit of what owns the links, and
///   [`NETWORK`].
fn not_opened(
    way: &str,
    origin: &dyn Fn() -> Origin,
    falls_back: bool,
    links: &str,
) -> Vec<Expectation> {
    use crate::schema::update::CHECK_FAILED;
    let claim = |family: Scripted, breaker: Breaker, script: String| {
        let (id, argv) = family.claim(way, vec!["sh".to_owned(), "-c".to_owned(), script]);
        Expectation {
            breaker,
            id,
            level: Level::Two,
            origin: origin(),
            check: Check::CommandSucceeds { argv },
        }
    };
    let mut claims = vec![claim(
        Scripted::VaultNotOpenedStopsItself,
        dropped_in(KEYRING_UNIT, Section::Unit, "FailureAction=halt\n"),
        format!(
            "action=$(systemctl show -P FailureAction {KEYRING_UNIT}); [ \"$action\" = none ] || \
                 {{ echo \"{KEYRING_UNIT} says FailureAction=$action: a vault that does not open \
                 stops the base with it\"; exit 1; }}"
        ),
    )];
    if falls_back {
        claims.push(claim(
            Scripted::VaultNotOpenedFallsBack,
            // A drop-in adds to a unit's dependencies and never takes one
            // away (an empty `OnFailure=` is ignored, as the QEMU run of
            // 2026-12-21 showed): the unit's own line taken out, and the
            // unit put back.
            Breaker::Commands {
                breaks: format!(
                    "cp {GATE} {GATE_ASIDE} && sed -i '/^OnFailure=/d' {GATE} && systemctl \
                     daemon-reload"
                ),
                mends: format!("mv {GATE_ASIDE} {GATE} && systemctl daemon-reload"),
                outcome: Outcome::Otherwise,
            },
            format!(
                "case \" $(systemctl show -P OnFailure {OPENED_UNIT}) \" in \
                 *\" {CHECK_FAILED} \"*) ;; \
                 *) echo \"{OPENED_UNIT} does not reach {CHECK_FAILED} where it fails: a \
                 version on trial whose vault does not open is kept\"; exit 1;; esac"
            ),
        ));
    }
    claims.push(claim(
        Scripted::VaultNetworkNeverWaits,
        dropped_in(KEYRING_UNIT, Section::Unit, &format!("Before={links}\n")),
        format!(
            "before=\" $(systemctl show -P Before {KEYRING_UNIT}) \"; for unit in {links} \
                 {network}; do case \"$before\" in *\" $unit \"*) echo \"{KEYRING_UNIT} is \
                 ordered before $unit: the network waits for the vault\"; exit 1;; esac; done",
            network = NETWORK.join(" "),
        ),
    ));
    claims
}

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
        argv: Argv::new(vec![
            "systemctl".to_owned(),
            "show".to_owned(),
            format!("--property={property}"),
            KEYRING_UNIT.to_owned(),
        ]),
        needle,
    }
}

/// `vault:serves_without/<unit>` (Q-499, roadmap M7.34): `unit`, which
/// needs no secret of the vault, runs whether it opened or not -- it does
/// not require the vault's gate, nor start after it. The other half of the
/// one rule that what needs a secret waits for it: broken by a drop-in that
/// puts the unit behind the gate.
fn serves_without(unit: &str, origin: Origin) -> Expectation {
    Expectation {
        breaker: dropped_in(
            unit,
            Section::Unit,
            &format!("Requires={OPENED_UNIT}\nAfter={OPENED_UNIT}\n"),
        ),
        id: format!("vault:serves_without/{unit}"),
        level: Level::Two,
        origin,
        check: Check::CommandOutputExcludes {
            argv: Argv::new(vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                "--property=Requires".to_owned(),
                "--property=After".to_owned(),
                unit.to_owned(),
            ]),
            needle: OPENED_UNIT.to_owned(),
        },
    }
}

/// What serves without the vault on a machine of `config` (Q-499), each
/// claimed from `origin`: what owns the links ([`Subsystem::unit`]) and the
/// firewall where it has networks, the resolver where it serves a network's DNS.
fn served_without(config: &Config, origin: impl Fn() -> Origin) -> Vec<Expectation> {
    let mut units = Vec::new();
    if !config.networks.is_empty() {
        units.extend([
            Subsystem::of(config).unit(),
            crate::schema::firewall::RULESET_UNIT,
        ]);
    }
    if config.resolves_for_a_network() {
        units.push(crate::schema::dns::RESOLVER_UNIT);
    }
    units
        .into_iter()
        .map(|unit| serves_without(unit, origin()))
        .collect()
}

/// Why what the keyring says of itself is not broken.
const SAID_ONCE: &str = "what the keyring says once it opened the vault: stopped to break the \
                         claim, it would want what opens the vault again to say it, and \
                         nothing on the machine has it";

/// What the machine keeps is kept on its state pool (Q-128): the keyring
/// says so once it opened the device vault there, and not where the pool
/// was not mounted -- and the pool's dataset is what is mounted there.
fn kept_on_its_pool(config: &Config) -> Vec<Expectation> {
    let Some(pool) = config.device_vault_pool() else {
        return Vec::new();
    };
    let origin = || Origin::placed("pools", &pool.name);
    vec![
        Expectation {
            breaker: Breaker::Unbreakable(Why::Said, SAID_ONCE),
            id: "vault:device_vault_kept".to_owned(),
            level: Level::Three,
            origin: origin(),
            check: shows("StatusText", "kept on this machine".to_owned()),
        },
        answered(
            (Scripted::VaultDeviceVaultOnPool, ""),
            origin(),
            DEVICE_VAULT_MOUNT,
            "FSTYPE",
            "zfs",
        ),
        answered(
            (Scripted::VaultDeviceVaultDataset, ""),
            origin(),
            DEVICE_VAULT_MOUNT,
            "SOURCE",
            &crate::schema::storage::dataset(&pool.name.value, DEVICE_VAULT_DATASET),
        ),
    ]
}

/// The claim that `findmnt` answers exactly this for a column of what is
/// mounted at `path` -- the whole line, so that a value cannot pass on a
/// longer one holding it: the claim of `family`, `variable` its id's
/// variable part.
fn answered(
    (family, variable): (Scripted, &str),
    origin: Origin,
    path: &str,
    column: &str,
    value: &str,
) -> Expectation {
    let (id, check) = answers(
        family,
        variable,
        &format!(
            "findmnt --noheadings --output {column} --mountpoint {}",
            quoted(path)
        ),
        value,
    );
    Expectation {
        breaker: covered(path),
        id,
        level: Level::Three,
        origin,
        check,
    }
}

/// The vault is open, opened only the way the configuration says, and a vault
/// that does not open stops what needs a secret and nothing else (Q-499).
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(vault) = config.vault_opened_at_boot() else {
        return Vec::new();
    };
    let way = vault.value.unlock.value;
    let origin = || Origin::placed("vault.unlock", &vault.value.unlock);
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
    ];
    // The TPM's way opens the vault before `sysinit.target`, before the bus
    // can start: ordered after nothing of the bus's.
    if way != Unlock::Tpm {
        claims.push(ordered_after_the_bus(origin()));
    }
    // The fallback where the version that runs may be on trial: a machine an
    // administrator signs versions for, as the vault's gate's unit says it
    // (decision 0078).
    claims.extend(not_opened(
        way.word(),
        &origin,
        config.published.is_some(),
        Subsystem::of(config).unit(),
    ));
    // Where a network's secret is the vault's, NetworkManager took the keyring
    // that gives it (decision 0032): the keyring says so once NetworkManager
    // accepted it, and not before.
    let secret = config
        .networks
        .iter()
        .find_map(|network| match (&network.pppoe, &network.wifi) {
            (Some(pppoe), _) => Some((SecretField::PppoePassword, &pppoe.password)),
            (_, Some(wifi)) => Some((SecretField::WifiPassphrase, &wifi.passphrase)),
            _ => None,
        });
    claims.extend(kept_on_its_pool(config));
    claims.extend(closed_before_the_pools(config, way));
    if let Some((field, reference)) = secret {
        claims.push(Expectation {
            breaker: Breaker::Unbreakable(Why::Said, SAID_ONCE),
            id: "vault:known_to_networkmanager".to_owned(),
            level: Level::Three,
            origin: Origin::placed(field.path(), reference),
            check: shows(
                "StatusText",
                "NetworkManager asks it for its networks' secrets".to_owned(),
            ),
        });
    }
    if way == Unlock::Tpm {
        claims.push(sealed(origin()));
        claims.push(seal_shut(origin()));
        // The moment its seal opens in, claimed once a machine: the SSH host
        // key's claims ask it where the host key is sealed too.
        if !config.seals_its_host_key() {
            claims.push(super::ssh::moment_closed_claim(
                Scripted::VaultSealedMomentClosed,
                origin(),
            ));
        }
    }
    // Asked on the serial line as well where the console is the screen:
    // every machine but a virtual one, whose console is the serial line,
    // which the console's agent asks on (Q-075).
    if way == Unlock::Passphrase && config.target.value != Target::Vm {
        claims.push(asked_on_the_serial_line(origin()));
    }
    [
        claims,
        held(config, origin()),
        served_without(config, origin),
    ]
    .concat()
}

/// `vault:asked_on_the_serial_line/passphrase` (decision 0031, Q-115): on
/// a machine whose kernel's console is not the first serial line -- its
/// screen -- the path unit of the keyring module's that starts systemd's
/// agent of that line while a question for a passphrase is there watches
/// for one for as long as the machine runs, so that a person at the line
/// answers it there: active, as systemd says it -- or skipped by its own
/// condition where the machine has no such line, `/dev/ttyS0` absent, as on
/// a board whose kernel registers no port of the 8250's (the coordinator's
/// ruling of 2026-12-28 on the review of archreview-r9 item 3). A path unit
/// skipped although the line is there fails. Broken by stopping it.
fn asked_on_the_serial_line(origin: Origin) -> Expectation {
    let unit = format!("{}.path", super::SERIAL_PASSWORD_AGENT);
    let (id, argv) = Scripted::VaultAskedOnTheSerialLine.claim(
        Unlock::Passphrase.word(),
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            asked_on_the_line(&unit),
            "sh".to_owned(),
            SERIAL_LINE.to_owned(),
        ],
    );
    Expectation {
        breaker: super::stopped(unit.clone(), Outcome::Otherwise),
        id,
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// The first serial line, whose presence is the condition of the agent's
/// path unit besides the kernel's console (`ConditionPathExists=`, the
/// keyring module's `serial_watch`).
const SERIAL_LINE: &str = "/dev/ttyS0";

/// The script of [`asked_on_the_serial_line`], `unit` the agent's path
/// unit, the line its first argument: it holds where systemd says the unit
/// is active (`ActiveState=`), or where the unit's condition was evaluated
/// (`ConditionTimestamp=` set) and not met (`ConditionResult=no`) and the
/// line is not there -- `ConditionResult=` says `no` of a unit never tried
/// as well; and says why it does not otherwise.
fn asked_on_the_line(unit: &str) -> String {
    format!(
        "unit={unit}; \
         state=$(systemctl show --property=ActiveState --value \"$unit\"); \
         test \"$state\" = active && exit 0; \
         condition=$(systemctl show --property=ConditionResult --value \"$unit\"); \
         if test -e \"$1\"; then \
         echo \"$unit is $state, its condition met: $condition, though $1 is there: nothing asks \
         for a passphrase on the serial line\"; exit 1; fi; \
         when=$(systemctl show --property=ConditionTimestamp --value \"$unit\"); \
         test \"$condition\" = no && test -n \"$when\" && exit 0; \
         echo \"$unit is $state, its condition met: $condition, evaluated: ${{when:-never}}\"; \
         exit 1"
    )
}

/// `vault:sealed/tpm` (decision 0258 as amended 2026-12-23): the ESP the
/// machine started from keeps the vault's seal, a file that is not empty;
/// that the keyring opened the vault from it is `vault:opened_by/tpm`'s.
/// Broken by the seal set aside.
fn sealed(origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mv {SEALED} {SEALED}.aside"),
            mends: format!("mv {SEALED}.aside {SEALED}"),
            outcome: Outcome::Otherwise,
        },
        id: "vault:sealed/tpm".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: Argv::new(["test", "-s", SEALED]),
        },
    }
}

/// `vault:closed_before_the_pools` (roadmap M4.60, REQ-BOOT-124): where the
/// machine keeps its device vault on a pool, the barrier that measures
/// `atomos-pools` into PCR 11 -- ending the moment the vault's seal opens
/// in -- measured it, stops the machine where it fails, and is ordered
/// before every pool's creation and import, and, where the TPM opens the
/// vault, after the early unit that opens its seal. None without a pool.
fn closed_before_the_pools(config: &Config, way: Unlock) -> Option<Expectation> {
    use crate::schema::storage::{create_unit, import_unit};
    let pool = config.device_vault_pool()?;
    let before = config
        .pools
        .iter()
        .flat_map(|each| [create_unit(&each.name.value), import_unit(&each.name.value)])
        .collect();
    let after = match way {
        Unlock::Tpm => vec![EARLY_UNIT.to_owned()],
        Unlock::Hypervisor | Unlock::Passphrase => Vec::new(),
    };
    Some(super::ssh::barrier_held(
        Scripted::VaultClosedBeforeThePools,
        Origin::placed("pools", &pool.name),
        &super::ssh::Barrier {
            unit: BARRIER_UNIT,
            word: POOLS_PHASE,
            before,
            after,
        },
    ))
}

/// `vault:seal_shut/tpm` (roadmap M4.60, REQ-VAULT-113): once the moment
/// the vault's seal opens in is over -- as the claims are asked, after the
/// pools were read -- the TPM refuses it, asked by root as the early unit asks
/// it: `atomos-keyring shut` succeeds only where every seal on the ESP was
/// refused for its policy -- by the TPM, or as made for another Secure Boot
/// state, which no moment of this one opens -- and says what opened or what
/// was not asked.
/// Shown able to fail by the keyring's own tests and its TPM's oracle,
/// which open the seal in the moment: nothing on a started machine can open
/// the moment again. Asked after `sysinit`, which ends the moment on every
/// machine, it holds of any start; that the barrier ends it before the
/// pools is `vault:closed_before_the_pools`'s, and a QEMU test asks the same
/// as root at once after the import, where the TPM opens the seal if the
/// barrier's word is left out.
fn seal_shut(origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(Why::Elsewhere, SHUT_ELSEWHERE),
        id: "vault:seal_shut/tpm".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: Argv::new([PROGRAM, atomos_vault::SEAL_SHUT]),
        },
    }
}

/// Why `vault:seal_shut/tpm` is not broken on the machine.
const SHUT_ELSEWHERE: &str = "the moment the seal opens in is over once PCR 11 was measured on, \
                              which nothing on the machine takes back: the keyring's tests and \
                              its TPM's oracle ask a seal in the moment and after it";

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
                Origin::at(reference.field.path(), reference.at),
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
                argv: Argv::new(vec![
                    "grep".to_owned(),
                    "-qP".to_owned(),
                    format!("^{entry}\\t"),
                    CARRIED.to_owned(),
                ]),
            },
            breaker: Breaker::Commands {
                breaks: format!("{aside} && sed -i '/^{entry}\t/d' {CARRIED}"),
                mends: back.clone(),
                outcome: Outcome::Otherwise,
            },
        })
        .collect();
    if super::of_a_project(config) {
        let mut names: Vec<&str> = wanted.iter().map(|(entry, _)| entry.as_str()).collect();
        names.sort_unstable();
        let listed: String = names.iter().flat_map(|name| [*name, " "]).collect();
        // Its entries, in the order the file keeps them -- by name -- and no
        // other.
        let (id, argv) = Scripted::VaultHoldsOnly.claim(
            "",
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "test \"$(grep -P '\\t' {CARRIED} | cut -f1 | tr '\\n' ' ')\" = '{listed}'"
                ),
            ],
        );
        claims.push(Expectation {
            id,
            level: Level::One,
            origin: block,
            check: Check::CommandSucceeds { argv },
            breaker: Breaker::Commands {
                breaks: format!("{aside} && printf 'stranger\\tAAAA\\n' >> {CARRIED}"),
                mends: back,
                outcome: Outcome::Otherwise,
            },
        });
    }
    claims
}
