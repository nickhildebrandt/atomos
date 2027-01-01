// SPDX-License-Identifier: Apache-2.0

//! The rules of who a service runs as (§12b), which
//! [`super::who_the_services_run_as`] asks of every service unit of an
//! image, with every drop-in over it: no user of the moment that may leave
//! something behind, no unit of root's the keyring gives a credential to
//! that may reach the keyring, none of root's among the machine's processes
//! or seeing the whole of `/proc` unsaid, and a person's app's number given
//! to its own unit alone.
//!
//! The eleventh, the rule of a person's apps' numbers (decision 0396): each
//! app of a person runs under a number of its own, named by a record as the
//! user and group `<short name>-<p>` of its row of the table of apps: a
//! unit that said that user or group would run as that app, reading its
//! files and signalling it. So the user and group of an app's row are said
//! by that row's template alone, `app-<AppID>@.service`, as its `User=` and
//! `Group=`, `<short name>-%i`, and no unit's supplementary groups name
//! them; the template runs as them both, or as the person, `%i` -- one of
//! the person's own programs, or an app not yet moved to its number -- and
//! as nobody else; and the group of a person's apps, `apps-<p>`, which
//! opens the person's session to them, is among the supplementary groups of
//! an app's template running as its app alone, as `apps-%i`. No unit names
//! a user or group of the rule by its number, which systemd takes as well.

use atomos_config::accounts::{LEAVES_NOTHING, MACHINE_PIDS, WHOLE_PROC};
use atomos_config::schema::vault::{EARLY_GIVE, GIVE};

use super::Carries;
use crate::units::{Loaded, WRITTEN};

/// The seventh rule: no unit that runs as a user of the moment may write a
/// path beside its own directories, or open `/dev/zfs`, unless it says why it
/// makes nothing that outlasts it.
pub(super) fn no_user_of_the_moment_leaves_anything(services: &[Loaded]) -> Result<(), Carries> {
    for unit in services {
        let declared = unit
            .service
            .last(LEAVES_NOTHING)
            .is_some_and(|why| !why.trim().is_empty());
        if !unit.of_the_moment() || declared {
            continue;
        }
        let own: Vec<String> = [
            ("StateDirectory", "/var/lib/"),
            ("StateDirectory", "/var/lib/private/"),
            ("CacheDirectory", "/var/cache/"),
            ("CacheDirectory", "/var/cache/private/"),
            ("LogsDirectory", "/var/log/"),
            ("LogsDirectory", "/var/log/private/"),
            ("RuntimeDirectory", "/run/"),
        ]
        .into_iter()
        .flat_map(|(key, under)| {
            unit.service.listed(key).into_iter().map(move |name| {
                // `name:link` names a link to it as well, which systemd makes.
                let name = name.split(':').next().unwrap_or_default().to_owned();
                format!("{under}{name}")
            })
        })
        .collect();
        let beside = ["ReadWritePaths", "BindPaths"]
            .into_iter()
            .flat_map(|key| unit.service.listed(key))
            .map(|path| {
                // Whether its missing is no failure, and for a bound path
                // where it is seen: what is written is the path itself.
                let path = path.trim_start_matches(['-', '+']);
                path.split(':').next().unwrap_or(path).to_owned()
            })
            .find(|path| {
                !own.iter().any(|own| {
                    path == own
                        || path
                            .strip_prefix(own.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                })
            });
        let zfs = unit.service.listed("DeviceAllow").iter().any(|device| {
            // `char-misc` names every device of the class `/dev/zfs` is of.
            device == "/dev/zfs" || device == "char-misc"
        });
        let what = match (beside, zfs) {
            (Some(path), _) => format!("may write {path}, beside its own directories"),
            (None, true) => "may open /dev/zfs, and a dataset it made would be its".to_owned(),
            (None, false) => continue,
        };
        return Err(Carries::LeftBehind {
            unit: unit.path.clone(),
            what,
        });
    }
    Ok(())
}

/// The eighth rule: no unit given a credential by the keyring runs as root
/// and may open a socket of the family `AF_UNIX`, by which it could ask the
/// keyring itself -- and be taken for systemd.
pub(super) fn no_root_asks_the_keyring(services: &[Loaded]) -> Result<(), Carries> {
    for unit in services {
        if !unit.as_root() || !unit.may_open("AF_UNIX") {
            continue;
        }
        let given = ["LoadCredential", "LoadCredentialEncrypted"]
            .into_iter()
            .flat_map(|key| unit.service.assigned(key))
            .find_map(|value| {
                let (credential, source) = value.split_once(':')?;
                let socket = [GIVE, EARLY_GIVE]
                    .into_iter()
                    .find(|socket| source == *socket)?;
                Some((credential.to_owned(), socket))
            });
        if let Some((credential, socket)) = given {
            return Err(Carries::RootAsksTheKeyring {
                unit: unit.path.clone(),
                credential,
                socket,
            });
        }
    }
    Ok(())
}

/// The ninth rule: every service unit written for the machine -- its file in
/// `/etc/systemd/system` -- that runs as root runs each process the first of
/// a PID namespace of its own, or says why it needs the machine's. A
/// package's unit is the package's: Debian's own run as root by the dozen.
pub(super) fn no_root_shares_the_machines_processes(services: &[Loaded]) -> Result<(), Carries> {
    let written = format!("/{WRITTEN}");
    for unit in services {
        if !unit.path.starts_with(&written) || !unit.as_root() {
            continue;
        }
        let own = unit
            .service
            .last("PrivatePIDs")
            .is_some_and(crate::units::yes);
        let declared = unit
            .service
            .last(MACHINE_PIDS)
            .is_some_and(|why| !why.trim().is_empty());
        if !own && !declared {
            return Err(Carries::RootSharesProcesses {
                unit: unit.path.clone(),
            });
        }
    }
    Ok(())
}

/// The tenth rule: every service unit written for the machine that keeps the
/// baseline (§12) -- `NoNewPrivileges=yes` -- keeps `ProcSubset=pid` of it,
/// or says why it lifts it, as only an exception §15 grants does (decision
/// 0099): held of every unit of every image, the engine's own among them,
/// rather than of the units one module writes.
pub(super) fn no_unit_sees_the_whole_of_proc_unsaid(services: &[Loaded]) -> Result<(), Carries> {
    let written = format!("/{WRITTEN}");
    for unit in services {
        let keeps_the_baseline = unit
            .service
            .last("NoNewPrivileges")
            .is_some_and(crate::units::yes);
        if !unit.path.starts_with(&written) || !keeps_the_baseline {
            continue;
        }
        let own = unit.service.last("ProcSubset") == Some("pid");
        let declared = unit
            .service
            .last(WHOLE_PROC)
            .is_some_and(|why| !why.trim().is_empty());
        if !own && !declared {
            return Err(Carries::WholeProc {
                unit: unit.path.clone(),
            });
        }
    }
    Ok(())
}

/// The eleventh rule (decision 0396): the user and the group of a person's
/// app, `<short name>-<p>` -- each a row's of the table of apps, `<p>` a
/// person's uid, or a specifier only the machine fills in --, are said by
/// that row's template alone, `app-<AppID>@.service`, as its `User=` and
/// `Group=`, and say `%i` there; the group of a person's apps, `apps-<p>`,
/// is said by an app's template alone, running as its app, among its
/// supplementary groups, as `apps-%i`; and a row's template runs as its
/// row's user and group, or, as a program of the person's and an app not
/// yet moved to its number, as the person, `%i`, never as a user of the
/// moment (`DynamicUser=`), and as nobody else. Every service unit of the
/// image, of any writer's, with every drop-in over it -- an instance's of a
/// template among them ([`crate::units::instances`]) -- its `User=`, its
/// `Group=`, its `DynamicUser=` and each of its `SupplementaryGroups=`: so
/// that the number an app's process runs under, and the group that opens
/// the person's session to the person's apps, are the rule's, given to
/// that app alone.
pub(super) fn every_app_runs_under_its_own_number(services: &[Loaded]) -> Result<(), Carries> {
    use atomos_program_manifest::apps;
    for unit in services {
        let name = unit.name();
        // An instance is its template's, with every drop-in over it.
        let template = name
            .split_once('@')
            .and_then(|(prefix, rest)| Some(format!("{prefix}@.{}", rest.rsplit_once('.')?.1)))
            .unwrap_or_else(|| name.to_owned());
        let own = apps::APPS.iter().find(|row| row.template() == template);
        let user = unit.service.last("User").filter(|value| !value.is_empty());
        let group = unit.service.last("Group").filter(|value| !value.is_empty());
        let as_its_app = own.is_some_and(|row| {
            let account = row.short.account("%i");
            user == Some(account.as_str()) && group == Some(account.as_str())
        });
        let refused = |line: String, why: String| Carries::AnotherAppsNumber {
            unit: unit.path.clone(),
            line,
            why,
        };
        let said = [("User", user), ("Group", group)]
            .into_iter()
            .filter_map(|(key, value)| Some((key, value?.to_owned())))
            .chain(
                unit.service
                    .listed("SupplementaryGroups")
                    .into_iter()
                    .map(|value| ("SupplementaryGroups", value)),
            );
        for (key, value) in said {
            if let Some(why) = named_elsewhere(key, &value, name, own, as_its_app) {
                return Err(refused(format!("{key}={value}"), why));
            }
        }
        let Some(own) = own else {
            continue;
        };
        let account = own.short.account("%i");
        let as_the_person = user == Some("%i") && group.is_none_or(|value| value == "%i");
        let line = match (user, group) {
            _ if unit.of_the_moment() => format!(
                "DynamicUser={}",
                unit.service.last("DynamicUser").unwrap_or_default()
            ),
            _ if as_its_app || as_the_person => continue,
            (None, _) => "no User=, which is root".to_owned(),
            (Some(value), _) if value != account && value != "%i" => format!("User={value}"),
            (Some(_), Some(value)) => format!("Group={value}"),
            (Some(value), None) => format!("User={value} and no Group="),
        };
        return Err(refused(
            line,
            format!(
                "it is the template of {}, which runs as {account}, its user and group, or as the \
                 person, %i, and never as a user of the moment",
                own.id
            ),
        ));
    }
    Ok(())
}

/// Why the name `value` that the unit `unit`'s `key` says -- its user, its
/// group or one of its supplementary groups -- is no unit's but another's,
/// the unit the template of the row `own` where it is one, or an instance of
/// that template, running as that app where `as_its_app`: an app's user or
/// group anywhere but as its template's own `User=` or `Group=`, `<short
/// name>-%i`, and the group of a person's apps anywhere but among the
/// supplementary groups of an app's template that runs as its app, as
/// `apps-%i`; and any number of the rule's, which systemd takes as well as a
/// name, in every unit. A name is read as systemd reads it, each specifier
/// the unit's name fills in filled in, and it is an app's -- `<short
/// name>-<p>` or `apps-<p>` -- where `<p>` may be a person's: empty, a
/// number of any length, signed or with a leading zero, or holding a
/// specifier only the machine fills in; and where its part before `<p>`
/// holds such a specifier, which may be any app's. Nothing for every other
/// name.
fn named_elsewhere(
    key: &str,
    value: &str,
    unit: &str,
    own: Option<&atomos_program_manifest::apps::App>,
    as_its_app: bool,
) -> Option<String> {
    use atomos_accounts::app;
    use atomos_unit_file::specifier::{UNKNOWN, Unit, specified};
    let its_own = if key == "SupplementaryGroups" {
        as_its_app && value == app::apps_group("%i")
    } else {
        own.is_some_and(|row| value == row.short.account("%i"))
    };
    if its_own {
        return None;
    }
    // Its specifiers as systemd fills them in for the unit, each only the
    // machine fills in -- a template's instance among them -- unknown, as
    // is one systemd does not know.
    let table = Unit {
        name: Some(unit.to_owned()),
        system: true,
    };
    let said = specified(value, |letter| table.specifier(letter))
        .unwrap_or_else(|_| value.replace('%', &UNKNOWN.to_string()));
    // systemd takes a number as well as a name: a number of the rule's is
    // said by no unit, an app's own template among them, which names.
    if let Ok(id) = said.parse::<u32>()
        && app::Number::of(id).is_some()
    {
        return Some(format!(
            "it names by its number, {id}, a user or group of the rule of a person's apps \
             ({} to {}), which a unit says by its name alone",
            app::IDS.start(),
            app::IDS.end()
        ));
    }
    // A person signed with a minus is after two dashes.
    let (name, person) = said.rsplit_once('-')?;
    let name = name.trim_end_matches('-');
    let a_person = person.contains(UNKNOWN)
        || person
            .trim_start_matches(['+', '-'])
            .bytes()
            .all(|byte| byte.is_ascii_digit());
    if !a_person {
        return None;
    }
    if name == app::APPS {
        return Some(format!(
            "it names the group of a person's apps, which only an app's template running as its \
             app says, among its supplementary groups, as {}",
            app::apps_group("%i")
        ));
    }
    if name.contains(UNKNOWN) {
        return Some(format!(
            "its name before the person is one only the machine fills in, which may name a user \
             or group of the rule of a person's apps: each is said by its own name, <short \
             name>-%i or {}, and by its own template alone",
            app::apps_group("%i")
        ));
    }
    let row = atomos_program_manifest::apps::of_short(name)?;
    Some(format!(
        "it names the {} of {}, which only {} says, as its User= and Group=, {}",
        if key == "User" { "user" } else { "group" },
        row.id,
        row.template(),
        row.short.account("%i")
    ))
}
