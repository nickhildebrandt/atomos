// SPDX-License-Identifier: Apache-2.0

//! The rule of a person's apps' numbers in the units of an image (decision
//! 0396), the eleventh of [`super::who_the_services_run_as`]. Each app of a
//! person runs under a number of its own, named by a record as the user and
//! group `<short name>-<p>` of its row of the table of apps: a unit that
//! said that user or group would run as that app, reading its files and
//! signalling it. So the user and group of an app's row are said by that
//! row's template alone, `app-<AppID>@.service`, as its `User=` and
//! `Group=`, `<short name>-%i`, and no unit's supplementary groups name
//! them; the template runs as them both, or as the person, `%i` -- one of
//! the person's own programs, or an app not yet moved to its number -- and
//! as nobody else; and the group of a person's apps, `apps-<p>`, which
//! opens the person's session to them, is among the supplementary groups of
//! an app's template running as its app alone, as `apps-%i`. No unit names
//! a user or group of the rule by its number, which systemd takes as well.

use super::{Carries, Loaded};

/// The eleventh rule (decision 0396): the user and the group of a person's
/// app, `<short name>-<p>` -- each a row's of the table of apps, `<p>` the
/// instance's specifier `%i` or a person's uid --, are said by that row's
/// template alone, `app-<AppID>@.service`, as its `User=` and `Group=`,
/// and say `%i` there; the group of a person's apps, `apps-<p>`, is said by
/// an app's template alone, running as its app, among its supplementary
/// groups, as `apps-%i`; and a row's template runs as its row's user and
/// group, or, as a program of the person's and an app not yet moved to its
/// number, as the person, `%i`, and as nobody else. Every service unit of
/// the image, of any writer's, with every drop-in over it -- its `User=`,
/// its `Group=` and each of its `SupplementaryGroups=` --: so that the
/// number an app's process runs under, and the group that opens the
/// person's session to the person's apps, are the rule's, given to that app
/// alone.
pub(super) fn every_app_runs_under_its_own_number(services: &[Loaded]) -> Result<(), Carries> {
    use atomos_program_manifest::apps;
    for unit in services {
        let own = apps::APPS.iter().find(|row| row.template() == unit.name());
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
            if let Some(why) = named_elsewhere(key, &value, own, as_its_app) {
                return Err(refused(format!("{key}={value}"), why));
            }
        }
        let Some(own) = own else {
            continue;
        };
        let as_the_person = user == Some("%i") && group.is_none_or(|value| value == "%i");
        if !as_its_app && !as_the_person {
            let account = own.short.account("%i");
            let line = match (user, group) {
                (None, _) => "no User=, which is root".to_owned(),
                (Some(value), _) if value != account && value != "%i" => format!("User={value}"),
                (Some(_), Some(value)) => format!("Group={value}"),
                (Some(value), None) => format!("User={value} and no Group="),
            };
            return Err(refused(
                line,
                format!(
                    "it is the template of {}, which runs as {account}, its user and group, or \
                     as the person, %i",
                    own.id
                ),
            ));
        }
    }
    Ok(())
}

/// Why the name `value` that a unit's `key` says -- its user, its group or
/// one of its supplementary groups -- is no unit's but another's, the
/// unit the template of the row `own` where it is one, running as that
/// app where `as_its_app`: an app's user or group anywhere but as its
/// template's own `User=` or `Group=`, `<short name>-%i`, and the group of
/// a person's apps anywhere but among the supplementary groups of an app's
/// template that runs as its app, as `apps-%i`; and any number of the
/// rule's, which systemd takes as well as a name, in every unit. Nothing for
/// every other name.
fn named_elsewhere(
    key: &str,
    value: &str,
    own: Option<&atomos_program_manifest::apps::App>,
    as_its_app: bool,
) -> Option<String> {
    use atomos_accounts::app;
    // systemd takes a number as well as a name: a number of the rule's is
    // said by no unit, an app's own template among them, which names.
    if let Ok(id) = value.parse::<u32>()
        && app::Number::of(id).is_some()
    {
        return Some(format!(
            "it names by its number, {id}, a user or group of the rule of a person's apps \
             ({} to {}), which a unit says by its name alone",
            app::IDS.start(),
            app::IDS.end()
        ));
    }
    let (name, person) = value.rsplit_once('-')?;
    if person != "%i" && (person.is_empty() || !person.bytes().all(|byte| byte.is_ascii_digit())) {
        return None;
    }
    if name == app::APPS {
        let its_own = key == "SupplementaryGroups" && as_its_app && value == app::apps_group("%i");
        return (!its_own).then(|| {
            format!(
                "it names the group of a person's apps, which only an app's template running as \
                 its app says, among its supplementary groups, as {}",
                app::apps_group("%i")
            )
        });
    }
    let row = atomos_program_manifest::apps::of_short(name)?;
    let its_own = key != "SupplementaryGroups"
        && own.is_some_and(|own| own == row)
        && value == row.short.account("%i");
    (!its_own).then(|| {
        format!(
            "it names the {} of {}, which only {} says, as its User= and Group=, {}",
            if key == "User" { "user" } else { "group" },
            row.id,
            row.template(),
            row.short.account("%i")
        )
    })
}
