// SPDX-License-Identifier: Apache-2.0

//! The media stack, claimed on the running machine
//! ([decision 0220](../../../../docs/decisions/0220-the-media-stack-is-a-module-of-its-own.md)).
//!
//! **The sound server starts for a person who logs in**: PipeWire's socket
//! is among what each person's service manager starts, the link Debian's
//! package makes, which atomos keeps.
//!
//! **Each sound service is confined**: `systemd-analyze security` scores
//! PipeWire's, WirePlumber's and the PulseAudio server's user units, as a
//! person's service manager reads them with the drop-in beside each, under
//! their ceiling ([`SOUND_EXPOSURE`]). Offline: no person need be logged in.
//!
//! **No system account runs the sound stack**: the drop-ins hold the
//! sound services and their socket units to the people's accounts, a
//! negated `ConditionUser=` for each kind of account that is no person's
//! ([`NO_PERSON`]). Asked of an account of each kind, in a session `su`
//! opens for it as the memory module's login claims open theirs: the
//! account's own service manager reaches the state `running` -- no unit of
//! it failed -- with each of the sound stack's units inactive.
//!
//! **GStreamer has what plays**: the plugins a desktop session's apps play
//! through -- and, where the project consents to codecs under patent pools,
//! the graphics card's decoders and FFmpeg's
//! ([`crate::media::CONSENTED_PLUGINS`]), said at the consent's line.
//! Where it does not, the build has refused every package of a codec under
//! a patent pool, and the claim is that one: nothing is claimed twice.
//!
//! That sound plays and records through the card, under the confinement
//! systemd applied, is asked of a booted machine with a sound card and a person logged in, by
//! the QEMU test of the media stack: no claim at boot has a person's
//! session to ask.

use super::{Breaker, Check, Expectation, HARDENING_DROP_IN, Level, Origin, PathKind};
use crate::accounts::NO_PERSON;
use crate::media::{
    Brought, CONSENTED_PLUGINS, FREE_PLUGINS, PLUGINS, SOUND_EXPOSURE, SOUND_SOCKETS, SOUND_UNITS,
    consented_codecs, framework, sound,
};
use crate::schema::Config;

/// Where the person's service manager reads the machine's user units that
/// a package's enabling links: `sockets.target.wants`.
const USER_UNITS: &str = "/etc/systemd/user";

/// Where the image's own user units and their drop-ins are, which the
/// desktop's modules write and no person changes (decision 0239).
const IMAGE_USER_UNITS: &str = "/usr/lib/systemd/user";

/// `systemd-analyze security`'s offline measure of the person's unit
/// `unit`, held under its ceiling: read as a person's service manager reads
/// it, which looks up a runtime directory of its own -- one made for the
/// claim, as the daemon asking it is nobody's session, and removed after.
fn scored(unit: &str) -> String {
    format!(
        "runtime=$(mktemp -d) && XDG_RUNTIME_DIR=$runtime systemd-analyze security \
         --offline=true --user --threshold={SOUND_EXPOSURE} {unit}; scored=$?; \
         rm -rf \"$runtime\"; exit $scored"
    )
}

/// What a session of a system account's asks of its own service manager:
/// that it came up -- `is-system-running --wait` answers once it is past
/// starting, and nothing on its standard output before its socket is there,
/// asked again for up to 20 s -- with no unit failed, and that it runs none
/// of the sound stack's units. The runtime directory named, as
/// `pam_systemd` names none for a session root opens for another account.
fn for_people_only() -> String {
    let units = SOUND_UNITS
        .iter()
        .chain(&SOUND_SOCKETS)
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "export XDG_RUNTIME_DIR=/run/user/$(id -u); asked=0; \
         until state=$(systemctl --user is-system-running --wait 2>/dev/null); \
         [ \"$state\" = running ] || [ \"$state\" = degraded ] || [ $asked -ge 100 ]; \
         do asked=$((asked + 1)); sleep 0.2; done; \
         if [ \"$state\" != running ]; then echo \"the service manager of $(id -un) is \
         ${{state:-unreachable}}\"; systemctl --user --failed --no-legend --plain; exit 1; fi; \
         for unit in {units}; do active=$(systemctl --user show -P ActiveState \"$unit\"); \
         [ \"$active\" = inactive ] || {{ echo \"$unit is ${{active:-unknown}} for $(id -un)\"; \
         exit 1; }}; done"
    )
}

/// The breaker of [`for_people_only`] for the accounts `condition` names,
/// asked of `account`: that condition's line taken out of every drop-in --
/// each kept aside in `/run` -- or put back, and the account's service
/// manager stopped, so that its next session's starts again -- the
/// session's scope wants it -- and reads the drop-ins as they are.
fn conditions(condition: &str, account: &str, breaking: bool) -> String {
    let stopped = format!("systemctl stop user@$(id -u {account}).service");
    let each: Vec<String> = SOUND_UNITS
        .iter()
        .chain(&SOUND_SOCKETS)
        .map(|unit| {
            let drop_in = format!("{IMAGE_USER_UNITS}/{unit}.d/{HARDENING_DROP_IN}");
            let aside = format!("/run/atomos-conditioned-{account}-{unit}.conf");
            if breaking {
                format!(
                    "cp {drop_in} {aside} && sed -i '/^ConditionUser=!{condition}$/d' {drop_in}"
                )
            } else {
                // Each put back where it was taken aside: a breaking that
                // failed partway mended all the same.
                format!("{{ test ! -e {aside} || mv {aside} {drop_in}; }}")
            }
        })
        .collect();
    format!("{} && {stopped}", each.join(" && "))
}

/// What the media stack claims, where the machine carries it.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    // The line that brings it: the desktop session, or the sound card.
    let origin = match sound(config) {
        None => return Vec::new(),
        Some(brought @ Brought::Desktop(desktop)) => Origin::placed(brought.field(), desktop),
        Some(brought @ Brought::Card(card)) => Origin::placed(brought.field(), card),
    };
    let mut out = vec![Expectation {
        breaker: Breaker::OfItsKind,
        id: "media:sound/starts_for_a_person".to_owned(),
        level: Level::One,
        origin: origin.clone(),
        check: Check::SymlinkTargetEndsWith {
            path: format!("{USER_UNITS}/sockets.target.wants/pipewire.socket"),
            suffix: "pipewire.socket".to_owned(),
        },
    }];
    for unit in SOUND_UNITS {
        let drop_in = format!("{IMAGE_USER_UNITS}/{unit}.d/{HARDENING_DROP_IN}");
        let aside = format!("/run/atomos-broken-{unit}.conf");
        out.push(Expectation {
            // The drop-in moved aside: Debian's unit alone, scored over the
            // ceiling.
            breaker: Breaker::Commands {
                breaks: format!("mv {drop_in} {aside}"),
                mends: format!("mv {aside} {drop_in}"),
            },
            id: format!("media:sound/confined/{unit}"),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandSucceeds {
                argv: vec!["sh".to_owned(), "-c".to_owned(), scored(unit)],
            },
        });
    }
    out.extend(NO_PERSON.iter().map(|(condition, account)| Expectation {
        breaker: Breaker::Commands {
            breaks: conditions(condition, account, true),
            mends: conditions(condition, account, false),
        },
        id: format!("media:sound/not_for_system_accounts/{account}"),
        level: Level::Three,
        origin: origin.clone(),
        check: Check::CommandSucceeds {
            argv: vec![
                "su".to_owned(),
                "-s".to_owned(),
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                for_people_only(),
                (*account).to_owned(),
            ],
        },
    }));
    // The free plugins at the desktop session's line; the consented ones at
    // the consent's, which brings them.
    let consent = Origin::in_the_project("proprietary", Some(config.proprietary.defined.line()));
    let free: &[(&str, &str)] = if framework(config) { FREE_PLUGINS } else { &[] };
    let consented: &[(&str, &str)] = if consented_codecs(config) {
        CONSENTED_PLUGINS
    } else {
        &[]
    };
    out.extend(
        free.iter()
            .map(|plugin| (plugin, &origin))
            .chain(consented.iter().map(|plugin| (plugin, &consent)))
            .map(|((file, _), origin)| {
                let path = format!("{PLUGINS}/{file}");
                let aside = format!("/run/atomos-broken-{file}");
                Expectation {
                    breaker: Breaker::Commands {
                        breaks: format!("mv {path} {aside}"),
                        mends: format!("mv {aside} {path}"),
                    },
                    id: format!(
                        "media:gstreamer/{}",
                        file.trim_start_matches("libgst").trim_end_matches(".so")
                    ),
                    level: Level::Two,
                    origin: origin.clone(),
                    check: Check::PathIs {
                        path,
                        kind: PathKind::File,
                    },
                }
            }),
    );
    out
}
