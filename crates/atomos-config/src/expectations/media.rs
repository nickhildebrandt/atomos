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
//! ([`NO_PERSON`]). Asked of an account of each kind, in a session
//! `runuser -l` opens for it as the memory module's login claims open theirs: the
//! account's own service manager reaches the state `running` -- no unit of
//! it failed -- with each of the sound stack's units inactive.
//!
//! **The graph's clock is the media module's** (roadmap M22.86, measurement
//! 0447): PipeWire's own reader of its configuration, `pw-config`, merges
//! the module's drop-in into `context.properties` as the server does, and
//! says the graph's rate, its one allowed rate and its default quantum; and
//! WirePlumber's drop-in gives every card's node its seconds of silence.
//!
//! **Realtime is asked, never tried by itself** (decision 0253; the
//! coordinator's rulings of 2026-12-29 and 2026-12-30 on denialsall's
//! review): each configuration of PipeWire's that loads its `module-rt` has
//! its `rlimits.enabled` off, and its nice level left as it is -- the
//! server's, its PulseAudio server's and its clients', as `pw-config` merges
//! their drop-ins, as the server does, a claim for each setting of each.
//!
//! **The sound units' realtime limit is 0** ([`REALTIME_LIMITED`]): asked,
//! as the memory module's login claims ask theirs, of `nobody`'s own service
//! manager, which reads the image's units of every person's as a person's
//! does and sets their limits on the process it starts; the realtime
//! limit of each, soft and hard, is 0. That a desktop session's sound
//! server is granted its threads by `atomos-realtime`, that its units'
//! processes are refused every realtime policy, and that nothing is refused
//! a record of, is asked of a booted desktop by the QEMU test of realtime
//! scheduling.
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

use super::{
    Breaker, Check, Expectation, HARDENING_DROP_IN, Level, Origin, PERSON_UNITS, PathKind,
};
use crate::accounts::NO_PERSON;
use crate::media::{
    Brought, CLOCK_DROP_IN, CONSENTED_PLUGINS, FREE_PLUGINS, PLUGINS, REALTIME_ASKED_AS_MERGED,
    REALTIME_ASKED_BY, REALTIME_LIMITED, SILENCE_DROP_IN, SOUND_EXPOSURE, SOUND_SOCKETS,
    SOUND_UNITS, SUSPENDED_AFTER, clock_as_merged, consented_codecs, framework, sound,
};
use crate::schema::Config;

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
        "{MANAGER_UP}for unit in {units}; do active=$(systemctl --user show -P ActiveState \
         \"$unit\"); [ \"$active\" = inactive ] || {{ echo \"$unit is ${{active:-unknown}} for \
         $(id -un)\"; exit 1; }}; done"
    )
}

/// What a session `runuser -l` opens asks first of its own service manager:
/// that it came up -- `is-system-running --wait` answers once it is past
/// starting, and nothing on its standard output before its socket is there,
/// asked again for up to 20 s -- with no unit failed. The runtime directory
/// named, as `pam_systemd` names none for a session root opens for another
/// account.
const MANAGER_UP: &str = "export XDG_RUNTIME_DIR=/run/user/$(id -u); asked=0; \
     until state=$(systemctl --user is-system-running --wait 2>/dev/null); \
     [ \"$state\" = running ] || [ \"$state\" = degraded ] || [ $asked -ge 100 ]; \
     do asked=$((asked + 1)); sleep 0.2; done; \
     if [ \"$state\" != running ]; then echo \"the service manager of $(id -un) is \
     ${state:-unreachable}\"; systemctl --user --failed --no-legend --plain; exit 1; fi; ";

/// The account whose login asks a person's service manager's reading of
/// the sound units ([`realtime_limited`]): every image has it, and nobody
/// logs in as it.
const READER: &str = "nobody";

/// That each unit of [`REALTIME_LIMITED`] runs under a realtime limit of 0,
/// soft and hard (`LimitRTPRIO=0`), claimed at `origin`: as `nobody`'s own
/// service manager reads it in a session `runuser -l` opens -- a manager
/// reads the image's units of every person's as a person's does, starts
/// none of the sound stack's for a system account ([`for_people_only`]),
/// and sets a unit's limits on the process it starts, which, holding no
/// `CAP_SYS_RESOURCE`, never raises them. Broken by `PipeWire`'s drop-in
/// saying 1, the manager stopped so that the next login's reads it anew.
fn realtime_limited(origin: &Origin) -> Expectation {
    let drop_in = format!("{PERSON_UNITS}/{}.d/{HARDENING_DROP_IN}", SOUND_UNITS[0]);
    let aside = "/run/atomos-broken-realtime-limited.conf";
    let stopped = format!("systemctl stop user@$(id -u {READER}).service");
    let units = REALTIME_LIMITED.join(" ");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "cp {drop_in} {aside} && sed -i 's/^LimitRTPRIO=0$/LimitRTPRIO=1/' {drop_in} \
                 && {stopped}"
            ),
            mends: format!("{{ test ! -e {aside} || mv {aside} {drop_in}; }} && {stopped}"),
        },
        id: "media:sound/realtime_limited".to_owned(),
        level: Level::Three,
        origin: origin.clone(),
        check: Check::CommandSucceeds {
            argv: super::memory::in_a_login(
                READER,
                format!(
                    "{MANAGER_UP}for unit in {units}; do limits=$(systemctl --user show \
                     -p LimitRTPRIO -p LimitRTPRIOSoft \"$unit\"); for limit in LimitRTPRIO=0 \
                     LimitRTPRIOSoft=0; do printf '%s\\n' \"$limits\" | grep -qx \"$limit\" || \
                     {{ echo \"$unit's realtime limit is not 0:\" $limits; exit 1; }}; done; done"
                ),
            ),
        },
    }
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
            let drop_in = format!("{PERSON_UNITS}/{unit}.d/{HARDENING_DROP_IN}");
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

/// The graph's clock, each of its settings as PipeWire merges its
/// configuration, and WirePlumber's seconds of silence, claimed at `origin`.
fn clock_and_silence(origin: &Origin) -> Vec<Expectation> {
    // The graph's clock, each setting as PipeWire merges its configuration:
    // the drop-in moved aside, the setting is PipeWire's own default, which
    // no file says.
    let clock_aside = "/run/atomos-broken-61-atomos-clock.conf";
    let mut out: Vec<Expectation> = clock_as_merged()
        .into_iter()
        .map(|(setting, merged)| Expectation {
            breaker: Breaker::Commands {
                breaks: format!("mv {CLOCK_DROP_IN} {clock_aside}"),
                mends: format!("mv {clock_aside} {CLOCK_DROP_IN}"),
            },
            id: format!("media:sound/clock/{setting}"),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: [
                    "pw-config",
                    "--no-colors",
                    "--name",
                    "pipewire.conf",
                    "merge",
                    "context.properties",
                ]
                .map(str::to_owned)
                .to_vec(),
                needle: merged,
            },
        })
        .collect();
    out.extend(realtime_asked(origin));
    out.push(realtime_limited(origin));
    let silence_aside = "/run/atomos-broken-61-atomos-silence.conf";
    out.push(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mv {SILENCE_DROP_IN} {silence_aside}"),
            mends: format!("mv {silence_aside} {SILENCE_DROP_IN}"),
        },
        id: "media:sound/suspended_after_silence".to_owned(),
        level: Level::One,
        origin: origin.clone(),
        check: Check::FileContains {
            path: SILENCE_DROP_IN.to_owned(),
            needle: format!("session.suspend-timeout-seconds = {SUSPENDED_AFTER}"),
        },
    });
    out
}

/// Realtime scheduling asked, and no raised nice level, by each
/// configuration of [`REALTIME_ASKED_BY`], each setting claimed at `origin`
/// as `pw-config` merges its drop-ins, as the program that reads it does.
/// Broken by the drop-in moved aside: the configuration's own setting.
fn realtime_asked(origin: &Origin) -> Vec<Expectation> {
    REALTIME_ASKED_BY
        .into_iter()
        .flat_map(|asked| REALTIME_ASKED_AS_MERGED.map(|merged| (asked, merged)))
        .map(|((name, drop_in), (setting, merged))| {
            let aside = format!(
                "/run/atomos-broken-{}",
                name.replace(".conf", "-62-atomos-realtime.conf")
            );
            let configuration = name.trim_end_matches(".conf");
            Expectation {
                breaker: Breaker::Commands {
                    breaks: format!("mv {drop_in} {aside}"),
                    mends: format!("mv {aside} {drop_in}"),
                },
                id: format!("media:sound/{setting}/{configuration}"),
                level: Level::Three,
                origin: origin.clone(),
                check: Check::CommandOutputContains {
                    argv: [
                        "pw-config",
                        "--no-colors",
                        "--name",
                        name,
                        "merge",
                        "module.rt.args",
                    ]
                    .map(str::to_owned)
                    .to_vec(),
                    needle: merged.to_owned(),
                },
            }
        })
        .collect()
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
        // The media module's link, beside the unit (decision 0219): the one
        // `pipewire`'s script made under `/etc/systemd/user` is taken back
        // as every package's is (Q-398).
        check: Check::SymlinkTargetEndsWith {
            path: format!("{PERSON_UNITS}/sockets.target.wants/pipewire.socket"),
            suffix: "pipewire.socket".to_owned(),
        },
    }];
    for unit in SOUND_UNITS {
        let drop_in = format!("{PERSON_UNITS}/{unit}.d/{HARDENING_DROP_IN}");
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
            argv: super::memory::in_a_login(account, for_people_only()),
        },
    }));
    out.extend(clock_and_silence(&origin));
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
