// SPDX-License-Identifier: Apache-2.0

//! The media stack, claimed on the running machine
//! ([decision 0220](../../../../docs/decisions/0220-the-media-stack-is-a-module-of-its-own.md)).
//!
//! **The sound stack starts for each person who logs in**: PipeWire's
//! unit of the person, `pipewire@<uid>.service` -- a unit of the system's
//! manager in the person's session slice (D-20261223-0822) -- is wanted by
//! the unit logind starts at the person's first login,
//! `user-runtime-dir@<uid>.service`; WirePlumber's and the PulseAudio
//! server's are bound to it. How each is confined is the hardening's
//! claim of every unit (`hardening:confined/<unit>`), each under the
//! ceiling its unit says; and each unit hides the person's own
//! service manager from itself ([`crate::media::hidden_manager`]), said by
//! the unit as written.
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
//! **The sound units' realtime limit is 0** ([`REALTIME_LIMITED`]): each
//! person's instance of each, as the system's manager reads it and sets it
//! on the process it starts, which, holding no `CAP_SYS_RESOURCE`, never
//! raises it -- soft and hard, 0. That a desktop session's sound server is
//! granted its threads by `atomos-realtime`, that its units' processes are
//! refused every realtime policy, and that nothing is refused a record of,
//! is asked of a booted desktop by the QEMU test of realtime scheduling.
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

use atomos_peer::unit::PIPEWIRE;

use super::{Breaker, Check, Expectation, Level, Origin, PathKind};
use crate::media::{
    Brought, CLOCK_DROP_IN, CONSENTED_PLUGINS, FREE_PLUGINS, PLUGINS, REALTIME_ASKED_AS_MERGED,
    REALTIME_ASKED_BY, REALTIME_LIMITED, SILENCE_DROP_IN, SOUND_UNITS, SUSPENDED_AFTER,
    clock_as_merged, consented_codecs, framework, hidden_manager, sound, sound_persons,
};
use crate::schema::Config;

/// Where systemd looks for what a unit of the machine's wants: the units
/// atomos writes.
const SYSTEM_UNITS: &str = "/etc/systemd/system";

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

/// Where a breaker of [`realtime_limited`] lays its drop-in: the
/// directory of units the manager reads first, gone at the next start.
const BROKEN_UNITS: &str = "/run/systemd/system";

/// That `unit`, a person's instance of a unit of [`REALTIME_LIMITED`], runs
/// under a realtime limit of 0, soft and hard (`LimitRTPRIO=0`), claimed at
/// `origin`: as the system's manager reads it, which sets a unit's limits
/// on the process it starts -- and that process, holding no
/// `CAP_SYS_RESOURCE`, never raises them. Broken by a drop-in in `/run`
/// that says 1, the manager told to read its units again, and mended by
/// taking it away.
fn realtime_limited(unit: &str, origin: &Origin) -> Expectation {
    let drop_in = format!("{BROKEN_UNITS}/{unit}.d/99-atomos-broken.conf");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p {BROKEN_UNITS}/{unit}.d && printf '[Service]\\nLimitRTPRIO=1\\n' > \
                 {drop_in} && systemctl daemon-reload"
            ),
            mends: format!("rm {drop_in} && systemctl daemon-reload"),
        },
        id: format!("media:sound/realtime_limited/{unit}"),
        level: Level::Three,
        origin: origin.clone(),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "limits=$(systemctl show -p LimitRTPRIO -p LimitRTPRIOSoft {unit}) && for \
                     limit in LimitRTPRIO=0 LimitRTPRIOSoft=0; do printf '%s\\n' \"$limits\" | \
                     grep -qx \"$limit\" || {{ echo \"{unit}'s realtime limit is not 0:\" \
                     $limits; exit 1; }}; done"
                ),
            ],
        },
    }
}

/// What the media stack claims, where the machine carries it.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    // The line that brings it: the desktop session, or the sound card.
    let origin = match sound(config) {
        None => return Vec::new(),
        Some(brought @ Brought::Desktop(desktop)) => Origin::placed(brought.field(), desktop),
        Some(brought @ Brought::Card(card)) => Origin::placed(brought.field(), card),
    };
    let mut out: Vec<Expectation> = sound_persons(config)
        .into_iter()
        .map(|(person, uid)| {
            let pipewire = PIPEWIRE.instance(uid);
            Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("media:sound/starts_for_a_person/{person}"),
                level: Level::One,
                origin: origin.clone(),
                check: Check::SymlinkTargetEndsWith {
                    path: format!("{SYSTEM_UNITS}/user-runtime-dir@{uid}.service.wants/{pipewire}"),
                    suffix: pipewire,
                },
            }
        })
        .collect();
    // Each sound unit of a person's hides that person's own service
    // manager from itself (`hidden_manager`): said by its unit, as written.
    out.extend(sound_persons(config).into_iter().flat_map(|(_, uid)| {
        SOUND_UNITS.map(|service| {
            let unit = service.instance(uid);
            Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("media:sound/manager_hidden/{unit}"),
                level: Level::One,
                origin: origin.clone(),
                check: Check::FileContains {
                    path: format!("{SYSTEM_UNITS}/{unit}"),
                    needle: format!("\nInaccessiblePaths=-{}\n", hidden_manager(service, uid)),
                },
            }
        })
    }));
    // Each sound unit of a person's runs under a realtime limit of 0, in
    // place of the filter every other unit has (decision 0253, amended
    // 2026-12-30).
    out.extend(sound_persons(config).into_iter().flat_map(|(_, uid)| {
        REALTIME_LIMITED.map(|service| realtime_limited(&service.instance(uid), &origin))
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
