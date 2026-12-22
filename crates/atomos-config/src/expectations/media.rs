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
use crate::media::{
    Brought, CONSENTED_PLUGINS, FREE_PLUGINS, PLUGINS, SOUND_EXPOSURE, SOUND_UNITS,
    consented_codecs, framework, sound,
};
use crate::schema::Config;

/// Where the person's service manager reads the machine's user units.
const USER_UNITS: &str = "/etc/systemd/user";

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
        let drop_in = format!("{USER_UNITS}/{unit}.d/{HARDENING_DROP_IN}");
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
