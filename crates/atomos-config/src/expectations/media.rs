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
//! claim of every unit (`hardening:confined/<unit>`), each under
//! [`crate::media::SOUND_EXPOSURE`].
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
    Brought, CONSENTED_PLUGINS, FREE_PLUGINS, PLUGINS, consented_codecs, framework, sound,
    sound_persons,
};
use crate::schema::Config;

/// Where systemd looks for what a unit of the machine's wants: the units
/// atomos writes.
const SYSTEM_UNITS: &str = "/etc/systemd/system";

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
