// SPDX-License-Identifier: Apache-2.0

//! The media stack's claims (decision 0220): the sound server starting for
//! a person, each sound service under its ceiling, and GStreamer's plugins
//! by the project's consent.

use atomos_config::expectations::{Breaker, Check, Level, PathKind};
use atomos_config::media::{CONSENTED_PLUGINS, FREE_PLUGINS, PLUGINS, SOUND_UNITS};

use super::common::claims::{claim, claims, claims_on};

/// Ada at a desktop.
const DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
                       desktop:\n  users: [ada]\n";

/// The ids of the media stack's claims.
fn media(claims: &[atomos_config::expectations::Expectation]) -> Vec<&str> {
    claims
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| id.starts_with("media:"))
        .collect()
}

#[test]
fn a_machine_that_makes_no_sound_claims_no_media_stack() {
    assert_eq!(media(&claims("")), Vec::<&str>::new());
    assert_eq!(
        media(&claims("hardware: [intel_graphics]\n")),
        Vec::<&str>::new()
    );
}

#[test]
fn a_sound_card_claims_the_sound_server_and_its_confinement_and_no_plugin() {
    let claimed = claims("description: a box\nhardware: [intel_graphics, audio]\n");
    assert_eq!(
        media(&claimed),
        [
            "media:sound/starts_for_a_person",
            "media:sound/confined/pipewire.service",
            "media:sound/confined/wireplumber.service",
            "media:sound/confined/pipewire-pulse.service",
        ]
    );
    // Pointed at the hardware's line, the one a sound card is named on.
    let starts = claim(&claimed, "media:sound/starts_for_a_person");
    assert_eq!(
        (
            starts.origin.field.as_str(),
            starts.origin.line,
            starts.level
        ),
        ("hardware", Some(2), Level::One)
    );
    assert_eq!(starts.breaker, Breaker::OfItsKind);
    assert_eq!(
        starts.check,
        Check::SymlinkTargetEndsWith {
            path: "/etc/systemd/user/sockets.target.wants/pipewire.socket".to_owned(),
            suffix: "pipewire.socket".to_owned(),
        }
    );
    for unit in SOUND_UNITS {
        let confined = claim(&claimed, &format!("media:sound/confined/{unit}"));
        assert_eq!(
            confined.check,
            Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "runtime=$(mktemp -d) && XDG_RUNTIME_DIR=$runtime systemd-analyze \
                         security --offline=true --user --threshold=25 {unit}; scored=$?; rm \
                         -rf \"$runtime\"; exit $scored"
                    ),
                ],
            }
        );
        let drop_in = format!("/etc/systemd/user/{unit}.d/90-atomos-hardening.conf");
        let aside = format!("/run/atomos-broken-{unit}.conf");
        assert_eq!(
            confined.breaker,
            Breaker::Commands {
                breaks: format!("mv {drop_in} {aside}"),
                mends: format!("mv {aside} {drop_in}"),
            }
        );
    }
}

#[test]
fn a_desktop_session_claims_gstreamer_s_plugins_by_the_project_s_consent() {
    // The project writes its consent on its first line, so that the line
    // the claims point at is the project's own and no filler's.
    let claimed = claims_on("proprietary: true\n", DESKTOP);
    let ids = media(&claimed);
    for id in [
        "media:gstreamer/playback",
        "media:gstreamer/pipewire",
        "media:gstreamer/gtk4",
        "media:gstreamer/va",
        "media:gstreamer/libav",
    ] {
        assert!(ids.contains(&id), "{id} in {ids:?}");
    }
    assert_eq!(ids.len(), 4 + FREE_PLUGINS.len() + CONSENTED_PLUGINS.len());
    let gtk = claim(&claimed, "media:gstreamer/gtk4");
    assert_eq!(gtk.origin.field, "desktop");
    // The consented ones are the consent's: said at its line in the
    // project's file.
    for id in ["media:gstreamer/va", "media:gstreamer/libav"] {
        let consented = claim(&claimed, id);
        assert_eq!(
            (
                consented.origin.field.as_str(),
                consented.origin.line,
                consented.origin.in_project
            ),
            ("proprietary", Some(1), true),
            "{id}"
        );
    }
    assert_eq!(
        gtk.check,
        Check::PathIs {
            path: format!("{PLUGINS}/libgstgtk4.so"),
            kind: PathKind::File,
        }
    );
    assert_eq!(
        gtk.breaker,
        Breaker::Commands {
            breaks: format!("mv {PLUGINS}/libgstgtk4.so /run/atomos-broken-libgstgtk4.so"),
            mends: format!("mv /run/atomos-broken-libgstgtk4.so {PLUGINS}/libgstgtk4.so"),
        }
    );
    // A project that takes nothing proprietary: the free plugins alone, and
    // the build's guard holds the rest out.
    let free = claims_on("proprietary: false\n", DESKTOP);
    let ids = media(&free);
    assert_eq!(ids.len(), 4 + FREE_PLUGINS.len(), "{ids:?}");
    assert!(!ids.contains(&"media:gstreamer/libav"), "{ids:?}");
}

#[test]
fn the_claims_say_the_line_that_brought_the_stack() {
    // The sound card's own line, not the first piece of hardware's.
    let claimed = claims("hardware:\n  - intel_graphics\n  - audio\n");
    let started = claim(&claimed, "media:sound/starts_for_a_person");
    assert_eq!(
        (started.origin.field.as_str(), started.origin.line),
        ("hardware", Some(3))
    );
}
