// SPDX-License-Identifier: Apache-2.0

//! The media stack's claims (decision 0220): the sound stack starting for
//! each person, a unit of the system's manager in the person's session
//! slice (D-20261223-0822), each under its ceiling as the hardening holds
//! every unit, and GStreamer's plugins where a desktop session is; and the
//! media service's two units, each enforced under its own profile.

use atomos_config::expectations::{Breaker, Check, Level, PathKind, under_its_ceiling};
use atomos_config::media::{CLOCK_DROP_IN, PLUGINS, SESSION_PLUGINS, SILENCE_DROP_IN, sound_units};
use atomos_test_world::answer::Outcome;

use super::common::claims::{claim, claims, claims_on};
use super::common::projects::alone;

/// Ada at a desktop.
const DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
                       desktop:\n  users: [ada]\n";

/// How many claims the sound stack makes for a configuration of one
/// person: its start for the person, the person's own manager hidden from
/// each of the three units and each unit's realtime limit, the graph's
/// clock's three settings, realtime asked and no raised nice level by each
/// of PipeWire's three configurations that load its `module-rt`, and its
/// silence.
const SOUND: usize = 17;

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

/// A machine with a sound card, of the person `ada`.
const SOUNDING: &str = "description: a box\nhardware: [intel_graphics, audio]\nusers:\n  - name: \
                        ada\n    service: false\n";

/// The user ID `ada` is planned with on a machine of `source`.
fn ada(claimed: &[atomos_config::expectations::Expectation]) -> u32 {
    let starts = claim(claimed, "media:sound/starts_for_a_person/ada");
    let Check::SymlinkTargetEndsWith { suffix, .. } = &starts.check else {
        panic!("a link: {:?}", starts.check);
    };
    suffix
        .strip_prefix("pipewire@")
        .and_then(|rest| rest.strip_suffix(".service"))
        .and_then(|uid| uid.parse().ok())
        .expect("ada's instance")
}

#[test]
fn a_sound_card_claims_the_sound_stack_starting_for_each_person_and_no_plugin() {
    // Requirement (decision 0220, D-20261223-0822): the sound stack starts
    // for each person who logs in, by the unit logind starts at the first
    // login; no person, no start claimed -- the graph's clock and its
    // silence are claimed wherever the stack is (measurement 0447).
    // Technique: partition by persons, none and one. Oracle:
    // systemd.unit(5): a unit in `<unit>.wants/` is started with it.
    assert_eq!(
        media(&claims(
            "description: a box\nhardware: [intel_graphics, audio]\n"
        )),
        [
            "media:sound/clock/rate",
            "media:sound/clock/allowed_rates",
            "media:sound/clock/quantum",
            "media:sound/realtime_asked/pipewire",
            "media:sound/nice_unasked/pipewire",
            "media:sound/realtime_asked/pipewire-pulse",
            "media:sound/nice_unasked/pipewire-pulse",
            "media:sound/realtime_asked/client",
            "media:sound/nice_unasked/client",
            "media:sound/suspended_after_silence",
        ]
    );
    let claimed = claims(SOUNDING);
    let uid = ada(&claimed);
    let hidden: Vec<String> = ["pipewire", "wireplumber", "pipewire-pulse"]
        .iter()
        .map(|name| format!("media:sound/manager_hidden/{name}@{uid}.service"))
        .collect();
    let limited: Vec<String> = ["pipewire", "wireplumber", "pipewire-pulse"]
        .iter()
        .map(|name| format!("media:sound/realtime_limited/{name}@{uid}.service"))
        .collect();
    assert_eq!(
        media(&claimed),
        [
            "media:sound/starts_for_a_person/ada",
            &hidden[0],
            &hidden[1],
            &hidden[2],
            &limited[0],
            &limited[1],
            &limited[2],
            "media:sound/clock/rate",
            "media:sound/clock/allowed_rates",
            "media:sound/clock/quantum",
            "media:sound/realtime_asked/pipewire",
            "media:sound/nice_unasked/pipewire",
            "media:sound/realtime_asked/pipewire-pulse",
            "media:sound/nice_unasked/pipewire-pulse",
            "media:sound/realtime_asked/client",
            "media:sound/nice_unasked/client",
            "media:sound/suspended_after_silence",
        ]
    );
    // Each sound unit says, as written, that the person's own service
    // manager's sockets are hidden from it below the runtime directory it
    // sees (the coordinator, 2026-12-29: the line held by a claim).
    for (id, name) in hidden
        .iter()
        .zip(["pipewire", "wireplumber", "pipewire-pulse"])
    {
        let held = claim(&claimed, id);
        assert_eq!(
            held.check,
            Check::FileContains {
                path: format!("/etc/systemd/system/{name}@{uid}.service"),
                needle: format!("\nInaccessiblePaths=-/run/{name}-{uid}/runtime/systemd\n"),
            }
        );
        assert_eq!(held.level, Level::One);
    }
    // Pointed at the hardware's line, the one a sound card is named on.
    let starts = claim(&claimed, "media:sound/starts_for_a_person/ada");
    assert_eq!(
        (starts.origin.field(), starts.origin.line(), starts.level),
        ("hardware", Some(2), Level::One)
    );
    assert_eq!(starts.breaker, Breaker::OfItsKind);
    assert_eq!(
        starts.check,
        Check::SymlinkTargetEndsWith {
            path: format!(
                "/etc/systemd/system/user-runtime-dir@{uid}.service.wants/pipewire@{uid}.service"
            ),
            suffix: format!("pipewire@{uid}.service"),
        }
    );
    // Each of the person's units held under its ceiling, as every unit of
    // the machine's is, and asked running by none: it runs while she is
    // logged in.
    for unit in sound_units(uid) {
        let confined = claim(&claimed, &format!("hardening:confined/{unit}"));
        assert_eq!(confined.level, Level::Three, "{unit}");
        assert_eq!(confined.check, under_its_ceiling(&unit), "{unit}");
        assert!(
            claimed
                .iter()
                .all(|other| other.id != format!("hardening:running/{unit}")),
            "{unit}"
        );
    }
}

/// Verifies: REQ-SEC-255 (nothing a sound unit's filter refuses is asked).
/// Technique: partition over PipeWire's configurations that load
/// `module-rt` (the server's, its PulseAudio server's and its clients', as
/// `pw-config` merges them; WirePlumber's, none) and over the settings
/// (realtime asked, the nice level left). Oracle: PipeWire 1.4.2's
/// `module-rt.c` (`module.rt.args`, `rlimits.enabled`, `nice.level`'s 20,
/// "don't change") and the coordinator's rulings of 2026-12-29 and
/// 2026-12-30.
#[test]
fn realtime_is_claimed_asked_by_every_configuration_that_loads_module_rt() {
    let claimed = claims("hardware: [audio]\n");
    for (configuration, drop_in) in [
        (
            "pipewire",
            "/etc/pipewire/pipewire.conf.d/62-atomos-realtime.conf",
        ),
        (
            "pipewire-pulse",
            "/etc/pipewire/pipewire-pulse.conf.d/62-atomos-realtime.conf",
        ),
        (
            "client",
            "/etc/pipewire/client.conf.d/62-atomos-realtime.conf",
        ),
    ] {
        for (setting, needle) in [
            ("realtime_asked", "\"rlimits.enabled\": false"),
            ("nice_unasked", "\"nice.level\": 20"),
        ] {
            let asked = claim(&claimed, &format!("media:sound/{setting}/{configuration}"));
            assert_eq!(
                (asked.origin.field(), asked.origin.line()),
                ("hardware", Some(1))
            );
            let aside = format!("/run/atomos-broken-{configuration}-62-atomos-realtime.conf");
            assert_eq!(
                asked.breaker,
                Breaker::Commands {
                    breaks: format!("mv {drop_in} {aside}"),
                    mends: format!("mv {aside} {drop_in}"),
                    outcome: Outcome::Otherwise,
                }
            );
            assert_eq!(asked.level, Level::Three);
            assert_eq!(
                asked.check,
                Check::CommandOutputContains {
                    argv: [
                        "pw-config",
                        "--no-colors",
                        "--name",
                        &format!("{configuration}.conf"),
                        "merge",
                        "module.rt.args"
                    ]
                    .map(str::to_owned)
                    .to_vec(),
                    needle: needle.to_owned(),
                }
            );
        }
    }
    // WirePlumber loads `module-rt` through its own reader, which a section
    // of `wireplumber.conf.d` did not reach on a desktop boot: no claim of
    // it, and no drop-in.
    assert!(
        !claimed
            .iter()
            .any(|claim| claim.id == "media:sound/realtime_asked/wireplumber")
    );
}

/// Verifies: decision 0253 (the sound units' realtime refused by their
/// limit, granted from outside alone). Technique: partition by persons,
/// none and one, each of her units, and the breaker against the check.
/// Oracle: the coordinator's ruling of 2026-12-30 -- a claim of level 3,
/// with its breaker; `systemctl show`'s `LimitRTPRIO=` and
/// `LimitRTPRIOSoft=`; systemd.unit(5): a drop-in in `/run/systemd/system`
/// read once the manager reads its units again.
#[test]
fn each_sound_unit_s_realtime_limit_is_claimed_as_the_system_s_manager_reads_it() {
    // No person, no unit, no claim of one.
    assert!(
        !claims("hardware: [audio]\n")
            .iter()
            .any(|claim| claim.id.starts_with("media:sound/realtime_limited"))
    );
    let claimed = claims(SOUNDING);
    let uid = ada(&claimed);
    for name in ["pipewire", "wireplumber", "pipewire-pulse"] {
        let unit = format!("{name}@{uid}.service");
        let limited = claim(&claimed, &format!("media:sound/realtime_limited/{unit}"));
        assert_eq!(limited.level, Level::Three);
        assert_eq!(limited.origin.field(), "hardware");
        let Check::CommandSucceeds { argv } = &limited.check else {
            panic!("{:?}", limited.check);
        };
        assert_eq!(argv[..2], ["sh", "-c"]);
        for said in [
            format!("systemctl show -p LimitRTPRIO -p LimitRTPRIOSoft {unit}"),
            "for limit in LimitRTPRIO=0 LimitRTPRIOSoft=0;".to_owned(),
            "grep -qx \"$limit\"".to_owned(),
        ] {
            assert!(argv[2].contains(&said), "{said} in {}", argv[2]);
        }
        let drop_in = format!("/run/systemd/system/{unit}.d/99-atomos-broken.conf");
        assert_eq!(
            limited.breaker,
            Breaker::Commands {
                breaks: format!(
                    "mkdir -p /run/systemd/system/{unit}.d && printf \
                     '[Service]\\nLimitRTPRIO=1\\n' > {drop_in} && systemctl daemon-reload"
                ),
                mends: format!("rm {drop_in} && systemctl daemon-reload"),
                outcome: Outcome::Otherwise,
            }
        );
    }
}

/// Verifies: REQ-SOUND-1, REQ-SOUND-3. Technique: partition. Oracle: specification.
#[test]
fn the_graph_s_clock_is_claimed_as_pipewire_merges_its_configuration_and_silence_by_its_rule() {
    let claimed = claims("hardware: [audio]\n");
    for (setting, merged) in [
        ("rate", "\"default.clock.rate\": 48000"),
        (
            "allowed_rates",
            "\"default.clock.allowed-rates\": [ 48000 ]",
        ),
        ("quantum", "\"default.clock.quantum\": 1024"),
    ] {
        let clock = claim(&claimed, &format!("media:sound/clock/{setting}"));
        assert_eq!(clock.level, Level::Three);
        assert_eq!(
            (clock.origin.field(), clock.origin.line()),
            ("hardware", Some(1))
        );
        assert_eq!(
            clock.check,
            Check::CommandOutputContains {
                argv: [
                    "pw-config",
                    "--no-colors",
                    "--name",
                    "pipewire.conf",
                    "merge",
                    "context.properties"
                ]
                .map(str::to_owned)
                .to_vec(),
                needle: merged.to_owned(),
            }
        );
        // The drop-in moved aside, and put back.
        assert_eq!(
            clock.breaker,
            Breaker::Commands {
                breaks: format!("mv {CLOCK_DROP_IN} /run/atomos-broken-61-atomos-clock.conf"),
                mends: format!("mv /run/atomos-broken-61-atomos-clock.conf {CLOCK_DROP_IN}"),
                outcome: Outcome::Otherwise,
            }
        );
    }
    let silence = claim(&claimed, "media:sound/suspended_after_silence");
    assert_eq!(silence.level, Level::One);
    assert_eq!(
        silence.check,
        Check::FileContains {
            path: SILENCE_DROP_IN.to_owned(),
            needle: "session.suspend-timeout-seconds = 5".to_owned(),
        }
    );
    assert_eq!(
        silence.breaker,
        Breaker::Commands {
            breaks: format!("mv {SILENCE_DROP_IN} /run/atomos-broken-61-atomos-silence.conf"),
            mends: format!("mv /run/atomos-broken-61-atomos-silence.conf {SILENCE_DROP_IN}"),
            outcome: Outcome::Otherwise,
        }
    );
}

#[test]
fn a_desktop_session_claims_gstreamer_s_plugins_at_its_line() {
    let claimed = claims_on("", DESKTOP);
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
    assert_eq!(ids.len(), SOUND + SESSION_PLUGINS.len());
    let gtk = claim(&claimed, "media:gstreamer/gtk4");
    assert_eq!(gtk.origin.field(), "desktop");
    // The codecs under patent pools among them, at the same line: every
    // image carries them (D-20261229-1147-10).
    for id in ["media:gstreamer/va", "media:gstreamer/libav"] {
        let codecs = claim(&claimed, id);
        assert_eq!(
            (codecs.origin.field(), codecs.origin.in_project()),
            ("desktop", false),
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
            outcome: Outcome::Otherwise,
        }
    );
}

#[test]
fn the_claims_say_the_line_that_brought_the_stack() {
    // The sound card's own line, not the first piece of hardware's.
    let claimed = claims(
        "hardware:\n  - intel_graphics\n  - audio\nusers:\n  - name: ada\n    service: false\n",
    );
    let started = claim(&claimed, "media:sound/starts_for_a_person/ada");
    assert_eq!(
        (started.origin.field(), started.origin.line()),
        ("hardware", Some(3))
    );
}

/// Requirement: a kiosk's account, which a kiosk runs as only where it is
/// a service's (Q-226), is no person the sound stack runs for: a kiosk
/// with a sound card starts no sound unit of its account, so no unit of
/// its needs an order after one (review of 01-sessionunits, finding 1).
/// Technique: equivalence partitioning -- the kiosk's account beside a
/// person on the same machine. Oracle: `sound_persons`, the claims.
#[test]
fn a_kiosk_s_account_is_no_person_the_sound_stack_runs_for() {
    let source = "hardware: [audio]\nusers:\n  - name: kiosk\n    service: true\n  - name: ada\n    \
                  service: false\nkiosk:\n  user: kiosk\n  url: \"https://example.com/lobby\"\n";
    let claimed = claims(source);
    let starting: Vec<&str> = media(&claimed)
        .into_iter()
        .filter(|id| id.starts_with("media:sound/starts_for_a_person/"))
        .collect();
    assert_eq!(starting, ["media:sound/starts_for_a_person/ada"]);
}

/// Verifies: M4.9, D-20261230-0038-3, REQ-PERIPHERAL-138. Technique:
/// partition -- a desktop machine and one without a desktop. Oracle:
/// specification (coretech-r95 B-1: a new unit brings its own profile;
/// CONTRIBUTING §15.22).
///
/// Where a desktop opens a person's session, the media service and its
/// mounter run under their own profiles, `atomos-media` and
/// `atomos-media-mounter`, enforced, each claimed loaded and ordered after
/// the one loader; neither is a debt row of `UNPROFILED`; a machine
/// without a desktop runs neither.
#[test]
fn the_media_service_and_its_mounter_are_enforced_under_their_own_profiles() {
    use atomos_config::expectations::{
        ENFORCED, MEDIA_UNIT, MOUNTER_UNIT, UNPROFILED, enforced_on,
    };
    let desktop = DESKTOP;
    let config =
        alone(desktop).unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    let enforced = enforced_on(&config);
    let expectations = claims(desktop);
    for (unit, profile) in [
        (MEDIA_UNIT, "atomos-media"),
        (MOUNTER_UNIT, "atomos-media-mounter"),
    ] {
        assert!(ENFORCED.contains(&unit), "{unit}");
        assert!(
            enforced.iter().any(|each| each == unit),
            "{unit} in {enforced:?}"
        );
        assert!(
            UNPROFILED.iter().all(|debt| debt.unit != unit),
            "{unit} is enforced and a debt row"
        );
        claim(
            &expectations,
            &format!("hardening:apparmor/enforced/{profile}"),
        );
        let ordered = claim(
            &expectations,
            &format!("hardening:apparmor/loaded_before/{unit}"),
        );
        assert!(
            matches!(&ordered.check, Check::CommandOutputContains { needle, .. }
                if needle == "atomos-apparmor-profiles.service"),
            "{:?}",
            ordered.check
        );
    }
    let bare =
        alone("").unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    assert!(
        enforced_on(&bare)
            .iter()
            .all(|unit| unit != MEDIA_UNIT && unit != MOUNTER_UNIT)
    );
}
