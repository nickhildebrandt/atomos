// SPDX-License-Identifier: Apache-2.0

//! The media stack's claims (decision 0220): the sound server starting for
//! a person, each sound service under its ceiling, none of them run by a
//! system account, and GStreamer's plugins by the project's consent.

use atomos_config::expectations::{Breaker, Check, Level, PathKind};
use atomos_config::media::{
    CLOCK_DROP_IN, CONSENTED_PLUGINS, FREE_PLUGINS, PLUGINS, SILENCE_DROP_IN, SOUND_SOCKETS,
    SOUND_UNITS,
};

use super::common::claims::{claim, claims, claims_on};

/// Ada at a desktop.
const DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
                       desktop:\n  users: [ada]\n";

/// How many claims the sound stack makes wherever it is: its start, its
/// three services' confinement, the two kinds of account it is not for, the
/// graph's clock's three settings, its silence, realtime asked and no raised
/// nice level by each of PipeWire's three configurations that load its
/// `module-rt`, and its units' realtime limit.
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
            "media:sound/not_for_system_accounts/daemon",
            "media:sound/not_for_system_accounts/nobody",
            "media:sound/clock/rate",
            "media:sound/clock/allowed_rates",
            "media:sound/clock/quantum",
            "media:sound/realtime_asked/pipewire",
            "media:sound/nice_unasked/pipewire",
            "media:sound/realtime_asked/pipewire-pulse",
            "media:sound/nice_unasked/pipewire-pulse",
            "media:sound/realtime_asked/client",
            "media:sound/nice_unasked/client",
            "media:sound/realtime_limited",
            "media:sound/suspended_after_silence",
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
            path: "/usr/lib/systemd/user/sockets.target.wants/pipewire.socket".to_owned(),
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
        let drop_in = format!("/usr/lib/systemd/user/{unit}.d/90-atomos-hardening.conf");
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
                (asked.origin.field.as_str(), asked.origin.line),
                ("hardware", Some(1))
            );
            let aside = format!("/run/atomos-broken-{configuration}-62-atomos-realtime.conf");
            assert_eq!(
                asked.breaker,
                Breaker::Commands {
                    breaks: format!("mv {drop_in} {aside}"),
                    mends: format!("mv {aside} {drop_in}"),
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
/// limit, granted from outside alone). Technique: example, and the breaker
/// against the check. Oracle: the coordinator's ruling of 2026-12-30 --
/// one claim of level 3, with its breaker; `systemctl show`'s
/// `LimitRTPRIO=` and `LimitRTPRIOSoft=`.
#[test]
fn the_sound_units_realtime_limit_is_claimed_as_a_person_s_manager_reads_it() {
    let claimed = claims("hardware: [audio]\n");
    let limited = claim(&claimed, "media:sound/realtime_limited");
    assert_eq!(limited.level, Level::Three);
    assert_eq!(
        (limited.origin.field.as_str(), limited.origin.line),
        ("hardware", Some(1))
    );
    let Check::CommandSucceeds { argv } = &limited.check else {
        panic!("{:?}", limited.check);
    };
    assert_eq!(argv[..5], ["runuser", "-l", "-s", "/bin/sh", "-c"]);
    assert_eq!(argv[6], "nobody");
    for said in [
        "for unit in pipewire.service wireplumber.service pipewire-pulse.service;",
        "-p LimitRTPRIO -p LimitRTPRIOSoft",
        "for limit in LimitRTPRIO=0 LimitRTPRIOSoft=0;",
        "grep -qx \"$limit\"",
    ] {
        assert!(argv[5].contains(said), "{said} in {}", argv[5]);
    }
    let drop_in = "/usr/lib/systemd/user/pipewire.service.d/90-atomos-hardening.conf";
    let Breaker::Commands { breaks, mends } = &limited.breaker else {
        panic!("{:?}", limited.breaker);
    };
    assert!(
        breaks.contains(&format!(
            "sed -i 's/^LimitRTPRIO=0$/LimitRTPRIO=1/' {drop_in}"
        )) && breaks.ends_with("systemctl stop user@$(id -u nobody).service"),
        "{breaks}"
    );
    assert!(
        mends.contains(&format!(
            "mv /run/atomos-broken-realtime-limited.conf {drop_in}"
        )),
        "{mends}"
    );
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
            (clock.origin.field.as_str(), clock.origin.line),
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
        }
    );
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
    assert_eq!(
        ids.len(),
        SOUND + FREE_PLUGINS.len() + CONSENTED_PLUGINS.len()
    );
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
    assert_eq!(ids.len(), SOUND + FREE_PLUGINS.len(), "{ids:?}");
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

/// The claim that no account of `account`'s kind runs the sound stack, on
/// a machine with a sound card.
fn not_for(account: &str) -> atomos_config::expectations::Expectation {
    claim(
        &claims("hardware: [audio]\n"),
        &format!("media:sound/not_for_system_accounts/{account}"),
    )
    .clone()
}

/// The sound stack's units, its services and their socket units.
fn sound_units() -> impl Iterator<Item = &'static str> {
    SOUND_UNITS.into_iter().chain(SOUND_SOCKETS)
}

/// What the claim's script, run as `runuser -l` runs it for `nobody`, says of a
/// service manager that answers `is-system-running` with each of `states`
/// in turn (the last for good) -- an empty one as `systemctl` answers where
/// the manager's socket is not there: nothing on its standard output -- and
/// `ActiveState` with `active` for the units named there, `inactive` for
/// the rest: whether it holds, what it said, and how often it asked the
/// state.
fn asked_of(states: &[&str], active: &[(&str, &str)]) -> (bool, String, usize) {
    use std::fmt::Write as _;
    let claim = not_for("nobody");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a script: {:?}", claim.check);
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-people-only-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let at = temporary.path();
    std::fs::write(at.join("states"), states.join("\n") + "\n").expect("written");
    let mut units = String::new();
    for (unit, state) in active {
        let _ = writeln!(units, "  '{unit}') echo '{state}' ;;");
    }
    // `systemctl --user`, as the manager answers: the n-th time a state is
    // asked, the n-th line, the last kept, and an empty one said on
    // standard error alone; any other question refused. By the shell's own
    // words alone, which start no process: the claim asks a hundred and one
    // times, and five of the eight processes each asking started were the
    // stand-in's (`head`, `wc`, `sed` and two command substitutions) -- 0.7 s
    // of a processor for the whole test, 0.35 s without them (a build
    // machine, 2026-12-29), which a processor shared a hundred ways (the
    // flakes job's starved row, 2026-12-28) stretches a hundredfold.
    let fake = format!(
        "#!/bin/sh\n\
         [ \"$1\" = --user ] || {{ echo \"not the person's manager: $*\" >&2; exit 2; }}\n\
         case \"$2 $3 $4\" in\n\
         'is-system-running --wait ') echo asked >> {asked}; times=0; \
         while read -r _; do times=$((times + 1)); done < {asked}; line=0; state=; \
         while [ \"$line\" -lt \"$times\" ] && IFS= read -r next; do state=$next; \
         line=$((line + 1)); done < {states}; \
         if [ -z \"$state\" ]; then echo 'Failed to connect to bus' >&2; exit 1; fi; \
         echo \"$state\"; [ \"$state\" = running ] ;;\n\
         'show -P ActiveState') case \"$5\" in\n{units}  *) echo inactive ;;\n  esac ;;\n\
         '--failed --no-legend --plain') echo 'wireplumber.service loaded failed failed' ;;\n\
         *) echo \"unasked: $*\" >&2; exit 2 ;;\n\
         esac\n",
        asked = at.join("asked").display(),
        states = at.join("states").display(),
    );
    atomos_testkit::executable::write(at.join("systemctl"), fake, 0o755);
    let out = atomos_testkit::run::command("/bin/sh")
        .args(["-c", &argv[5]])
        .env(
            "PATH",
            format!(
                "{}:{}",
                at.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .output()
        .expect("sh runs");
    let asked = std::fs::read_to_string(at.join("asked"))
        .unwrap_or_default()
        .lines()
        .count();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        asked,
    )
}

#[test]
fn each_kind_of_account_that_is_no_person_s_is_asked_in_a_session_of_its_own() {
    // `@system` asked of base-passwd's `daemon`, and `nobody` of itself:
    // the same script, in a session `runuser -l` opens for the account.
    let claimed = claims("hardware: [audio]\n");
    let script = |account: &str| {
        let claim = claim(
            &claimed,
            &format!("media:sound/not_for_system_accounts/{account}"),
        );
        assert_eq!(
            (claim.level, claim.origin.field.as_str()),
            (Level::Three, "hardware")
        );
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("a script: {:?}", claim.check);
        };
        assert_eq!(
            argv.iter()
                .enumerate()
                .filter(|(at, _)| *at != 5)
                .map(|(_, word)| word.as_str())
                .collect::<Vec<_>>(),
            ["runuser", "-l", "-s", "/bin/sh", "-c", account]
        );
        argv[5].clone()
    };
    assert_eq!(script("daemon"), script("nobody"));
}

#[test]
fn a_system_account_s_session_holds_when_its_manager_runs_no_sound_unit() {
    // Up, nothing failed, every unit inactive.
    assert_eq!(asked_of(&["running"], &[]), (true, String::new(), 1));
    // Its socket not yet there, then starting: asked again until it is up.
    let (held, said, asked) = asked_of(&["", "", "running"], &[]);
    assert!(held, "{said}");
    assert_eq!(asked, 3);
}

#[test]
fn a_system_account_s_session_fails_on_a_unit_failed_or_a_sound_unit_run() {
    // A unit of its manager's failed: said, with the failed units listed.
    let (held, said, _) = asked_of(&["degraded"], &[]);
    assert!(!held);
    assert!(said.starts_with("the service manager of "), "{said}");
    assert!(
        said.ends_with(" is degraded\nwireplumber.service loaded failed failed\n"),
        "{said}"
    );
    // Each of the sound stack's units, run or failed: said by name -- and
    // an answer that is none, as one.
    for unit in sound_units() {
        for (state, said_as) in [
            ("active", "active"),
            ("activating", "activating"),
            ("failed", "failed"),
            ("", "unknown"),
        ] {
            let (held, said, _) = asked_of(&["running"], &[(unit, state)]);
            assert!(!held, "{unit} {state}");
            assert!(
                said.starts_with(&format!("{unit} is {said_as} for ")),
                "{said}"
            );
        }
    }
}

#[test]
fn a_system_account_whose_manager_never_comes_up_fails_after_its_last_asking() {
    // Its socket never there: asked a hundred times and once more, 0.2 s
    // apart, and said as unreachable.
    let (held, said, asked) = asked_of(&[""], &[]);
    assert!(!held);
    assert_eq!(asked, 101);
    assert!(said.starts_with("the service manager of "), "{said}");
    assert!(
        said.ends_with(" is unreachable\nwireplumber.service loaded failed failed\n"),
        "{said}"
    );
}

/// Whether `command`, a breaker's or a mender's, succeeds run with `at` for
/// the machine's root -- the image's units and `/run` below it -- and the
/// test's own `systemctl` and `id` of `at` first on the path.
fn ran_under(at: &std::path::Path, command: &str) -> bool {
    let command = command
        .replace("/usr/lib/", &format!("{}/usr/lib/", at.display()))
        .replace("/run/", &format!("{}/run/", at.display()));
    atomos_testkit::run::command("sh")
        .args(["-c", &command])
        .env(
            "PATH",
            format!(
                "{}:{}",
                at.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .status()
        .expect("sh runs")
        .success()
}

#[test]
fn each_breaker_takes_its_condition_out_and_puts_it_back_byte_for_byte() {
    // Run as written against a copy of the drop-ins: only the line of the
    // condition the claim asks taken out, each file put back as it was, and
    // the account's service manager stopped both times, so that its next
    // session reads them anew.
    for (account, condition, kept) in [
        ("daemon", "@system", "nobody"),
        ("nobody", "nobody", "@system"),
    ] {
        let claim = not_for(account);
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            panic!("broken by commands: {:?}", claim.breaker);
        };
        assert!(
            breaks.contains(&format!("sed -i '/^ConditionUser=!{condition}$/d' ")),
            "{breaks}"
        );
        let temporary = tempfile::Builder::new()
            .prefix("atomos-people-only-breaker-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let at = temporary.path();
        let stopped = at.join("stopped");
        atomos_testkit::executable::write(
            at.join("systemctl"),
            format!("#!/bin/sh\necho \"$*\" >> {}\n", stopped.display()),
            0o755,
        );
        atomos_testkit::executable::write(
            at.join("id"),
            "#!/bin/sh\n[ \"$*\" = \"-u daemon\" ] && echo 1 || echo 65534\n",
            0o755,
        );
        let run = |command: &str| ran_under(at, command);
        let drop_in = |unit: &str| {
            at.join(format!(
                "usr/lib/systemd/user/{unit}.d/90-atomos-hardening.conf"
            ))
        };
        let laid = |unit: &str| {
            format!(
                "[Unit]\n# {unit} serves a person\nConditionUser=!@system\n\
                 ConditionUser=!nobody\n\n[Service]\nPrivateUsers=yes\n"
            )
        };
        std::fs::create_dir_all(at.join("run")).expect("made");
        for unit in sound_units() {
            std::fs::create_dir_all(drop_in(unit).parent().expect("a directory")).expect("made");
            std::fs::write(drop_in(unit), laid(unit)).expect("written");
        }
        assert!(run(breaks), "{breaks}");
        for unit in sound_units() {
            assert_eq!(
                std::fs::read_to_string(drop_in(unit)).expect("readable"),
                format!(
                    "[Unit]\n# {unit} serves a person\nConditionUser=!{kept}\n\n\
                     [Service]\nPrivateUsers=yes\n"
                ),
                "{account}"
            );
        }
        assert!(run(mends), "{mends}");
        for unit in sound_units() {
            assert_eq!(
                std::fs::read_to_string(drop_in(unit)).expect("readable"),
                laid(unit)
            );
        }
        assert_eq!(
            std::fs::read_dir(at.join("run")).expect("readable").count(),
            0,
            "nothing left aside"
        );
        let uid = if account == "daemon" { 1 } else { 65534 };
        assert_eq!(
            std::fs::read_to_string(&stopped).expect("readable"),
            format!("stop user@{uid}.service\nstop user@{uid}.service\n")
        );
        // Mended after a breaking that failed before it took anything
        // aside: nothing to put back, and the manager stopped all the same.
        assert!(run(mends), "{mends}");
        for unit in sound_units() {
            assert_eq!(
                std::fs::read_to_string(drop_in(unit)).expect("readable"),
                laid(unit)
            );
        }
    }
}
