// SPDX-License-Identifier: Apache-2.0

//! A desktop session: its pages of the manual, the application a page
//! handed to the desktop opens in -- Chromium, the image's browser, or the
//! one a project's own list of defaults names (Q-528) -- and its session
//! and each app it carries, running.

use atomos_config::expectations::{Breaker, Check, Level};
use atomos_test_world::answer::Outcome;

use super::common::claims::claims;

/// Ada at a desktop, and `files` after her.
fn a_desktop_with(files: &str) -> String {
    format!(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
         desktop:\n  users: [ada]\n{files}"
    )
}

/// The claim of what `text/html` opens in, of `source`.
fn opens(source: &str) -> (Option<String>, Breaker) {
    let claim = claims(source)
        .into_iter()
        .find(|expectation| expectation.id == "desktop:opens/text/html")
        .unwrap_or_else(|| panic!("no claim of what text/html opens in"));
    let Check::DefaultApplication { media_type, entry } = claim.check else {
        panic!("a default application: {:?}", claim.check);
    };
    assert_eq!(media_type, "text/html");
    (entry, claim.breaker)
}

#[test]
fn a_page_opens_in_chromium_unless_the_project_lays_its_own_defaults() {
    let (entry, breaker) = opens(&a_desktop_with(""));
    assert_eq!(entry.as_deref(), Some("chromium.desktop"));
    // Every entry hidden, whichever the defaults name.
    assert!(
        matches!(&breaker, Breaker::Commands { breaks, mends, outcome: Outcome::Otherwise }
            if breaks.contains("tmpfs") && breaks.ends_with("/usr/share/applications")
                && mends == "umount /usr/share/applications"),
        "{breaker:?}"
    );
    // A file elsewhere, or a list in a directory GIO does not read, leaves
    // Chromium the default.
    for to in ["/etc/thing", "/opt/mimeapps.list"] {
        let files = format!("files:\n  - from: ./f\n    to: {to}\n");
        assert_eq!(
            opens(&a_desktop_with(&files)).0.as_deref(),
            Some("chromium.desktop"),
            "{to}"
        );
    }
    // The project's own list, a desktop's own, or a tree copied where GIO
    // reads lists: any application installed there will do.
    for to in [
        "/etc/xdg/mimeapps.list",
        "/etc/xdg/gnome-mimeapps.list",
        "/usr/local/share/applications/mimeapps.list",
        "/etc/xdg\n    recursive: true\n    dot_files: false",
    ] {
        let files = format!("files:\n  - from: ./f\n    to: {to}\n");
        assert_eq!(opens(&a_desktop_with(&files)).0, None, "{to}");
    }
}

#[test]
fn a_desktop_machine_claims_no_console_on_its_screen_by_the_kernel_s_own_word() {
    // Decision 0269: no virtual console's driver is the framebuffer
    // console's, read where the kernel says it, and only another boot
    // changes it.
    let claim = claims(&a_desktop_with(""))
        .into_iter()
        .find(|expectation| expectation.id == "desktop:screen/console")
        .unwrap_or_else(|| panic!("no claim of the screen's console"));
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command: {:?}", claim.check);
    };
    assert_eq!(argv[..2], ["sh", "-c"]);
    assert_eq!(argv[3], "sh", "no root: the machine's own tree");
    assert!(argv[2].contains("/sys/class/vtconsole/vtcon*"), "{argv:?}");
    assert!(argv[2].contains("1:*'frame buffer'*"), "{argv:?}");
    assert!(
        matches!(claim.breaker, Breaker::Unbreakable(..)),
        "{:?}",
        claim.breaker
    );
    assert_eq!(
        atomos_config::expectations::UNMAPPED_CONSOLES,
        "fbcon=map:9"
    );
    assert!(
        atomos_config::expectations::DESKTOP_COMMAND_LINE.contains(&"fbcon=map:9"),
        "{:?}",
        atomos_config::expectations::DESKTOP_COMMAND_LINE
    );
}

#[test]
fn a_desktop_machine_claims_its_control_groups_favour_dynamic_modifications() {
    // Rule R22.51, measurement 0216: the kernel's own options of the
    // cgroup2 hierarchy seen at its place, in the mount table of the
    // process that asks, show the word a desktop's command line carries --
    // asked of that mount, never of the table's text; only another boot
    // changes it.
    let claim = claims(&a_desktop_with(""))
        .into_iter()
        .find(|expectation| expectation.id == "desktop:cgroup/favordynmods")
        .unwrap_or_else(|| panic!("no claim of the control groups' option"));
    assert_eq!(
        claim.check,
        Check::MountOption {
            point: "/sys/fs/cgroup".to_owned(),
            kind: "cgroup2".to_owned(),
            option: "favordynmods".to_owned(),
        }
    );
    assert!(
        matches!(claim.breaker, Breaker::Unbreakable(..)),
        "{:?}",
        claim.breaker
    );
    assert!(
        atomos_config::expectations::DESKTOP_COMMAND_LINE.contains(&"cgroup_favordynmods=true"),
        "{:?}",
        atomos_config::expectations::DESKTOP_COMMAND_LINE
    );
}

#[test]
#[ignore = "an oracle: needs the pinned sh, and the mechanism stage runs it"]
fn the_console_claim_fails_only_where_the_framebuffer_console_draws_a_console() {
    // Asked of a tree of the test's own, laid out as the kernel's
    // `/sys/class/vtconsole`: held with the dummy console alone, as
    // `fbcon=map:9` leaves it (measurement 0187), and with the
    // framebuffer console registered but bound to none; failed, naming
    // it, once it is bound; and not answered where there is no tree.
    let claim = claims(&a_desktop_with(""))
        .into_iter()
        .find(|expectation| expectation.id == "desktop:screen/console")
        .unwrap_or_else(|| panic!("no claim of the screen's console"));
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command: {:?}", claim.check);
    };
    let directory = tempfile::Builder::new()
        .prefix("atomos-vtconsole-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = directory.path();
    let asked = || {
        let out = atomos_testkit::run::pinned(&argv[0])
            .args(&argv[1..4])
            .arg(root)
            .output()
            .expect("sh runs");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    assert_eq!(asked().0, Some(2), "no tree, no answer");
    let console = |number: u32, name: &str, bound: &str| {
        let at = root.join(format!("sys/class/vtconsole/vtcon{number}"));
        std::fs::create_dir_all(&at).expect("a directory");
        std::fs::write(at.join("name"), format!("{name}\n")).expect("written");
        std::fs::write(at.join("bind"), format!("{bound}\n")).expect("written");
    };
    console(0, "(S) dummy device", "1");
    assert_eq!(asked(), (Some(0), String::new()), "the dummy console alone");
    console(1, "(M) frame buffer device", "0");
    assert_eq!(
        asked(),
        (Some(0), String::new()),
        "registered, bound to none"
    );
    console(0, "(S) dummy device", "0");
    console(1, "(M) frame buffer device", "1");
    let (code, said) = asked();
    assert_eq!(code, Some(1), "{said}");
    assert!(
        said.ends_with(
            "/sys/class/vtconsole/vtcon1: (M) frame buffer device draws the virtual consoles on \
             the screen\n"
        ),
        "{said}"
    );
}

#[test]
fn a_machine_without_a_desktop_session_claims_neither() {
    assert!(
        !claims("")
            .iter()
            .any(|expectation| expectation.id.starts_with("desktop:"))
    );
}

/// Verifies: SC-20. Technique: scenario. Oracle: specification (decision
/// 0393: the image's fonts mapped, a person's squashfs read).
///
/// A desktop's machine asks the test daemon whether its fonts are mapped,
/// and the same face is read from the partition the system was read from
/// mounted through a loop device; the breaker lays a face of a file system in memory over the
/// fonts, which is no file of the verified root, and takes it away again.
#[test]
fn a_desktop_s_machine_claims_its_fonts_mapped_and_breaks_it_by_a_face_in_memory() {
    let claim = claims(&a_desktop_with(""))
        .into_iter()
        .find(|expectation| expectation.id == "desktop:fonts/mapped")
        .unwrap_or_else(|| panic!("no claim that the fonts are mapped"));
    let Check::CommandSucceeds { argv } = claim.check else {
        panic!("a command: {:?}", claim.check);
    };
    assert_eq!(
        argv,
        [
            atomos_programs::TESTD.path,
            "mapping",
            "/usr/share/fonts",
            "/run/systemd/volatile-root"
        ]
    );
    let Breaker::Commands { breaks, mends, .. } = claim.breaker else {
        panic!("a breaker of commands: {:?}", claim.breaker);
    };
    assert_eq!(
        breaks,
        "mount -t tmpfs -o mode=0755 atomos-broken-fonts /usr/share/fonts && \
         printf 'glyphs\\n' > /usr/share/fonts/face.ttf"
    );
    assert_eq!(mends, "umount /usr/share/fonts");
    assert!(
        !claims("")
            .iter()
            .any(|expectation| expectation.id == "desktop:fonts/mapped")
    );
}

#[test]
fn a_desktop_s_machine_claims_it_has_no_kiosk_login_and_breaks_it_by_laying_one() {
    // The owner, 2026-12-22: a machine with a session for people never
    // carries the kiosk's autologin. systemd knows no such unit there.
    let claim = claims(&a_desktop_with(""))
        .into_iter()
        .find(|expectation| expectation.id == "desktop:no-kiosk")
        .unwrap_or_else(|| panic!("no claim that the kiosk's login is not there"));
    let Check::CommandOutputContains { argv, needle } = claim.check else {
        panic!("a command's output: {:?}", claim.check);
    };
    assert_eq!(
        argv,
        [
            "systemctl",
            "show",
            "--property=LoadState",
            "atomos-kiosk.service"
        ]
    );
    assert_eq!(needle, "LoadState=not-found");
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = claim.breaker
    else {
        panic!("a breaker of commands: {:?}", claim.breaker);
    };
    assert_eq!(outcome, Outcome::Otherwise);
    assert_eq!(
        breaks,
        "printf '%s\\n' '[Service]\nExecStart=/bin/true' > \
         '/etc/systemd/system/atomos-kiosk.service' && systemctl daemon-reload"
    );
    assert_eq!(
        mends,
        "rm '/etc/systemd/system/atomos-kiosk.service' && systemctl daemon-reload"
    );
}

/// Verifies: M22.426. Technique: example. Oracle: specification
/// (the coordinator's ruling Q1, 2026-12-27: the unit an image ships starts
/// the compositor with no `--check-every-frame`, which only a test image's
/// drop-in gives; broken by a drop-in that asks for it).
#[test]
fn a_desktop_s_machine_claims_its_compositor_starts_as_it_ships() {
    let claim = claims(&a_desktop_with(""))
        .into_iter()
        .find(|expectation| expectation.id == "desktop:compositor/as-shipped")
        .unwrap_or_else(|| panic!("no claim that the compositor starts as it ships"));
    let Check::CommandOutputExcludes { argv, needle } = claim.check else {
        panic!("a command's output without a needle: {:?}", claim.check);
    };
    assert_eq!(
        argv,
        [
            "systemctl",
            "show",
            "--property=ExecStart",
            "atomos-desktop@ada.service"
        ]
    );
    assert_eq!(needle, "--check-every-frame");
    let Breaker::Commands { breaks, mends, .. } = claim.breaker else {
        panic!("a breaker of commands: {:?}", claim.breaker);
    };
    let drop_in = "'/run/systemd/system/atomos-desktop@ada.service.d/atomos-broken.conf'";
    assert_eq!(
        breaks,
        format!(
            "mkdir -p '/run/systemd/system/atomos-desktop@ada.service.d' && printf %s \
             '[Service]\nExecStart=\nExecStart=/usr/lib/atomos/atomos-compositor \
             --check-every-frame' > {drop_in} && systemctl daemon-reload"
        )
    );
    assert_eq!(mends, format!("rm {drop_in} && systemctl daemon-reload"));
}

/// Requirement: the compositor's program on a desktop's machine is
/// executable and not readable by those who run it, so that the kernel
/// starts the session's compositor undumpable and no other process of the
/// person's reaches the lock's record it is handed (lane lockrecord).
/// Technique: example of the one desktop claim of a file's mode, and its
/// breaker. Oracle: `0711`, the mode the decision gives the program, and
/// the breaker's own words: a readable copy bound over it, and taken away.
#[test]
fn a_desktop_s_machine_claims_its_compositor_executable_and_unreadable_and_breaks_it_readable() {
    let claim = claims(&a_desktop_with(""))
        .into_iter()
        .find(|expectation| expectation.id == "desktop:compositor/undumpable")
        .unwrap_or_else(|| panic!("no claim of the compositor's mode"));
    let Check::FileMode { path, bits } = claim.check else {
        panic!("a file's mode: {:?}", claim.check);
    };
    assert_eq!(path, "/usr/lib/atomos/atomos-compositor");
    assert_eq!(bits, 0o711);
    let Breaker::Commands { breaks, mends, .. } = claim.breaker else {
        panic!("a breaker of commands: {:?}", claim.breaker);
    };
    assert_eq!(
        breaks,
        "cp /usr/lib/atomos/atomos-compositor /run/atomos-broken-compositor && chmod 0755 \
         /run/atomos-broken-compositor && mount --bind /run/atomos-broken-compositor \
         /usr/lib/atomos/atomos-compositor"
    );
    assert_eq!(
        mends,
        "umount /usr/lib/atomos/atomos-compositor && rm /run/atomos-broken-compositor"
    );
    // A machine without a desktop lays no compositor of a session, and
    // claims none.
    assert!(
        !claims("users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n")
            .iter()
            .any(|expectation| expectation.id == "desktop:compositor/undumpable")
    );
}

/// Requirement: the compositor's program on a desktop's machine is owned by
/// root, for its mode keeps it from its person's reading only where the
/// person is not its owner (decision 0365). Technique: example of the one
/// desktop claim of a file's owner, and its breaker. Oracle: `root`, and
/// the breaker's own words: a copy of the mode the decision gives,
/// `0711`, owned by another user, bound over it and taken away.
#[test]
fn a_desktop_s_machine_claims_its_compositor_root_s_and_breaks_it_another_s() {
    let claim = claims(&a_desktop_with(""))
        .into_iter()
        .find(|expectation| expectation.id == "desktop:compositor/owner")
        .unwrap_or_else(|| panic!("no claim of the compositor's owner"));
    let Check::FileOwner { path, owner } = claim.check else {
        panic!("a file's owner: {:?}", claim.check);
    };
    assert_eq!(
        (path.as_str(), owner.as_str()),
        ("/usr/lib/atomos/atomos-compositor", "root")
    );
    let Breaker::Commands { breaks, mends, .. } = claim.breaker else {
        panic!("a breaker of commands: {:?}", claim.breaker);
    };
    assert_eq!(
        breaks,
        "cp /usr/lib/atomos/atomos-compositor /run/atomos-broken-compositor-owner && chmod 0711 \
         /run/atomos-broken-compositor-owner && chown nobody /run/atomos-broken-compositor-owner \
         && mount --bind /run/atomos-broken-compositor-owner /usr/lib/atomos/atomos-compositor"
    );
    assert_eq!(
        mends,
        "umount /usr/lib/atomos/atomos-compositor && rm /run/atomos-broken-compositor-owner"
    );
    assert!(
        !claims("users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n")
            .iter()
            .any(|expectation| expectation.id == "desktop:compositor/owner")
    );
}

/// Verifies: M22.16, M22.634. Technique: partition -- the one form a
/// desktop's start takes (decisions-r110 R110-1: no field or setting
/// selects it). Oracle: the claims' own words: the session of the block's
/// one person active and its compositor watched, placed at the block; no
/// login screen claimed running, which comes only where her session fails
/// for good.
#[test]
fn a_desktop_claims_the_session_that_opens_at_boot_and_no_login_screen() {
    // Sorted: which module's claims come first is no matter here.
    let ids: Vec<String> = {
        let mut ids: Vec<String> = claims(&a_desktop_with(""))
            .into_iter()
            .map(|claim| claim.id)
            .filter(|id| {
                ["desktop:session", "desktop:watched", "desktop:login_screen"]
                    .contains(&id.as_str())
                    || id.starts_with("hardening:running/atomos-greeter")
            })
            .collect();
        ids.sort();
        ids
    };
    assert_eq!(ids, ["desktop:session", "desktop:watched"]);
    let session = claims(&a_desktop_with(""))
        .into_iter()
        .find(|claim| claim.id == "desktop:session")
        .expect("the session claimed");
    assert_eq!(session.origin.field(), "desktop");
    assert_eq!(
        session.check,
        Check::UnitActive {
            unit: "atomos-desktop@ada.service".to_owned()
        }
    );
}

/// Verifies: M22.17. Technique: equivalence partitioning -- a desktop,
/// whose one person's session opens as the machine starts, and a machine
/// with no desktop whose sound stack runs for its person. Oracle:
/// specification, decision 0269: the units of the session that opens at
/// boot run at boot, the login screen's only where that session fails for
/// good, and the places of a person the sound stack alone runs for at
/// boot. Each unit is claimed confined wherever it is laid; running, only
/// where it runs at boot.
#[test]
fn a_person_s_session_s_units_are_claimed_running_only_where_they_run_at_boot() {
    let running = |source: &str| -> Vec<String> {
        let mut ids: Vec<String> = claims(source)
            .into_iter()
            .map(|claim| claim.id)
            .filter_map(|id| id.strip_prefix("hardening:running/").map(str::to_owned))
            .filter(|unit| {
                unit.starts_with("atomos-session-")
                    || unit.starts_with("atomos-clipboard-history")
                    || unit.starts_with("atomos-greeter")
            })
            .collect();
        ids.sort();
        ids
    };
    let desktop = a_desktop_with("");
    assert_eq!(
        running(&desktop),
        [
            "atomos-clipboard-history.service",
            "atomos-session-manager.service",
            "atomos-session-places-ada.service",
        ]
    );
    for unit in ["atomos-greeter-session.service", "atomos-greeter.service"] {
        assert!(
            claims(&desktop)
                .iter()
                .any(|claim| claim.id == format!("hardening:confined/{unit}")),
            "{unit}"
        );
    }
    let sounding = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\nhardware: \
                    [audio]\n";
    assert_eq!(running(sounding), ["atomos-session-places-ada.service"]);
    for source in [desktop.as_str(), sounding] {
        assert!(
            claims(source).iter().any(|claim| claim
                .id
                .starts_with("hardening:confined/atomos-session-places-")),
            "{source}"
        );
    }
}

/// Verifies: M22.634, REQ-OBSERVE-392. Technique: partition. Oracle:
/// specification, `systemd.service(5)` (`WatchdogSec=0` switches the
/// watchdog off) and `sd_watchdog_enabled(3)` (a run is handed its time in
/// `WATCHDOG_USEC` as it starts).
/// The session compositor of a desktop, whose person's session opens as
/// the machine starts, is watched by systemd as the kiosk's is, and a
/// drop-in that turns the watchdog off, with the unit started again over
/// it, breaks the claim.
#[test]
fn a_desktop_s_machine_claims_its_compositor_watched_and_breaks_it_by_a_drop_in() {
    let claim = claims(&a_desktop_with(""))
        .into_iter()
        .find(|expectation| expectation.id == "desktop:watched")
        .unwrap_or_else(|| panic!("no claim that the session's compositor is watched"));
    assert_eq!(claim.level, Level::Three);
    assert_eq!(
        claim.check,
        Check::RunWatched {
            unit: "atomos-desktop@ada.service".to_owned(),
            micros: 10_000_000,
        }
    );
    let Breaker::Commands { breaks, mends, .. } = claim.breaker else {
        panic!("a breaker of commands: {:?}", claim.breaker);
    };
    assert_eq!(
        breaks,
        "mkdir -p '/run/systemd/system/atomos-desktop@ada.service.d' && printf %s \
         '[Service]\nWatchdogSec=0\n' > \
         '/run/systemd/system/atomos-desktop@ada.service.d/atomos-broken.conf' && systemctl \
         daemon-reload && systemctl restart atomos-desktop@ada.service"
    );
    assert_eq!(
        mends,
        "rm '/run/systemd/system/atomos-desktop@ada.service.d/atomos-broken.conf' && systemctl \
         daemon-reload && systemctl restart atomos-desktop@ada.service"
    );
}

/// Requirement: what is claimed of the scan service follows whether the
/// machine runs it (`schema::desktop::scans`): a desktop machine's claims
/// name it where the Desktop root takes it, and not while it is not carried
/// (decision 0224, roadmap M22.96 and M22.130); a machine without a desktop
/// never. What is claimed where it runs is the hardening module's own test's.
/// Technique: equivalence partitioning, a desktop machine and one without a
/// desktop. Oracle: the table of programs.
#[test]
fn the_scan_service_is_claimed_where_the_machine_runs_it_and_nowhere_else() {
    let named = |claims: &[atomos_config::expectations::Expectation]| {
        claims.iter().any(|claim| claim.id.contains("atomos-scand"))
    };
    let desktop = a_desktop_with("");
    let runs = atomos_config::schema::desktop::scans(
        &super::common::projects::alone(&desktop).expect("accepted"),
    );
    assert_eq!(named(&claims(&desktop)), runs);
    assert!(!runs, "not carried until its reach is held (M22.130)");
    assert!(!named(&claims("")));
}

/// The applications `source` claims there to be opened, by their names,
/// with the field each claim names its origin by.
fn apps_claimed(source: &str) -> Vec<(String, String)> {
    claims(source)
        .into_iter()
        .filter_map(|claim| {
            let app = claim.id.strip_prefix("desktop:app/")?.to_owned();
            Some((app, claim.origin.field().to_owned()))
        })
        .collect()
}

#[test]
fn a_desktop_machine_claims_its_session_and_each_app_it_carries_and_no_other() {
    // Requirement: the session's unit is active and each app the image
    // carries is a unit every person's service manager loads, there to be
    // opened and run by none before (rulebook R22.63) -- the Settings and the
    // applications chosen, each claimed at the line that chose it -- and an
    // application not chosen is claimed by nothing (19-sessioncompose's
    // claims, roadmap M22.298). Technique: equivalence classes of the
    // choice. Oracle: the table's applications, and systemd's manual of the
    // files every person's manager reads (`--global`; `static`, a unit
    // with no `[Install]`).
    let every: Vec<(String, String)> = atomos_programs::desktop()
        .into_iter()
        .filter(|program| program.role == atomos_programs::Role::App)
        .map(|program| {
            (
                atomos_config::schema::desktop::name(program),
                "desktop".to_owned(),
            )
        })
        .collect();
    assert_eq!(apps_claimed(&a_desktop_with("")), every);
    assert_eq!(
        apps_claimed(&a_desktop_with("  applications: []\n")),
        [("system_settings".to_owned(), "desktop".to_owned())]
    );
    assert_eq!(
        apps_claimed(&a_desktop_with("  applications: [clocks]\n")),
        [
            ("clocks".to_owned(), "desktop.applications".to_owned()),
            ("system_settings".to_owned(), "desktop".to_owned()),
        ]
    );
    let but_the_clocks: Vec<(String, String)> = every
        .iter()
        .filter(|(app, _)| app != "clocks")
        .map(|(app, _)| {
            let field = if app == "system_settings" {
                "desktop"
            } else {
                "desktop.without"
            };
            (app.clone(), field.to_owned())
        })
        .collect();
    assert_eq!(
        apps_claimed(&a_desktop_with("  without: [clocks]\n")),
        but_the_clocks
    );

    let all = claims(&a_desktop_with("  applications: [files]\n"));
    let files = all
        .iter()
        .find(|claim| claim.id == "desktop:app/files")
        .expect("Files claimed");
    let Check::CommandOutputContains { argv, needle } = &files.check else {
        panic!("a command's output: {:?}", files.check);
    };
    assert_eq!(
        argv,
        &[
            "systemctl",
            "--global",
            "is-enabled",
            "app-de.ts13.atomos.Files.service",
        ]
    );
    assert_eq!(needle, "static");
    // Mended by the mask taken away alone: nothing starts an app before it
    // is opened.
    assert!(
        matches!(&files.breaker, Breaker::Commands { breaks, mends, outcome: Outcome::Otherwise }
            if breaks == "systemctl --global mask --runtime app-de.ts13.atomos.Files.service"
                && mends == "systemctl --global unmask --runtime app-de.ts13.atomos.Files.service"),
        "{:?}",
        files.breaker
    );
    // The session opens as the machine starts: its unit is claimed active,
    // and no login screen, which comes only where it fails for good.
    assert!(!all.iter().any(|claim| claim.id == "desktop:login_screen"));
    let session = all
        .iter()
        .find(|claim| claim.id == "desktop:session")
        .expect("the session claimed");
    assert_eq!(
        session.check,
        Check::UnitActive {
            unit: "atomos-desktop@ada.service".to_owned()
        }
    );
}

/// A message a toolkit's claim asks: its context, the message, and the
/// digest of the translation it expects.
type Asked = (Option<String>, String, String);

/// The toolkit's claims of a machine of `source`: each catalogue's id, the
/// files its breaker moves aside, in turn, and its messages.
fn translated(source: &str) -> Vec<(String, Vec<String>, Vec<Asked>)> {
    claims(source)
        .into_iter()
        .filter(|claim| claim.id.starts_with("desktop:translated/"))
        .map(|claim| {
            let Check::Translated {
                domain,
                release,
                locale,
                messages,
            } = claim.check
            else {
                panic!("a catalogue's claim: {:?}", claim.check);
            };
            assert_eq!(claim.id, format!("desktop:translated/{domain}"));
            assert!(!release.is_empty(), "{domain}: its release named");
            assert!(source.contains(&format!("locale: {locale}\n")));
            let Breaker::Commands { breaks, mends, .. } = claim.breaker else {
                panic!("a breaker of commands: {:?}", claim.breaker);
            };
            // Each file moved to a place of its own under /run, and each
            // moved back.
            let mut files = Vec::new();
            let mut back = Vec::new();
            for moved in breaks.split(" && ") {
                let Some((file, aside)) = moved
                    .strip_prefix("mv ")
                    .and_then(|rest| rest.split_once(' '))
                else {
                    panic!("{breaks}");
                };
                let language = file.split('/').nth(4).unwrap_or_default();
                assert_eq!(
                    aside,
                    format!("/run/atomos-broken-{language}-{domain}.mo"),
                    "{breaks}"
                );
                back.push(format!("mv {aside} {file}"));
                files.push(file.to_owned());
            }
            assert_eq!(mends, back.join(" && "));
            let messages = messages
                .into_iter()
                .map(|message| (message.context, message.identifier, message.sha256))
                .collect();
            (claim.id, files, messages)
        })
        .collect()
}

/// The SHA-256 of `text`, as the claims name a translation.
fn digest(text: &str) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(text.as_bytes()))
}

/// Verifies: R9.5. Technique: decision-table. Oracle: specification.
#[test]
fn a_desktop_s_toolkit_is_claimed_in_its_locale_s_language_where_its_releases_translate() {
    // a decision table over (a desktop session, yes or
    // no) x (the locale: C, English, British English, German, Austrian
    // German): a claim a catalogue the desktop's toolkit loads, for a
    // desktop machine whose locale's lookup order reaches a language the
    // releases translate (oracle: the row, and gettext's lookup order).
    let six = [
        "desktop:translated/gtk40",
        "desktop:translated/libadwaita",
        "desktop:translated/gtksourceview-5",
        "desktop:translated/glib20",
        "desktop:translated/libgweather-4.0",
        "desktop:translated/libgweather-4.0-locations",
    ];
    for (locale, expected) in [
        ("C.UTF-8", &[][..]),
        ("en_US.UTF-8", &[][..]),
        ("de_DE.UTF-8", &six[..]),
        ("de_AT.UTF-8", &six[..]),
    ] {
        let source = format!("locale: {locale}\n");
        assert_eq!(translated(&source), Vec::new(), "{locale}, no desktop");
        let ids: Vec<String> = translated(&format!("{source}{}", a_desktop_with("")))
            .into_iter()
            .map(|(id, ..)| id)
            .collect();
        assert_eq!(ids, expected, "{locale}, a desktop");
    }
    // German, as GTK 4.18.6's po/de.po and libadwaita 1.7.6's say it, from
    // de's catalogues for Germany and Austria alike.
    for locale in ["de_DE.UTF-8", "de_AT.UTF-8"] {
        let claims = translated(&format!("locale: {locale}\n{}", a_desktop_with("")));
        let (_, files, messages) = &claims[0];
        assert_eq!(files, &["/usr/share/locale/de/LC_MESSAGES/gtk40.mo"]);
        assert_eq!(
            messages,
            &[
                (
                    None,
                    "Pick a File".to_owned(),
                    digest("Eine Datei w\u{e4}hlen")
                ),
                (
                    Some("keyboard label".to_owned()),
                    "Ctrl".to_owned(),
                    digest("Strg")
                ),
            ]
        );
        let (_, files, messages) = &claims[1];
        assert_eq!(files, &["/usr/share/locale/de/LC_MESSAGES/libadwaita.mo"]);
        assert_eq!(
            messages,
            &[
                (None, "Credits".to_owned(), digest("Mitwirkende")),
                (None, "Legal".to_owned(), digest("Rechtshinweis")),
            ]
        );
    }
    // British English has catalogues of its own: claimed where a release
    // has one, en_GB's, whose title is GTK's "Pick a File" as written.
    let british = translated(&format!("locale: en_GB.UTF-8\n{}", a_desktop_with("")));
    let gtk = british
        .iter()
        .find(|(id, ..)| id == "desktop:translated/gtk40")
        .unwrap_or_else(|| panic!("GTK's en_GB catalogue"));
    assert_eq!(gtk.1, ["/usr/share/locale/en_GB/LC_MESSAGES/gtk40.mo"]);
    assert!(
        gtk.2
            .contains(&(None, "Pick a File".to_owned(), digest("Pick a File")))
    );
}

/// Verifies: R9.5. Technique: decision-table. Oracle: specification.
#[test]
fn an_application_s_catalogue_is_claimed_only_where_an_application_carried_lays_it() {
    // a decision table over the applications the block chooses (none,
    // the Text Editor, the Calculator, the Clocks, every one): GTK's,
    // libadwaita's and GLib's catalogues are the toolkit's, which every
    // desktop lays; GtkSourceView's comes with the package of the Text
    // Editor's and the Calculator's, libgweather's two with the Clocks'
    // (roadmap M22.298: an application's own libraries are installed only
    // where it is chosen). Oracle: the programs' packages, as the table
    // declares them, and the desktop module installs them.
    let toolkit = [
        "desktop:translated/gtk40",
        "desktop:translated/libadwaita",
        "desktop:translated/glib20",
    ];
    let source = [
        "desktop:translated/gtk40",
        "desktop:translated/libadwaita",
        "desktop:translated/gtksourceview-5",
        "desktop:translated/glib20",
    ];
    let places = [
        "desktop:translated/gtk40",
        "desktop:translated/libadwaita",
        "desktop:translated/glib20",
        "desktop:translated/libgweather-4.0",
        "desktop:translated/libgweather-4.0-locations",
    ];
    for (choice, expected) in [
        ("  applications: []\n", &toolkit[..]),
        ("  applications: [text_editor]\n", &source[..]),
        ("  applications: [calculator]\n", &source[..]),
        ("  applications: [clocks]\n", &places[..]),
        ("  without: [calculator, text_editor]\n", &places[..]),
    ] {
        let ids: Vec<String> =
            translated(&format!("locale: de_DE.UTF-8\n{}", a_desktop_with(choice)))
                .into_iter()
                .map(|(id, ..)| id)
                .collect();
        assert_eq!(ids, expected, "{choice}");
    }
}

/// Verifies: R9.5. Technique: boundary. Oracle: specification.
#[test]
fn a_message_is_expected_from_the_language_the_c_library_finds_it_in_first() {
    // Brazilian Portuguese has catalogues of its own, and Portugal's
    // Portuguese is pt's; Serbian in Latin script is sr@latin's, not
    // Cyrillic sr's -- but where a release has no sr@latin catalogue, as
    // libadwaita 1.7.6 has none, sr's, as the C library falls back to it.
    // The breaker moves every catalogue on the way: GLib's pt_BR and pt
    // say "Unnamed" alike, and the first alone moved would hold.
    for (domain, locale, languages) in [
        ("gtk40", "pt_BR.UTF-8", &["pt_BR", "pt"][..]),
        ("gtk40", "pt_PT.UTF-8", &["pt"][..]),
        ("gtk40", "sr_RS.UTF-8@latin", &["sr@latin", "sr"][..]),
        ("gtk40", "sr_RS.UTF-8", &["sr"][..]),
        ("libadwaita", "sr_RS.UTF-8@latin", &["sr"][..]),
        ("glib20", "pt_BR.UTF-8", &["pt_BR", "pt"][..]),
    ] {
        let claims = translated(&format!("locale: {locale}\n{}", a_desktop_with("")));
        let id = format!("desktop:translated/{domain}");
        let (_, files, messages) = claims
            .iter()
            .find(|(claimed, ..)| *claimed == id)
            .unwrap_or_else(|| panic!("{locale}: {domain}'s"));
        let expected: Vec<String> = languages
            .iter()
            .map(|language| format!("/usr/share/locale/{language}/LC_MESSAGES/{domain}.mo"))
            .collect();
        assert_eq!(files, &expected, "{locale}");
        // The digest expected is the first language's that translates.
        let first = atomos_config::expectations::toolkit::rows()
            .into_iter()
            .find(|row| {
                row.domain == domain
                    && row.language == languages[0]
                    && row.identifier == messages[0].1
            })
            .unwrap_or_else(|| panic!("{locale}: {domain} in {}", languages[0]));
        assert_eq!(messages[0].2, first.sha256, "{locale}");
    }
}

/// Verifies: STD-SEC-32 (CONTRIBUTING §12b). Requirement: the unit that
/// makes the places of a person's home, as the person (D-20261226-1659),
/// is held under the ceiling its unit says by a claim of its own on a
/// machine whose desktop that person uses, and on one whose sound stack
/// runs for that person -- a desktop brings it for every person of the
/// machine, the desktop's or not, whose WirePlumber sees its state in the
/// home --, and only by the ceiling it would have to say on a machine with
/// neither. Technique: equivalence partitioning of the machine's people.
/// Oracle: the claims the machine is held by
/// (`hardening:confined/<unit>`, `hardening:exposure/every_unit_held`).
#[test]
fn a_desktop_person_s_places_unit_is_held_by_its_ceiling() {
    use atomos_config::expectations::{UnitHolding, holding};
    // Eve has an account and a home, and is no person of the desktop's:
    // the sound stack, which the desktop brings, runs for her all the same.
    let desktop = super::common::projects::alone(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n  - name: eve\n    \
         service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n",
    )
    .expect("accepted");
    assert_eq!(
        holding(&desktop, "atomos-session-places-ada.service"),
        UnitHolding::Claimed
    );
    assert_eq!(
        holding(&desktop, "atomos-session-places-eve.service"),
        UnitHolding::Claimed
    );
    let bare = super::common::projects::alone(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n",
    )
    .expect("accepted");
    assert_eq!(
        holding(&bare, "atomos-session-places-ada.service"),
        UnitHolding::Written
    );
}
