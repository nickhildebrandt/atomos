// SPDX-License-Identifier: Apache-2.0

//! A desktop session: its pages of the manual, the application a page
//! handed to the desktop opens in -- Chromium, the image's browser, or the
//! one a project's own list of defaults names (Q-528) -- and its session
//! and each app it carries, running.

use atomos_config::expectations::{Breaker, Check, Level};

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
        matches!(&breaker, Breaker::Commands { breaks, mends }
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
        atomos_config::expectations::SCREEN_COMMAND_LINE,
        ["fbcon=map:9"]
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

/// Verifies: SC-22. Technique: scenario. Oracle: specification (decision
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
    let Breaker::Commands { breaks, mends } = claim.breaker else {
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
    let Breaker::Commands { breaks, mends } = claim.breaker else {
        panic!("a breaker of commands: {:?}", claim.breaker);
    };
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
/// the compositor with no `--frame-records`, which only a test image's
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
            "atomos-desktop.service"
        ]
    );
    assert_eq!(needle, "--frame-records");
    let Breaker::Commands { breaks, mends } = claim.breaker else {
        panic!("a breaker of commands: {:?}", claim.breaker);
    };
    let drop_in = "'/run/systemd/system/atomos-desktop.service.d/atomos-broken.conf'";
    assert_eq!(
        breaks,
        format!(
            "mkdir -p '/run/systemd/system/atomos-desktop.service.d' && printf %s \
             '[Service]\nExecStart=\nExecStart=/usr/lib/atomos/atomos-compositor \
             --frame-records' > {drop_in} && systemctl daemon-reload"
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
    let Breaker::Commands { breaks, mends } = claim.breaker else {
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
    let Breaker::Commands { breaks, mends } = claim.breaker else {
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

/// Verifies: M22.634. Technique: partition. Oracle: specification,
/// `systemd.service(5)` (`WatchdogSec=0` switches the watchdog off;
/// `systemctl show` says `WatchdogUSec`, which a run keeps from its start).
/// A desktop's session compositor is watched by systemd as the kiosk's is,
/// and a drop-in that turns the watchdog off, with the unit started again
/// over it, breaks the claim.
#[test]
fn a_desktop_s_machine_claims_its_compositor_watched_and_breaks_it_by_a_drop_in() {
    let claim = claims(&a_desktop_with(""))
        .into_iter()
        .find(|expectation| expectation.id == "desktop:watched")
        .unwrap_or_else(|| panic!("no claim that the session's compositor is watched"));
    assert_eq!(claim.level, Level::Three);
    let Check::CommandOutputContains { argv, needle } = claim.check else {
        panic!("a command's output: {:?}", claim.check);
    };
    assert_eq!(
        argv,
        [
            "systemctl",
            "show",
            "--property=WatchdogUSec",
            "atomos-desktop.service"
        ]
    );
    assert_eq!(needle, "WatchdogUSec=10s");
    let Breaker::Commands { breaks, mends } = claim.breaker else {
        panic!("a breaker of commands: {:?}", claim.breaker);
    };
    assert_eq!(
        breaks,
        "mkdir -p '/run/systemd/system/atomos-desktop.service.d' && printf %s \
         '[Service]\nWatchdogSec=0\n' > \
         '/run/systemd/system/atomos-desktop.service.d/atomos-broken.conf' && systemctl \
         daemon-reload && systemctl restart atomos-desktop.service"
    );
    assert_eq!(
        mends,
        "rm '/run/systemd/system/atomos-desktop.service.d/atomos-broken.conf' && systemctl \
         daemon-reload && systemctl restart atomos-desktop.service"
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
    // carries is a unit the person's service manager loads, there to be
    // opened and run by none before (rulebook R22.63) -- the Settings and the
    // applications chosen, each claimed at the line that chose it -- and an
    // application not chosen is claimed by nothing (19-sessioncompose's
    // claims, roadmap M22.298). Technique: equivalence classes of the
    // choice. Oracle: the table's applications, and systemd's manual for
    // reaching a person's manager as root (`--user --machine=<user>@.host`).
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
            "--user",
            "--machine=ada@.host",
            "show",
            "--property=LoadState",
            "app-de.ts13.atomos.Files.service",
        ]
    );
    assert_eq!(needle, "LoadState=loaded");
    // Mended by the mask taken away alone: nothing starts an app before it
    // is opened.
    assert!(
        matches!(&files.breaker, Breaker::Commands { breaks, mends }
            if breaks == "systemctl --user --machine=ada@.host mask --runtime --now \
                          app-de.ts13.atomos.Files.service"
                && mends == "systemctl --user --machine=ada@.host unmask --runtime \
                             app-de.ts13.atomos.Files.service"),
        "{:?}",
        files.breaker
    );
    let session = all
        .iter()
        .find(|claim| claim.id == "desktop:session")
        .expect("the session claimed");
    let Check::CommandOutputContains { argv, needle } = &session.check else {
        panic!("a command's output: {:?}", session.check);
    };
    assert_eq!(
        argv,
        &[
            "systemctl",
            "show",
            "--property=ActiveState",
            "atomos-desktop.service"
        ]
    );
    assert_eq!(needle, "ActiveState=active");
    assert!(
        matches!(&session.breaker, Breaker::Commands { breaks, mends }
            if breaks == "systemctl stop atomos-desktop.service"
                && mends == "systemctl start atomos-desktop.service"),
        "{:?}",
        session.breaker
    );
}
