// SPDX-License-Identifier: Apache-2.0

//! The kiosk: one page on the screen, as one account (Q-109).
//!
//! What is written for it, run against an in-memory image with a stand-in for
//! the sandbox. Whether it shows the page -- in the machine's language and on
//! its keyboard -- is the acceptance test's question, which reads the screen
//! of a booted machine; this is what that machine is built from.

mod common;

use atomos_cryptography::tls::Uninterrupted;
use atomos_http::{Head as _, Limits, Request};
use atomos_modulekit::packages::Packages as _;
use atomos_modulekit::sources::Sources;
use atomos_testkit::timeout::Timeout;

use common::build;
use common::files::text;
use common::sandboxes::{Chooses, Recording};

/// A kiosk, with whatever else the machine is.
fn kiosk(rest: &str) -> String {
    format!(
        "{rest}users:\n  - name: kiosk\n    service: true\nkiosk:\n  \
         user: kiosk\n  url: https://intranet.example.com/lobby\n"
    )
}

const UNIT: &str = "/etc/systemd/system/atomos-kiosk.service";
const PROGRAM: &str = "/etc/systemd/system/atomos-kiosk-program.service";
const POLICY: &str = "/etc/chromium/policies/managed/atomos-kiosk.json";
const PAM: &str = "/etc/pam.d/atomos-kiosk";

#[test]
fn a_machine_without_a_kiosk_shows_nothing() {
    let sandbox = Recording::default();
    let image = build("", &sandbox);
    for path in [UNIT, PROGRAM, POLICY, PAM] {
        assert!(!image.exists(path), "{path}");
    }
    let asked = sandbox.installed();
    assert!(!asked.iter().any(|word| word == "libinput10"), "{asked:?}");
}

#[test]
fn what_the_kiosk_keeps_is_in_memory_of_its_own_mounted_before_it_starts() {
    // The browser's profile and cache, bounded at a tenth of the memory,
    // where on the writable layer it would be bounded by the layer (Q-229):
    // and the kiosk not started on the layer underneath.
    let image = build(&kiosk(""), &Recording::default());
    let unit = text(&image, PROGRAM);
    assert!(
        unit.contains("RequiresMountsFor=/var/lib/atomos-kiosk\n"),
        "{unit}"
    );
    let mount = text(&image, "/etc/systemd/system/var-lib-atomos\\x2dkiosk.mount");
    for line in [
        "What=tmpfs\n",
        "Where=/var/lib/atomos-kiosk\n",
        "Options=nodev,nosuid,size=10%%,mode=0700\n",
    ] {
        assert!(mount.contains(line), "{line:?} in:\n{mount}");
    }
}

#[test]
fn the_kiosk_installs_what_shows_it_and_its_languages_whatever_the_locale() {
    // chromium-l10n beside Chromium on every kiosk (the owner, 2026-12-20):
    // a page may ask for its own language, whatever the machine's is.
    for system in [
        "locale: de_DE.UTF-8\n",
        "locale: en_GB.UTF-8\n",
        "locale: en_US.UTF-8\n",
        "",
    ] {
        let sandbox = Recording::default();
        let _ = build(&kiosk(system), &sandbox);
        let asked = sandbox.installed();
        for package in ["libinput10", "chromium", "libpam-systemd"] {
            assert!(
                asked.iter().any(|word| word == package),
                "{package}: {asked:?}"
            );
        }
        assert!(
            asked.iter().any(|word| word == "chromium-l10n"),
            "{system:?}: {asked:?}"
        );
        assert!(
            !asked
                .iter()
                .any(|word| word.contains("xserver") || word == "xwayland"),
            "no X server, ever: {asked:?}"
        );
        assert!(
            !asked.iter().any(|word| word == "weston"),
            "no Weston, ever (M22.15): {asked:?}"
        );
    }
}

#[test]
fn the_compositor_is_the_desktop_s_alone_with_nothing_of_the_desktop_beside_it() {
    // The owner, 2026-12-22: a kiosk ships without the apps and without the
    // shell -- the atomos Desktop's compositor and one program. What the
    // compositor runs on is installed; nothing of the desktop's own is.
    let sandbox = Recording::default();
    let _ = build(&application(""), &sandbox);
    let asked = sandbox.installed();
    for package in atomos_modules::desktop::COMPOSITOR_PACKAGES {
        assert!(
            asked.iter().any(|word| word == package),
            "{package}: {asked:?}"
        );
    }
    for package in atomos_modules::desktop::PACKAGES {
        assert!(
            !asked.iter().any(|word| word == package),
            "{package} is the desktop's, not the kiosk's: {asked:?}"
        );
    }
}

#[test]
fn the_session_is_opened_without_a_password_and_registered_with_logind() {
    let pam = text(&build(&kiosk(""), &Recording::default()), PAM);
    assert!(pam.contains("session  required  pam_systemd.so\n"), "{pam}");
    assert!(!pam.contains("auth"), "nobody types a password: {pam}");
}

#[test]
fn the_browser_s_policy_is_json_and_takes_away_what_a_kiosk_has_no_use_for() {
    let policy = text(&build(&kiosk(""), &Recording::default()), POLICY);
    let read: atomos_json::Value = atomos_json::from_str(&policy).unwrap_or_else(|error| {
        panic!(
            "JSON, with no comment on top: {}\n{policy}",
            atomos_error::said(&error)
        )
    });
    for (name, value) in [
        ("DeveloperToolsAvailability", atomos_json::json!(2)),
        ("DownloadRestrictions", atomos_json::json!(3)),
        ("PasswordManagerEnabled", atomos_json::json!(false)),
        ("ExtensionInstallBlocklist", atomos_json::json!(["*"])),
        ("SafeBrowsingProtectionLevel", atomos_json::json!(0)),
        ("MetricsReportingEnabled", atomos_json::json!(false)),
        ("VideoCaptureAllowed", atomos_json::json!(false)),
        ("DefaultWebUsbGuardSetting", atomos_json::json!(2)),
        ("DefaultSerialGuardSetting", atomos_json::json!(2)),
        ("DefaultWebHidGuardSetting", atomos_json::json!(2)),
        ("EnableMediaRouter", atomos_json::json!(false)),
        ("SSLErrorOverrideAllowed", atomos_json::json!(false)),
        ("ComponentUpdatesEnabled", atomos_json::json!(false)),
    ] {
        assert_eq!(read[name], value, "{name}");
    }
}

#[test]
fn the_compositor_has_the_screen_in_the_kiosk_s_session_and_starts_nothing() {
    let unit = text(&build(&kiosk(""), &Recording::default()), UNIT);
    for line in [
        // The compositor itself, its runtime directory the unit's, which
        // systemd names to it (below), and PAM's taken out again.
        "ExecStart=/usr/lib/atomos/atomos-compositor --kiosk\n",
        "UnsetEnvironment=XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS\n",
        "Description=The kiosk's screen, in its own session\n",
        "Type=notify\n",
        // Started again whatever ended it, with a backoff, never given up.
        "Restart=always\n",
        "RestartSec=1s\n",
        "RestartSteps=4\n",
        "RestartMaxDelaySec=10s\n",
        "StartLimitIntervalSec=0\n",
        // Killed and started again when its loop falls silent.
        "WatchdogSec=10s\n",
        // Its own account, never the program's.
        "User=atomos-kiosk-screen\n",
        "Group=atomos-kiosk-screen\n",
        "PAMName=atomos-kiosk\n",
        "TTYPath=/dev/tty1\n",
        "Environment=XDG_SESSION_CLASS=user\n",
        "Environment=XDG_SESSION_TYPE=wayland\n",
        // Under MemoryDenyWriteExecute, Mesa interprets its shaders, and
        // keeps none it compiled on disk (measurement 0237).
        "Environment=GALLIUM_DRIVER=softpipe\n",
        "Environment=MESA_SHADER_CACHE_DISABLE=true\n",
        "MemoryDenyWriteExecute=yes\n",
        // The processors' times, which its walls hide, opened for it by
        // its manager, the walls kept (REQ-COMPOSITOR-24).
        "OpenFile=/proc/stat:processors:read-only\n",
        "ProcSubset=pid\n",
        "RuntimeDirectory=atomos-kiosk\n",
        // Its group's to enter, to connect to its socket.
        "RuntimeDirectoryMode=0750\n",
        "UMask=0077\n",
        "Wants=atomos-kiosk-program.service\n",
        // Its console is its holder's, which it lives no longer than
        // (decision 0293, rule 2).
        "BindsTo=atomos-kiosk-console.service\n",
        "WantedBy=multi-user.target\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    // The seat is logind's to hand over: the input is not bound in; the
    // GPUs' nodes are, with or without a card named -- every card's primary
    // node, which Mesa names the handed card's driver by and which no
    // account of the kiosk's opens, and every render node; no
    // network, no browser's exceptions, nothing of the program's; no
    // administrator's key and no blanking unless written.
    let drawn = text(
        &build(
            &kiosk("hardware: [intel_graphics]\n"),
            &Recording::default(),
        ),
        UNIT,
    );
    for compositor in [&unit, &drawn] {
        assert!(
            compositor.contains("\nBindPaths=-/dev/dri/card0 -/dev/dri/card1 ")
                && compositor
                    .contains(" -/dev/dri/card63 -/dev/dri/renderD128 -/dev/dri/renderD129 "),
            "{compositor}"
        );
    }
    for absent in [
        "-/dev/dri ",
        "-/dev/dri\n",
        "DeviceAllow=/dev/dri",
        "/dev/input",
        "AF_INET",
        "chromium",
        "SystemCallFilter=chroot",
        "StateDirectory",
        "network-online",
        "--administrator-key",
        "--blank-after",
        "weston",
        "User=kiosk",
        "RuntimeDirectoryMode=0700",
        "PrivatePIDs",
    ] {
        assert!(!unit.contains(absent), "{absent} in:\n{unit}");
        assert!(!drawn.contains(absent), "{absent} in:\n{drawn}");
    }
}

#[test]
fn a_graphical_kiosk_s_compositor_runs_as_an_account_of_its_own_the_program_in_its_group() {
    // Least privilege per program (CONTRIBUTING §12b): the compositor's
    // account, which the module declares, is made beside the machine's own
    // by the accounts' composer, a service account with no shell and no
    // home, and its group is the program's way to the socket.
    let image = build(&kiosk(""), &Recording::default());
    let passwd = text(&image, "/etc/passwd");
    let line = passwd
        .lines()
        .find(|line| line.starts_with("atomos-kiosk-screen:"))
        .unwrap_or_else(|| panic!("no account of the compositor's:\n{passwd}"));
    assert!(line.ends_with(":/nonexistent:/usr/sbin/nologin"), "{line}");
    assert!(
        text(&image, "/etc/group")
            .lines()
            .any(|line| line.starts_with("atomos-kiosk-screen:")),
        "its group"
    );
    assert!(text(&image, UNIT).contains("User=atomos-kiosk-screen\n"));
    let program = text(&image, PROGRAM);
    assert!(
        program.contains("User=kiosk\n")
            && program.contains("SupplementaryGroups=atomos-kiosk-screen\n"),
        "{program}"
    );
}

/// The names of the accounts the kiosk's legacy part declares for the
/// machine `source`, read alone.
fn kiosk_accounts(source: &str) -> Vec<String> {
    common::accounts::declared_accounts(&atomos_modules::kiosk::Kiosk, &common::alone(source))
        .into_iter()
        .map(|(name, _)| name)
        .collect()
}

/// Requirement: the kiosk module declares the compositor's account
/// exactly where the kiosk's step runs a compositor -- a page, or an
/// application on a graphical display -- and none for an application on
/// the console or a machine without a kiosk (roadmap M3.207). Technique:
/// equivalence partitioning over what the kiosk shows and where. Oracle:
/// the display the module's step says for the same configuration.
#[test]
fn the_compositor_s_account_is_declared_where_the_step_runs_a_compositor() {
    use atomos_modulekit::module::Legacy as _;

    let on_the_console = application("")
        .replace("display: graphical", "display: text")
        .replace("[/usr/bin/foot, --fullscreen]", "[/usr/bin/htop]");
    for source in [kiosk(""), application(""), on_the_console, String::new()] {
        let steps = atomos_modules::kiosk::Kiosk
            .steps(
                &common::alone(&source),
                &atomos_modulekit::material::Generated::default(),
            )
            .expect("its steps");
        let graphical = steps
            .iter()
            .any(|step| step.inputs.get("display").map(String::as_str) == Some("graphical"));
        let expected: Vec<String> = if graphical {
            vec![atomos_config::accounts::KIOSK_SCREEN.name.to_owned()]
        } else {
            Vec::new()
        };
        assert_eq!(kiosk_accounts(&source), expected, "{source}");
    }
    assert_eq!(
        kiosk_accounts(&kiosk("")),
        [atomos_config::accounts::KIOSK_SCREEN.name]
    );
}

#[test]
fn the_browser_runs_in_a_unit_of_its_own_bound_to_the_compositor_and_started_again() {
    let unit = text(&build(&kiosk(""), &Recording::default()), PROGRAM);
    for line in [
        "ExecStart=/usr/lib/chromium/chromium --kiosk --ozone-platform=wayland",
        // Loaded again by itself as the network comes, as it waits for none.
        " --enable-auto-reload ",
        " --disable-features=NetworkTimeServiceQuerying ",
        " https://intranet.example.com/lobby\n",
        "Description=The kiosk, showing https://intranet.example.com/lobby\n",
        "Type=simple\n",
        "Restart=always\n",
        "RestartSec=1s\n",
        "RestartSteps=4\n",
        "RestartMaxDelaySec=10s\n",
        "StartLimitIntervalSec=0\n",
        "User=kiosk\n",
        // In the compositor's group, whose socket it connects to; and the
        // first of a PID namespace of its own.
        "SupplementaryGroups=atomos-kiosk-screen\n",
        "PrivatePIDs=yes\n",
        // Killed five seconds into its stop where SIGTERM does not end it.
        "TimeoutStopSec=5s\n",
        "BindsTo=atomos-kiosk.service\n",
        "Environment=HOME=/var/lib/atomos-kiosk\n",
        "Environment=XDG_RUNTIME_DIR=/run/atomos-kiosk\n",
        "Environment=WAYLAND_DISPLAY=wayland-0\n",
        "StateDirectory=atomos-kiosk\n",
        "RestrictNamespaces=net pid user\n",
        "SystemCallFilter=chroot\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(
        unit.contains("After=atomos-kiosk.service"),
        "started once the compositor serves: {unit}"
    );
    assert!(
        !unit.contains("/usr/bin/chromium"),
        "not Debian's wrapper, which turns background networking back on: {unit}"
    );
    // No session of its own, no console, no seat, and the runtime directory
    // the compositor's -- neither made nor removed with the program; and
    // the browser, which is excepted from MemoryDenyWriteExecute, left to
    // Mesa's own choice of renderer.
    for absent in [
        "PAMName",
        "TTYPath",
        "/dev/tty1",
        "/dev/input",
        "BindPaths=-/dev/dri",
        "renderD128",
        "RuntimeDirectory=",
        "XDG_SESSION",
        "--no-sandbox",
        "GALLIUM_DRIVER",
        "WantedBy=",
        "atomos-compositor",
    ] {
        assert!(!unit.contains(absent), "{absent} in:\n{unit}");
    }

    let drawn = text(
        &build(
            &kiosk("hardware: [intel_graphics]\n"),
            &Recording::default(),
        ),
        PROGRAM,
    );
    // A card to draw on: its render node, and never its primary node, under
    // the closed policy of the unit's own control group, which the program
    // never leaves -- no `/dev` of its own taken away and handed back.
    assert!(
        drawn.contains("DeviceAllow=/dev/dri/renderD128 rw\n")
            && drawn.contains("DevicePolicy=closed\n"),
        "{drawn}"
    );
    // The one vocabulary's `gpu` (Q-193), as a service of the project's is
    // granted it: the node opened as a member of its group, `render`, which
    // udev's own rule gives it at 0660 -- the program runs in no session,
    // and no seat's access is its.
    assert!(
        drawn.contains("SupplementaryGroups=atomos-kiosk-screen render\n"),
        "{drawn}"
    );
    for absent in ["/dev/dri/card", "PrivateDevices", "BindPaths"] {
        assert!(!drawn.contains(absent), "{absent} in:\n{drawn}");
    }
}

#[test]
fn the_administrator_s_key_and_the_blanking_are_handed_to_the_compositor_as_written() {
    let image = build(
        &application("  administrator_key: Ctrl+Alt+Shift+F12\n  blank_after: 10min\n"),
        &Recording::default(),
    );
    let unit = text(&image, UNIT);
    assert!(
        unit.contains(
            "ExecStart=/usr/lib/atomos/atomos-compositor --administrator-key \
             Ctrl+Alt+Shift+F12 --blank-after 600 --kiosk\n"
        ),
        "{unit}"
    );
    let program = text(&image, PROGRAM);
    assert!(
        program.contains("ExecStart=/usr/bin/foot --fullscreen\n"),
        "{program}"
    );
}

#[test]
fn a_change_of_the_key_or_the_blanking_is_a_change_of_the_plan() {
    let registry = atomos_modules::registry().expect("it registers");
    let inputs = |rest: &str| {
        let plan = atomos_engine::plan::derive(
            &common::alone(&application(rest)),
            &registry,
            &atomos_engine::plan::Auxiliary::new(),
        )
        .expect("a plan");
        plan.steps
            .iter()
            .find(|planned| planned.step.module == atomos_modules::kiosk::ID)
            .map(|planned| planned.step.inputs.clone())
            .expect("the kiosk's step")
    };
    let plain = inputs("");
    let keyed = inputs("  administrator_key: Ctrl+Alt+F12\n");
    let blanked = inputs("  blank_after: 30s\n");
    assert_eq!(plain.get("administrator_key").map(String::as_str), Some(""));
    assert_eq!(plain.get("blank_after").map(String::as_str), Some(""));
    assert_eq!(
        keyed.get("administrator_key").map(String::as_str),
        Some("Ctrl+Alt+F12")
    );
    assert_eq!(blanked.get("blank_after").map(String::as_str), Some("30"));
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let sandbox = Recording::default();
    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };
    let Err(error) = atomos_modules::kiosk::Kiosk.run(
        &Step::new(
            atomos_modules::kiosk::ID,
            "show nothing",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        &mut build,
    ) else {
        panic!("a step that does not say what to show should be refused");
    };
    assert!(
        error.to_string().contains("no user"),
        "{}",
        atomos_error::said(&error)
    );
}

/// The kiosk's step that `rest` leads to, with its `uid` set to `uid`.
fn kiosk_step_with_its_id(rest: &str, uid: &str) -> atomos_modulekit::step::Step {
    use atomos_modulekit::module::Legacy as _;

    let mut step = atomos_modules::kiosk::Kiosk
        .steps(
            &common::alone(&kiosk(rest)),
            &atomos_modulekit::material::Generated::default(),
        )
        .expect("its steps")
        .into_iter()
        .find(|step| step.inputs.contains_key("shows"))
        .expect("the kiosk's step");
    step.inputs.insert("uid".to_owned(), uid.to_owned());
    step
}

#[test]
fn the_kiosk_s_account_holds_what_every_login_together_may_by_the_id_the_plan_gave_it() {
    // Q-229, measurement 0193 as amended 2026-12-24: the kiosk is a seat
    // session, its account held as the desktop session's person's is -- a
    // step of its own, after the account is made, by the memory module's one
    // function for it; its program in the account's slice by the same id.
    use atomos_modulekit::module::Legacy as _;

    let config = common::alone(&kiosk(""));
    let planned = atomos_config::accounts::id_of(&config.users, "kiosk").expect("its id");
    let steps = atomos_modules::kiosk::Kiosk
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .expect("its steps");
    // Last, after the kiosk's own step and the faces a graphical display
    // shows every script in (the fonts library).
    let summaries: Vec<&str> = steps.iter().map(|step| step.summary.as_str()).collect();
    assert_eq!(
        summaries[1..],
        [
            "Lay the faces of every script the translations and the web need",
            "Hold kiosk's account to what the logins of a seat session may hold",
        ],
        "{summaries:?}"
    );
    let held = &steps[2];
    assert_eq!(held.module, atomos_modules::kiosk::ID);
    assert!(
        held.writes
            .iter()
            .any(|place| format!("{place:?}").contains(&format!(
                "user-{planned}.slice.d/30-atomos-seat-account.conf"
            ))),
        "{held:?}"
    );
    assert_eq!(
        steps[0].inputs.get("uid").map(String::as_str),
        Some(planned.to_string().as_str())
    );
    let built = build(&kiosk(""), &Recording::default());
    assert!(
        text(&built, PROGRAM).contains(&format!("\nSlice=user-{planned}.slice\n")),
        "{}",
        text(&built, PROGRAM)
    );
}

#[test]
fn a_kiosk_whose_account_the_plan_has_no_id_for_is_refused_rather_than_guessed_at() {
    // The check step refuses a kiosk of an account `users` does not declare;
    // a configuration that reaches the planner without one has no slice to
    // name, and is refused there too.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;

    let mut config = common::alone(&kiosk(""));
    config.users.clear();
    let Err(error) = atomos_modules::kiosk::Kiosk
        .steps(&config, &atomos_modulekit::material::Generated::default())
    else {
        panic!("a kiosk of an account with no id is refused");
    };
    assert!(
        error
            .to_string()
            .contains("a kiosk as \"kiosk\", which no account declares"),
        "{}",
        atomos_error::said(&error)
    );
    // And a step whose id is no number, which no planner makes.
    let mut image = common::image();
    let sandbox = Recording::default();
    let Err(error) = atomos_modules::kiosk::Kiosk.run(
        &kiosk_step_with_its_id("", "kiosk"),
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a step whose id is no number is refused");
    };
    assert!(
        error
            .to_string()
            .contains("a step whose account's id is no number"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_page_goes_nowhere_but_its_own_origin_and_the_ones_allowed() {
    let only_its_own = text(&build(&kiosk(""), &Recording::default()), POLICY);
    let read: atomos_json::Value = atomos_json::from_str(&only_its_own).expect("JSON");
    assert_eq!(read["URLBlocklist"], atomos_json::json!(["*"]));
    assert_eq!(
        read["URLAllowlist"],
        atomos_json::json!(["https://.intranet.example.com:443"]),
        "this host, and not its subdomains; this port, and not every other"
    );
    let allowed = text(
        &build(
            &kiosk("").replace(
                "  url: https://intranet.example.com/lobby\n",
                "  url: https://intranet.example.com/lobby\n  allow: [https://CDN.example.com, \
                 'http://10.0.2.2:8080/']\n",
            ),
            &Recording::default(),
        ),
        POLICY,
    );
    let read: atomos_json::Value = atomos_json::from_str(&allowed).expect("JSON");
    assert_eq!(
        read["URLAllowlist"],
        atomos_json::json!([
            "https://.intranet.example.com:443",
            "https://.cdn.example.com:443",
            "http://.10.0.2.2:8080"
        ])
    );
}

/// A kiosk that shows an application instead of a page.
fn application(rest: &str) -> String {
    format!(
        "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: \
         kiosk\n  command: [/usr/bin/foot, --fullscreen]\n  display: graphical\n{rest}"
    )
}

#[test]
fn an_application_runs_in_the_compositor_as_the_account_with_no_browser_anywhere() {
    let sandbox = Recording::default();
    let image = build(&application(""), &sandbox);
    let unit = text(&image, PROGRAM);
    for line in [
        "ExecStart=/usr/bin/foot --fullscreen\n",
        "Environment=WAYLAND_DISPLAY=wayland-0\n",
        "User=kiosk\n",
        "Description=The kiosk, showing /usr/bin/foot\n",
        // Under MemoryDenyWriteExecute, Mesa interprets its shaders.
        "Environment=GALLIUM_DRIVER=softpipe\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(
        unit.contains("MemoryDenyWriteExecute=yes\n") && !unit.contains("SystemCallFilter=chroot"),
        "no browser, so none of a browser's exceptions:\n{unit}"
    );
    assert!(!image.exists(POLICY), "and no browser policy");
    let asked = sandbox.installed();
    assert!(asked.iter().any(|word| word == "libinput10"), "{asked:?}");
    assert!(!asked.iter().any(|word| word == "chromium"), "{asked:?}");
}

#[test]
fn an_application_on_the_console_draws_in_text_with_no_compositor() {
    let sandbox = Recording::default();
    let image = build(
        &application("")
            .replace("display: graphical", "display: text")
            .replace("[/usr/bin/foot, --fullscreen]", "[/usr/bin/htop]"),
        &sandbox,
    );
    let unit = text(&image, UNIT);
    for line in [
        "ExecStart=/usr/bin/htop\n",
        "Type=simple\n",
        "TTYPath=/dev/tty1\n",
        "StandardOutput=tty\n",
        "Environment=XDG_SESSION_TYPE=tty\n",
        "Restart=always\n",
        "RestartSec=1s\n",
        "StartLimitIntervalSec=0\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(!unit.contains("atomos-compositor"), "no compositor: {unit}");
    assert!(!image.exists(PROGRAM), "and no unit beside it");
    // The program in its own session as the account, and no account of a
    // compositor's made.
    assert!(unit.contains("User=kiosk\n"), "{unit}");
    assert!(
        !text(&image, "/etc/passwd").contains("atomos-kiosk-screen:"),
        "no compositor's account"
    );
    let asked = sandbox.installed();
    assert!(!asked.iter().any(|word| word == "libinput10"), "{asked:?}");
    assert!(
        asked.iter().any(|word| word == "libpam-systemd"),
        "{asked:?}"
    );
}

#[test]
fn a_kiosk_that_installs_nothing_of_its_own_asks_for_no_package() {
    // The stage-3 failure of 2026-12-13: a text kiosk needs neither a
    // compositor nor a browser, and its step handed the package facility one package
    // named "" -- the empty list's one word. Its program is the `packages`
    // the configuration lists (Q-113), installed by their own step.
    let sandbox = Recording::default();
    let image = build(
        &application("packages: [procps]\n")
            .replace("display: graphical", "display: text")
            .replace(
                "[/usr/bin/foot, --fullscreen]",
                "[/usr/bin/top, -b, -d, '5']",
            ),
        &sandbox,
    );
    assert!(
        text(&image, UNIT).contains("ExecStart=/usr/bin/top -b -d 5\n"),
        "the command as it was given"
    );
    let installs = sandbox.installs();
    assert!(
        installs.iter().flatten().all(|name| !name.is_empty()),
        "no package without a name: {installs:?}"
    );
    assert!(
        installs.iter().flatten().any(|name| name == "procps"),
        "{installs:?}"
    );
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Whatever the locale, the display, what it shows and whether the
    /// configuration lists a package of its own: planned and run as a build
    /// runs it, every package dpkg is handed has a name, and each time it is
    /// handed packages they are what one step of the plan declared -- so a
    /// kiosk that declares none asks for none (the stage-3 failure of
    /// 2026-12-13, a package named "").
    #[test]
    fn what_a_kiosk_installs_is_what_its_step_declared(
        locale in proptest::sample::select(vec![
            "",
            "C.UTF-8",
            "de_DE.UTF-8",
            "en_GB.UTF-8",
            "en_US.UTF-8",
            "fr_FR.UTF-8",
        ]),
        console in proptest::bool::ANY,
        page in proptest::bool::ANY,
        listed in proptest::bool::ANY,
    ) {
        let system = if locale.is_empty() {
            String::new()
        } else {
            format!("locale: {locale}\n")
        };
        let packages = if listed { "packages: [procps]\n" } else { "" };
        // A page is shown in the compositor alone: a console has nothing to
        // draw it.
        let shows = if page && !console {
            "url: https://intranet.example.com/lobby"
        } else {
            "command: [/usr/bin/top, -b]"
        };
        // What an application draws on is the program's, written; a page's
        // follows.
        let display = match (console, page) {
            (true, _) => "  display: text\n",
            (false, false) => "  display: graphical\n",
            (false, true) => "",
        };
        let source = format!(
            "{system}{packages}users:\n  - name: kiosk\n    service: true\n\
             kiosk:\n  user: kiosk\n  {shows}\n{display}"
        );
        let config = common::alone(&source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = atomos_engine::plan::derive(
            &config,
            &registry,
            &atomos_engine::plan::Auxiliary::new(),
        )
        .expect("a plan");
        let sorted = |names: &[String]| {
            let mut names = names.to_vec();
            names.sort();
            names.dedup();
            names
        };
        // And the root the extractor lays first, which is every image's and
        // no step's.
        let root = Chooses
            .root(atomos_modulekit::packages::Variant::Required)
            .expect("a root");
        let mut declared: Vec<Vec<String>> = std::iter::once(&root.essential)
            .chain(&root.rest)
            .map(|batch| batch.iter().map(|chosen| chosen.name.clone()).collect::<Vec<_>>())
            .chain(plan.steps.iter().map(|planned| planned.step.installs.clone()))
            .map(|names| sorted(&names))
            .filter(|names| !names.is_empty())
            .collect();
        let sandbox = Recording::default();
        let _ = common::build_config(&config, &sandbox);
        let mut handed: Vec<Vec<String>> = sandbox
            .installs()
            .iter()
            .map(|names| sorted(names))
            .filter(|names| !names.is_empty())
            .collect();
        proptest::prop_assert!(
            handed.iter().flatten().all(|name| !name.is_empty()),
            "a package without a name: {:?}", handed
        );
        declared.sort();
        handed.sort();
        proptest::prop_assert_eq!(handed, declared, "{}", source);
    }
}

// --- where the page may go, asked of Chromium ---------------------------

/// What answers every address the browser is sent to in the oracle below:
/// a page that says it is this one, or -- at `/redirect?to=` -- a redirect
/// to another address.
const ORACLE_PAGE: &str = "atomos-kiosk-oracle-page";

/// Serve [`ORACLE_PAGE`] and redirects on the loopback until the test ends.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn served() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
    let port = listener.local_addr().expect("its address").port();
    // A thread a connection, and none waited on for long: the browser opens
    // connections it sends nothing on.
    // A connection that could not be accepted is waited out as every server
    // of atomos's waits it out, never asked again at once.
    std::thread::spawn(move || {
        #[expect(
            clippy::disallowed_methods,
            reason = "a refused accept's backoff, as every server of atomos's waits one out (atomos_serving::accepting): while no descriptor or memory is free the listener stays readable, and nothing says when one is"
        )]
        atomos_serving::accepting::serve(
            listener.incoming(),
            "the oracle's page",
            |stream| {
                std::thread::spawn(move || {
                    answer(Uninterrupted::new(stream, Timeout::Answer.duration()));
                });
            },
            std::thread::sleep,
            |_, _, line| eprintln!("{line}"),
        );
    });
    port
}

/// Answer one request on `stream`, as [`served`] says -- and anything that
/// is no request, a TLS handshake for an `https` address among it, with a
/// refusal, which the browser fails on at once. A connection the browser
/// opens and says nothing on holds its thread until its deadline. The head
/// is read by the one reader of HTTP/1.1's heads as it comes, and what does
/// not begin as a GET is refused without waiting for a line's end, which a
/// handshake need not have.
fn answer(mut stream: Uninterrupted<std::net::TcpStream>) {
    use std::io::{Read as _, Write as _};
    let mut request = Vec::new();
    let mut buffer = [0_u8; 4096];
    let head = loop {
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => break None,
            Ok(read) => request.extend_from_slice(&buffer[..read]),
        }
        if !request.starts_with(b"GET ") {
            break None;
        }
        if let Some(read) = Request::read(&request, &Limits::STANDARD).transpose() {
            break read.ok().map(|whole| whole.head);
        }
    };
    let target = head.as_ref().map(Request::target);
    let answer = match target.map(|target| target.split_once("/redirect?to=")) {
        None => {
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
        }
        Some(Some((_, to))) => format!(
            "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: \
             close\r\n\r\n"
        ),
        Some(None) => format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: \
             close\r\n\r\n{ORACLE_PAGE}",
            ORACLE_PAGE.len()
        ),
    };
    let _ = stream.write_all(answer.as_bytes());
}

/// What the browser made of each address, under `policy`, every name it
/// looks up answered by the loopback at `port`: `blocked`, `loaded`, or the
/// error it failed with. Debian's Chromium, pinned, as the image installs
/// it (decision 0077), in a user and mount namespace of the test's own:
/// the environment's `/usr` and `/etc` laid over the machine's, the policy
/// alone in `/etc/chromium/policies`, where Debian's build reads the
/// administrator's policies, and the package's own `/etc/chromium.d` alone
/// in its place -- a file system in memory over each, so that no policy or
/// flag of the machine's is read -- and a home of its own, where it keeps
/// its profile and its crash reports: nothing of the machine's own browser
/// is asked or touched. The policy is the build's but for one line:
/// headless Chromium hands back the page it loaded through its developer
/// tools, which the kiosk's policy takes away -- without them it waits for
/// ever.
fn asked_of_chromium(policy: &str, port: u16, addresses: &[&str]) -> Vec<String> {
    let layer = common::oracle::scratch("atomos-kiosk-policy-");
    let at = layer.path().join(POLICY.trim_start_matches('/'));
    std::fs::create_dir_all(at.parent().expect("its directory")).expect("made");
    std::fs::write(
        &at,
        common::oracle::without(policy, "\"DeveloperToolsAvailability\""),
    )
    .expect("a writable temporary directory");
    let script = format!(
        "set -u\n\
         PATH=/usr/sbin:/usr/bin:/sbin:/bin\n\
         {laid}\n\
         mount -t tmpfs tmpfs /etc/chromium/policies || exit 1\n\
         mkdir /etc/chromium/policies/managed\n\
         cp '{policy}' /etc/chromium/policies/managed/ || exit 1\n\
         mount -t tmpfs tmpfs /etc/chromium.d || exit 1\n\
         cp -R '{flags}/.' /etc/chromium.d/ || exit 1\n\
         home=$(mktemp -d)\n\
         export HOME=\"$home\" XDG_CONFIG_HOME=\"$home/config\" XDG_CACHE_HOME=\"$home/cache\"\n\
         for address in \"$@\"; do\n\
           dom=$(timeout 20 chromium --headless=new --no-sandbox --user-data-dir=\"$home/profile\" \
             --host-resolver-rules='MAP * 127.0.0.1:{port}' --disable-background-networking \
             --disable-breakpad --disable-crash-reporter --no-first-run --disable-gpu \
             --dump-dom \"$address\" 2>\"$home/said\" </dev/null)\n\
           failed=$(grep -o 'Page load failed: net::[A-Z_]*' \"$home/said\" | sed 's/.*net:://')\n\
           case \"$failed:$dom\" in\n\
             ERR_BLOCKED_BY_ADMINISTRATOR:*) echo blocked ;;\n\
             :*{ORACLE_PAGE}*) echo loaded ;;\n\
             *) echo \"${{failed:-nothing}}\" ;;\n\
           esac\n\
         done\n\
         rm -rf \"$home\"\n",
        laid = atomos_testkit::oracle::laid_over_with(&[layer.path()]),
        policy = at.display(),
        flags = atomos_testkit::oracle::path("/etc/chromium.d").display(),
    );
    let out = atomos_testkit::run::command("unshare")
        .args([
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
            &script,
            "sh",
        ])
        .args(addresses)
        .output()
        .expect("unshare runs");
    String::from_utf8(out.stdout)
        .expect("text")
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
#[ignore = "an oracle: needs the pinned chromium, and unshare, and the mechanism stage runs it"]
fn chromium_goes_where_the_kiosk_s_list_says_and_nowhere_else() {
    // Q-153, Q-194: the list's precedence is Chromium's own, entry for entry,
    // but for one thing -- where an allowing and a denying entry say as much,
    // the list denies and Chromium would allow, so the build leaves the
    // allowing one out. Every address below is asked of the browser itself
    // under the policy the build wrote, and what it does is what
    // `Rules::allows` says: blocked where denied, reached where allowed --
    // an `https` address reaches the loopback's plain server and fails on
    // its handshake, which is past every check of the policy -- and a
    // redirect blocked where it leads somewhere denied.
    use atomos_config::schema::address::Url;
    use atomos_config::schema::kiosk::Rules;
    let port = served();
    for rest in [
        "  allow: ['https://*.example.com', https://cdn.other.org/assets/, \
         'http://*.example.com']\n  deny: [https://intranet.example.com/admin/, \
         'https://*.ads.example.com', https://example.com, http://www.example.com/private/]\n",
        "  allow: [https://tie.example.com, http://tie.example.com]\n  deny: \
         [https://tie.example.com/, http://tie.example.com/]\n",
    ] {
        let source = format!(
            "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
             url: https://intranet.example.com/lobby\n{rest}"
        );
        let image = build(&source, &Recording::default());
        let policy = text(&image, POLICY);
        let rules =
            Rules::of(&common::alone(&source).kiosk.expect("a kiosk").value).expect("a page");
        let addresses = [
            "https://intranet.example.com/lobby",
            "https://intranet.example.com/admin/users",
            "https://intranet.example.com/administrator",
            "https://www.example.com/",
            "https://a.b.example.com/x",
            "https://example.com/",
            "https://ads.example.com/",
            "https://x.ads.example.com/",
            "https://cdn.other.org/assets/app.js",
            "https://cdn.other.org/other",
            "https://www.example.com:8443/",
            "https://unlisted.org/",
            "https://intranet.example.com/admin/?page=2",
            "https://tie.example.com/page",
            "http://tie.example.com/page",
            "http://www.example.com/page",
            "http://www.example.com/private/x",
            "http://www.example.com/redirect?to=http://www.example.com/page",
            "http://www.example.com/redirect?to=http://www.example.com/private/x",
            "http://www.example.com/redirect?to=http://unlisted.org/",
        ];
        let said = asked_of_chromium(&policy, port, &addresses);
        assert_eq!(said.len(), addresses.len(), "{said:?}");
        for (address, what) in addresses.iter().zip(&said) {
            // Through a redirect, both ends.
            let allows = |text: &str| rules.allows(&Url::read(text));
            let allowed = allows(address)
                && address
                    .split_once("/redirect?to=")
                    .is_none_or(|(_, to)| allows(to));
            let reached = matches!(what.as_str(), "loaded" | "ERR_SSL_PROTOCOL_ERROR");
            assert!(
                what == "blocked" || reached,
                "{address}: Chromium neither blocked nor reached it: {what}\n{policy}"
            );
            assert_eq!(
                reached,
                allowed,
                "{address}: the list says {}, Chromium {what}\n{policy}",
                if allowed { "allowed" } else { "denied" }
            );
        }
    }
}

#[test]
fn a_kiosk_that_shows_neither_a_page_nor_a_program_plans_nothing() {
    // The schema refuses a kiosk without `url` or `command`; one made in a
    // program without its reader is planned as no kiosk, never as a session
    // with nothing in it. Partition: a page, and neither.
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::Legacy as _;
    let planned = |config: &atomos_config::schema::Config| {
        atomos_modules::kiosk::Kiosk
            .steps(config, &Generated::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .len()
    };
    let mut config = common::alone(&kiosk(""));
    assert!(planned(&config) > 0, "a page is shown");
    let shown = &mut config.kiosk.as_mut().expect("a kiosk").value;
    shown.url = None;
    shown.command = None;
    assert_eq!(planned(&config), 0);
}
