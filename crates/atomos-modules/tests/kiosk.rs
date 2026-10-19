// SPDX-License-Identifier: Apache-2.0

//! The kiosk: one page on the screen, as one account (Q-109).
//!
//! What is written for it, run against an in-memory image with a stand-in for
//! the sandbox. Whether it shows the page -- in the machine's language and on
//! its keyboard -- is the acceptance test's question, which reads the screen
//! of a booted machine; this is what that machine is built from.

mod base;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Rootfs, Sources};

/// A sandbox that installs nothing and remembers what it was asked for.
#[derive(Default)]
struct Recording {
    asked: Mutex<Vec<String>>,
}

impl Sandbox for Recording {
    fn run(
        &self,
        _: &mut Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        let mut asked = self.asked.lock().expect("nothing else holds it");
        for command in commands {
            asked.extend(command.iter().cloned());
        }
        Ok(())
    }
}

fn build(source: &str, sandbox: &Recording) -> Rootfs {
    let config = parse("kiosk.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        sandbox,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

fn text(image: &Rootfs, path: &str) -> String {
    String::from_utf8(
        image
            .read(path)
            .unwrap_or_else(|| panic!("{path} is not a file in the image"))
            .to_vec(),
    )
    .expect("a text file")
}

/// A kiosk, with whatever else the machine is.
fn kiosk(rest: &str) -> String {
    format!(
        "name: lobby\n{rest}users:\n  - name: kiosk\n    service: true\nkiosk:\n  \
         user: kiosk\n  url: https://intranet.example.com/lobby\n"
    )
}

const UNIT: &str = "/etc/systemd/system/atomos-kiosk.service";
const WESTON: &str = "/etc/xdg/weston/weston.ini";
const POLICY: &str = "/etc/chromium/policies/managed/atomos-kiosk.json";
const PAM: &str = "/etc/pam.d/atomos-kiosk";

#[test]
fn a_machine_without_a_kiosk_shows_nothing() {
    let sandbox = Recording::default();
    let image = build("name: server\n", &sandbox);
    for path in [UNIT, WESTON, POLICY, PAM] {
        assert!(!image.exists(path), "{path}");
    }
    let asked = sandbox.asked.lock().expect("ours");
    assert!(!asked.iter().any(|word| word == "weston"), "{asked:?}");
}

#[test]
fn what_the_kiosk_keeps_is_in_memory_of_its_own_mounted_before_it_starts() {
    // The browser's profile and cache, bounded at a tenth of the memory,
    // where on the writable layer it would be bounded by the layer (Q-229):
    // and the kiosk not started on the layer underneath.
    let image = build(&kiosk(""), &Recording::default());
    let unit = text(&image, UNIT);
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
fn the_kiosk_installs_what_shows_it_and_its_languages_only_where_they_are_needed() {
    for (system, languages) in [
        ("system:\n  locale: de_DE.UTF-8\n", true),
        ("system:\n  locale: en_GB.UTF-8\n", true),
        ("system:\n  locale: en_US.UTF-8\n", false),
        ("", false),
    ] {
        let sandbox = Recording::default();
        let _ = build(&kiosk(system), &sandbox);
        let asked = sandbox.asked.lock().expect("ours");
        for package in ["weston", "chromium", "libpam-systemd"] {
            assert!(
                asked.iter().any(|word| word == package),
                "{package}: {asked:?}"
            );
        }
        assert_eq!(
            asked.iter().any(|word| word == "chromium-l10n"),
            languages,
            "{system:?}: {asked:?}"
        );
        assert!(
            !asked
                .iter()
                .any(|word| word.contains("xserver") || word == "xwayland"),
            "no X server, ever: {asked:?}"
        );
    }
}

#[test]
fn the_compositor_is_the_kiosk_shell_on_the_machine_s_keyboard_without_x() {
    let weston = text(
        &build(&kiosk("system:\n  keyboard: de\n"), &Recording::default()),
        WESTON,
    );
    for line in [
        "shell=kiosk\n",
        "xwayland=false\n",
        "idle-time=0\n",
        "require-input=false\n",
        "modules=systemd-notify.so\n",
        "keymap_model=pc105\n",
        "keymap_layout=de\n",
    ] {
        assert!(weston.contains(line), "{line:?} in:\n{weston}");
    }
    let default = text(&build(&kiosk(""), &Recording::default()), WESTON);
    assert!(default.contains("keymap_layout=us\n"), "{default}");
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
    let read: serde_json::Value = serde_json::from_str(&policy)
        .unwrap_or_else(|error| panic!("JSON, with no comment on top: {error}\n{policy}"));
    for (name, value) in [
        ("DeveloperToolsAvailability", serde_json::json!(2)),
        ("DownloadRestrictions", serde_json::json!(3)),
        ("PasswordManagerEnabled", serde_json::json!(false)),
        ("ExtensionInstallBlocklist", serde_json::json!(["*"])),
        ("SafeBrowsingProtectionLevel", serde_json::json!(0)),
        ("MetricsReportingEnabled", serde_json::json!(false)),
        ("VideoCaptureAllowed", serde_json::json!(false)),
        ("DefaultWebUsbGuardSetting", serde_json::json!(2)),
        ("DefaultSerialGuardSetting", serde_json::json!(2)),
        ("DefaultWebHidGuardSetting", serde_json::json!(2)),
        ("EnableMediaRouter", serde_json::json!(false)),
        ("SSLErrorOverrideAllowed", serde_json::json!(false)),
        ("ComponentUpdatesEnabled", serde_json::json!(false)),
    ] {
        assert_eq!(read[name], value, "{name}");
    }
}

#[test]
fn the_unit_runs_the_compositor_as_the_account_and_the_browser_in_it() {
    let unit = text(&build(&kiosk(""), &Recording::default()), UNIT);
    for line in [
        "ExecStart=/usr/bin/env XDG_RUNTIME_DIR=/run/atomos-kiosk /usr/bin/weston \
         --config=/etc/xdg/weston/weston.ini -- /usr/lib/chromium/chromium --kiosk \
         --ozone-platform=wayland",
        " --disable-features=NetworkTimeServiceQuerying ",
        " https://intranet.example.com/lobby\n",
        "Type=notify\n",
        "Restart=always\n",
        "User=kiosk\n",
        "PAMName=atomos-kiosk\n",
        "TTYPath=/dev/tty1\n",
        "Environment=HOME=/var/lib/atomos-kiosk\n",
        "Environment=XDG_SESSION_CLASS=user\n",
        "Environment=XDG_SESSION_TYPE=wayland\n",
        "StateDirectory=atomos-kiosk\n",
        "RuntimeDirectory=atomos-kiosk\n",
        "Wants=network-online.target\n",
        "RestrictNamespaces=user pid net\n",
        "SystemCallFilter=chroot\n",
        "DeviceAllow=/dev/tty1 rw\n",
        "WantedBy=multi-user.target\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(
        !unit.contains("/usr/bin/chromium"),
        "not Debian's wrapper, which turns background networking back on: {unit}"
    );
    assert!(
        !unit.contains("renderD128"),
        "no graphics card named: {unit}"
    );
    assert!(
        !unit.contains("--no-sandbox"),
        "Chromium keeps its own sandbox: {unit}"
    );

    let drawn = text(
        &build(&kiosk("drivers: [intel_graphics]\n"), &Recording::default()),
        UNIT,
    );
    assert!(
        drawn.contains("DeviceAllow=/dev/dri/renderD128 rw\n"),
        "{drawn}"
    );
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::{Build, Module as _, Step};

    let sandbox = Recording::default();
    let mut image = base::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::Written::default(),
    };
    let Err(error) =
        atomos_modules::kiosk::Kiosk.run(&Step::new("kiosk", "show nothing"), &mut build)
    else {
        panic!("a step that does not say what to show should be refused");
    };
    assert!(error.to_string().contains("no user"), "{error}");
}

#[test]
fn a_page_goes_nowhere_but_its_own_origin_and_the_ones_allowed() {
    let only_its_own = text(&build(&kiosk(""), &Recording::default()), POLICY);
    let read: serde_json::Value = serde_json::from_str(&only_its_own).expect("JSON");
    assert_eq!(read["URLBlocklist"], serde_json::json!(["*"]));
    assert_eq!(
        read["URLAllowlist"],
        serde_json::json!(["https://.intranet.example.com:443"]),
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
    let read: serde_json::Value = serde_json::from_str(&allowed).expect("JSON");
    assert_eq!(
        read["URLAllowlist"],
        serde_json::json!([
            "https://.intranet.example.com:443",
            "https://.cdn.example.com:443",
            "http://.10.0.2.2:8080"
        ])
    );
}

/// A kiosk that shows an application instead of a page.
fn application(rest: &str) -> String {
    format!(
        "name: lobby\nusers:\n  - name: kiosk\n    service: true\nkiosk:\n  user: \
         kiosk\n  command: [/usr/bin/foot, --fullscreen]\n{rest}"
    )
}

#[test]
fn an_application_runs_in_weston_as_the_account_with_no_browser_anywhere() {
    let sandbox = Recording::default();
    let image = build(&application(""), &sandbox);
    let unit = text(&image, UNIT);
    for line in [
        "ExecStart=/usr/bin/env XDG_RUNTIME_DIR=/run/atomos-kiosk /usr/bin/weston \
         --config=/etc/xdg/weston/weston.ini -- /usr/bin/foot --fullscreen\n",
        "Type=notify\n",
        "User=kiosk\n",
        "Description=The kiosk, showing /usr/bin/foot\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(
        unit.contains("MemoryDenyWriteExecute=yes\n") && !unit.contains("SystemCallFilter=chroot"),
        "no browser, so none of a browser's exceptions:\n{unit}"
    );
    assert!(!image.exists(POLICY), "and no browser policy");
    let asked = sandbox.asked.lock().expect("ours");
    assert!(asked.iter().any(|word| word == "weston"), "{asked:?}");
    assert!(!asked.iter().any(|word| word == "chromium"), "{asked:?}");
}

#[test]
fn an_application_on_the_console_draws_in_text_with_no_compositor() {
    let sandbox = Recording::default();
    let image = build(
        &application("  display: console\n")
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
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(!image.exists(WESTON), "no compositor's configuration");
    let asked = sandbox.asked.lock().expect("ours");
    assert!(!asked.iter().any(|word| word == "weston"), "{asked:?}");
    assert!(
        asked.iter().any(|word| word == "libpam-systemd"),
        "{asked:?}"
    );
}

#[test]
fn a_kiosk_that_waits_for_its_service_waits() {
    let waiting = text(
        &build(
            &kiosk(
                "services:\n  - name: dashboard\n    description: The dashboard\n    command: \
                 /usr/bin/dashboard\n    isolated: true\n",
            )
            .replace(
                "  url: https://intranet.example.com/lobby\n",
                "  url: http://localhost:8080/\n  service: dashboard\n",
            ),
            &Recording::default(),
        ),
        UNIT,
    );
    assert!(
        waiting.contains("Wants=network-online.target dashboard.service\n")
            && waiting.contains("After=network-online.target dashboard.service"),
        "{waiting}"
    );
}
