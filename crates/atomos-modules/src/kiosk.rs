// SPDX-License-Identifier: Apache-2.0

//! `kiosk` — one page on the machine's screen, as one account (Q-109).
//!
//! **Weston**, in its kiosk shell, runs from a unit of atomos's as the account
//! the block names, in a login session on the first console; in it **Chromium**,
//! in kiosk mode, shows the page. Weston starts Chromium itself and stops when
//! Chromium does, so a browser that exits is a unit that restarts rather than
//! an empty screen.
//!
//! ## What this module decides, and no configuration can
//!
//! - **Wayland, and no X server** (§12c): Weston's own X support is switched
//!   off, and nothing installed here brings one.
//! - **The first console.** logind hands a session the screen only while its
//!   console is the one in front, and nothing would switch to another; its
//!   getty makes way.
//! - **Nothing that wanders off.** The screen never blanks and never locks;
//!   Chromium has no developer tools, downloads, sign-in, sync, password
//!   manager, extensions, printing, camera, microphone or screen capture, and
//!   asks nobody anything on its own -- no safe-browsing lookups, no
//!   translation, no suggestions, no metrics, no component updates. Debian's
//!   wrapper script is not used: it turns background networking back on.
//! - **Confined as far as a browser goes**: the baseline every unit of atomos's
//!   carries, with the one case a browser is ([`systemd::Exception::Browser`]).
//!   It reaches the network, writes its profile in a state directory of its
//!   own, opens the graphics card's render node when `drivers` names one, and
//!   holds no other device: the screen and the input are logind's to hand over.
//!
//! ## What it takes from where it already lives
//!
//! The keyboard is the machine's (`system.keyboard`), written into Weston's
//! configuration, and the language is the machine's locale, which every
//! service starts with -- and which decides whether Chromium needs its other
//! languages installed. Neither is a field of the block's own (§11c).

use std::collections::BTreeMap;

use atomos_config::Config;
use atomos_config::schema::at;
use atomos_config::schema::kiosk::UNIT;
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::apt::{self, Request};
use crate::systemd::{self, Device, Exception, Kind, Network, Restart, Service, Session, User};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "kiosk";

/// The compositor, the browser, and what opens a login session in logind.
pub(crate) const PACKAGES: &[&str] = &["weston", "chromium", "libpam-systemd"];

/// Chromium in every language but American English, which it carries itself:
/// a hundred megabytes, so only on a machine whose locale is another.
const LANGUAGES: &str = "chromium-l10n";

/// The PAM service the session is opened through, and its file.
const PAM: &str = "atomos-kiosk";

/// Where it is.
const PAM_FILE: &str = "/etc/pam.d/atomos-kiosk";

/// Weston's configuration, passed to it by name so that nothing in a home
/// directory can stand in for it.
const WESTON: &str = "/etc/xdg/weston/weston.ini";

/// Chromium's policy: what Debian's build reads as the administrator's.
const POLICY: &str = "/etc/chromium/policies/managed/atomos-kiosk.json";

/// Where Chromium keeps its profile: a state directory of the unit's, which is
/// memory on a machine that keeps nothing (Q-093).
const STATE: &str = "atomos-kiosk";

/// The console the session is on.
const CONSOLE: u8 = 1;

/// The browser itself, not Debian's wrapper around it.
const CHROMIUM: &str = "/usr/lib/chromium/chromium";

/// What Chromium is started with, each because of something.
const CHROMIUM_FLAGS: &[&str] = &[
    // The page, the whole screen, and nothing around it.
    "--kiosk",
    // Weston's Wayland, never an X server.
    "--ozone-platform=wayland",
    // No first-run page, no question about the default browser, no dialog
    // about a crash before: there is nobody to answer them.
    "--no-first-run",
    "--no-default-browser-check",
    "--noerrdialogs",
    // Asks nobody anything on its own, and fetches no components.
    "--disable-background-networking",
    "--disable-component-update",
    // No keyring daemon to keep passwords in, and none to keep.
    "--password-store=basic",
];

/// Chromium's policy, as the administrator's: a JSON object, one policy a line.
const POLICIES: &[(&str, &str)] = &[
    ("BrowserSignin", "0"),
    ("SyncDisabled", "true"),
    ("DeveloperToolsAvailability", "2"),
    ("DownloadRestrictions", "3"),
    ("AllowFileSelectionDialogs", "false"),
    ("PasswordManagerEnabled", "false"),
    ("AutofillAddressEnabled", "false"),
    ("AutofillCreditCardEnabled", "false"),
    ("ExtensionInstallBlocklist", "[\"*\"]"),
    ("PrintingEnabled", "false"),
    ("IncognitoModeAvailability", "1"),
    ("BrowserGuestModeEnabled", "false"),
    ("BrowserAddPersonEnabled", "false"),
    ("DefaultBrowserSettingEnabled", "false"),
    ("BackgroundModeEnabled", "false"),
    ("VideoCaptureAllowed", "false"),
    ("AudioCaptureAllowed", "false"),
    ("ScreenCaptureAllowed", "false"),
    ("DefaultNotificationsSetting", "2"),
    ("DefaultGeolocationSetting", "2"),
    ("MetricsReportingEnabled", "false"),
    ("SafeBrowsingProtectionLevel", "0"),
    ("SearchSuggestEnabled", "false"),
    ("AlternateErrorPagesEnabled", "false"),
    ("NetworkPredictionOptions", "2"),
    ("TranslateEnabled", "false"),
    ("SpellcheckEnabled", "false"),
];

/// The module.
#[derive(Debug)]
pub struct Kiosk;

impl Module for Kiosk {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(kiosk) = &config.kiosk else {
            return Ok(Vec::new());
        };
        let keyboard = config
            .system
            .as_ref()
            .map_or(atomos_config::schema::DEFAULT_KEYBOARD, |system| {
                system.keyboard_or_default()
            });
        let graphics = atomos_config::schema::drivers::chosen(&config.drivers)
            .into_iter()
            .any(atomos_config::schema::Driver::is_graphics);
        let locale = config
            .system
            .as_ref()
            .map_or(atomos_config::schema::DEFAULT_LOCALE, |system| {
                system.locale_or_default()
            });
        let packages = installed(locale);
        Ok(vec![
            apt::installing(
                Step::new(
                    ID,
                    format!(
                        "Configure kiosk session: {} as {}",
                        kiosk.url.value, kiosk.user.value
                    ),
                ),
                packages.iter().copied(),
            )
            .declared("kiosk.url", at(&kiosk.url))
            .with("user", kiosk.user.value.as_str())
            .with("url", kiosk.url.value.as_str())
            .with("keyboard", keyboard)
            .with("graphics", if graphics { "yes" } else { "no" })
            .with("packages", packages.join(" ")),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let input = |name: &str| {
            step.inputs.get(name).ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!("a step with no {name} in it, which the planner does not produce"),
            })
        };
        let (user, url, keyboard) = (input("user")?, input("url")?, input("keyboard")?);
        let graphics = input("graphics")? == "yes";

        apt::install(
            build,
            &Request {
                packages: input("packages")?.split(' ').map(str::to_owned).collect(),
            },
        )?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: PAM_FILE.to_owned(),
                contents: session(),
                because: "the session the kiosk runs in (kiosk.user)".to_owned(),
            },
        )?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: WESTON.to_owned(),
                contents: weston(keyboard),
                because: "the kiosk's compositor, on the machine's keyboard (system.keyboard)"
                    .to_owned(),
            },
        )?;
        // JSON has no comments, so the file is the policy and nothing else.
        systemfile::install_value(
            build.image,
            &SystemFile {
                path: POLICY.to_owned(),
                contents: policy(),
                because: "what the kiosk's browser may do".to_owned(),
            },
        )?;
        systemd::install(build.image, &unit(user, url, graphics))
    }
}

/// What a kiosk installs on a machine with this locale: its languages too,
/// unless the locale is American English or no language at all.
fn installed(locale: &str) -> Vec<&'static str> {
    let name = locale.split(['.', '@']).next().unwrap_or_default();
    let mut packages = PACKAGES.to_vec();
    if !matches!(name, "C" | "POSIX" | "en_US") {
        packages.push(LANGUAGES);
    }
    packages
}

/// The PAM service: the account checked as `login` checks it, and a session
/// logind knows about -- which is what gives it the screen. Nothing asks for a
/// password: systemd opens the session, and nobody types into it.
fn session() -> String {
    "account  required  pam_unix.so\n\
     session  required  pam_unix.so\n\
     session  required  pam_systemd.so\n"
        .to_owned()
}

/// Weston's configuration: the kiosk shell, no X, a screen that never blanks,
/// the machine's keyboard, and telling systemd when it is up.
fn weston(keyboard: &str) -> String {
    format!(
        "[core]\n\
         shell=kiosk\n\
         xwayland=false\n\
         idle-time=0\n\
         require-input=false\n\
         modules=systemd-notify.so\n\
         \n\
         [keyboard]\n\
         keymap_model=pc105\n\
         keymap_layout={keyboard}\n"
    )
}

/// The policy, one line each, in a fixed order.
fn policy() -> String {
    let lines: Vec<String> = POLICIES
        .iter()
        .map(|(name, value)| format!("  \"{name}\": {value}"))
        .collect();
    format!("{{\n{}\n}}\n", lines.join(",\n"))
}

/// The unit: Weston as the account, in a session on the console, and Chromium
/// in it, showing the page.
fn unit(user: &str, url: &str, graphics: bool) -> Service {
    // The compositor's runtime directory is the unit's own, which systemd
    // makes before the confinement exists. The one logind makes for the
    // session under /run/user comes after it, and inside the confinement it is
    // not there; and the session's variable for it is set last of all, which
    // is why it is set again here, in front of the compositor.
    let mut start: Vec<String> = [
        "/usr/bin/env",
        &format!("XDG_RUNTIME_DIR=/run/{STATE}"),
        "/usr/bin/weston",
        &format!("--config={WESTON}"),
        "--",
        CHROMIUM,
    ]
    .iter()
    .map(|&word| word.to_owned())
    .collect();
    start.extend(CHROMIUM_FLAGS.iter().map(|&flag| flag.to_owned()));
    start.push(url.to_owned());

    let mut service = Service::new(UNIT, format!("The kiosk, showing {url}"))
        .reaching(Network::Internet)
        .excepted(Exception::Browser)
        .wanted_by("multi-user.target");
    service.start = start;
    service.kind = Kind::Notify;
    service.user = User::Fixed(user.to_owned());
    service.restart = Restart::Always;
    service.session = Some(Session {
        pam: PAM.to_owned(),
        console: CONSOLE,
    });
    service.directories.state.push(STATE.to_owned());
    service.directories.runtime.push(STATE.to_owned());
    service.environment = BTreeMap::from([
        // The account has no home: the profile lives in the state directory.
        ("HOME".to_owned(), format!("/var/lib/{STATE}")),
        ("XDG_SESSION_TYPE".to_owned(), "wayland".to_owned()),
        // A session on the seat. logind starts the account's own service
        // manager beside one, as it does for every class that can hold the
        // screen, and nothing here runs in it.
        ("XDG_SESSION_CLASS".to_owned(), "user".to_owned()),
    ]);
    // The page may be on the network the machine joins.
    service.wants.push("network-online.target".to_owned());
    service.after.push("network-online.target".to_owned());
    if graphics {
        service.devices.push(Device::GraphicsCompute);
    }
    service
}
