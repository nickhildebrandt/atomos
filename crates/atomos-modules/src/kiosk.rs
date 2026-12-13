// SPDX-License-Identifier: Apache-2.0

//! `kiosk` — one thing on the machine's screen, as one account (Q-109, Q-113).
//!
//! **A page**: **Weston**, in its kiosk shell, runs from a unit of atomos's as
//! the account the block names, in a login session on the first console; in
//! it **Chromium**, in kiosk mode, shows the page and goes nowhere but its
//! origin and the ones `allow` lists. **An application**: Weston again, with
//! the command in it instead of the browser -- or, on `display: console`, the
//! command alone on the first console, drawing in text. Weston starts what it
//! shows itself and stops when it does, so a program that exits is a unit
//! that restarts rather than an empty screen. A kiosk that needs root runs as
//! root, and the build says so every time.
//!
//! ## What this module decides, and no configuration can
//!
//! - **Wayland, and no X server** (§12c): Weston's own X support is switched
//!   off, and nothing installed here brings one. An application shown in
//!   Weston speaks Wayland.
//! - **The first console.** logind hands a session the screen only while its
//!   console is the one in front, and nothing would switch to another; its
//!   getty makes way.
//! - **Nothing that wanders off.** The screen never blanks and never locks;
//!   Chromium has no developer tools, downloads, sign-in, sync, password
//!   manager, extensions, printing, camera, microphone or screen capture,
//!   puts no device chooser and no Cast dialog in front of whoever walks past,
//!   lets nobody past a certificate warning, asks nobody anything on its own
//!   that a switch or a policy can stop -- no safe-browsing lookups, no
//!   translation, no suggestions, no metrics, no component updates, no time
//!   from Google -- and is refused every address but its page's origin and
//!   the allowed ones, by the managed policy it ships with. Debian's wrapper
//!   script is not used: it turns background networking back on.
//! - **Confined as far as it goes**: the baseline every unit of atomos's
//!   carries, and for a browser the one case it is
//!   ([`systemd::Exception::Browser`]). It reaches the network, writes in a
//!   state directory of its own, opens the graphics card's render node when
//!   `drivers` names one, and holds no other device: the screen and the input
//!   are logind's to hand over.
//! - **Waits for the network**, which a page is shown from.
//!
//! ## What it takes from where it already lives
//!
//! The keyboard is the machine's (`system.keyboard`), written into Weston's
//! configuration, and the language is the machine's locale, which every
//! service starts with -- and which decides whether Chromium needs its other
//! languages installed. Neither is a field of the block's own (§11c).

use std::collections::BTreeMap;

use atomos_config::schema::kiosk::{Display, Listed, UNIT};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd::{self, Device, Exception, Kind, Network, Restart, Service, Session, User};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "kiosk";

/// The compositor, for a kiosk on Weston.
const COMPOSITOR: &str = "weston";

/// The browser, for a kiosk that shows a page.
const BROWSER: &str = "chromium";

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

/// What the state directory may hold, as a share of the memory: a file
/// system of its own, like every other writer's in memory (Q-229). The
/// browser sizes its cache to what it finds there.
const STATE_SHARE: u8 = 10;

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
    // Nor the time from Google, which the first switch leaves on
    // (measurement 0042).
    "--disable-features=NetworkTimeServiceQuerying",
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
    // Cut to atomos (§12e, the module's page): no device chooser and no Cast
    // dialog in front of whoever walks past, no way past a certificate
    // warning, and nothing more sent to Google.
    ("DefaultWebUsbGuardSetting", "2"),
    ("DefaultSerialGuardSetting", "2"),
    ("DefaultWebHidGuardSetting", "2"),
    ("DefaultWebBluetoothGuardSetting", "2"),
    ("EnableMediaRouter", "false"),
    ("SSLErrorOverrideAllowed", "false"),
    ("UserFeedbackAllowed", "false"),
    ("UrlKeyedAnonymizedDataCollectionEnabled", "false"),
    ("DomainReliabilityAllowed", "false"),
    ("WebRtcEventLogCollectionAllowed", "false"),
    ("WebRtcTextLogCollectionAllowed", "false"),
    ("ComponentUpdatesEnabled", "false"),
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
        // After the memory module, whose package opens the kiosk's session.
        &[systemfile::ID, systemd::ID, apt::ID, crate::memory::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(kiosk) = &config.kiosk else {
            return Ok(Vec::new());
        };
        let kiosk = &kiosk.value;
        // A kiosk with no account is refused before any module runs.
        let Some(account) = kiosk.account() else {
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
            .any(atomos_config::schema::drivers::Driver::is_graphics);
        let locale = config
            .system
            .as_ref()
            .map_or(atomos_config::schema::DEFAULT_LOCALE, |system| {
                system.locale_or_default()
            });
        let display = kiosk.display_or_default();
        let packages = installed(locale, display, kiosk.url.is_some());
        let (shows, declared, summary) = match (&kiosk.url, &kiosk.command) {
            (Some(url), _) => (
                format!("{PAGE}{}", url.value),
                ("kiosk.url", at(url)),
                url.value.clone(),
            ),
            (None, Some(command)) => (
                format!("{COMMAND}{}", command.value.join("\n")),
                ("kiosk.command", at(command)),
                command.value.join(" "),
            ),
            (None, None) => return Ok(Vec::new()),
        };
        // Where the page may go, as Chromium's filters write it: entry for
        // entry, the browser's precedence being the list's (Q-153, Q-194).
        // Where an allowing entry and a denying one are the same, the list
        // denies and the browser would allow, so the allowing one is left
        // out: nothing else says as much as either.
        //
        // And an `http` entry is plain HTTP to its host: Chromium upgrades a
        // page to `https` of its own accord, which nothing allowed, and shows
        // the refusal instead -- unless the host is one it is told not to.
        let (allowed, denied, plain): (Vec<String>, Vec<String>, Vec<String>) =
            atomos_config::schema::kiosk::Rules::of(kiosk).map_or_else(Default::default, |rules| {
                let denied: Vec<String> = rules.deny.iter().map(Listed::as_filter).collect();
                let allowed = rules
                    .allow
                    .iter()
                    .map(Listed::as_filter)
                    .filter(|filter| !denied.contains(filter))
                    .collect();
                let mut plain: Vec<String> = rules
                    .allow
                    .iter()
                    .filter(|entry| entry.scheme == "http")
                    .map(Listed::as_plain_host)
                    .collect();
                plain.sort();
                plain.dedup();
                (allowed, denied, plain)
            });
        let presented = Shown::said(account, &shows, display == Display::Console, graphics);
        let step = Step::new(
            ID,
            format!("Configure kiosk session: {summary} as {account}"),
            crate::limits::INSTALLS,
        );
        // A kiosk that installs a package runs dpkg, which can write anywhere;
        // one that installs nothing of its own -- an application on the
        // console, whose program the configuration's `packages` bring --
        // runs no program, and says where it writes (Q-106).
        let step = if packages.is_empty() {
            step
        } else {
            apt::installing(step, packages.iter().copied())
        };
        let step = written(&presented)
            .into_iter()
            .fold(step, Step::writes)
            .declared(declared.0, declared.1)
            .with("user", account)
            .with("shows", shows)
            .with(
                "display",
                match display {
                    Display::Weston => "weston",
                    Display::Console => "console",
                },
            )
            .with("allowed", allowed.join(" "))
            .with("denied", denied.join(" "))
            .with("plain", plain.join(" "))
            .with("keyboard", keyboard)
            .with("graphics", if graphics { "yes" } else { "no" })
            // Into the key: what it installs follows the locale, which is
            // no input of its own. The run installs what the step declared.
            .with("packages", packages.join(" "));
        Ok(vec![step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let input = |name: &str| {
            step.inputs.get(name).ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!("a step with no {name} in it, which the planner does not produce"),
            })
        };
        let (user, said, keyboard) = (input("user")?, input("shows")?, input("keyboard")?);
        let shown = Shown::said(
            user,
            said,
            input("display")? == "console",
            input("graphics")? == "yes",
        );

        apt::install(build, &Request::declared(step)?)?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: PAM_FILE.to_owned(),
                contents: session(),
                because: "the session the kiosk runs in (kiosk.user)".to_owned(),
            },
        )?;
        if !shown.text {
            systemfile::install(
                build.image,
                &SystemFile {
                    path: WESTON.to_owned(),
                    contents: weston(keyboard),
                    because: "the kiosk's compositor, on the machine's keyboard (system.keyboard)"
                        .to_owned(),
                },
            )?;
        }
        if let What::Page(_) = shown.what {
            let allowed: Vec<&str> = input("allowed")?.split_whitespace().collect();
            let denied: Vec<&str> = input("denied")?.split_whitespace().collect();
            let plain: Vec<&str> = input("plain")?.split_whitespace().collect();
            // JSON has no comments, so the file is the policy and nothing else.
            systemfile::install_value(
                build.image,
                &SystemFile {
                    path: POLICY.to_owned(),
                    contents: policy(&allowed, &denied, &plain),
                    because: "what the kiosk's browser may do, and where it may go".to_owned(),
                },
            )?;
        }
        systemd::in_memory(
            build.image,
            &format!("/var/lib/{STATE}"),
            STATE_SHARE,
            "What the kiosk keeps, in memory of its own: a tenth of it",
        )?;
        systemd::install(build.image, &unit(&shown))
    }
}

/// How a step says what the kiosk shows: `page:` and the address, or
/// `command:` and its words, a line each.
const PAGE: &str = "page:";
const COMMAND: &str = "command:";

/// What a kiosk shows, as its step says it.
enum What<'a> {
    /// A web page, by its address.
    Page(&'a str),
    /// An application, by its words.
    Application(Vec<&'a str>),
}

/// Everything the unit is made from.
struct Shown<'a> {
    user: &'a str,
    what: What<'a>,
    /// On the console, in text, rather than in Weston.
    text: bool,
    graphics: bool,
}

impl<'a> Shown<'a> {
    /// What a step says the kiosk shows -- `shows`, [`PAGE`] or [`COMMAND`]
    /// and what follows -- as `user`, in text or in Weston.
    fn said(user: &'a str, shows: &'a str, text: bool, graphics: bool) -> Self {
        let what = if let Some(url) = shows.strip_prefix(PAGE) {
            What::Page(url)
        } else {
            What::Application(
                shows
                    .strip_prefix(COMMAND)
                    .unwrap_or_default()
                    .split('\n')
                    .collect(),
            )
        };
        Self {
            user,
            what,
            text,
            graphics,
        }
    }
}

/// Every place the step writes, the packages it installs aside: the session's
/// PAM service, the compositor's configuration on Weston, the browser's
/// policy for a page, the state's memory, and the unit.
fn written(shown: &Shown<'_>) -> Vec<Place> {
    let mut places = vec![Place::path(PAM_FILE)];
    if !shown.text {
        places.push(Place::path(WESTON));
    }
    if let What::Page(_) = shown.what {
        places.push(Place::path(POLICY));
    }
    places.extend(systemd::written_in_memory(&format!("/var/lib/{STATE}")));
    places.extend(systemd::written_by(&unit(shown)));
    places
}

/// What a kiosk installs: a session always, the compositor on Weston, and for
/// a page the browser -- with its languages, on a machine whose locale is
/// neither American English nor no language at all.
fn installed(locale: &str, display: Display, page: bool) -> Vec<&'static str> {
    // What opens its session in logind, `libpam-systemd`, is every image's:
    // the memory module installs it for every login (Q-229).
    let mut packages = Vec::new();
    if display == Display::Weston {
        packages.push(COMPOSITOR);
    }
    if page {
        packages.push(BROWSER);
        let name = locale.split(['.', '@']).next().unwrap_or_default();
        if !matches!(name, "C" | "POSIX" | "en_US") {
            packages.push(LANGUAGES);
        }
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

/// The policy, one line each, in a fixed order: what the browser may do, and
/// where it may go -- every address refused, but what these filters allow,
/// and not what these deny -- and the hosts it goes to over plain HTTP
/// without upgrading. A filter is an address, which holds no quote or
/// backslash to escape in JSON (the check step held it to RFC 3986).
fn policy(allowed: &[&str], denied: &[&str], plain: &[&str]) -> String {
    let quoted = |filters: &[&str]| -> Vec<String> {
        filters
            .iter()
            .map(|filter| format!("\"{filter}\""))
            .collect()
    };
    let mut lines: Vec<String> = POLICIES
        .iter()
        .map(|(name, value)| format!("  \"{name}\": {value}"))
        .collect();
    let blocked: Vec<String> = std::iter::once("\"*\"".to_owned())
        .chain(quoted(denied))
        .collect();
    lines.push(format!("  \"URLBlocklist\": [{}]", blocked.join(", ")));
    lines.push(format!(
        "  \"URLAllowlist\": [{}]",
        quoted(allowed).join(", ")
    ));
    lines.push(format!(
        "  \"HttpAllowlist\": [{}]",
        quoted(plain).join(", ")
    ));
    format!("{{\n{}\n}}\n", lines.join(",\n"))
}

/// The unit: what the kiosk shows, as its account, in a session on the
/// console -- in Weston, or on the console itself.
fn unit(shown: &Shown<'_>) -> Service {
    // What is started: the browser and the page, or the command.
    let program: Vec<String> = match &shown.what {
        What::Page(url) => std::iter::once(CHROMIUM)
            .chain(CHROMIUM_FLAGS.iter().copied())
            .chain(std::iter::once(*url))
            .map(str::to_owned)
            .collect(),
        What::Application(words) => words.iter().map(|&word| word.to_owned()).collect(),
    };
    // The compositor's runtime directory is the unit's own, which systemd
    // makes before the confinement exists. The one logind makes for the
    // session under /run/user comes after it, and inside the confinement it is
    // not there; and the session's variable for it is set last of all, which
    // is why it is set again here, in front of the compositor.
    let start: Vec<String> = if shown.text {
        program
    } else {
        [
            "/usr/bin/env",
            &format!("XDG_RUNTIME_DIR=/run/{STATE}"),
            "/usr/bin/weston",
            &format!("--config={WESTON}"),
            "--",
        ]
        .iter()
        .map(|&word| word.to_owned())
        .chain(program)
        .collect()
    };
    let description = match &shown.what {
        What::Page(url) => format!("The kiosk, showing {url}"),
        What::Application(words) => format!(
            "The kiosk, showing {}",
            words.first().copied().unwrap_or_default()
        ),
    };
    let mut service = Service::new(UNIT, description)
        .reaching(Network::Internet)
        .wanted_by("multi-user.target");
    if let What::Page(_) = shown.what {
        service = service.excepted(Exception::Browser);
    }
    service.start = start;
    service.kind = if shown.text {
        Kind::Simple
    } else {
        Kind::Notify
    };
    service.user = User::Fixed(shown.user.to_owned());
    service.restart = Restart::Always;
    service.session = Some(Session {
        pam: PAM.to_owned(),
        console: CONSOLE,
        text: shown.text,
    });
    service.directories.state.push(STATE.to_owned());
    // Not on the layer underneath: the file system of its own it is bounded
    // by is mounted first.
    service.mounts.push(format!("/var/lib/{STATE}"));
    service.directories.runtime.push(STATE.to_owned());
    service.environment = BTreeMap::from([
        // The account has no home: what it keeps lives in the state directory.
        ("HOME".to_owned(), format!("/var/lib/{STATE}")),
        // A session on the seat. logind starts the account's own service
        // manager beside one, as it does for every class that can hold the
        // screen, and nothing here runs in it.
        ("XDG_SESSION_CLASS".to_owned(), "user".to_owned()),
        (
            "XDG_SESSION_TYPE".to_owned(),
            if shown.text { "tty" } else { "wayland" }.to_owned(),
        ),
    ]);
    // What it shows may be on the network the machine joins, or served by a
    // service of its own.
    service.wants.push("network-online.target".to_owned());
    service.after.push("network-online.target".to_owned());
    if shown.graphics && !shown.text {
        service.devices.push(Device::GraphicsCompute);
    }
    service
}
