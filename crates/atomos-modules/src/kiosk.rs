// SPDX-License-Identifier: Apache-2.0

//! `kiosk` — one thing on the machine's screen, as one account (Q-109, Q-113).
//!
//! **A page**: the atomos Desktop's compositor, in its kiosk profile, runs
//! from a unit of atomos's as a service account of its own, in a login
//! session on the first console; beside it, in a unit of its own and as the
//! account the block names, **Chromium**, in kiosk mode, shows the page and
//! goes nowhere but its origin and the ones `allow` lists. **An application**: the compositor
//! again, with the command in the second unit instead of the browser -- or,
//! on `display: text`, the command alone on the first console, drawing in
//! text, in the one unit.
//!
//! The kiosk logs in by its own unit, started at boot, strictly apart from
//! the desktop's session and the greeter: no login daemon, no greeter, no
//! password, nothing a passer-by could type into (the owner, 2026-12-22).
//! The check step refuses a kiosk beside a desktop session, and the build
//! refuses an image that carries its unit beside any other session on a
//! console (`atomos_engine::audit::the_kiosk_logs_in_alone`).
//!
//! ## What this module decides, and no configuration can
//!
//! - **Wayland, and no X server** (§12c): the compositor has no X support,
//!   and nothing installed here brings one. An application shown in it
//!   speaks Wayland.
//! - **The compositor alone, and one client.** No shell, no dock, no top bar,
//!   no notification, no overview, no app of the desktop's: the compositor
//!   serves one socket, in a runtime directory only its own group reaches --
//!   the program's unit is in it -- and one client on it at a time; a second
//!   is refused while the first is connected. The program's windows are full
//!   screen, undecorated, and stay so. The compositor starts no program
//!   (CONTRIBUTING §3): the program's own unit does, bound to the
//!   compositor's, and starts it again with a backoff when it ends -- a
//!   second, growing to ten, never given up
//!   ([`Restart::Persisting`]) -- while the compositor keeps the screen and
//!   says in the journal that the program left and connected again. The
//!   compositor's unit is started again the same way, and by systemd's
//!   watchdog too: its loop tells systemd it is alive every five seconds,
//!   and one silent for ten -- stopped by a signal, or caught in a loop --
//!   is killed and started again.
//! - **Each program its own account** (CONTRIBUTING §12b). The compositor
//!   runs as `atomos-kiosk-screen`, which this module makes; the program
//!   as the account the block names, the first of a PID namespace of its
//!   own: it sees no process but its own, and has neither the right nor a
//!   number to signal the compositor by. The login session is the
//!   compositor's, which logind lets its own account alone end.
//! - **Each its own devices.** The compositor is given the screen and the
//!   input by logind; the program none of them, and the graphics card's
//!   render node alone, where `drivers` names one.
//! - **No way out by keys.** Every key reaches the program: no switch of
//!   the console, no window switcher, no closing shortcut -- but the
//!   administrator's chord, where the block names one, which switches to
//!   the second console -- which carries no login since no image starts
//!   one on any console (D-20261226-1715; roadmap M22.623).
//! - **The first console.** logind hands a session the screen only while its
//!   console is the one in front, and nothing would switch to another; no
//!   console has a getty (D-20261226-1715).
//! - **A screen that never blanks**, unless `blank_after` says how long it
//!   stays lit; the machine's own sleep is `sleep`'s.
//! - **Nothing that wanders off.** Chromium has no developer tools,
//!   downloads, sign-in, sync, password manager, extensions, printing,
//!   camera, microphone or screen capture, puts no device chooser and no
//!   Cast dialog in front of whoever walks past, lets nobody past a
//!   certificate warning, asks nobody anything on its own that a switch or a
//!   policy can stop -- no safe-browsing lookups, no translation, no
//!   suggestions, no metrics, no component updates, no time from Google --
//!   and is refused every address but its page's origin and the allowed
//!   ones, by the managed policy it ships with. Debian's wrapper script is
//!   not used: it turns background networking back on.
//! - **Confined as far as it goes**: the baseline every unit of atomos's
//!   carries, and for a browser the one case it is
//!   ([`atomos_program_manifest::Exception::Browser`]). It reaches the network, writes in a
//!   state directory of its own -- in memory of its own, rebuilt at every
//!   start (decision 0094) -- opens the graphics card's render node when
//!   `drivers` names one, and holds no other device: the screen and the input
//!   are logind's to hand the compositor. The compositor reaches no network.
//! - **The program waits for the network**, which a page is shown from.
//!
//! ## What it takes from where it already lives
//!
//! The keyboard is the machine's (`keyboard`), which the compositor reads
//! from `/etc/default/keyboard`, and the language is the machine's locale,
//! which every service starts with -- and which decides whether Chromium
//! needs its other languages installed. Neither is a field of the block's
//! own (§11c).

use std::collections::BTreeMap;

use atomos_config::memory::Shares;
use atomos_config::schema::desktop::compositor_watchdog_span;
use atomos_config::schema::devices::Device as Word;
use atomos_config::schema::kiosk::{Display, Listed, PROGRAM_UNIT, SCREEN_ACCOUNT, STATE, UNIT};
use atomos_config::schema::{Config, at};
use atomos_config::seat::SeatSession;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Exception, GroupAccess, Kind, Memory, Network, Pids, ProgramManifest, RUNTIME_DIRECTORY,
    Recovery, Restart, SESSION_CLASS, SESSION_TYPE, SOFTWARE_RASTERISER, Screen, Session, Slice,
    Stopped, User, Variable, WAYLAND_DISPLAY,
};

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{self, Service, Stage};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("kiosk");

/// The PAM service the session is opened through, and its file.
const PAM: &str = "atomos-kiosk";

/// Where it is.
const PAM_FILE: &str = "/etc/pam.d/atomos-kiosk";

/// Chromium's policy: what Debian's build reads as the administrator's.
const POLICY: &str = "/etc/chromium/policies/managed/atomos-kiosk.json";

/// What the state directory may hold, as a share of the memory: a file
/// system of its own, like every other writer's in memory (Q-229). The
/// browser sizes its cache to what it finds there.
///
/// In memory on every machine, a pool or none: the state model has it
/// rebuilt (decision 0094, `atomos_config::state::REBUILT`), so that every
/// start shows the page from a clean profile and nothing a passer-by left in
/// the browser outlives it.
const STATE_SHARE: u8 = 10;

/// The console the session is on.
const CONSOLE: u8 = 1;

/// The tasks the kiosk's program may have: a browser's processes and their
/// threads, which grow with the machine's processors, and room -- a bound
/// a fork bomb in it meets (decision 0411 item 8).
const PROGRAM_TASKS: u32 = 1024;

/// The tasks that stay in the group of the kiosk's screen once logind has
/// moved its program into the session's scope: the manager's own process
/// that holds the PAM session, and room.
const SESSION_TASKS: u32 = 16;

/// The waits before a unit starts the kiosk's program or its compositor
/// again: a second, growing to ten in four steps, and never given up.
///
/// Ten seconds at the longest, because systemd counts a unit's restarts for
/// as long as it is not stopped, never from its last stable run: measured
/// 2026-12-22 on systemd 257.13, a unit whose fifth run lasted 34 s and
/// ended alone was started again after the longest wait, and every time
/// after. Once a kiosk has ended a few times in its life, every later end
/// waits the longest -- a screen empty for ten seconds, not a minute --
/// while a crash loop still starts the program no more than once in ten.
const RECOVERY: Recovery = Recovery {
    first: "1s",
    steps: 4,
    last: "10s",
};

/// The browser itself, not Debian's wrapper around it: the program its
/// refusals by design are declared of ([`atomos_program_manifest::Borne`]).
const CHROMIUM: &str = atomos_program_manifest::BROWSER_PROGRAM;

/// The compositor's socket in its runtime directory, which the program is
/// told of.
const SOCKET: &str = "wayland-0";

/// What Chromium is started with, each because of something.
const CHROMIUM_FLAGS: &[&str] = &[
    // The page, the whole screen, and nothing around it.
    "--kiosk",
    // The compositor's Wayland, never an X server.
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
    // A page that could not be loaded loaded again by itself, as the
    // network comes: the kiosk starts without waiting for the network,
    // which the boot would wait for with it, and nobody is there to reload
    // it. Said, not left to the build's default (`embedder_support`'s
    // switch; Debian's Chromium 156 knows it and its opposite).
    "--enable-auto-reload",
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
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // After the accounts, beside which the compositor's own is made, and
        // the conventions it writes through.
        &[systemfile::ID, systemd::ID, apt::ID, account::ID]
    }

    fn same_machine(&self) -> &'static [ModuleId] {
        // The memory module, whose package opens the kiosk's session: no
        // session without it, and its steps come first.
        &[crate::memory::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

/// The step that lays the faces of every script and colour emoji (the
/// fonts library), for a kiosk on its graphical display on a machine with no
/// desktop, whose session lays them: a page or a program shows any
/// language, declared by the block at `declared`. None for a kiosk on the
/// console, or beside a desktop.
fn faces_step(config: &Config, declared: atomos_config::error::Location) -> Option<Step> {
    matches!(
        atomos_config::schema::desktop::carried(config),
        Some(atomos_config::schema::desktop::Carried::Compositor)
    )
    .then(|| crate::fonts::faces_step(ID, "kiosk", declared, crate::fonts::Shown::Screen))
}

impl Legacy for Kiosk {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(block) = &config.kiosk else {
            return Ok(Vec::new());
        };
        let kiosk = &block.value;
        let account = kiosk.account();
        let uid = planned_id(config, account)?;
        let graphics = atomos_config::schema::hardware::chosen(&config.hardware)
            .into_iter()
            .any(atomos_config::schema::hardware::Hardware::is_graphics);
        let display = kiosk.shown_on();
        let packages = installed(display, kiosk.url.is_some());
        let (shows, declared, summary) = match (&kiosk.url, &kiosk.command) {
            (Some(url), _) => (
                format!("{PAGE}{}", url.value.as_written()),
                ("kiosk.url", at(url)),
                url.value.to_string(),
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
        // What a graphical kiosk's compositor is told beyond what it shows,
        // each into the step, so that a change of either is a change of the
        // plan: the administrator's chord as the compositor reads it, and
        // how many seconds the screen stays lit.
        let key = kiosk
            .administrator_key
            .as_ref()
            .map_or_else(String::new, |key| key.value.to_string());
        let blank = kiosk
            .blank_after
            .as_ref()
            .map_or_else(String::new, |lit| lit.value.seconds().to_string());
        let presented = Shown::said((account, uid), &shows, display == Display::Text, graphics)
            .on((key.as_str(), blank.as_str()));
        let step = systemd::presets::deciding(Step::new(
            ID,
            format!("Configure kiosk session: {summary} as {account}"),
            crate::limits::INSTALLS,
        ));
        // A kiosk that installs a package runs dpkg, which can write anywhere;
        // one that installs nothing of its own -- an application on the
        // console, whose program the configuration's `packages` bring --
        // runs no program, and says where it writes (Q-106).
        let step = if packages.is_empty() {
            step
        } else {
            apt::installing(step, packages.iter().copied())
        };
        // A graphical kiosk's compositor runs as a service account of its
        // own, made here: the four account files read to choose its ids,
        // and written with its lines.
        let step = if display == Display::Graphical {
            account::DATABASES.iter().fold(step, |step, file| {
                step.reads(Place::path(file)).writes(Place::path(file))
            })
        } else {
            step
        };
        let step = written(&presented)
            .into_iter()
            .fold(step, Step::writes)
            .declared(declared.0, declared.1)
            .with("user", account)
            .with("uid", uid.to_string())
            .with("shows", shows)
            .with(
                "display",
                match display {
                    Display::Graphical => "graphical",
                    Display::Text => "text",
                },
            )
            .with("allowed", allowed.join(" "))
            .with("denied", denied.join(" "))
            .with("plain", plain.join(" "))
            .with("administrator_key", key.clone())
            .with("blank_after", blank.clone())
            .with("graphics", if graphics { "yes" } else { "no" });
        // And the account held to what every login together may hold, once
        // it is made (Q-229, measurement 0193): the kiosk is a seat session.
        let held = crate::memory::held_step(
            ID,
            (account, uid),
            SeatSession::Kiosk(block),
            Shares::of(config),
        );
        // The account's bound last, as the desktop's: it waits for the
        // account, which waits for the install.
        let steps = [Some(step), faces_step(config, at(block)), Some(held)];
        Ok(steps.into_iter().flatten().collect())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if crate::memory::holds(step) {
            return crate::memory::held(build, ID, step);
        }
        if crate::fonts::lays(step) {
            return crate::fonts::laid(build, step);
        }
        let input = |name: &str| {
            step.inputs.get(name).ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!("a step with no {name} in it, which the planner does not produce"),
            })
        };
        let (user, said) = (input("user")?, input("shows")?);
        let uid = input("uid")?
            .parse::<u32>()
            .map_err(|_| Error::Unsupported {
                module: ID,
                problem: "a step whose account's id is no number, which the planner does not \
                          produce"
                    .to_owned(),
            })?;
        let shown = Shown::said(
            (user, uid),
            said,
            input("display")? == "text",
            input("graphics")? == "yes",
        )
        .on((input("administrator_key")?, input("blank_after")?));

        apt::install(build, &Request::declared(step)?)?;
        if !shown.text {
            account::install(
                build.image,
                &Account::service(&atomos_config::accounts::KIOSK_SCREEN),
            )?;
        }
        systemfile::install(
            build.image,
            &SystemFile {
                path: PAM_FILE.to_owned(),
                contents: session(),
                because: "the session the kiosk runs in (kiosk.user)".to_owned(),
            },
        )?;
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
            systemfile::install_value(build.image, &crate::browser::policy())?;
        }
        systemd::in_memory(
            build.image,
            ID,
            &format!("/var/lib/{STATE}"),
            STATE_SHARE,
            "What the kiosk keeps, in memory of its own: a tenth of it",
        )?;
        units(&shown)
            .iter()
            .try_for_each(|unit| systemd::install(build.image, ID, unit))
    }
}

/// The id the plan gives `account`, its entry's alone (Q-125, amended
/// 2026-12-24): the kiosk's, whose slice its program runs in and is held to
/// what every login together may hold.
fn planned_id(config: &Config, account: &str) -> Result<u32, Error> {
    atomos_config::accounts::id_of(&config.users, account).ok_or_else(|| Error::Unsupported {
        module: ID,
        problem: format!(
            "a kiosk as {account:?}, which no account declares: the check step refuses it"
        ),
    })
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
    /// The id the plan gives [`Shown::user`]'s account, whose slice the
    /// program runs in.
    uid: u32,
    what: What<'a>,
    /// On the console, in text, rather than in the compositor.
    text: bool,
    graphics: bool,
    /// The chord that takes an administrator to the second console, as the
    /// compositor reads it.
    administrator_key: Option<String>,
    /// How many seconds the screen stays lit with nobody touching it.
    blank_after: Option<String>,
}

impl<'a> Shown<'a> {
    /// What a step says the kiosk shows -- `shows`, [`PAGE`] or [`COMMAND`]
    /// and what follows -- as `user` of the id `uid`, in text or in the
    /// compositor.
    fn said((user, uid): (&'a str, u32), shows: &'a str, text: bool, graphics: bool) -> Self {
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
            uid,
            what,
            text,
            graphics,
            administrator_key: None,
            blank_after: None,
        }
    }

    /// The same, its screen as a step says it: the chord and the seconds,
    /// each empty where nothing is said.
    fn on<K: AsRef<str>, B: AsRef<str>>(self, (key, blank): (K, B)) -> Self {
        let given = |text: &str| (!text.is_empty()).then(|| text.to_owned());
        Self {
            administrator_key: given(key.as_ref()),
            blank_after: given(blank.as_ref()),
            ..self
        }
    }
}

/// Every place the step writes, the packages it installs aside: the session's
/// PAM service, the browser's policies for a page, the state's memory, and
/// the units.
fn written(shown: &Shown<'_>) -> Vec<Place> {
    let mut places = vec![Place::path(PAM_FILE)];
    if let What::Page(_) = shown.what {
        places.push(Place::path(POLICY));
        places.push(Place::path(crate::browser::POLICY));
    }
    places.extend(
        systemd::written_by_a_mount(&format!("/var/lib/{STATE}"))
            .into_iter()
            .flatten(),
    );
    for unit in units(shown) {
        places.extend(systemd::written_by(&unit));
    }
    places
}

/// What a kiosk installs: on a graphical display what the atomos Desktop's
/// compositor runs on -- the compositor itself is laid by the build, from
/// the desktop's bundle; its faces, the colour emoji among them, the fonts
/// library lays ([`crate::fonts`]) --; and for a page the browser, as every
/// module installs it ([`crate::browser`]).
fn installed(display: Display, page: bool) -> Vec<&'static str> {
    // What opens its session in logind, `libpam-systemd`, is every image's:
    // the memory module installs it for every login (Q-229).
    let mut packages = Vec::new();
    if display == Display::Graphical {
        packages.extend(crate::desktop::COMPOSITOR_PACKAGES);
    }
    if page {
        packages.extend(crate::browser::PACKAGES);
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

/// The units: on the console one, the program in a session on it; on a
/// graphical display two, the compositor in the session and the program
/// beside it, bound to it.
fn units(shown: &Shown<'_>) -> Vec<Service> {
    if shown.text {
        vec![program(shown, UNIT)]
    } else {
        vec![compositor(shown), program(shown, PROGRAM_UNIT)]
    }
}

/// Where the program keeps what it keeps: its state directory, as it has
/// no home.
const HOME: Variable = match Variable::new("HOME") {
    Ok(variable) => variable,
    Err(_) => panic!("HOME is a variable a unit sets"),
};

/// The program's unit, as `name`: what the kiosk shows, as its account --
/// on the console in the kiosk's session, or as a client of the compositor.
fn program(shown: &Shown<'_>, name: &str) -> Service {
    // What is started: the browser and the page, or the command.
    let start: Vec<String> = match &shown.what {
        What::Page(url) => std::iter::once(CHROMIUM)
            .chain(CHROMIUM_FLAGS.iter().copied())
            .chain(std::iter::once(*url))
            .map(str::to_owned)
            .collect(),
        What::Application(words) => words.iter().map(|&word| word.to_owned()).collect(),
    };
    let description = match &shown.what {
        What::Page(url) => format!("The kiosk, showing {url}"),
        What::Application(words) => format!(
            "The kiosk, showing {}",
            words.first().copied().unwrap_or_default()
        ),
    };
    let mut manifest = ProgramManifest::new(name, description).reaching(Network::Internet);
    if let What::Page(_) = shown.what {
        manifest = manifest.excepted(Exception::Browser);
    }
    manifest.start = start;
    manifest.kind = Kind::Simple;
    // Its memory is its account's, which holds what every login together
    // may (Q-229 as amended 2026-12-24); its tasks a browser's processes
    // and their threads, which grow with the machine's processors, and room.
    manifest.limits.memory = Some(Memory::Persons);
    manifest.limits.tasks = Some(PROGRAM_TASKS);
    manifest.user = User::Fixed(shown.user.to_owned());
    manifest.restart = Restart::Persisting(RECOVERY);
    manifest.directories.state.push(STATE.to_owned());
    // The account has no home: what it keeps lives in the state directory.
    let mut environment = BTreeMap::from([(HOME, format!("/var/lib/{STATE}"))]);
    // Its compositor's unit, which starts it once it serves, where it is
    // a client of one.
    let mut compositor = None;
    if shown.text {
        // The session on the console, which is the program's own: logind
        // moves its leader, the program, into the session's scope in its
        // account's slice, where it holds what a login does.
        manifest.session = Some(Session {
            pam: PAM.to_owned(),
            console: CONSOLE,
            screen: Screen::Text,
        });
        manifest.directories.runtime.push(STATE.to_owned());
        environment.extend([
            (SESSION_CLASS, "user".to_owned()),
            (SESSION_TYPE, "tty".to_owned()),
        ]);
    } else {
        // A client of the compositor, by its socket in the compositor's
        // runtime directory -- the compositor's unit's, which this one
        // neither makes nor removes -- as a member of the compositor's
        // account's group, which alone reaches it. Started by the
        // compositor's unit once it serves, and stopped with it.
        compositor = Some(format!("{UNIT}.service"));
        // In its account's slice, not among the services: what the seat
        // shows runs as logins do, counted and bounded with every
        // login's, and held to what every login together may hold (Q-229,
        // measurement 0193; D-20261223-0720-3).
        manifest.slice = Slice::Account(shown.uid);
        manifest.groups.push(SCREEN_ACCOUNT.to_owned());
        // In front of a person, who could lead it astray: it sees no process
        // but its own, and has no number to signal the compositor by. The
        // first of its namespace is given no SIGTERM it has no handler for,
        // so a program that has none is killed five seconds into its stop,
        // which stands between the screen and the next program; one that
        // has one ends in order within them. Debian's 257 may take such a
        // unit's first process for none of its children and then waits only
        // for a unit with other processes beside it, which it signals too:
        // Chromium, whose own processes are, is waited for; a program alone
        // in its unit is killed at once (roadmap M24.79).
        manifest.pids = Pids::Own;
        manifest.stopped = Stopped::WithinSeconds;
        environment.extend([
            (RUNTIME_DIRECTORY, format!("/run/{STATE}")),
            (WAYLAND_DISPLAY, SOCKET.to_owned()),
        ]);
        if let What::Application(_) = shown.what {
            // Where the machine's graphics has no driver of its own, Mesa
            // draws in software, by softpipe: `MemoryDenyWriteExecute`
            // holds an application as it holds the compositor
            // (`SOFTWARE_RASTERISER`). A page's browser compiles its
            // scripts as it runs them, and is excepted from it.
            let (name, value) = SOFTWARE_RASTERISER;
            environment.insert(name, value.to_owned());
        }
        // No device but the render node, where it computes on a card: the
        // console, the card's primary node and the input are the
        // compositor's, from logind. The one vocabulary's `gpu` (Q-193), as
        // a service of the project's is granted it: admitted by the device
        // policy of the unit's own control group, which the program never
        // leaves, as no session takes it to logind's scope; and opened as a
        // member of the group the node is of, as no seat's access is the
        // program's, which runs in no session.
        if shown.graphics {
            let gpu = Word::Gpu.grant();
            manifest.devices.push(gpu.admits);
            manifest
                .groups
                .extend(gpu.groups.iter().map(|group| (*group).to_owned()));
        }
    }
    manifest.environment = environment;
    let mut service = Service::declared(manifest);
    // Not on the layer underneath: the file system of its own it is bounded
    // by is mounted first.
    service.mounts.push(format!("/var/lib/{STATE}"));
    match compositor {
        Some(compositor) => {
            service.bound_to.push(compositor.clone());
            service.after.push(compositor);
        }
        None => {
            service = service.at_boot(
                Stage::MultiUser,
                "what the kiosk shows is on its console from the start",
            );
        }
    }
    // Shown at once, never after the network (`network-online.target`),
    // which `multi-user.target` would wait for with it, and a network that
    // never answers would hold the boot: a page on the network the machine
    // joins is loaded by Chromium once its way is there -- the page of an
    // error it shows meanwhile loaded again by itself as the network comes
    // (`--enable-auto-reload`, [`CHROMIUM_FLAGS`]).
    service
}

/// The compositor's unit: the kiosk's login session on the first console,
/// and in it the atomos Desktop's compositor in its kiosk profile, serving
/// the program's unit, which it starts once it serves.
fn compositor(shown: &Shown<'_>) -> Service {
    // The compositor's runtime directory is the unit's own, which systemd
    // makes before the confinement exists and names to it in
    // `$RUNTIME_DIRECTORY`. The one logind makes for the session under
    // /run/user comes after it, and inside the confinement it is not there.
    let mut start = vec![atomos_programs::COMPOSITOR.path.to_owned()];
    if let Some(key) = &shown.administrator_key {
        start.extend(["--administrator-key".to_owned(), key.clone()]);
    }
    if let Some(seconds) = &shown.blank_after {
        start.extend(["--blank-after".to_owned(), seconds.clone()]);
    }
    start.push("--kiosk".to_owned());
    let mut manifest = ProgramManifest::new(UNIT, "The kiosk's screen, in its own session")
        // No network: the program reaches it by its socket, and udev says
        // over netlink that a screen or a keyboard came or went -- which it
        // says in the machine's own network namespace alone.
        .reaching(Network::Kernel);
    manifest.start = start;
    // Up once it says it serves the screen and its socket; alive while its
    // loop says so.
    manifest.kind = Kind::Notify;
    manifest.watchdog = Some(compositor_watchdog_span());
    // Its memory is its session's, whose scope logind moves its processes
    // into (Q-229); its tasks what stays in its own group: the manager's
    // process that holds the PAM session, and room.
    manifest.limits.memory = Some(Memory::Persons);
    manifest.limits.tasks = Some(SESSION_TASKS);
    // An account of its own, never the program's: the session is its own,
    // which the program can neither end nor signal.
    manifest.user = User::Fixed(SCREEN_ACCOUNT.to_owned());
    manifest.restart = Restart::Persisting(RECOVERY);
    manifest.session = Some(Session {
        pam: PAM.to_owned(),
        console: CONSOLE,
        screen: Screen::NodesFromLogind,
    });
    manifest.directories.runtime.push(STATE.to_owned());
    crate::desktop::compositor_reads(&mut manifest);
    // Its group, the program's, enters the runtime directory to connect to
    // the socket, which the compositor makes the group's to write.
    manifest.directories.group_access = GroupAccess::Connect;
    // Its shader cache is the session's confinement's to say, as the
    // desktop's is (`atomos_program_manifest::MESA_ENVIRONMENT`); the
    // software rasteriser is its own, as a kiosk has no drawing unit: Mesa
    // reads it only where it draws in software, and a card's own driver
    // never does (measurement 0237).
    manifest.environment = [
        // A session on the seat. logind starts the account's own service
        // manager beside one, as it does for every class that can hold the
        // screen, and nothing here runs in it.
        (SESSION_CLASS, "user"),
        (SESSION_TYPE, "wayland"),
        SOFTWARE_RASTERISER,
    ]
    .into_iter()
    .map(|(name, value)| (name, value.to_owned()))
    .collect();
    let mut service = Service::declared(manifest).at_boot(
        Stage::MultiUser,
        "the kiosk's screen is shown from the start",
    );
    service.wants.push(format!("{PROGRAM_UNIT}.service"));
    service
}
