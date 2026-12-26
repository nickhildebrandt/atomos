// SPDX-License-Identifier: Apache-2.0

//! The page in a reader's browser (decision 0314 §5): Chromium, headless,
//! driven over its remote debugging protocol on a pipe -- a message is JSON
//! ended by a NUL byte, written to its descriptor 3 and read from its
//! descriptor 4, as `ci/manual-layout.py` drives it -- opens the page from
//! `file://` as a reader's double click does. Opened so, the page requests
//! nothing but itself; its Content Security Policy reports no violation and
//! its console says nothing; its three faces load and set its text; every
//! part is there with scripts off; it renders the same copied alone into an
//! empty directory; and its script's views, search, filters and switch
//! work, the switch and the reader's preference giving coal's colours.
//! Beside the policy's check stand its breakers -- the page with one byte
//! of its style or of its script changed -- each of which Chromium must
//! report, so that the check is seen to fail where it should (§10).

mod common;

use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions, Permissions};
use std::io::{PipeReader, PipeWriter, Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use atomos_doc_model::Document;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::spawn::Descriptor;
use atomos_syscall::time::Timespec;
use atomos_testkit::run::Spoken;
use atomos_testkit::timeout::Timeout;
use serde_json::{Value, json};
use tempfile::TempDir;

use common::{office, office_with_nothing_applicable};

/// How long Chromium is given to say the next message: a program the test
/// started, running through what it was asked.
const ANSWER_WITHIN: Timeout = Timeout::Start;

/// The body's background in light, mdBook's `--bg` of light, as Chromium
/// computes it.
const WHITE: &str = "rgb(255, 255, 255)";

/// The body's background in dark, mdBook's `--bg` of coal, `hsl(200, 7%,
/// 8%)`, as Chromium computes it: red, green and blue 18.97, 20.88 and
/// 21.83 of 255, rounded.
const COAL: &str = "rgb(19, 21, 22)";

/// The parts of the office's page by their ids: the first page, the
/// document control, the five chapters and the three appendices.
const OFFICE_PARTS: [&str; 10] = [
    "start",
    "control",
    "system-context",
    "risk-analysis",
    "software-inventory",
    "test-evidence",
    "incident-readiness",
    "standards",
    "approval",
    "notices",
];

/// The parts of a page whose model has no part that applies: the first
/// page, the document control and the three appendices.
const FRAME_PARTS: [&str; 5] = ["start", "control", "standards", "approval", "notices"];

/// What a reader's browser has with scripts off: each part's id with
/// whether it is shown, how many elements a view hides, and each control
/// of the script's with whether it is hidden.
const UNSCRIPTED: &str = r#"(ids) => ({
  parts: ids.map((id) => {
    const part = document.getElementById(id);
    return [id, part !== null && getComputedStyle(part).display !== "none" && part.getClientRects().length > 0];
  }),
  hidden: Array.from(document.querySelectorAll("[data-views]"))
    .filter((element) => getComputedStyle(element).display === "none").length,
  controls: Array.from(document.querySelectorAll(".scripted"))
    .map((control) => [control.className, control.hidden && getComputedStyle(control).display === "none"]),
})"#;

/// The view named by the argument chosen in the bar: whether its button is
/// pressed, each element with views as its id, its views and whether it is
/// shown, and each entry of the contents with whether it is shown.
const VIEW: &str = r#"(view) => {
  const button = document.querySelector(`.views button[data-view="${view}"]`);
  button.click();
  return {
    pressed: button.getAttribute("aria-pressed"),
    parts: Array.from(document.querySelectorAll("[data-views]")).map((element) =>
      [element.id, element.getAttribute("data-views").split(" "), getComputedStyle(element).display !== "none"]),
    entries: Array.from(document.querySelectorAll(".contents a"))
      .map((link) => [link.getAttribute("href"), !link.parentNode.hidden]),
  };
}"#;

/// The search's results: whether they are shown, and each result's link
/// with its text.
const RESULTS: &str = r#"(() => {
  const results = document.getElementById("results");
  return {
    shown: !results.hidden && getComputedStyle(results).display !== "none",
    links: Array.from(results.querySelectorAll("a"))
      .map((link) => [link.getAttribute("href"), link.textContent]),
  };
})()"#;

/// The findings' filter by status set to the argument, as a reader chooses
/// it: each row of the findings with its status and whether it is marked
/// filtered and shown.
const STATUS_CHOSEN: &str = r#"(value) => {
  const filters = document.querySelector('.filters[aria-controls="findings"]');
  const select = Array.from(filters.querySelectorAll("label"))
    .find((label) => label.textContent.trim().startsWith("Status"))
    .querySelector("select");
  select.value = value;
  select.dispatchEvent(new Event("change", { bubbles: true }));
  const column = Number(select.getAttribute("data-column"));
  return Array.from(document.getElementById("findings").tBodies[0].rows).map((row) =>
    [row.id, row.cells[column].getAttribute("data-filter"), row.classList.contains("filtered"),
     getComputedStyle(row).display !== "none"]);
}"#;

/// The part of the argument's id scrolled to the top of the window, as a
/// reader scrolls, and two frames drawn: the contents' entries marked as
/// where the reader is.
const SCROLLED_TO: &str = r#"(id) => {
  document.getElementById(id).scrollIntoView({ block: "start" });
  return new Promise((drawn) => requestAnimationFrame(() => requestAnimationFrame(drawn)))
    .then(() => Array.from(document.querySelectorAll(".contents a.here"))
      .map((link) => link.getAttribute("href")));
}"#;

/// The first page's link to the argument's id clicked, as a reader clicks
/// it: the view then chosen, and whether the link's target is shown.
const FOLLOWED: &str = r##"(id) => {
  document.querySelector(`#start a[href="#${id}"]`).click();
  return [document.body.getAttribute("data-view"),
    getComputedStyle(document.getElementById(id)).display !== "none"];
}"##;

/// Every element of the page that is drawn and holds text of its own:
/// what it is, its text's colour and the colour it stands on -- the first
/// background of it or of an element around it that is not transparent --
/// as Chromium computes them, in sRGB's bytes. A list's options are the
/// platform's, drawn when it opens, and are left to it.
const MEASURED: &str = r#"(() => {
  const bytes = (value) => value.match(/[\d.]+/g).map(Number);
  const under = (element) => {
    for (let at = element; at; at = at.parentElement) {
      const [red, green, blue, alpha = 1] = bytes(getComputedStyle(at).backgroundColor);
      if (alpha > 0) { return [red, green, blue]; }
    }
    return [255, 255, 255];
  };
  return Array.from(document.querySelectorAll("body, body *"))
    .filter((element) => element.tagName !== "OPTION")
    .filter((element) => Array.from(element.childNodes)
      .some((node) => node.nodeType === Node.TEXT_NODE && node.textContent.trim() !== ""))
    .filter((element) => element.getClientRects().length > 0
      && getComputedStyle(element).visibility !== "hidden")
    .map((element) => [
      `${element.tagName.toLowerCase()}.${element.getAttribute("class") || ""} ${element.textContent.trim().slice(0, 30)}`,
      bytes(getComputedStyle(element).color).slice(0, 3),
      under(element),
    ]);
})()"#;

/// Every part of the page shown that a reader can make show: each drill's
/// details open, the contents' entries marked where the reader is.
const UNFOLDED: &str = r#"(() => {
  document.querySelectorAll("details").forEach((details) => { details.open = true; });
  document.querySelectorAll(".contents a").forEach((link) => link.classList.add("here"));
})()"#;

/// The page's colours as they stand: the root's `data-theme`, the switch's
/// `aria-pressed`, and the body's background as Chromium computes it.
const COLOURS: &str = r#"(() => [
  document.documentElement.getAttribute("data-theme"),
  document.querySelector(".theme").getAttribute("aria-pressed"),
  getComputedStyle(document.body).backgroundColor,
])()"#;

/// What a reader's browser is told of the reader: whether it runs scripts
/// and whether the reader's system prefers dark.
#[derive(Clone, Copy)]
struct Preferences {
    /// Whether the page's script runs.
    scripts: bool,
    /// Whether `prefers-color-scheme` is `dark`.
    dark: bool,
}

impl Preferences {
    /// A reader whose browser runs scripts, on a system that prefers light.
    const READER: Self = Self {
        scripts: true,
        dark: false,
    };
}

/// A page opened in a target of its own: the session it is spoken to in,
/// its URL as Chromium has it, and the first of the browser's events that
/// can be its.
struct Tab {
    /// The session of its target, `flatten`ed onto the browser's pipe.
    session: String,
    /// `document.URL`.
    url: String,
    /// How many events the browser had sent before its target was attached.
    from: usize,
}

/// Chromium, headless, the test's child, spoken to over
/// `--remote-debugging-pipe`. Dropped, it is asked to close, its pipe is
/// closed and its end waited for on its pidfd; where it has not ended
/// within [`Timeout::Answer`] the test kit's watch kills it -- on every way
/// out of a test, a failed assertion's too.
struct Browser {
    /// Its descriptor 3, which it reads commands from; `None` once closed.
    commands: Option<PipeWriter>,
    /// Its descriptor 4, which it writes answers and events to.
    said: PipeReader,
    /// What was read of a message its NUL has not ended yet.
    pending: Vec<u8>,
    /// The id of the last command sent.
    last: u64,
    /// Every event it sent, in the order it sent them.
    events: Vec<Value>,
    /// Its process.
    process: Spoken,
    /// Its profile, removed once it has ended.
    profile: Option<TempDir>,
}

impl Browser {
    /// Chromium started as `ci/manual-layout.py` starts it: headless, its
    /// profile a directory of the test's, nothing from the network and
    /// nothing to it, its sandbox kept -- but as root, where it refuses to
    /// start with it. Its environment is the `PATH` it was found on, which
    /// Debian's launcher runs its tools from, and its profile as `HOME`.
    fn started() -> Self {
        let program = on_path("chromium");
        let profile = tempfile::Builder::new()
            .prefix("chromium-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory for Chromium's profile");
        let home = profile.path().as_os_str().as_bytes();
        let user_data = [b"--user-data-dir=".as_slice(), home].concat();
        let given: [&[u8]; 11] = [
            program.as_os_str().as_bytes(),
            b"--headless=new",
            b"--remote-debugging-pipe",
            &user_data,
            b"--no-first-run",
            b"--no-default-browser-check",
            b"--disable-gpu",
            b"--hide-scrollbars",
            b"--force-color-profile=srgb",
            // Nothing of the page comes from the network, and nothing goes.
            b"--host-resolver-rules=MAP * ~NOTFOUND",
            b"--proxy-server=127.0.0.1:9",
        ];
        let mut arguments: Vec<CString> = given.into_iter().map(c_string).collect();
        if atomos_syscall::process::geteuid().is_root() {
            arguments.push(c_string(b"--no-sandbox"));
        }
        arguments.push(c_string(b"about:blank"));
        let path = std::env::var_os("PATH").expect("a PATH");
        let environment = [
            c_string(&[b"PATH=".as_slice(), path.as_bytes()].concat()),
            c_string(&[b"HOME=".as_slice(), home].concat()),
        ];
        let (commands_read, commands) = std::io::pipe().expect("a pipe to Chromium");
        let (said, said_written) = std::io::pipe().expect("a pipe from Chromium");
        let process = spawned(&arguments, &environment, &commands_read, &said_written);
        drop(commands_read);
        drop(said_written);
        Self {
            commands: Some(commands),
            said,
            pending: Vec::new(),
            last: 0,
            events: Vec::new(),
            process,
            profile: Some(profile),
        }
    }

    /// The next message Chromium sends, waited for on its pipe within
    /// [`ANSWER_WITHIN`].
    fn message(&mut self) -> Value {
        loop {
            if let Some(end) = self.pending.iter().position(|byte| *byte == 0) {
                let message: Vec<u8> = self.pending.drain(..=end).collect();
                return serde_json::from_slice(&message[..end]).expect("a message of JSON");
            }
            {
                let bound = Timespec::from(ANSWER_WITHIN.duration());
                let mut waited = [PollFd::new(&self.said, PollFlags::IN)];
                let ready = poll(&mut waited, Some(&bound)).expect("Chromium's pipe waited on");
                assert!(
                    ready > 0,
                    "Chromium said nothing within {} s",
                    ANSWER_WITHIN.duration().as_secs()
                );
            }
            let mut chunk = vec![0_u8; 1 << 16];
            let read = self.said.read(&mut chunk).expect("Chromium's pipe read");
            assert!(read > 0, "Chromium closed its pipe");
            self.pending.extend_from_slice(&chunk[..read]);
        }
    }

    /// `method` with `parameters` sent to the page of `session`, or to the
    /// browser where none is given: its result, every event that came
    /// before it kept.
    fn call(&mut self, session: Option<&str>, method: &str, parameters: Value) -> Value {
        self.last += 1;
        let id = self.last;
        let mut command = json!({"id": id, "method": method});
        command["params"] = parameters;
        if let Some(session) = session {
            command["sessionId"] = json!(session);
        }
        self.commands
            .as_mut()
            .expect("Chromium's pipe open")
            .write_all(&framed(&command))
            .expect("a command written to Chromium");
        loop {
            let message = self.message();
            if message["id"] == id {
                assert!(
                    message.get("error").is_none(),
                    "Chromium refused {method}: {}",
                    message["error"]
                );
                return message["result"].clone();
            }
            if message.get("method").is_some() {
                self.events.push(message);
            }
        }
    }

    /// The parameters of the first event `method` of the page of `session`
    /// from the `from`th event on, waited for.
    fn until(&mut self, from: usize, session: &str, method: &str) -> Value {
        let mut looked = from;
        loop {
            if let Some(found) = self.events[looked..]
                .iter()
                .find(|event| is(event, session, method))
            {
                return found["params"].clone();
            }
            looked = self.events.len();
            let message = self.message();
            if message.get("method").is_some() {
                self.events.push(message);
            }
        }
    }

    /// `expression` evaluated in the page of `session` as the debugging
    /// protocol evaluates it -- no script of the page's, so that its policy
    /// does not apply -- a promise awaited: its value.
    fn evaluated(&mut self, session: &str, expression: &str) -> Value {
        let result = self.call(
            Some(session),
            "Runtime.evaluate",
            json!({"expression": expression, "returnByValue": true, "awaitPromise": true}),
        );
        assert!(
            result.get("exceptionDetails").is_none(),
            "the page threw on {expression}: {}",
            result["exceptionDetails"]
        );
        result["result"]["value"].clone()
    }

    /// `expression` evaluated in the page of `tab`: its value.
    fn evaluate(&mut self, tab: &Tab, expression: &str) -> Value {
        self.evaluated(&tab.session, expression)
    }

    /// The function `function` applied to `argument` in the page of `tab`:
    /// its value.
    fn applied(&mut self, tab: &Tab, function: &str, argument: &Value) -> Value {
        self.evaluate(tab, &format!("({function})({argument})"))
    }

    /// `url` opened in a target of its own, in a window of 1280 by 900 CSS
    /// pixels at one device pixel each, with `preferences`: once its load
    /// event fired, its faces are ready, and -- where its script runs --
    /// two frames were drawn, so that what the script does after its first
    /// frame is done.
    fn open(&mut self, url: &str, preferences: Preferences) -> Tab {
        let target = self.call(None, "Target.createTarget", json!({"url": "about:blank"}));
        let attached = self.call(
            None,
            "Target.attachToTarget",
            json!({"targetId": target["targetId"], "flatten": true}),
        );
        let session = attached["sessionId"]
            .as_str()
            .expect("a session's id")
            .to_owned();
        let from = self.events.len();
        for domain in ["Page", "Runtime", "Network", "Log", "Audits"] {
            self.call(
                Some(session.as_str()),
                &format!("{domain}.enable"),
                json!({}),
            );
        }
        let window = json!({"width": 1280, "height": 900, "deviceScaleFactor": 1, "mobile": false});
        self.call(
            Some(session.as_str()),
            "Emulation.setDeviceMetricsOverride",
            window,
        );
        self.call(
            Some(session.as_str()),
            "Emulation.setScriptExecutionDisabled",
            json!({"value": !preferences.scripts}),
        );
        let scheme = if preferences.dark { "dark" } else { "light" };
        self.call(
            Some(session.as_str()),
            "Emulation.setEmulatedMedia",
            json!({"features": [{"name": "prefers-color-scheme", "value": scheme}]}),
        );
        let navigating = self.events.len();
        let navigated = self.call(Some(session.as_str()), "Page.navigate", json!({"url": url}));
        assert!(
            navigated.get("errorText").is_none(),
            "Chromium did not open {url}: {navigated}"
        );
        self.until(navigating, &session, "Page.loadEventFired");
        let opened = self.evaluated(&session, "document.fonts.ready.then(() => document.URL)");
        if preferences.scripts {
            self.evaluated(
                &session,
                "new Promise((drawn) => requestAnimationFrame(() => requestAnimationFrame(drawn)))",
            );
        }
        Tab {
            session,
            url: opened.as_str().expect("the page's URL").to_owned(),
            from,
        }
    }

    /// The parameters of every event `method` the page of `tab` sent before
    /// now: an evaluation's answer comes after every event the page sent
    /// before it.
    fn heard(&mut self, tab: &Tab, method: &str) -> Vec<Value> {
        self.evaluate(tab, "0");
        self.events[tab.from..]
            .iter()
            .filter(|event| is(event, &tab.session, method))
            .map(|event| event["params"].clone())
            .collect()
    }

    /// A screenshot of the window of `tab`, a PNG in base64.
    fn screenshot(&mut self, tab: &Tab) -> String {
        let shot = self.call(
            Some(tab.session.as_str()),
            "Page.captureScreenshot",
            json!({"format": "png"}),
        );
        shot["data"].as_str().expect("a screenshot").to_owned()
    }
}

impl Drop for Browser {
    /// Chromium asked to close and its pipe closed, each of which ends it,
    /// and its end waited for on its pidfd, which the test kit's watch
    /// kills it on where it has not ended within [`Timeout::Answer`]; its
    /// profile removed once it has.
    fn drop(&mut self) {
        if let Some(mut commands) = self.commands.take() {
            self.last += 1;
            let close = framed(&json!({"id": self.last, "method": "Browser.close"}));
            let _ = commands.write_all(&close);
        }
        let _ = self.process.ended(Timeout::Answer);
        if let Some(profile) = self.profile.take() {
            let _ = profile.close();
        }
    }
}

/// Chromium at `arguments[0]` started with `arguments` and `environment`,
/// `/dev/null` its standard input, output and error, `commands` its
/// descriptor 3 and `said` its descriptor 4, and nothing else of the
/// test's.
fn spawned(
    arguments: &[CString],
    environment: &[CString],
    commands: &PipeReader,
    said: &PipeWriter,
) -> Spoken {
    let nothing = File::open("/dev/null").expect("/dev/null to read");
    let discarded = OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .expect("/dev/null to write");
    let descriptors = [
        Descriptor {
            source: nothing.as_fd(),
            number: 0,
        },
        Descriptor {
            source: discarded.as_fd(),
            number: 1,
        },
        Descriptor {
            source: discarded.as_fd(),
            number: 2,
        },
        Descriptor {
            source: commands.as_fd(),
            number: 3,
        },
        Descriptor {
            source: said.as_fd(),
            number: 4,
        },
    ];
    let arguments: Vec<&CStr> = arguments.iter().map(CString::as_c_str).collect();
    let environment: Vec<&CStr> = environment.iter().map(CString::as_c_str).collect();
    Spoken::started(&arguments, &environment, &descriptors).expect("Chromium started")
}

/// The program `name` in the first directory of `PATH` that holds it as a
/// file someone may execute, as a shell finds it.
fn on_path(name: &str) -> PathBuf {
    let path = std::env::var_os("PATH").expect("a PATH to find Chromium on");
    std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|candidate| {
            candidate.metadata().is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            })
        })
        .unwrap_or_else(|| {
            panic!(
                "{name} is in no directory of PATH: the mechanism stage installs it (ci/tools.tsv)"
            )
        })
}

/// `bytes` as a C string.
fn c_string(bytes: &[u8]) -> CString {
    CString::new(bytes).expect("an argument without NUL")
}

/// `message` as the pipe carries it: its JSON and a NUL.
fn framed(message: &Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(message).expect("a message as JSON");
    bytes.push(0);
    bytes
}

/// Whether `event` is `method` of the page of `session`.
fn is(event: &Value, session: &str, method: &str) -> bool {
    event["method"] == method && event["sessionId"] == session
}

/// The page of `document` written as `name` in `directory`: its `file://`
/// URL.
fn published(directory: &TempDir, name: &str, document: &Document) -> String {
    let page = atomos_doc_html::render(document).expect("the page");
    written(directory, name, page.as_bytes())
}

/// A directory of the test's own.
fn directory() -> TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory")
}

/// `bytes` written as `name` in `directory`, readable by everyone and
/// written by its owner: its `file://` URL.
fn written(directory: &TempDir, name: &str, bytes: &[u8]) -> String {
    let path = directory.path().join(name);
    std::fs::write(&path, bytes).expect("a file written");
    std::fs::set_permissions(&path, Permissions::from_mode(0o644)).expect("its mode set");
    format!("file://{}", path.display())
}

/// `page` with the last byte of its one `tag` element without attributes
/// -- its style, or its script, never the model's data block, a `script`
/// of a type no browser runs -- made a space: that byte is the line end
/// its file ends with, so that the element is the same style or script to
/// a reader, whose SHA-256 the policy no longer names.
fn altered(page: &str, tag: &str) -> String {
    let start_tag = format!("<{tag}>");
    assert_eq!(
        page.matches(&start_tag).count(),
        1,
        "the page holds one {start_tag}"
    );
    let start = page.find(&start_tag).expect("the element's start") + start_tag.len();
    let end = start
        + page[start..]
            .find(&format!("</{tag}>"))
            .expect("the element's end");
    assert_eq!(
        page.as_bytes()[end - 1],
        b'\n',
        "the {tag} element's text ends its last line"
    );
    format!("{} {}", &page[..end - 1], &page[end..])
}

/// What the page of `tab` was told off for or said, each as its event and
/// its parameters: every entry of its log -- a policy's violation among
/// them -- every call of its console, every exception it threw and every
/// issue Chromium found in it.
fn complaints(browser: &mut Browser, tab: &Tab) -> Vec<String> {
    let mut found = Vec::new();
    for method in [
        "Log.entryAdded",
        "Runtime.consoleAPICalled",
        "Runtime.exceptionThrown",
        "Audits.issueAdded",
    ] {
        for parameters in browser.heard(tab, method) {
            found.push(format!("{method}: {parameters}"));
        }
    }
    found
}

/// The views, the search, a filter and the switch used in the page of
/// `tab`, as a reader uses them.
fn interacted(browser: &mut Browser, tab: &Tab) {
    browser.applied(tab, VIEW, &json!("management"));
    browser.applied(tab, VIEW, &json!("technical"));
    searched(browser, tab, "gateway");
    browser.applied(tab, STATUS_CHOSEN, &json!("acknowledged"));
    browser.evaluate(tab, "document.querySelector('.theme').click()");
}

/// `words` typed into the search of the page of `tab`: its results.
fn searched(browser: &mut Browser, tab: &Tab, words: &str) -> Value {
    browser.evaluate(tab, "document.getElementById('search').focus()");
    browser.call(
        Some(tab.session.as_str()),
        "Input.insertText",
        json!({"text": words}),
    );
    browser.evaluate(tab, RESULTS)
}

/// Every text of the page of `tab` whose colour is below WCAG 2.2's 4.5:1
/// (1.4.3) on what it stands on, measured as it stands and again with
/// every link, button and control hovered and focused: each said with its
/// ratio; and how many were measured.
fn below_the_ratio(browser: &mut Browser, tab: &Tab) -> (Vec<String>, usize) {
    let session = Some(tab.session.as_str());
    let mut below = Vec::new();
    let mut measured = 0;
    for forced in [false, true] {
        if forced {
            browser.call(session, "DOM.enable", json!({}));
            browser.call(session, "CSS.enable", json!({}));
            let root =
                browser.call(session, "DOM.getDocument", json!({"depth": 0}))["root"]["nodeId"]
                    .clone();
            let nodes = browser.call(
                session,
                "DOM.querySelectorAll",
                json!({"nodeId": root, "selector": "a, button, input, select"}),
            )["nodeIds"]
                .as_array()
                .expect("the page's controls")
                .clone();
            for node in nodes {
                browser.call(
                    session,
                    "CSS.forcePseudoState",
                    json!({"nodeId": node, "forcedPseudoClasses": ["hover", "focus"]}),
                );
            }
        }
        let texts = browser.evaluate(tab, MEASURED);
        for text in texts.as_array().expect("the page's texts") {
            let bytes = |at: usize| -> [u8; 3] {
                let channels: Vec<u8> = text[at]
                    .as_array()
                    .expect("a colour")
                    .iter()
                    .map(|channel| u8::try_from(channel.as_u64().expect("a byte")).expect("a byte"))
                    .collect();
                [channels[0], channels[1], channels[2]]
            };
            let ratio = atomos_contrast::of_bytes(bytes(1), bytes(2));
            measured += 1;
            if ratio < 4.5 {
                below.push(format!(
                    "{} ({}): {:?} on {:?} at {ratio:.2}:1",
                    text[0],
                    if forced { "hovered" } else { "as it stands" },
                    bytes(1),
                    bytes(2)
                ));
            }
        }
    }
    (below, measured)
}

/// The colours of the page of `tab`: its root's `data-theme`, the switch's
/// `aria-pressed` and the body's background.
fn colours(browser: &mut Browser, tab: &Tab) -> (Option<String>, String, String) {
    let colours = browser.evaluate(tab, COLOURS);
    (
        colours[0].as_str().map(str::to_owned),
        colours[1].as_str().expect("the switch's state").to_owned(),
        colours[2].as_str().expect("a background").to_owned(),
    )
}

/// The family of a face as `FontFace.family` says it, its quotes taken
/// away; its weight in digits.
fn face(family: &Value, weight: &Value) -> (String, String) {
    let family = family.as_str().expect("a family").trim_matches('"');
    let weight = match weight.as_str().expect("a weight") {
        "normal" => "400",
        "bold" => "700",
        digits => digits,
    };
    (family.to_owned(), weight.to_owned())
}

/// Verifies: REQ-DOCUMENT-12. Technique: scenario. Oracle: reference.
/// Scenario (oracle: Chromium, as a reader's browser opens a page from a
/// file): every request the page makes, loading and then with its views,
/// its search, a filter and its switch used, is for the page itself or a
/// `data:` URL -- its faces -- and the page's own request is among them,
/// so that requests were seen at all.
#[test]
#[ignore = "an oracle: needs chromium, and the mechanism stage runs it"]
fn the_page_opened_from_a_file_requests_nothing_but_itself() {
    let directory = directory();
    let url = published(&directory, "index.html", &office("en"));
    let mut browser = Browser::started();
    let tab = browser.open(&url, Preferences::READER);
    interacted(&mut browser, &tab);
    let requested: Vec<String> = browser
        .heard(&tab, "Network.requestWillBeSent")
        .iter()
        .map(|sent| {
            sent["request"]["url"]
                .as_str()
                .expect("a request's URL")
                .to_owned()
        })
        .collect();
    assert!(
        requested.contains(&tab.url),
        "the page's own request, {}, was not seen: {requested:?}",
        tab.url
    );
    let elsewhere: Vec<&String> = requested
        .iter()
        .filter(|requested| **requested != tab.url && !requested.starts_with("data:"))
        .collect();
    assert!(
        elsewhere.is_empty(),
        "the page requested {elsewhere:?} besides itself"
    );
}

/// Verifies: REQ-DOCUMENT-13. Technique: scenario, fault-injection. Oracle: reference.
/// Scenario with breakers (oracle: Chromium, which reports a policy's
/// violation in the page's log): the page loaded and used -- its views,
/// search, filter and switch -- has nothing in its log or its console,
/// throws nothing and has no issue; and the same page with one byte of its
/// style, or of its script, changed is reported, so that a violation would
/// be seen.
#[test]
#[ignore = "an oracle: needs chromium, and the mechanism stage runs it"]
fn its_content_security_policy_reports_no_violation_and_the_console_says_nothing() {
    let text = atomos_doc_html::render(&office("en")).expect("the page");
    let directory = directory();
    let url = written(&directory, "index.html", text.as_bytes());
    let style = written(&directory, "style.html", altered(&text, "style").as_bytes());
    let script = written(
        &directory,
        "script.html",
        altered(&text, "script").as_bytes(),
    );
    let mut browser = Browser::started();
    for (broken, breaker) in [("style", style), ("script", script)] {
        let tab = browser.open(&breaker, Preferences::READER);
        let said = complaints(&mut browser, &tab);
        assert!(
            said.iter()
                .any(|complaint| complaint.starts_with("Log.entryAdded")
                    && complaint.contains("Content Security Policy")),
            "its breaker went unseen, the {broken} changed by a byte: Chromium said {said:?}"
        );
    }
    let tab = browser.open(&url, Preferences::READER);
    interacted(&mut browser, &tab);
    let said = complaints(&mut browser, &tab);
    assert!(said.is_empty(), "the page was told off or said {said:?}");
}

/// Verifies: REQ-DOCUMENT-14. Technique: scenario. Oracle: reference.
/// Scenario (oracle: Chromium's font loading and its account of the fonts
/// it set a node's text in): once the faces are ready, the page has its
/// three faces and each has loaded; its heading is set in the bold of
/// "atomos Document Sans", its footer in its regular, and the document
/// control's code in "atomos Document Mono" -- none in a face of the
/// machine's. Each is drawn as the page opens: Chromium names the fonts of
/// text it laid out, and none of a closed drill-down's.
#[test]
#[ignore = "an oracle: needs chromium, and the mechanism stage runs it"]
fn its_three_faces_load_and_set_its_text() {
    let directory = directory();
    let url = published(&directory, "index.html", &office("en"));
    let mut browser = Browser::started();
    let tab = browser.open(&url, Preferences::READER);
    let loaded = browser.evaluate(
        &tab,
        "document.fonts.ready.then(() => Array.from(document.fonts).map((face) => [face.family, face.weight, face.status]))",
    );
    let mut faces: Vec<(String, String, String)> = loaded
        .as_array()
        .expect("the faces")
        .iter()
        .map(|loaded| {
            let (family, weight) = face(&loaded[0], &loaded[1]);
            let status = loaded[2].as_str().expect("a status").to_owned();
            (family, weight, status)
        })
        .collect();
    faces.sort();
    let expected = [
        ("atomos Document Mono", "400"),
        ("atomos Document Sans", "400"),
        ("atomos Document Sans", "700"),
    ]
    .map(|(family, weight)| (family.to_owned(), weight.to_owned(), "loaded".to_owned()));
    assert_eq!(faces, expected, "the page's faces");
    browser.call(Some(tab.session.as_str()), "DOM.enable", json!({}));
    browser.call(Some(tab.session.as_str()), "CSS.enable", json!({}));
    let document = browser.call(
        Some(tab.session.as_str()),
        "DOM.getDocument",
        json!({"depth": 0}),
    );
    for (selector, postscript) in [
        ("h1", "atomosDocumentSans-Bold"),
        ("footer", "atomosDocumentSans-Regular"),
        ("#control code", "atomosDocumentMono-Regular"),
    ] {
        let node = browser.call(
            Some(tab.session.as_str()),
            "DOM.querySelector",
            json!({"nodeId": document["root"]["nodeId"], "selector": selector}),
        );
        assert_ne!(node["nodeId"], 0, "no {selector} on the page");
        let fonts = browser.call(
            Some(tab.session.as_str()),
            "CSS.getPlatformFontsForNode",
            json!({"nodeId": node["nodeId"]}),
        );
        let fonts = fonts["fonts"].as_array().expect("the fonts of a node");
        assert!(!fonts.is_empty(), "the {selector}'s text is set in no font");
        for font in fonts {
            assert!(
                font["postScriptName"] == postscript && font["isCustomFont"] == true,
                "the {selector}'s text is set in {font}, not the page's {postscript}"
            );
        }
    }
}

/// Verifies: REQ-DOCUMENT-15. Technique: partition. Oracle: reference.
/// Scenario (oracle: Chromium with its scripts off, as a reader's browser
/// may be): every part the model has is there and shown, no view hides
/// anything, and every control of the script's -- the views, the search,
/// the switch, the tables' filters -- stays hidden; for the office, and
/// for a model with no part that applies.
#[test]
#[ignore = "an oracle: needs chromium, and the mechanism stage runs it"]
fn with_scripts_off_every_part_is_there_and_no_control_is_shown() {
    let directory = directory();
    let whole = published(&directory, "office.html", &office("en"));
    let nothing = published(
        &directory,
        "nothing.html",
        &office_with_nothing_applicable(),
    );
    let mut browser = Browser::started();
    let unscripted = Preferences {
        scripts: false,
        dark: false,
    };
    for (url, parts) in [(whole, &OFFICE_PARTS[..]), (nothing, &FRAME_PARTS[..])] {
        let tab = browser.open(&url, unscripted);
        let state = browser.applied(&tab, UNSCRIPTED, &json!(parts));
        for part in state["parts"].as_array().expect("the parts") {
            assert_eq!(part[1], true, "{} without scripts: {part}", tab.url);
        }
        assert_eq!(state["hidden"], 0, "a view hides elements without scripts");
        let controls = state["controls"].as_array().expect("the controls");
        assert!(
            controls.len() >= 3,
            "the views, the search and the switch: {controls:?}"
        );
        let shown: Vec<&Value> = controls
            .iter()
            .filter(|control| control[1] != true)
            .collect();
        assert!(
            shown.is_empty(),
            "{} without scripts shows controls only its script works: {shown:?}",
            tab.url
        );
    }
}

/// Verifies: REQ-DOCUMENT-12. Technique: metamorphic. Oracle: relation.
/// Scenario (oracle: Chromium's rendering, compared with itself): the page
/// in the folder it is released in, beside the model, and the page copied
/// alone into an empty directory -- as Windows opens a member of a ZIP --
/// draw the same pixels in the same window and hold the same document.
#[test]
#[ignore = "an oracle: needs chromium, and the mechanism stage runs it"]
fn copied_alone_into_an_empty_directory_it_renders_the_same() {
    let model = office("en");
    let released = directory();
    written(&released, "model.json", model.canonical().as_bytes());
    let beside = published(&released, "index.html", &model);
    let empty = directory();
    let alone = published(&empty, "index.html", &model);
    let mut browser = Browser::started();
    let mut seen = Vec::new();
    for url in [beside, alone] {
        let tab = browser.open(&url, Preferences::READER);
        let markup = browser.evaluate(&tab, "document.documentElement.outerHTML");
        seen.push((browser.screenshot(&tab), markup));
    }
    assert!(
        seen[0].1 == seen[1].1,
        "the document copied alone differs from the one beside the model"
    );
    assert!(
        seen[0].0 == seen[1].0,
        "the page copied alone draws other pixels than the one beside the model"
    );
}

/// Verifies: REQ-DOCUMENT-21. Technique: scenario. Oracle: reference.
/// Scenario (oracle: Chromium running the page's script, as a reader's
/// click): the management view, chosen in the bar, is pressed; every
/// element whose views lack it is hidden and every other is shown -- the
/// first page shown, the software inventory hidden -- and the contents'
/// entry of a hidden part is hidden.
#[test]
#[ignore = "an oracle: needs chromium, and the mechanism stage runs it"]
fn the_management_view_hides_every_part_management_does_not_read() {
    let directory = directory();
    let url = published(&directory, "index.html", &office("en"));
    let mut browser = Browser::started();
    let tab = browser.open(&url, Preferences::READER);
    let viewed = browser.applied(&tab, VIEW, &json!("management"));
    assert_eq!(viewed["pressed"], "true", "the management view's button");
    let parts = viewed["parts"].as_array().expect("the parts with views");
    for part in parts {
        let read = part[1]
            .as_array()
            .expect("its views")
            .iter()
            .any(|view| view == "management");
        assert_eq!(part[2], read, "in the management view: {part}");
    }
    for (id, shown) in [("start", true), ("software-inventory", false)] {
        let part = parts
            .iter()
            .find(|part| part[0] == id)
            .unwrap_or_else(|| panic!("no part {id}"));
        assert_eq!(part[2], shown, "{id} in the management view");
        let entry = viewed["entries"]
            .as_array()
            .expect("the contents")
            .iter()
            .find(|entry| entry[0] == format!("#{id}"))
            .unwrap_or_else(|| panic!("no entry of {id} in the contents"));
        assert_eq!(entry[1], shown, "the contents' entry of {id}");
    }
}

/// Verifies: REQ-DOCUMENT-15. Technique: scenario. Oracle: reference.
/// Scenario (oracle: Chromium typing into the page as a reader's keyboard):
/// "gateway" typed into the search shows its results, the machine among
/// them linked to its row, and every result holds the word.
#[test]
#[ignore = "an oracle: needs chromium, and the mechanism stage runs it"]
fn the_search_lists_a_machine_with_a_link_to_it() {
    let directory = directory();
    let url = published(&directory, "index.html", &office("en"));
    let mut browser = Browser::started();
    let tab = browser.open(&url, Preferences::READER);
    let results = searched(&mut browser, &tab, "gateway");
    assert_eq!(results["shown"], true, "the results: {results}");
    let links = results["links"].as_array().expect("the results' links");
    assert!(
        links.iter().any(|link| link[0] == "#machine-gateway"),
        "no result leads to the machine gateway: {links:?}"
    );
    for link in links {
        let text = link[1].as_str().expect("a result's text").to_lowercase();
        assert!(
            text.contains("gateway"),
            "a result without the word: {link}"
        );
    }
}

/// Verifies: REQ-DOCUMENT-15. Technique: scenario. Oracle: reference.
/// Scenario (oracle: Chromium running the page's script, as a reader's
/// choice): "acknowledged" chosen in the findings' filter by status marks
/// every row of another status filtered and hides it, and keeps every row
/// of that status shown; the office has rows of both.
#[test]
#[ignore = "an oracle: needs chromium, and the mechanism stage runs it"]
fn a_table_s_filter_hides_the_rows_without_the_value_chosen() {
    let directory = directory();
    let url = published(&directory, "index.html", &office("en"));
    let mut browser = Browser::started();
    let tab = browser.open(&url, Preferences::READER);
    let rows = browser.applied(&tab, STATUS_CHOSEN, &json!("acknowledged"));
    let rows = rows.as_array().expect("the findings' rows");
    for row in rows {
        let kept = row[1] == "acknowledged";
        assert_eq!(row[2], !kept, "marked filtered: {row}");
        assert_eq!(row[3], kept, "shown: {row}");
    }
    assert!(
        rows.iter().any(|row| row[3] == true) && rows.iter().any(|row| row[3] == false),
        "a row kept and a row hidden: {rows:?}"
    );
}

/// Verifies: REQ-DOCUMENT-20. Technique: state-transition. Oracle: reference.
/// Scenario (oracle: Chromium's computed style, as a reader's click): the
/// page opens in light, white; the switch turns it to coal's background,
/// pressed, and back to white.
#[test]
#[ignore = "an oracle: needs chromium, and the mechanism stage runs it"]
fn the_switch_turns_the_page_to_coal_s_colours_and_back() {
    let directory = directory();
    let url = published(&directory, "index.html", &office("en"));
    let mut browser = Browser::started();
    let tab = browser.open(&url, Preferences::READER);
    assert_eq!(
        colours(&mut browser, &tab),
        (None, "false".to_owned(), WHITE.to_owned())
    );
    let switch = "document.querySelector('.theme').click()";
    browser.evaluate(&tab, switch);
    assert_eq!(
        colours(&mut browser, &tab),
        (Some("dark".to_owned()), "true".to_owned(), COAL.to_owned())
    );
    browser.evaluate(&tab, switch);
    assert_eq!(
        colours(&mut browser, &tab),
        (
            Some("light".to_owned()),
            "false".to_owned(),
            WHITE.to_owned()
        )
    );
}

/// Verifies: REQ-DOCUMENT-20. Technique: partition. Oracle: reference.
/// Scenario (oracle: Chromium told the reader's system prefers dark, as
/// `prefers-color-scheme` says it): the page opens on coal's background
/// with no theme chosen and the switch pressed; the switch then gives
/// light.
#[test]
#[ignore = "an oracle: needs chromium, and the mechanism stage runs it"]
fn a_reader_who_prefers_dark_gets_coal_s_colours_without_the_switch() {
    let directory = directory();
    let url = published(&directory, "index.html", &office("en"));
    let mut browser = Browser::started();
    let dark = Preferences {
        scripts: true,
        dark: true,
    };
    let tab = browser.open(&url, dark);
    assert_eq!(
        colours(&mut browser, &tab),
        (None, "true".to_owned(), COAL.to_owned())
    );
    browser.evaluate(&tab, "document.querySelector('.theme').click()");
    assert_eq!(
        colours(&mut browser, &tab),
        (
            Some("light".to_owned()),
            "false".to_owned(),
            WHITE.to_owned()
        )
    );
}

/// Verifies: REQ-DOCUMENT-15. Technique: state-transition. Oracle: reference.
/// Scenario (oracle: Chromium scrolling the page as a reader scrolls): the
/// part scrolled to the top of the window is the one the contents mark
/// "here", and the mark moves with the next part scrolled to.
#[test]
#[ignore = "an oracle: needs chromium, and the mechanism stage runs it"]
fn the_contents_mark_the_part_the_reader_is_in() {
    let directory = directory();
    let url = published(&directory, "index.html", &office("en"));
    let mut browser = Browser::started();
    let tab = browser.open(&url, Preferences::READER);
    for id in ["risk-analysis", "software-inventory"] {
        let here = browser.applied(&tab, SCROLLED_TO, &json!(id));
        assert_eq!(here, json!([format!("#{id}")]), "scrolled to {id}");
    }
}

/// Verifies: REQ-DOCUMENT-15, REQ-DOCUMENT-21. Technique: partition. Oracle: reference.
/// Partition (oracle: Chromium running the page's script, as a reader's
/// click): in the management view, a first-page link to a part the view
/// hides (the software inventory) chooses the whole document, the
/// technical view, and its target is shown; a link to a part the view
/// shows (the risk analysis) leaves the view as it is.
#[test]
#[ignore = "an oracle: needs chromium, and the mechanism stage runs it"]
fn a_link_into_a_part_the_view_hides_shows_the_whole_document() {
    let directory = directory();
    let url = published(&directory, "index.html", &office("en"));
    let mut browser = Browser::started();
    let tab = browser.open(&url, Preferences::READER);
    for (id, view) in [
        ("risk-analysis", "management"),
        ("software-inventory", "technical"),
    ] {
        browser.applied(&tab, VIEW, &json!("management"));
        let followed = browser.applied(&tab, FOLLOWED, &json!(id));
        assert_eq!(followed, json!([view, true]), "the link to {id}");
    }
}

/// Verifies: REQ-DOCUMENT-20. Technique: exhaustive. Oracle: reference.
/// Exhaustive over the page's texts (oracle: Chromium computing every
/// colour from the sheet's declarations as a reader's browser does, and
/// WCAG 2.2's ratio, 1.4.3): with every drill open, the search's results
/// shown, the contents marked and every control hovered and focused, every
/// text drawn is at 4.5:1 or more on what it stands on, in light and, the
/// reader's system preferring dark, in coal -- whatever rule of the sheet
/// set the colour,
/// so that no pair is left out by a list of them.
#[test]
#[ignore = "an oracle: needs chromium, and the mechanism stage runs it"]
fn every_text_drawn_holds_its_contrast_in_light_and_in_dark() {
    let directory = directory();
    let url = published(&directory, "index.html", &office("en"));
    for dark in [false, true] {
        let mut browser = Browser::started();
        let tab = browser.open(
            &url,
            Preferences {
                scripts: true,
                dark,
            },
        );
        searched(&mut browser, &tab, "gateway");
        browser.evaluate(&tab, UNFOLDED);
        let (below, measured) = below_the_ratio(&mut browser, &tab);
        assert!(measured > 200, "{measured} texts measured");
        assert!(
            below.is_empty(),
            "dark {dark}: texts below 4.5:1:\n{}",
            below.join("\n")
        );
    }
}
