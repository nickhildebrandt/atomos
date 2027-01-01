// SPDX-License-Identifier: Apache-2.0

//! Chromium, the desktop's one foreign app, in the person's session: what
//! it lets out of a password field (decision 0303, item 7; the owner's
//! clip-1, D-20261226-2101, made on the condition that Chromium is
//! checked). A page of three fields -- ordinary text, a password, and the
//! text area everything is pasted and dropped into -- tells each event the
//! person's keys and pointer cause, with what the password field and the
//! text area hold then, in a line of Chromium's console, which Chromium
//! writes to its standard error; the test reads those lines back over SSH.
//!
//! What the steps show, each by what the text area holds after it:
//!
//! 1. the ordinary field's text copied by Control+C and by its context
//!    menu's Copy (the controls: a copy passes either way);
//! 2. the password selected whole, Control+C and Control+X pressed, and the
//!    context menu's Copy and Cut asked by their access keys: Control+V in
//!    the text area pastes the ordinary text still -- nothing was copied --
//!    and the password is still in its field;
//! 3. the ordinary text dragged into the text area is dropped there (the
//!    control: a drag passes); the password's drag drops nothing, and
//!    neither field changes;
//! 4. the password shown in the clear, as a page's eye button shows it
//!    (`type="text"`): copied and pasted as ordinary text, the password
//!    itself -- the field is no password field any more.
//!
//! Not held here: the primary selection. Chromium 156 hands it the
//! password itself when the password is selected, unmarked -- a click of
//! the middle button in the text area pasted `secret-4Kp` (this test's
//! run of 2026-12-26, atomos-build8) --, against the source's reading
//! that it gets the mask. No claim holds it, and none is to come for
//! Chromium: the owner decided no work-around for it, which serves
//! measuring and testing alone until the desktop's own browser stands
//! (D-20261227-1526-16, D-20261227-1526-43). That browser never offers a
//! password field's selection to the primary selection (the sentence for
//! its brief, `05-webmodule`, in decision 0303's amendment of 2026-12-27),
//! and the system keeps a shown password's selection from the middle
//! button elsewhere (D-20261227-2253-3, `03-secretselectionend`).
//!
//! Chromium, started in the background with no activation token, shows
//! its window without the keyboard's focus (the rulebook's R22.88): the
//! page says so as it is ready, and the person gives the window the focus
//! before the first step, as she gives it any window an app shows of its
//! own. Every pointer action waits for the page to have read the keys
//! before it: QEMU queues keys and plays them a few milliseconds apart,
//! and hands the pointer's events on at once.

use std::path::Path;

use atomos_testkit::qemu::Machine;
use atomos_testkit::screen::{Button, click, drag};

use super::desktop::{SCREEN, as_ada, as_ada_until, settled};
use super::desktop_apps::{focused_by_the_person, open_in};
use super::desktop_logout::{RECORD, focused};

/// The page, written into `ada`'s home: three fields one above the other,
/// sized by the window's height so that the pointer finds each at the same
/// share of the screen, and a script that says every event in a console
/// line, with what the password field and the text area hold and which
/// part of the password is selected, and the window's size as the page
/// begins and at every change of it. F2 in the password field shows it in
/// the clear, as a page's eye button does.
const PAGE: &str = r#"<!doctype html>
<meta charset="utf-8">
<title>Copied secrets</title>
<style>
body { margin: 0; }
input, textarea { box-sizing: border-box; display: block; width: 100%; font: 28px monospace; }
#plain, #password { height: 15vh; }
#into { height: 65vh; }
</style>
<input id="plain" value="ordinary-7Qx">
<input id="password" type="password" value="secret-4Kp">
<textarea id="into"></textarea>
<script>
const plain = document.getElementById("plain");
const password = document.getElementById("password");
const into = document.getElementById("into");
function say(what, at) {
  console.log("COPIEDSECRETS " + what + "@" + at + " password=" +
    encodeURIComponent(password.value) + " selected=" + password.selectionStart + "-" +
    password.selectionEnd + " into=" + encodeURIComponent(into.value) + " end");
}
for (const kind of ["copy", "cut", "paste", "drop", "dragstart", "input", "contextmenu"]) {
  document.addEventListener(kind, (event) => say(kind, event.target.id), true);
}
document.addEventListener("keyup", (event) => {
  if (event.key === "F2" && event.target === password) {
    password.type = "text";
  }
  say("keyup:" + event.key, event.target.id);
}, true);
document.addEventListener("mouseup", (event) => say("mouseup:" + event.button, event.target.id), true);
window.addEventListener("focus", () => say("focus", "window"));
function sized() {
  console.log("COPIEDSECRETS-WINDOW " + window.innerWidth + "x" + window.innerHeight +
    " of " + window.outerWidth + "x" + window.outerHeight);
}
window.addEventListener("resize", sized);
plain.focus();
sized();
say("ready", document.hasFocus() ? "focused" : "unfocused");
</script>
"#;

/// Where the page lies in `ada`'s home.
const PAGE_FILE: &str = "/home/ada/copied-secrets.html";

/// Where Chromium's standard error goes, its console's lines among it: in
/// `ada`'s home, which her manager and her SSH login both see -- `/tmp` is
/// not the same directory for the two.
const SAID: &str = "/home/ada/copied-secrets.said";

/// Chromium's profile for the step, in `ada`'s home.
const PROFILE: &str = "/home/ada/copied-secrets-profile";

/// Chromium's unit for the step.
const UNIT: &str = "copied-secrets-chromium";

/// The application id Chromium names the window of a page it shows by
/// `--app` (`xdg_toplevel.set_app_id`) from the page's file `page`:
/// `chrome-`, the URL's host (a file's has none), `_`, its path with each
/// `/` a `_`, `-` and the profile's directory, `Default` for a profile's
/// first. The compositor's record named the window of [`PAGE_FILE`] so on
/// 2026-12-31 (atomos-build5).
fn window_app(page: &str) -> String {
    format!("chrome-_{}-Default", page.replace('/', "_"))
}

/// The password, as the page's script writes it (`encodeURIComponent`).
const PASSWORD: &str = "secret-4Kp";

/// All of the password selected, as the page's script writes the range.
const ALL_OF_IT: &str = "0-10";

/// The ordinary field's text, as the page's script writes it.
const ORDINARY: &str = "ordinary-7Qx";

/// Points of the 1280x800 screen in each field of the page, Chromium's
/// window maximised beneath the top bar: within the first characters of
/// the ordinary field, in the top sixth of the page, and of the password,
/// in the next; and in the text area below.
const IN_PLAIN: (u32, u32) = (60, 130);
const IN_PASSWORD: (u32, u32) = (60, 240);
const IN_INTO: (u32, u32) = (60, 560);

/// One line the page said: the event and its target, what the password
/// field held and which part of it was selected, and what the text area
/// held, as its script wrote them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PageLine {
    event: String,
    password: String,
    selected: String,
    into: String,
}

/// Every line the page said so far, in order.
fn page_lines(port: u16, key: &Path) -> Vec<PageLine> {
    let lines = as_ada(
        port,
        key,
        &format!("grep -a 'COPIEDSECRETS' {SAID} || true"),
        "Chromium's console could not be read",
    );
    lines.lines().filter_map(said_line).collect()
}

/// A console line of the page's, read: what follows `COPIEDSECRETS ` up to
/// ` end`.
fn said_line(line: &str) -> Option<PageLine> {
    let (_, rest) = line.split_once("COPIEDSECRETS ")?;
    let (rest, _) = rest.split_once(" end")?;
    let (event, rest) = rest.split_once(" password=")?;
    let (password, rest) = rest.split_once(" selected=")?;
    let (selected, into) = rest.split_once(" into=")?;
    Some(PageLine {
        event: event.to_owned(),
        password: password.to_owned(),
        selected: selected.to_owned(),
        into: into.to_owned(),
    })
}

/// Waits until the page says a line after the first `seen` whose event
/// begins with one of `events`, and returns it with the count of lines up
/// to it.
fn until_the_page_says(port: u16, key: &Path, seen: usize, events: &[&str]) -> (PageLine, usize) {
    let wanted = |line: &PageLine| events.iter().any(|event| line.event.starts_with(event));
    let lines = as_ada_until(
        port,
        key,
        &format!("grep -a 'COPIEDSECRETS' {SAID} || true"),
        &format!("the page said {events:?}"),
        |lines| {
            lines
                .lines()
                .filter_map(said_line)
                .skip(seen)
                .any(|line| wanted(&line))
        },
    );
    let all: Vec<PageLine> = lines.lines().filter_map(said_line).collect();
    let (index, line) = all
        .iter()
        .enumerate()
        .skip(seen)
        .find(|(_, line)| wanted(line))
        .unwrap_or_else(|| panic!("{events:?}: {all:?}"));
    (line.clone(), index + 1)
}

/// `keys` pressed together.
fn keys_together(machine: &Machine, keys: &[&str]) {
    machine
        .press_together(keys)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// QMP, asked anew for each use: it takes one client at a time.
fn qmp_of(machine: &Machine) -> atomos_qemu::monitor::Qmp {
    machine
        .monitor()
        .unwrap_or_else(|error| panic!("QMP: {}", atomos_error::said(&error)))
}

/// Chromium's window, shown without the focus -- it came with no
/// activation token, and the compositor stacks it beneath the window with
/// the focus (R22.88) -- and withheld it by both accounts once the
/// compositor's record names it open: the record names another window
/// focused, or none, and the page said no `focus@window` after the first
/// `seen` of its lines. Then given the focus as the person gives it
/// ([`focused_by_the_person`]), and the page's own word that its window
/// has it, `focus@window`, waited for; the count of the page's lines up to
/// that word.
fn focus_given(machine: &Machine, port: u16, key: &Path, seen: usize) -> usize {
    // The record follows the windows again from the person's next press
    // (decision 0361): Shift alone, which asks nothing.
    machine
        .press(&["shift"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let window = window_app(PAGE_FILE);
    let said = as_ada_until(
        port,
        key,
        &format!("cat {RECORD} 2>/dev/null; true"),
        &format!(
            "the record never said a window of {window} open, the id Chromium's \
             rule (window_app) gives {PAGE_FILE}"
        ),
        |said| open_in(said).contains(&window),
    );
    assert_ne!(focused(&said).as_deref(), Some(window.as_str()), "{said}");
    let since: Vec<PageLine> = page_lines(port, key).into_iter().skip(seen).collect();
    assert!(
        since.iter().all(|line| line.event != "focus@window"),
        "{since:?}"
    );
    focused_by_the_person(machine, port, key, &window);
    let (_, seen) = until_the_page_says(port, key, seen, &["focus@window"]);
    seen
}

/// The ordinary field given the keyboard as a person gives it, by a click
/// in it the page says back, and the keyboard shown to reach the page by a
/// Shift it says back too; the count of the page's lines up to the
/// Shift's.
fn keyboard_given(machine: &Machine, port: u16, key: &Path, seen: usize) -> usize {
    click(&mut qmp_of(machine), IN_PLAIN, SCREEN, Button::Left, 1)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (_, seen) = until_the_page_says(port, key, seen, &["mouseup:0@plain"]);
    keys_together(machine, &["shift"]);
    let (_, seen) = until_the_page_says(port, key, seen, &["keyup:Shift@plain"]);
    seen
}

/// Chromium's context menu opened by Shift+F10 on the field with the
/// keyboard, `at`, and drawn on the screen; the count of the page's lines
/// up to its `contextmenu`, after the first `seen`.
fn through_the_menu(machine: &Machine, port: u16, key: &Path, seen: usize, at: &str) -> usize {
    keys_together(machine, &["shift", "f10"]);
    let (_, seen) = until_the_page_says(port, key, seen, &[&format!("contextmenu@{at}")]);
    let _ = settled(machine, "Chromium's context menu");
    seen
}

/// The steps of the module's documentation, on `machine`, whose person
/// `ada` is logged in with `key` over `port`.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::too_many_lines,
    reason = "the scenario's steps in their order, each with its control, read as the module's documentation lists them"
)]
pub(crate) fn nothing_is_copied_out_of_a_password_field(machine: &Machine, port: u16, key: &Path) {
    as_ada(
        port,
        key,
        &format!(
            "cat > {PAGE_FILE} <<'PAGE'\n{PAGE}PAGE\n\
             rm -rf {PROFILE} {SAID} && \
             systemd-run --user --quiet --unit={UNIT} --slice=app.slice \
             -p StandardError=file:{SAID} --setenv=WAYLAND_DISPLAY={socket} \
             /usr/lib/chromium/chromium --ozone-platform=wayland --no-first-run \
             --password-store=basic --enable-logging=stderr --start-maximized \
             --user-data-dir={PROFILE} --app=file://{PAGE_FILE}",
            socket = atomos_modules::desktop::SOCKET,
        ),
        "Chromium could not be started",
    );
    // Ready, and without the focus: a window shown on no ground of the
    // focus gets none (R22.88), so that no key of the person's reaches it
    // until she turns to it.
    let (ready, seen) = until_the_page_says(port, key, 0, &["ready@"]);
    assert_eq!(ready.event, "ready@unfocused", "{ready:?}");
    let mut seen = focus_given(machine, port, key, seen);
    println!(
        "Chromium's page is ready, and its window has the focus: {ready:?}\n{}",
        as_ada(
            port,
            key,
            &format!("grep -a 'COPIEDSECRETS-WINDOW' {SAID} || true"),
            "Chromium's window"
        )
    );

    seen = keyboard_given(machine, port, key, seen);

    // 1. The controls: the ordinary field's text copied by its keys, and
    // again by its context menu's Copy.
    keys_together(machine, &["ctrl", "a"]);
    keys_together(machine, &["ctrl", "c"]);
    (_, seen) = until_the_page_says(port, key, seen, &["copy@plain"]);
    seen = through_the_menu(machine, port, key, seen, "plain");
    keys_together(machine, &["c"]);
    (_, seen) = until_the_page_says(port, key, seen, &["copy@plain"]);

    // 2. The password, all of it selected -- a field reached by Tab
    // selects its text --, copied and cut by its keys and by its context
    // menu; the text area then pastes the ordinary text.
    keys_together(machine, &["tab"]);
    let (reached, next) = until_the_page_says(port, key, seen, &["keyup:Tab@password"]);
    seen = next;
    assert_eq!(reached.selected, ALL_OF_IT, "{reached:?}");
    keys_together(machine, &["ctrl", "c"]);
    keys_together(machine, &["ctrl", "x"]);
    let (cut, next) = until_the_page_says(port, key, seen, &["keyup:x@password"]);
    seen = next;
    assert_eq!(
        (cut.password.as_str(), cut.selected.as_str()),
        (PASSWORD, ALL_OF_IT),
        "the cut took the password: {cut:?}"
    );
    seen = through_the_menu(machine, port, key, seen, "password");
    keys_together(machine, &["c"]);
    keys_together(machine, &["t"]);
    keys_together(machine, &["esc"]);
    keys_together(machine, &["tab"]);
    (_, seen) = until_the_page_says(port, key, seen, &["keyup:Tab@into"]);
    keys_together(machine, &["ctrl", "v"]);
    let (pasted, next) = until_the_page_says(port, key, seen, &["input@into"]);
    seen = next;
    assert_eq!(
        (pasted.into.as_str(), pasted.password.as_str()),
        (ORDINARY, PASSWORD),
        "{pasted:?}"
    );
    println!("copied and cut out of the password by keys and menu: nothing; pasted: {pasted:?}");

    // 3. The control: the ordinary text, selected -- its keys let go
    // before the pointer moves, as QEMU queues keys and not the pointer
    // --, dragged into the text area and dropped there; then the password,
    // selected whole, the same way: Chromium drops nothing. Whether it
    // tells the page first that a drag begins differs from run to run --
    // `dragstart` in one run of 2026-12-26 on atomos-build7, none in the
    // one before -- and is the page's own event, nothing carried out of
    // it: Blink refuses the drag in a password field before it writes any
    // of its data (`mouse_event_manager.cc`:1062-1071 at 156.0.8078.159).
    keys_together(machine, &["shift", "tab"]);
    (_, seen) = until_the_page_says(port, key, seen, &["keyup:Shift@password"]);
    keys_together(machine, &["shift", "tab"]);
    (_, seen) = until_the_page_says(port, key, seen, &["keyup:Shift@plain"]);
    drag(&mut qmp_of(machine), IN_PLAIN, IN_INTO, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (dropped, next) = until_the_page_says(port, key, seen, &["input@into"]);
    seen = next;
    assert_eq!(dropped.into.matches(ORDINARY).count(), 2, "{dropped:?}");
    println!("the ordinary text dragged: {dropped:?}");
    click(&mut qmp_of(machine), IN_PASSWORD, SCREEN, Button::Left, 1)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    keys_together(machine, &["ctrl", "a"]);
    let (chosen, next) = until_the_page_says(port, key, seen, &["keyup:Control@password"]);
    seen = next;
    assert_eq!(chosen.selected, ALL_OF_IT, "{chosen:?}");
    let before = page_lines(port, key).last().cloned();
    drag(&mut qmp_of(machine), IN_PASSWORD, IN_INTO, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (released, next) = until_the_page_says(port, key, seen, &["mouseup:0@"]);
    let during: Vec<PageLine> = page_lines(port, key)
        .into_iter()
        .skip(seen)
        .take(next - seen)
        .collect();
    seen = next;
    assert!(
        !during.iter().any(|line| {
            ["drop@", "input@", "copy@", "cut@"]
                .iter()
                .any(|kind| line.event.starts_with(kind))
        }),
        "the password's drag moved something: {during:?}"
    );
    assert_eq!(
        (released.password.as_str(), Some(released.into.as_str())),
        (PASSWORD, before.as_ref().map(|line| line.into.as_str())),
        "the password's drag changed a field: {released:?}"
    );
    println!("the password dragged: nothing dropped; on the way {during:?}");

    // 4. The password shown in the clear: ordinary text.
    keys_together(machine, &["f2"]);
    (_, seen) = until_the_page_says(port, key, seen, &["keyup:F2@password"]);
    keys_together(machine, &["ctrl", "a"]);
    keys_together(machine, &["ctrl", "c"]);
    (_, seen) = until_the_page_says(port, key, seen, &["copy@password"]);
    keys_together(machine, &["tab"]);
    (_, seen) = until_the_page_says(port, key, seen, &["keyup:Tab@into"]);
    keys_together(machine, &["ctrl", "v"]);
    let (clear, _) = until_the_page_says(port, key, seen, &["input@into"]);
    assert!(clear.into.contains(PASSWORD), "{clear:?}");
    println!("the password shown and copied: {clear:?}");

    as_ada(
        port,
        key,
        &format!(
            "systemctl --user stop {UNIT} 'app-org.chromium.Chromium-*.scope'; \
             rm -rf {PROFILE} {SAID} {PAGE_FILE}"
        ),
        "Chromium could not be stopped",
    );
}

#[cfg(test)]
mod tests {
    use super::{PAGE_FILE, window_app};

    #[test]
    fn a_page_s_window_is_named_by_chromium_s_rule_as_the_compositor_recorded_it() {
        // The id the compositor's record named the page's window by on
        // 2026-12-31 (atomos-build5), and a page of another path by the
        // same rule.
        assert_eq!(
            window_app(PAGE_FILE),
            "chrome-__home_ada_copied-secrets.html-Default"
        );
        assert_eq!(window_app("/srv/a/b.html"), "chrome-__srv_a_b.html-Default");
    }
}
