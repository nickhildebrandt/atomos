// SPDX-License-Identifier: Apache-2.0

//! No program of a person's desktop session asks a program of hers for an
//! accessibility bus (attack-r62-1): a program running as the person owns
//! `org.a11y.Bus` on her session bus for the whole claim -- the name
//! nothing of atomos owns (D-20261226-1638), which a GTK program with
//! AT-SPI asks for the accessibility bus's address and then hands its
//! element tree and its actions to whatever it is told -- says every call
//! it is asked with its caller's control group, and tells whoever asks
//! that accessibility is on, the worst an impostor can say (`atomos-testd
//! hold-accessibility-bus`). While it holds the name, the shell's four
//! parts are started again, every app of the session is opened, as the
//! person opens one, and Chromium is started in a unit her manager makes,
//! which hands it the list; then each process of the parts and the apps
//! holds `GTK_A11Y=none` and `ACCESSIBILITY_ENABLED=0` in its environment,
//! as root reads it, and the holder was asked nothing. The
//! breakers: the panel's unit without `GTK_A11Y=none`, started again, and
//! the holder is asked `GetAddress` by the panel; Chromium without
//! `ACCESSIBILITY_ENABLED=0`, and it asks whether accessibility is on and,
//! told so, for the bus. And the census of accessbusclosed's item 2, held
//! before the claim, in one scan of every file under `/usr`: the files that
//! name the accessibility bus's names are exactly the known ones, each
//! switched or the holder itself ([`SPEAKERS`]), and those that name GTK 3
//! or AT-SPI's bridge of ATK -- which reach the bus through AT-SPI's
//! library and name it nowhere themselves -- exactly theirs
//! ([`LOADERS`]), so that a new client on the image fails the claim with
//! its path.
//!
//! The claim's image is built from Debian's archive as it stands when the
//! claim runs -- its project has no lock list, so the build takes each
//! package as the archive serves it (docs/build/packages.md, "Two
//! modes") --, and the acceptance tests in QEMU run whole in stage 3,
//! continuously against the newest `develop`: each Chromium Debian ships
//! is judged by the next run, with no change to the tree, where a new
//! version could ask again. No path of the tree holds Chromium's version,
//! so no selection of tests by the paths a change touches (ci/affected.py)
//! could be told of one.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};

use atomos_program_manifest::{PLATFORM_ACCESSIBILITY, TOOLKIT_ACCESSIBILITY};
use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::desktop::{as_ada, as_ada_until};
use super::desktop_apps::every_app_opened;
use super::desktop_chromium::{CHROMIUM_APP, CHROMIUM_PLACES, chromium_settled};
use super::login::ssh_as;
use super::pooled::as_root;

/// How long the holder holds the name at most, in seconds: longer than
/// the claim, its breaker and the census take on a loaded build machine.
const HELD: u64 = 1800;

/// What the holder says once the name is its own.
const HOLDS: &str = "holds org.a11y.Bus as process ";

/// What the holder says of each call it is asked.
const ASKED: &str = "asked ";

/// The accessibility bus's names, which a client of it speaks itself.
const BUS_NAMES: [&str; 2] = ["org.a11y.Bus", "org.a11y.Status"];

/// The libraries through which a program reaches the bus and names
/// neither of [`BUS_NAMES`] itself: GTK 3, AT-SPI's bridge of ATK and
/// AT-SPI's client library, whose `atspi_get_a11y_bus` asks the bus's
/// name for every program that links it, by the names a program's dynamic
/// section needs them by.
const LOADER_NAMES: [&str; 3] = ["libgtk-3.so.0", "libatk-bridge-2.0.so.0", "libatspi.so.0"];

/// The files of the image that name [`BUS_NAMES`], as the census of
/// accessbusclosed's item 2 found them, each by a path that leads to it:
/// GTK 4, switched by `GTK_A11Y=none` in every program that loads it;
/// AT-SPI's client library, which only what [`LOADERS`] holds loads;
/// Chromium, switched by `ACCESSIBILITY_ENABLED=0`; and the test daemon,
/// the holder itself.
const SPEAKERS: [&str; 4] = [
    "/usr/lib/x86_64-linux-gnu/libgtk-4.so.1",
    "/usr/lib/x86_64-linux-gnu/libatspi.so.0",
    "/usr/lib/chromium/chromium",
    "/usr/lib/atomos/atomos-testd",
];

/// The files of the image that name [`LOADER_NAMES`], as the census found them,
/// each by a path that leads to it: GTK 3, the bridge and AT-SPI's client
/// library themselves, the bridge being the one library that links the client;
/// Chromium, switched; GTK 3's tool that lists its input methods, which dpkg
/// runs at the image's build and which opens no display; and GStreamer's sink
/// on GTK 3, which no program of the image asks for and which GStreamer's
/// scanner loads without starting GTK. Beside them, GTK 3's own modules
/// ([`LOADER_MODULES`]), loaded into a GTK 3 program alone.
const LOADERS: [&str; 6] = [
    "/usr/lib/x86_64-linux-gnu/libgtk-3.so.0",
    "/usr/lib/x86_64-linux-gnu/libatk-bridge-2.0.so.0",
    "/usr/lib/x86_64-linux-gnu/libatspi.so.0",
    "/usr/lib/chromium/chromium",
    "/usr/lib/x86_64-linux-gnu/libgtk-3-0t64/gtk-query-immodules-3.0",
    "/usr/lib/x86_64-linux-gnu/gstreamer-1.0/libgstgtkwayland.so",
];

/// The directory of GTK 3's modules -- its input methods and print
/// backends --, each of which names GTK 3 and is loaded by a GTK 3 program
/// alone.
const LOADER_MODULES: &str = "/usr/lib/x86_64-linux-gnu/gtk-3.0/";

/// The panel's unit, the breaker's part.
fn panel() -> String {
    atomos_peer::unit::session_part(atomos_programs::SHELL.name, "panel")
}

/// The drop-in that takes GTK 4's switch out of the panel's unit: the
/// breaker's session, whose list lacks it for the panel.
fn panel_breaker() -> String {
    format!("/run/systemd/system/{}.d/50-accessibility.conf", panel())
}

/// The holder of `org.a11y.Bus`, running as `ada` in a login of hers: its
/// lines as they come, and those read so far.
struct Holder {
    /// The login it runs in.
    login: Child,
    /// Its lines, each as it is said.
    lines: Receiver<String>,
    /// The lines read so far.
    said: Vec<String>,
}

impl Holder {
    /// The holder started by `ada` over `port` with `key`, once it says
    /// the name is its own.
    fn started(port: u16, key: &Path) -> Self {
        let mut login = ssh_as(
            "ada",
            port,
            key,
            &format!("exec /usr/lib/atomos/atomos-testd hold-accessibility-bus {HELD} enabled"),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("ada's login starts");
        let out = login.stdout.take().expect("the holder's output");
        let (sender, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let mut holder = Self {
            login,
            lines,
            said: Vec::new(),
        };
        let first = holder.next_line();
        assert!(
            first.as_deref().is_some_and(|line| line.starts_with(HOLDS)),
            "the holder holds no name: {first:?}"
        );
        holder
    }

    /// The next line the holder says, within an answer's time; none where
    /// it says none.
    fn next_line(&mut self) -> Option<String> {
        match self.lines.recv_timeout(Timeout::Answer.duration()) {
            Ok(line) => {
                self.said.push(line.clone());
                Some(line)
            }
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => None,
        }
    }

    /// Every call it was asked since it held the name, each as it said it:
    /// the lines read so far and those come since, taken without waiting.
    fn asked(&mut self) -> Vec<String> {
        self.said.extend(self.lines.try_iter());
        self.said
            .iter()
            .filter(|line| line.starts_with(ASKED))
            .cloned()
            .collect()
    }

    /// Whether it still holds the name: its login runs, and it has said
    /// neither its time's end nor the name taken from it.
    fn holds(&mut self) -> bool {
        matches!(self.login.try_wait(), Ok(None))
            && !self
                .said
                .iter()
                .any(|line| line.starts_with("released ") || line.starts_with("lost "))
    }

    /// The first call it says it was asked that `wanted` takes, within an
    /// answer's time; none where it says none.
    fn until_asked(&mut self, wanted: impl Fn(&str) -> bool) -> Option<String> {
        let deadline = std::time::Instant::now() + Timeout::Answer.duration();
        while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
            let Ok(line) = self.lines.recv_timeout(left) else {
                return None;
            };
            self.said.push(line.clone());
            if line.starts_with(ASKED) && wanted(&line) {
                return Some(line);
            }
        }
        None
    }

    /// Its login ended, and everything it said.
    fn ended(mut self) -> Vec<String> {
        let _ = self.login.kill();
        let _ = self.login.wait();
        self.said.extend(self.lines.try_iter());
        self.said
    }
}

/// Whether the holder's line `asked` is of a call Chromium's processes
/// made: its unit's, or a scope's of its own (`app-<app ID>-<pid>.scope`).
fn chromium_s(asked: &str) -> bool {
    asking_unit(asked).is_some_and(|unit| unit.starts_with(&format!("app-{CHROMIUM_APP}")))
}

/// Chromium started by `ada` over `port` with `key` as an app of hers is,
/// a unit her manager makes -- which hands it the session's list, read from
/// `environment.d` --, on the session's display, in a profile of its own,
/// `unit` the words of `systemd-run` that change its unit, until its zygote
/// and a renderer run and it has moved itself into a scope of its own -- a
/// call of its on the session bus answered. Its environment is never read
/// back: Chromium writes its process's title over the memory its
/// environment was handed in, which `/proc/<pid>/environ` reads.
fn chromium_started(port: u16, key: &Path, unit: &str) {
    let chromium = atomos_app_id::app_unit(CHROMIUM_APP);
    as_ada(
        port,
        key,
        &format!(
            "rm -rf /tmp/accessibility-chromium && systemd-run --user --quiet --unit='{chromium}' \
             --slice=app.slice --setenv=WAYLAND_DISPLAY={socket} {unit} \
             /usr/lib/chromium/chromium --ozone-platform=wayland --no-first-run \
             --user-data-dir=/tmp/accessibility-chromium about:blank",
            socket = atomos_modules::desktop::SOCKET,
        ),
        "Chromium could not be started",
    );
    let started = as_ada_until(
        port,
        key,
        CHROMIUM_PLACES,
        "Chromium in a scope of its own, with its zygote and a renderer",
        chromium_settled,
    );
    println!("Chromium's processes ({unit}):\n{started}");
}

/// Chromium stopped by `ada` over `port` with `key`, its profile removed.
fn chromium_stopped(port: u16, key: &Path) {
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user stop '{}' 'app-org.chromium.Chromium-*.scope'; \
             rm -rf /tmp/accessibility-chromium",
            atomos_app_id::app_unit(CHROMIUM_APP)
        ),
        "Chromium could not be stopped",
    );
}

/// The unit a control group holds, by its last element: the holder's line
/// `... group <path>`; none where the line names no group's path.
fn asking_unit(line: &str) -> Option<&str> {
    line.rsplit_once(" group ")
        .filter(|(_, group)| group.starts_with('/'))
        .and_then(|(_, group)| group.rsplit('/').next())
}

/// The shell's parts' units, each `<program>-<part>.service`.
fn shell_units() -> Vec<String> {
    atomos_programs::SHELL_PARTS
        .iter()
        .map(|part| atomos_peer::unit::session_part(atomos_programs::SHELL.name, part))
        .collect()
}

/// The part `unit` answered a call its main loop answers, asked by `ada`
/// over `port` with `key` on the shell's own object (`org.gtk.Actions`'
/// `DescribeAll`, which GDBus answers from the application's main context,
/// so only once the part's start -- its windows, and GTK's accessibility
/// with them -- has run): what a part's start is waited for by.
fn answered_once_started(port: u16, key: &Path, unit: &str) {
    let path = atomos_activation::object_path(
        atomos_programs::SHELL
            .identifier
            .expect("the shell's identifier")
            .word(),
    );
    let said = as_ada_until(
        port,
        key,
        &format!(
            "for name in $(busctl --user list --unique --no-legend | \
             awk '$6 == \"{unit}\" {{print $1}}'); do \
             busctl --user --timeout=20 call \"$name\" {path} org.gtk.Actions DescribeAll \
             > /dev/null 2>&1 && echo \"answered {unit} $name\"; done; true"
        ),
        &format!("{unit} answered once started"),
        |said| said.contains(&format!("answered {unit} ")),
    );
    println!("{}", said.trim());
}

/// The census, as root reads it over `port` with `root`'s key, in one scan
/// of every file under `/usr`: `speaker <file>` for each of [`SPEAKERS`]
/// and `loader <file>` for each of [`LOADERS`] as its path leads, and
/// `names <file>:<word>` for each file and each of [`BUS_NAMES`] and
/// [`LOADER_NAMES`] it names.
fn speakers_carried(port: u16, root: &Path) -> String {
    let words: Vec<String> = BUS_NAMES
        .iter()
        .chain(&LOADER_NAMES)
        .map(|word| format!("-e {word}"))
        .collect();
    as_root(
        port,
        root,
        &format!(
            "for known in {speakers}; do echo \"speaker $(readlink -f \"$known\")\"; done; \
             for known in {loaders}; do echo \"loader $(readlink -f \"$known\")\"; done; \
             find /usr -xdev -type f -size +1k -print0 | \
             xargs -0 grep -a -o -H -F {words} 2>/dev/null | sort -u | sed 's|^|names |'; true",
            speakers = SPEAKERS.join(" "),
            loaders = LOADERS.join(" "),
            words = words.join(" "),
        ),
    )
}

/// What the census `readout` ([`speakers_carried`]) found beyond the
/// known files -- each file with the word it names --, and the known files
/// it did not find naming a word of their kind: both empty where the
/// image's speakers of the accessibility bus and its loaders of GTK 3 and
/// AT-SPI's bridge are exactly the known ones.
fn unknown_and_missing(readout: &str) -> (Vec<String>, Vec<&str>) {
    let listed = |prefix: &str| -> BTreeSet<&str> {
        readout
            .lines()
            .filter_map(|line| line.strip_prefix(prefix))
            .collect()
    };
    let (speakers, loaders) = (listed("speaker "), listed("loader "));
    let named: BTreeSet<(&str, &str)> = readout
        .lines()
        .filter_map(|line| line.strip_prefix("names ")?.rsplit_once(':'))
        .collect();
    let speaks = |word: &&str| BUS_NAMES.contains(word);
    let unknown = named
        .iter()
        .filter(|(file, word)| {
            if speaks(word) {
                !speakers.contains(file)
            } else {
                !loaders.contains(file) && !file.starts_with(LOADER_MODULES)
            }
        })
        .map(|(file, word)| format!("{file} ({word})"))
        .collect();
    let found = |file: &str, kind: bool| {
        named
            .iter()
            .any(|(named, word)| *named == file && speaks(word) == kind)
    };
    let missing = speakers
        .iter()
        .filter(|file| !found(file, true))
        .chain(loaders.iter().filter(|file| !found(file, false)))
        .copied()
        .collect();
    (unknown, missing)
}

/// Every process of the shell's parts and of the person's apps, as root
/// reads its environment over `port` with `root`'s key: `told <group>
/// <pid>` where it holds `GTK_A11Y=none` and `ACCESSIBILITY_ENABLED=0`,
/// `untold <group> <pid>` where it does not; a process that ended between
/// the two reads is said neither way.
fn environments(port: u16, root: &Path) -> String {
    let groups: Vec<String> = shell_units()
        .iter()
        .map(|unit| format!("/sys/fs/cgroup$(systemctl show -P ControlGroup {unit})"))
        .collect();
    as_root(
        port,
        root,
        &format!(
            "for group in {} /sys/fs/cgroup/user.slice/user-*.slice/user@*.service/app.slice/app-*.service; do \
             for pid in $(cat \"$group/cgroup.procs\"); do \
             environment=$(tr '\\0' '\\n' < /proc/$pid/environ) || continue; \
             if printf '%s\\n' \"$environment\" | grep -qx 'GTK_A11Y=none' && \
             printf '%s\\n' \"$environment\" | grep -qx 'ACCESSIBILITY_ENABLED=0'; \
             then echo \"told $group $pid\"; else echo \"untold $group $pid\"; fi; \
             done; done",
            groups.join(" ")
        ),
    )
}

/// The claim, its breakers and the census, on the desktop `machine`,
/// whose person `ada` logs in over `port` with `key` and root with `root`.
///
/// # Panics
///
/// Where the census finds a file that names the bus or loads its bridge
/// beyond [`SPEAKERS`] and [`LOADERS`], or misses one of them; where a
/// process of the parts or of an app lacks the list's switches;
/// where the holder was asked anything while they were said, or where the
/// panel without `GTK_A11Y=none` or Chromium without
/// `ACCESSIBILITY_ENABLED=0` did not ask.
pub(crate) fn no_program_of_the_session_asks_her_program_for_an_accessibility_bus(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    // The census: no file of the image speaks to the accessibility bus
    // but the known ones.
    let census = speakers_carried(port, root);
    println!("the census of the accessibility bus's speakers:\n{census}");
    let (unknown, missing) = unknown_and_missing(&census);
    assert!(
        unknown.is_empty() && missing.is_empty(),
        "the image's speakers of the accessibility bus and loaders of its bridge are not \
         the known ones: new {unknown:?}, gone {missing:?}"
    );
    let mut holder = Holder::started(port, key);
    // Every GTK part of the session started again while the name is hers,
    // and every app opened, as the person opens one.
    as_root(
        port,
        root,
        &format!("systemctl restart {}", shell_units().join(" ")),
    );
    for unit in shell_units() {
        answered_once_started(port, key, &unit);
    }
    let apps = every_app_opened(machine, port, key);
    println!("opened while the name was held: {apps:?}");
    // And Chromium, in a unit her manager makes, as her manager starts one
    // -- the list read from `environment.d` -- asks nothing, once its start
    // has reached the bus, within an answer's time: without the list it
    // asks within it (the breaker below).
    chromium_started(port, key, "");
    let chromium_asked = holder.until_asked(chromium_s);
    assert_eq!(chromium_asked, None, "Chromium asked the holder");
    chromium_stopped(port, key);

    // (a) Each process of the parts and the apps told.
    let told = environments(port, root);
    println!("their environments:\n{told}");
    let lines: Vec<&str> = told.lines().filter(|line| line.contains("told ")).collect();
    assert!(
        lines.iter().all(|line| line.starts_with("told ")),
        "a process without the list's switches:\n{told}"
    );
    for unit in shell_units().iter().chain(&apps) {
        assert!(
            lines.iter().any(|line| line.contains(&format!("/{unit} "))),
            "no process of {unit} read:\n{told}"
        );
    }
    // (b) The holder was asked nothing from the moment it held the name,
    // and holds it still.
    let asked = holder.asked();
    assert!(asked.is_empty(), "the holder was asked: {asked:#?}");
    assert!(
        holder.holds(),
        "the holder let the name go: {:?}",
        holder.said
    );

    // The breakers. The panel's unit without `GTK_A11Y=none`, started again
    // while the name is held, asks for the bus.
    let (panel, breaker) = (panel(), panel_breaker());
    as_root(
        port,
        root,
        &format!(
            "mkdir -p \"$(dirname {breaker})\" && \
             printf '[Service]\\nUnsetEnvironment={variable}\\n' > {breaker} && \
             systemctl daemon-reload && systemctl restart {panel}",
            variable = TOOLKIT_ACCESSIBILITY.word(),
        ),
    );
    answered_once_started(port, key, &panel);
    let bridged = holder.until_asked(|line| {
        line.starts_with("asked org.a11y.Bus.GetAddress ")
            && asking_unit(line) == Some(panel.as_str())
    });
    println!("asked of the panel's breaker: {bridged:?}");
    assert!(
        bridged.is_some(),
        "the panel without the variable asked nothing: {:#?}",
        holder.asked()
    );
    as_root(
        port,
        root,
        &format!("rm {breaker} && systemctl daemon-reload && systemctl restart {panel}"),
    );
    // Chromium without `ACCESSIBILITY_ENABLED=0` asks whether accessibility
    // is on and, told so, for the bus (the census: `NO_AT_BRIDGE=1` changes
    // none of it).
    chromium_started(
        port,
        key,
        &format!(
            "--property=UnsetEnvironment={}",
            PLATFORM_ACCESSIBILITY.word()
        ),
    );
    let bridged = holder
        .until_asked(|line| line.starts_with("asked org.a11y.Bus.GetAddress ") && chromium_s(line));
    println!("asked of Chromium's breaker: {bridged:?}");
    chromium_stopped(port, key);
    let said = holder.ended();
    println!("the holder said:\n{}", said.join("\n"));
    assert!(
        said.iter().any(|line| {
            line.starts_with("asked org.freedesktop.DBus.Properties.Get /org/a11y/bus org.a11y.Status IsEnabled ")
                && chromium_s(line)
        }) && bridged.is_some(),
        "Chromium without ACCESSIBILITY_ENABLED=0 did not ask"
    );
}

#[cfg(test)]
mod tests {
    use super::{asking_unit, unknown_and_missing};

    /// Verifies: REQ-BUS-176. Technique: partition, a session unit's, an
    /// app's, a line with no group and one whose group went unread. Oracle:
    /// the holder's table (docs/boot/testd.md).
    ///
    /// A holder's line names the unit whose group asked.
    #[test]
    fn a_holder_s_line_names_the_unit_that_asked() {
        assert_eq!(
            asking_unit(
                "asked org.a11y.Bus.GetAddress /org/a11y/bus by :1.9 uid 1000 group \
                 /user.slice/user-1000.slice/user-1000-session.slice/atomos-shell-panel.service"
            ),
            Some("atomos-shell-panel.service")
        );
        assert_eq!(
            asking_unit(
                "asked org.freedesktop.DBus.Properties.Get /org/a11y/bus by :1.40 uid 1000 \
                 group /user.slice/user-1000.slice/user@1000.service/app.slice/\
                 app-org.chromium.Chromium-812.scope"
            ),
            Some("app-org.chromium.Chromium-812.scope")
        );
        assert_eq!(asking_unit("asked x.Y / by :1.2 unknown: gone"), None);
        assert_eq!(
            asking_unit("asked x.Y / by :1.2 uid 1000 group unread: no such file or directory"),
            None
        );
    }

    /// Verifies: REQ-BUS-176. Technique: partition, the known files alone, a
    /// new speaker, a new loader of GTK 3, a new client of AT-SPI's library, a
    /// module of GTK 3's, a known file gone, one that names only a word of the
    /// other kind, and a line of neither kind. Oracle: the census's lines as
    /// `speakers_carried` has them said.
    ///
    /// The census finds what names the accessibility bus or loads its
    /// bridge beyond the known files, and the known files it does not find.
    #[test]
    fn the_census_tells_a_new_speaker_or_loader_and_a_gone_one() {
        let known = "speaker /usr/lib/a.so.1.2\nspeaker /usr/bin/c\n\
                     loader /usr/lib/g3.so.0.2\nloader /usr/bin/c\n";
        let held = "names /usr/lib/a.so.1.2:org.a11y.Bus\nnames /usr/bin/c:org.a11y.Status\n\
                    names /usr/bin/c:libgtk-3.so.0\nnames /usr/lib/g3.so.0.2:libatk-bridge-2.0.so.0\n\
                    names /usr/lib/x86_64-linux-gnu/gtk-3.0/3.0.0/immodules/im-ipa.so:libgtk-3.so.0\n";
        assert_eq!(
            unknown_and_missing(&format!("{known}{held}other /x\n")),
            (Vec::<String>::new(), vec![])
        );
        assert_eq!(
            unknown_and_missing(&format!(
                "{known}{held}names /usr/bin/qt:org.a11y.Bus\nnames /usr/bin/gtk3-app:libgtk-3.so.0\n\
                 names /usr/bin/atspi-client:libatspi.so.0\n"
            )),
            (
                vec![
                    "/usr/bin/atspi-client (libatspi.so.0)".to_owned(),
                    "/usr/bin/gtk3-app (libgtk-3.so.0)".to_owned(),
                    "/usr/bin/qt (org.a11y.Bus)".to_owned()
                ],
                vec![]
            )
        );
        // A speaker that names only a loader's word is a speaker gone, and
        // the word a loader's it is not.
        assert_eq!(
            unknown_and_missing(&format!(
                "{known}names /usr/bin/c:org.a11y.Status\nnames /usr/bin/c:libgtk-3.so.0\n\
                 names /usr/lib/g3.so.0.2:libatk-bridge-2.0.so.0\n\
                 names /usr/lib/a.so.1.2:libgtk-3.so.0\n"
            )),
            (
                vec!["/usr/lib/a.so.1.2 (libgtk-3.so.0)".to_owned()],
                vec!["/usr/lib/a.so.1.2"]
            )
        );
    }
}
