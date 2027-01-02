// SPDX-License-Identifier: Apache-2.0

//! The shell's memory over time, measured (measurement 0193's division,
//! D-20261222-2030): each part's, the compositor's and two apps' memory by
//! kind of mapping, and the processor time each took, sampled every
//! [`EVERY`] through an idle session and through each of the actions a
//! person repeats -- the overview opened and left, the quick settings
//! opened and closed, the clock's tick, an app started and closed --, so
//! that growth per action that never falls back (a leak) is told from
//! growth that ends at a level (a cache), and by which kind of mapping it
//! grows: the main heap, malloc's other arenas, large allocations of their
//! own (a renderer's textures and buffers), shared memory (Wayland's
//! buffers), the graphics device. The time from a key or a click to the
//! part's drawing on the screen is read for the first openings. Run with
//! each [`Drawing`]: GTK and Mesa as the image sets them -- on the test's
//! machine, which draws in software, the shell's parts on GTK's cairo
//! renderer, which leaves GSK's GL renderer and Mesa out --, and GSK's GL
//! renderer on Mesa's llvmpipe for the shell, alone or with the
//! compositor, which tells Mesa's driver from GSK. What each process really
//! draws with is read from it: its variables and its mapped libraries.
//!
//! Everything is printed under lines that start [`READ`].

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md \u{a7}6b)"
)]

use std::fmt::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_palette::BACKGROUND;
use atomos_test_image::fitting::Laid;
use atomos_testkit::qemu::Machine;
use atomos_testkit::screen::{Button, Picture};

use super::desktop::{SCREEN, Setting, as_ada, her_setting};
use super::pooled::as_root;

/// What starts every line of the readout.
const READ: &str = "READ shell memory";

/// How often the memory is read.
const EVERY: Duration = Duration::from_secs(10);

/// How many times each action is repeated.
const REPEATS: usize = 200;

/// How many of the first openings of the overview and of the quick
/// settings are timed from the key or the click to the screen.
const TIMED: usize = 10;

/// How long the shell is given to draw an action's step in software:
/// a frame of the shell under softpipe takes up to 1.44 s on a build VM
/// (the ghost frame's evidence, 2026-12-24).
const STEP: Duration = Duration::from_millis(1500);

/// How long an app started is let run before it is closed: its window
/// drawn in software.
const APP_RUNS: Duration = Duration::from_secs(3);

/// Every how many starts of the app its own memory is read, drawn.
const APP_READ_EVERY: usize = 20;

/// The ticks of the clock watched with its seconds shown.
const TICKS: Duration = Duration::from_secs(200);

/// Where the system area of the bar is, which opens the quick settings.
const SYSTEM_AREA: (u32, u32) = (1250, 12);

/// The quick settings' menu on the 1280x800 screen.
const MENU: [usize; 4] = [840, 50, 1270, 130];

/// The overview's search entry, below the bar, at the screen's middle.
const ENTRY: [usize; 4] = [480, 36, 800, 90];

/// The dconf key that shows the clock's seconds.
const SECONDS: &str = "/org/gnome/desktop/interface/clock-show-seconds";

/// The apps whose memory is read beside the shell's, by their application
/// identifiers: their names on the session bus, which opens them, and
/// their units' (`atomos_app_id::app_unit`).
const APPS: [&str; 2] = ["de.ts13.atomos.Calculator", "de.ts13.atomos.Files"];

/// What the shell and the apps are drawn with for one run.
pub(crate) struct Drawing {
    /// Its name in the readout.
    pub(crate) name: &'static str,
    /// The variables the shell's parts are started with on top of their
    /// units', by a drop-in over each that the test image lays
    /// ([`Drawing::laid`]).
    pub(crate) shell: &'static [(&'static str, &'static str)],
    /// Whether the parts may map memory writable and executable, which
    /// llvmpipe's compiler needs (`MemoryDenyWriteExecute=no`): for the
    /// measurement alone.
    pub(crate) executable: bool,
    /// Whether the compositor is set to draw so too -- its variables and
    /// its memory --, by the same drop-in over the session's unit.
    pub(crate) compositor: bool,
    /// How long the idle session is watched.
    pub(crate) idle: Duration,
    /// How many times each action is repeated.
    pub(crate) repeats: usize,
}

/// GTK and Mesa as the image sets them: on a machine that draws in
/// software, as the test's does, the shell's parts on GTK's cairo
/// renderer, the compositor on softpipe, the apps as GTK chooses.
pub(crate) const AS_THE_IMAGE: Drawing = Drawing {
    name: "as the image sets it",
    shell: &[],
    executable: false,
    compositor: false,
    idle: Duration::from_secs(600),
    repeats: REPEATS,
};

/// Mesa's llvmpipe for the compositor and the shell's parts, each with
/// GTK's renderer as the image leaves it: what the compositor's frames and
/// processor time are on it.
pub(crate) const ALL_ON_LLVMPIPE: Drawing = Drawing {
    name: "llvmpipe for the compositor and the shell",
    shell: &[("GALLIUM_DRIVER", "llvmpipe")],
    executable: true,
    compositor: true,
    idle: Duration::from_secs(120),
    repeats: 40,
};

/// GSK's GL renderer on Mesa's llvmpipe for the shell, the apps as the
/// image sets them: what of the shell's memory is softpipe's.
pub(crate) const LLVMPIPE: Drawing = Drawing {
    name: "GL on llvmpipe for the shell",
    shell: &[("GSK_RENDERER", "gl"), ("GALLIUM_DRIVER", "llvmpipe")],
    executable: true,
    compositor: false,
    idle: Duration::from_secs(60),
    repeats: 40,
};

impl Drawing {
    /// What the test image lays over the root for the run, so that the
    /// machine starts drawn as the run asks -- never a unit's configuration
    /// rewritten while it runs (decision 0414, point 2): a drop-in over
    /// each of the shell's parts' units, and over the session's where the
    /// compositor draws so too, with its variables -- the drawing unit's
    /// file set aside, which systemd reads after every `Environment=` and so
    /// would override the run's -- and, where the parts map memory writable
    /// and executable, that.
    pub(crate) fn laid(&self) -> Vec<Laid> {
        let mut laid = Vec::new();
        if !self.shell.is_empty() || self.executable {
            let mut lines = String::from(
                "# Written by atomos for a test: the session drawn as a measurement asks.\n\
                 [Service]\nEnvironmentFile=\n",
            );
            for (variable, value) in self.shell {
                let _ = writeln!(lines, "Environment={variable}={value}");
            }
            if self.executable {
                lines.push_str("MemoryDenyWriteExecute=no\n");
            }
            let units = atomos_programs::SHELL_PARTS
                .iter()
                .map(|part| atomos_peer::unit::session_part(atomos_programs::SHELL.name, part))
                .chain(self.compositor.then(|| "atomos-desktop.service".to_owned()));
            for unit in units {
                let path = format!("/etc/systemd/system/{unit}.d/96-atomos-test-drawing.conf");
                laid.push(
                    Laid::file(&path, 0o644, lines.clone().into_bytes())
                        .unwrap_or_else(|why| panic!("{path}: {why}")),
                );
            }
        }
        laid
    }
}

/// The kinds of mapping of a process's `smaps`, summed per kind by `mawk`:
/// its rows `<kind> vmas <n> rss <kB> anon <kB> huge <kB>` -- the last
/// what of it is in transparent huge pages --, and the count and size of
/// the anonymous mappings of a MiB or more -- each a large allocation of
/// its own, as glibc maps one past its threshold. A thread's malloc arena
/// starts at a multiple of 64 MiB (glibc's `HEAP_MAX_SIZE` on 64-bit),
/// told by its address.
const BY_KIND: &str = r#"/^[0-9a-f]+-[0-9a-f]+ / {
  split($1, r, "-"); name = $6; a = r[1]; n = length(a)
  if (name == "[heap]") kind = "heap"
  else if (name ~ /^\[stack/) kind = "stack"
  else if (name ~ /memfd:|^\/dev\/shm|^\/SYSV/) kind = "shm"
  else if (name ~ /^\/dev\/dri/) kind = "dri"
  else if (name ~ /\.so/) kind = "libs"
  else if (name ~ /^\//) kind = "files"
  else if (name ~ /^\[/) kind = "special"
  else if (substr(a, n - 5) == "000000" && index("048c", substr(a, n - 6, 1)) > 0) kind = "arena"
  else kind = "anon"
  vmas[kind]++; next }
/^Rss:/ { rss[kind] += $2 }
/^Anonymous:/ { anon[kind] += $2; if (kind == "anon" && $2 >= 1024) { big++; bigkb += $2 } }
/^AnonHugePages:/ { huge[kind] += $2 }
END {
  for (k in vmas) printf "  %s vmas %d rss %d anon %d huge %d\n", k, vmas[k], rss[k], anon[k], huge[k]
  printf "  large-allocations %d anon %d\n", big, bigkb }"#;

/// What the readout reads of one process, `pid` a shell expression for
/// it: its threads, the processor time it took (`utime` and `stime` of
/// `/proc/<pid>/stat`, in clock ticks), its `smaps_rollup`'s totals and its
/// mappings by kind.
fn of_process(name: &str, pid: &str) -> String {
    format!(
        "pid={pid}; if [ -n \"$pid\" ] && [ -d /proc/$pid ]; then \
         echo \"{name} pid $pid threads $(ls /proc/$pid/task | wc -l) \
         cpu $(mawk '{{print $14 + $15}}' /proc/$pid/stat)\"; \
         grep -E '^(Rss|Pss_Anon|Pss_File|Pss_Shmem|Anonymous|AnonHugePages|Swap):' \
           /proc/$pid/smaps_rollup | tr -s ' ' | sed 's/^/  /'; \
         mawk '{BY_KIND}' /proc/$pid/smaps | sort; \
         else echo \"{name} not running\"; fi; "
    )
}

/// What each process draws with, read from it: the variables that choose
/// GTK's renderer and Mesa's driver, the libraries of each kind of drawing
/// it mapped -- Mesa's Gallium, LLVM, Vulkan's loader and lavapipe -- and
/// its anonymous executable mappings, which only a compiler at run time
/// (llvmpipe's, lavapipe's) makes.
fn drawn_with(name: &str, pid: &str) -> String {
    format!(
        "pid={pid}; if [ -n \"$pid\" ] && [ -d /proc/$pid ]; then \
         echo \"{name} pid $pid draws with: $(tr '\\0' '\\n' < /proc/$pid/environ \
           | grep -E '^(GSK_RENDERER|GDK_DISABLE|GDK_DEBUG|GALLIUM_DRIVER|LIBGL_ALWAYS_SOFTWARE|\
MESA_LOADER_DRIVER_OVERRIDE)=' | tr '\\n' ' ')\"; \
         for lib in libgallium libLLVM libvulkan.so libvulkan_lvp libGLESv2 libEGL_mesa; do \
           echo \"  $lib $(grep -c $lib /proc/$pid/maps)\"; done; \
         echo \"  anonymous executable $(mawk '$2 ~ /x/ && NF < 6' /proc/$pid/maps | wc -l)\"; \
         else echo \"{name} not running\"; fi; "
    )
}

/// Where the machine is not drawn as `drawing` asks, by what it says of
/// itself: each of `units` -- the shell's parts, and the compositor where
/// the drawing sets it too -- as [`drawn_with`] reads it, `drawn`, not
/// started with each of the drawing's variables. A fitting that did not
/// take hold -- a drop-in another file of the image shadows -- would
/// otherwise measure the image as it ships, and stay green.
fn not_drawn_as_asked(drawing: &Drawing, units: &[String], drawn: &str) -> Vec<String> {
    let mut astray = Vec::new();
    for unit in units {
        let said = drawn.lines().find_map(|line| {
            line.strip_prefix(unit.as_str())?
                .strip_prefix(" pid ")?
                .split_once(" draws with:")
                .map(|(_, variables)| variables.trim())
        });
        let Some(variables) = said else {
            astray.push(format!("{unit}: not read running"));
            continue;
        };
        for (variable, value) in drawing.shell {
            let asked = format!("{variable}={value}");
            if !variables.split_whitespace().any(|set| set == asked) {
                astray.push(format!("{unit}: started without {asked}: {variables}"));
            }
        }
    }
    astray
}

/// The processes read: each part of the shell by its unit, the
/// compositor's, and each of [`APPS`] by its unit, and its unit's group in the person's
/// service manager, `uid` the person's id -- each a name and a shell
/// expression for its process.
fn measured_processes(parts: &[String], uid: &str) -> Vec<(String, String)> {
    let main = |unit: &str| format!("$(systemctl show --property=MainPID --value {unit})");
    parts
        .iter()
        .map(|unit| (unit.clone(), main(unit)))
        .chain([(
            "atomos-desktop.service".to_owned(),
            main("atomos-desktop.service"),
        )])
        .chain(APPS.iter().map(|app| {
            let unit = atomos_app_id::app_unit(app);
            let pid = format!(
                "$(head -n 1 /sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/\
                 app.slice/{unit}/cgroup.procs 2>/dev/null)"
            );
            (unit, pid)
        }))
        .collect()
}

/// Reads the memory every [`EVERY`] at the most, printing it under the
/// phase's name and the time since the measurement began.
struct Sampler<'a> {
    /// The machine's SSH port.
    port: u16,
    /// Root's key.
    root: &'a Path,
    /// The script that reads it all.
    script: String,
    /// When the measurement began.
    began: Instant,
    /// When it was read last.
    last: Option<Instant>,
}

impl Sampler<'_> {
    /// Reads now, whenever it was read last.
    fn read(&mut self, phase: &str, step: usize) {
        let now = Instant::now();
        let said = as_root(self.port, self.root, &self.script);
        println!(
            "{READ} {phase} at {:.0} s, step {step}\n{said}",
            now.duration_since(self.began).as_secs_f64()
        );
        self.last = Some(now);
    }

    /// Reads if [`EVERY`] has passed since it was read last.
    fn due(&mut self, phase: &str, step: usize) {
        if self.last.is_none_or(|last| last.elapsed() >= EVERY) {
            self.read(phase, step);
        }
    }

    /// Repeats `act` `repeats` times, each told its step from 1, reading
    /// when due, and once after.
    fn through(&mut self, phase: &str, repeats: usize, mut act: impl FnMut(usize)) {
        self.read(phase, 0);
        for step in 1..=repeats {
            act(step);
            self.due(phase, step);
        }
        self.read(phase, repeats);
    }

    /// Watches the session for `long`, reading when due, and once after.
    fn idle(&mut self, phase: &str, long: Duration) {
        self.read(phase, 0);
        let until = Instant::now() + long;
        while Instant::now() < until {
            #[expect(
                clippy::disallowed_methods,
                reason = "the subject is a while: the idle session watched for `long`, looked at each second for a reading due"
            )]
            std::thread::sleep(Duration::from_secs(1));
            self.due(phase, 0);
        }
        self.read(phase, 0);
    }
}

/// The time from `began` until `region` of the screen differs from
/// `before` in a third of its pixels at least: the drawing a key or a
/// click asked for shown.
fn shown_within(machine: &Machine, before: &Picture, region: [usize; 4], began: Instant) -> f64 {
    let [left, top, right, bottom] = region;
    let all = (right - left) * (bottom - top);
    loop {
        let now = machine
            .screen()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut differ = 0;
        for y in top..bottom {
            for x in left..right {
                let at = y * now.width + x;
                if now.pixels[at]
                    .iter()
                    .zip(before.pixels[at])
                    .any(|(a, b)| a.abs_diff(b) > 2)
                {
                    differ += 1;
                }
            }
        }
        let taken = began.elapsed().as_secs_f64();
        if differ * 3 >= all || taken > 10.0 {
            return taken;
        }
    }
}

/// The screen now.
fn screen(machine: &Machine) -> Picture {
    machine
        .screen()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// [`the_shell_s_memory_measured`] on the desktop machine built in `at`,
/// its test image laying what `drawing` asks ([`Drawing::laid`]), started
/// drawn so, root's key at `keys/ssh-root` beneath `at`.
pub(crate) fn the_shell_s_memory_measured_in(at: &Path, drawing: &Drawing) {
    let desktop = super::desktop::a_desktop_machine_laying(at, &drawing.laid()).session();
    the_shell_s_memory_measured(
        &desktop.machine,
        desktop.port,
        (&desktop.key, &at.join("keys/ssh-root")),
        drawing,
    );
}

/// The shell's memory measured through the idle session and each action
/// repeated, with every app of the kit opened and running -- each by its
/// name on the session bus, as a launcher opens it -- on a machine started
/// drawn as `drawing` says, by what its test image laid
/// ([`Drawing::laid`]).
fn the_shell_s_memory_measured(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    drawing: &Drawing,
) {
    // Every app of the kit opened and running, and the session's windows
    // drawn over its background: waited for, not waited to settle, as every
    // app of the kit is open and the System Monitor's graphs, where no
    // wider window lies above it, show, redrawn each second.
    super::desktop_apps::every_app_opened(machine, port, key);
    super::desktop::first_screen_that(machine, "the session's apps drawn", |picture| {
        picture.share_of(BACKGROUND, 2) < 0.95
    });
    let parts: Vec<String> = atomos_programs::SHELL_PARTS
        .iter()
        .map(|part| atomos_peer::unit::session_part(atomos_programs::SHELL.name, part))
        .collect();
    let uid = as_root(port, root, "id -u ada").trim().to_owned();
    let slice = atomos_peer::unit::session_slice(
        uid.parse()
            .unwrap_or_else(|_| panic!("ada's id is no number: {uid}")),
    );
    let processes = measured_processes(&parts, &uid);
    let mut script = format!(
        "systemctl show --property=Id,MemoryCurrent,MemoryPeak,MemorySwapCurrent {slice} \
         user-{uid}.slice; grep -E '^thp_(fault_alloc|collapse_alloc|split_page) ' /proc/vmstat; "
    );
    let mut drawn = String::new();
    for (name, pid) in &processes {
        script.push_str(&of_process(name, pid));
        drawn.push_str(&drawn_with(name, pid));
    }
    let mut sampler = Sampler {
        port,
        root,
        script,
        began: Instant::now(),
        last: None,
    };
    println!("{READ} drawing {}", drawing.name);
    let at_the_start = as_root(port, root, &drawn);
    println!("{READ} drawn with, at the start\n{at_the_start}");
    // Transparent huge pages as the kernel is set: what of a sparse heap
    // a huge page fills, and what khugepaged collapses while it idles.
    let huge = as_root(
        port,
        root,
        "cd /sys/kernel/mm/transparent_hugepage && grep -H . enabled defrag \
         khugepaged/max_ptes_none khugepaged/scan_sleep_millisecs khugepaged/pages_to_scan",
    );
    println!("{READ} transparent huge pages\n{huge}");
    let drawn_units: Vec<String> = parts
        .iter()
        .cloned()
        .chain(
            drawing
                .compositor
                .then(|| "atomos-desktop.service".to_owned()),
        )
        .collect();
    let astray = not_drawn_as_asked(drawing, &drawn_units, &at_the_start);
    assert!(
        astray.is_empty(),
        "the machine is not drawn as {} asks -- its fitting did not take hold:\n{}",
        drawing.name,
        astray.join("\n")
    );
    sampler.idle("idle", drawing.idle);
    the_openings(machine, (port, root), &mut sampler, (drawing, &drawn));
    her_setting(port, key, SECONDS, Setting::Boolean(true));
    sampler.idle("the clock's seconds", TICKS);
    her_setting(port, key, SECONDS, Setting::Boolean(false));
    an_app_again_and_again(port, (key, root), &mut sampler, (drawing, &processes));
    sampler.idle("idle after", Duration::from_secs(120));
}

/// The overview opened and left, and the quick settings opened and closed,
/// each `drawing.repeats` times, the first [`TIMED`] openings timed; what
/// each process draws with, `drawn` its script, read once the overview
/// opened.
fn the_openings(
    machine: &Machine,
    (port, root): (u16, &Path),
    sampler: &mut Sampler<'_>,
    (drawing, drawn): (&Drawing, &str),
) {
    sampler.through("overview", drawing.repeats, |step| {
        let before = (step <= TIMED).then(|| screen(machine));
        let began = Instant::now();
        machine
            .press(&["meta_l"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        if let Some(before) = before {
            let taken = shown_within(machine, &before, ENTRY, began);
            println!("{READ} the overview's search shown {taken:.2} s after Super, opening {step}");
        }
#[expect(
            clippy::disallowed_methods,
            reason = "a person's pace, the measurement's condition: one action each STEP, the same under every drawing compared, whatever the shell drew by then"
        )]
        std::thread::sleep(STEP);
        machine
            .press(&["esc"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
#[expect(
            clippy::disallowed_methods,
            reason = "a person's pace, the measurement's condition: one action each STEP, the same under every drawing compared, whatever the shell drew by then"
        )]
        std::thread::sleep(STEP);
    });
    println!(
        "{READ} drawn with, the overview opened\n{}",
        as_root(port, root, drawn)
    );
    sampler.through("quick settings", drawing.repeats, |step| {
        let before = (step <= TIMED).then(|| screen(machine));
        let began = Instant::now();
        let mut qmp = machine.monitor().expect("QMP");
        atomos_testkit::screen::click(&mut qmp, SYSTEM_AREA, SCREEN, Button::Left, 1)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drop(qmp);
        if let Some(before) = before {
            let taken = shown_within(machine, &before, MENU, began);
            println!(
                "{READ} the quick settings shown {taken:.2} s after the click, opening {step}"
            );
        }
#[expect(
            clippy::disallowed_methods,
            reason = "a person's pace, the measurement's condition: one action each STEP, the same under every drawing compared, whatever the shell drew by then"
        )]
        std::thread::sleep(STEP);
        machine
            .press(&["esc"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
#[expect(
            clippy::disallowed_methods,
            reason = "a person's pace, the measurement's condition: one action each STEP, the same under every drawing compared, whatever the shell drew by then"
        )]
        std::thread::sleep(STEP);
    });
}

/// The Calculator opened by its name on the session bus, as a launcher
/// opens it, drawn and closed `drawing.repeats` times, its own memory read
/// drawn every [`APP_READ_EVERY`] starts, `processes` the processes read.
fn an_app_again_and_again(
    port: u16,
    (key, root): (&Path, &Path),
    sampler: &mut Sampler<'_>,
    (drawing, processes): (&Drawing, &[(String, String)]),
) {
    let [identifier, _] = APPS;
    let unit = atomos_app_id::app_unit(identifier);
    let app = unit.as_str();
    let app_process = processes
        .iter()
        .find(|(name, _)| name == app)
        .map(|(_, pid)| pid.clone())
        .expect("the Calculator is read");
    as_ada(port, key, &format!("systemctl --user stop {app}"), "stop");
    sampler.through("an app started and closed", drawing.repeats, |step| {
        as_ada(
            port,
            key,
            &format!(
                "{} && sleep {}",
                super::desktop_apps::activations(&[identifier]),
                APP_RUNS.as_secs()
            ),
            "the Calculator could not be started",
        );
        if step % APP_READ_EVERY == 1 {
            let drawn = as_root(
                port,
                root,
                &format!(
                    "{}{}",
                    of_process(app, &app_process),
                    drawn_with(app, &app_process)
                ),
            );
            println!("{READ} the Calculator drawn, start {step}\n{drawn}");
        }
        as_ada(
            port,
            key,
            &format!("systemctl --user stop {app}"),
            "the Calculator could not be closed",
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "a person's pace, the measurement's condition: a second between closing the app and starting it again"
        )]
        std::thread::sleep(Duration::from_secs(1));
    });
}

#[cfg(test)]
mod tests {
    use super::{AS_THE_IMAGE, LLVMPIPE, not_drawn_as_asked};

    /// Verifies: decision 0414, point 2. Technique: partition -- each
    /// drawing as the machine reads it drawn so, and each with its fitting
    /// not taken hold: a part started without a variable, a part not
    /// running. Oracle: the drawings' own variables.
    #[test]
    fn a_drawing_that_did_not_take_hold_is_named_and_one_that_did_is_not() {
        let parts = ["atomos-shell-panel.service".to_owned()];
        let drawn_on_llvmpipe = "atomos-shell-panel.service pid 812 draws with: \
                                 GSK_RENDERER=gl GALLIUM_DRIVER=llvmpipe \n  libgallium 3\n";
        let shipped = "atomos-shell-panel.service pid 812 draws with:\n  libgallium 0\n";
        assert_eq!(
            not_drawn_as_asked(&LLVMPIPE, &parts, drawn_on_llvmpipe),
            Vec::<String>::new()
        );
        assert_eq!(
            not_drawn_as_asked(&AS_THE_IMAGE, &parts, shipped),
            Vec::<String>::new()
        );
        assert_eq!(
            not_drawn_as_asked(&LLVMPIPE, &parts, shipped),
            [
                "atomos-shell-panel.service: started without GSK_RENDERER=gl: ",
                "atomos-shell-panel.service: started without GALLIUM_DRIVER=llvmpipe: ",
            ]
        );
        assert_eq!(
            not_drawn_as_asked(
                &LLVMPIPE,
                &parts,
                "atomos-shell-panel.service not running\n"
            ),
            ["atomos-shell-panel.service: not read running"]
        );
    }
}
