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
    /// units', by a drop-in in `/run`.
    pub(crate) shell: &'static [(&'static str, &'static str)],
    /// The variables the person's service manager starts the apps with on
    /// top (`systemctl --user set-environment`).
    pub(crate) apps: &'static [(&'static str, &'static str)],
    /// Whether the parts may map memory writable and executable, which
    /// llvmpipe's compiler needs (`MemoryDenyWriteExecute=no`): for the
    /// measurement alone.
    pub(crate) executable: bool,
    /// Whether the compositor is set to draw so too -- its variables and
    /// its memory -- and the session started again with it, the apps
    /// opened again after it.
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
    apps: &[],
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
    apps: &[],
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
    apps: &[],
    executable: true,
    compositor: false,
    idle: Duration::from_secs(60),
    repeats: 40,
};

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

/// The shell's `parts` and the apps set to draw as `drawing` says, each
/// started again: the parts by a drop-in in `/run`, the apps by their
/// service manager's environment.
fn drawn_as(
    machine: &Machine,
    (port, key, root): (u16, &Path, &Path),
    parts: &[String],
    drawing: &Drawing,
) {
    if !drawing.shell.is_empty() || drawing.executable {
        // The drawing unit's file set aside, which systemd reads after
        // every `Environment=` and so would override the run's.
        let mut lines = String::from("[Service]\\nEnvironmentFile=\\n");
        for (variable, value) in drawing.shell {
            let _ = write!(lines, "Environment={variable}={value}\\n");
        }
        if drawing.executable {
            lines.push_str("MemoryDenyWriteExecute=no\\n");
        }
        let session = "atomos-desktop.service".to_owned();
        let units: Vec<&String> = parts
            .iter()
            .chain(drawing.compositor.then_some(&session))
            .collect();
        for unit in &units {
            as_root(
                port,
                root,
                &format!(
                    "mkdir -p /run/systemd/system/{unit}.d && printf '{lines}' \
                     > /run/systemd/system/{unit}.d/50-drawing.conf"
                ),
            );
        }
        // Her apps closed before the compositor they draw on goes.
        if drawing.compositor {
            as_ada(
                port,
                key,
                &format!(
                    "systemctl --user stop {}",
                    super::desktop::quoted(&super::desktop::app_units())
                ),
                "the apps could not be closed",
            );
        }
        // The session started again restarts its parts, which it upholds.
        let restarted = if drawing.compositor {
            vec![&session]
        } else {
            units
        };
        as_root(
            port,
            root,
            &format!(
                "systemctl daemon-reload && systemctl restart {}",
                restarted
                    .iter()
                    .map(|unit| unit.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
        );
        // Her apps opened again once the session started again for the
        // new compositor, each by its name on the session bus: an app
        // opened before that compositor serves would end, finding no
        // display, and stay closed.
        if drawing.compositor {
            super::desktop_apps::the_session_started(port, key);
            super::desktop_apps::opened(port, key, &super::desktop::app_identifiers());
        }
    }
    if !drawing.apps.is_empty() {
        let set: Vec<String> = drawing
            .apps
            .iter()
            .map(|(variable, value)| format!("{variable}={value}"))
            .collect();
        // Closed, and opened again by their names on the session bus, so
        // that each starts in the environment set.
        let units: Vec<String> = APPS
            .iter()
            .map(|app| atomos_app_id::app_unit(app))
            .collect();
        as_ada(
            port,
            key,
            &format!(
                "systemctl --user set-environment {} && systemctl --user stop {} && {}",
                set.join(" "),
                super::desktop::quoted(&units),
                super::desktop_apps::activations(&APPS)
            ),
            "the apps could not be set to draw otherwise",
        );
    }
    // Every app of the kit opened and running, and the session's windows
    // drawn again over its background: waited for, not waited to settle,
    // as every app of the kit is open and the System Monitor's graphs,
    // where no wider window lies above it, show, redrawn each second.
    super::desktop_apps::every_app_opened(machine, port, key);
    super::desktop::first_screen_that(machine, "the session's apps drawn again", |picture| {
        picture.share_of(BACKGROUND, 2) < 0.95
    });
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

/// The shell's memory measured through the idle session and each action
/// repeated, with every app of the kit opened and running -- each by its
/// name on the session bus, as a launcher opens it -- the shell and the
/// apps drawn as `drawing` says ([`drawn_as`]).
pub(crate) fn the_shell_s_memory_measured(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    drawing: &Drawing,
) {
    super::desktop_apps::every_app_opened(machine, port, key);
    let parts: Vec<String> = atomos_programs::SHELL_PARTS
        .iter()
        .map(|part| atomos_peer::unit::session_part(atomos_programs::SHELL.name, part))
        .collect();
    drawn_as(machine, (port, key, root), &parts, drawing);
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
    println!(
        "{READ} drawn with, at the start\n{}",
        as_root(port, root, &drawn)
    );
    // Transparent huge pages as the kernel is set: what of a sparse heap
    // a huge page fills, and what khugepaged collapses while it idles.
    let huge = as_root(
        port,
        root,
        "cd /sys/kernel/mm/transparent_hugepage && grep -H . enabled defrag \
         khugepaged/max_ptes_none khugepaged/scan_sleep_millisecs khugepaged/pages_to_scan",
    );
    println!("{READ} transparent huge pages\n{huge}");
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

/// A process's mappings summed per file by `mawk` over its `smaps` -- an
/// anonymous mapping under `[anonymous]` --, each a row of its proportional
/// set size, resident set size, pages shared with another process clean and
/// dirty and pages its own clean and dirty, in KiB, and the file's name.
const BY_FILE: &str = r#"/^[0-9a-f]+-[0-9a-f]+ / {
  name = "[anonymous]"; if (NF >= 6) { name = $6; for (i = 7; i <= NF; i++) name = name " " $i }
  next }
/^Rss:/ { rss[name] += $2 }
/^Pss:/ { pss[name] += $2 }
/^Shared_Clean:/ { sc[name] += $2 }
/^Shared_Dirty:/ { sd[name] += $2 }
/^Private_Clean:/ { pc[name] += $2 }
/^Private_Dirty:/ { pd[name] += $2 }
END { for (n in rss) printf "%d %d %d %d %d %d %s\n", pss[n], rss[n], sc[n], sd[n], pc[n], pd[n], n }"#;

/// The rows of [`BY_FILE`] of 256 KiB or more proportionally, each said,
/// and the rest summed on one row.
const LARGEST: &str = r#"$1 >= 256 { print "  " $0; next }
{ p += $1; r += $2; c += $3; d += $4; q += $5; e += $6; n++ }
END { printf "  %d %d %d %d %d %d (the other %d files and mappings)\n", p, r, c, d, q, e, n }"#;

/// Every process of the machine that maps a library of the drawing --
/// Mesa's Gallium, LLVM, Mesa's EGL, OpenGL ES and its dispatch, GBM,
/// libdrm, Vulkan, virglrenderer's, GTK's own and libepoxy -- or a node of
/// the graphics device, a row `mapper <pid> <name> <file>` each, and each
/// such file's size on disk.
const MAPPERS: &str = r#"for p in /proc/[0-9]*; do
  name=$(cat $p/comm 2>/dev/null) || continue
  grep -oE '/[^ ]*(libgallium|libLLVM|libEGL|libGLES|libglapi|libgbm|libdrm|libvulkan|libvirgl|libgtk-4|libepoxy)[^ ]*$|/dev/dri/[a-zA-Z0-9]+' $p/maps 2>/dev/null \
    | sort -u | sed "s|^|mapper ${p#/proc/} $name |"
done
for f in $(cat /proc/[0-9]*/maps 2>/dev/null | grep -oE '/[^ ]*(libgallium|libLLVM|libEGL|libGLES|libglapi|libgbm|libdrm|libvulkan|libgtk-4|libepoxy)[^ ]*$' | sort -u); do
  echo "file $(stat -L -c %s $f) bytes $f"
done"#;

/// The shell's parts' memory taken apart by file, once (measurement 0566,
/// the coordinator's note of 2026-12-30 21:45), in the person's second
/// login with no app, as the memory budgets read it: the session's figures
/// as [`super::memory_budgets::the_session_s_memory`] writes them, and then
/// each part's and the compositor's mappings by file ([`BY_FILE`]), with
/// what each process draws with ([`drawn_with`]) and every process that
/// maps a library of the drawing ([`MAPPERS`]) -- each under a line that
/// starts [`READ`].
pub(crate) fn the_shell_s_parts_by_file_measured(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    super::desktop::until_logged_in(machine, port, key);
    super::desktop::every_app_stopped(machine, port, key);
    super::desktop_apps::no_app_runs(port, key, "an app runs before the parts are read");
    let budgets = super::memory_budgets::budgets();
    super::memory_budgets::the_session_s_memory(
        (&budgets, super::memory_budgets::Figures::Written),
        &|script: &str, what: &str| as_ada(port, key, script, what),
        &|script: &str| as_root(port, root, script),
        &|when: &str| super::desktop_memory::readout(port, root, when),
    );
    let parts: Vec<String> = atomos_programs::SHELL_PARTS
        .iter()
        .map(|part| atomos_peer::unit::session_part(atomos_programs::SHELL.name, part))
        .collect();
    let uid = as_root(port, root, "id -u ada").trim().to_owned();
    let mut script = String::new();
    for (name, pid) in measured_processes(&parts, &uid)
        .iter()
        .take(parts.len() + 1)
    {
        let _ = write!(
            script,
            "{}pid={pid}; if [ -n \"$pid\" ] && [ -d /proc/$pid ]; then \
             echo \"{name} pid $pid by file: pss rss shared-clean shared-dirty \
             private-clean private-dirty (KiB), file\"; \
             grep -E '^(Rss|Pss|Shared_Clean|Shared_Dirty|Private_Clean|Private_Dirty):' \
               /proc/$pid/smaps_rollup | tr -s ' ' | sed 's/^/  all /'; \
             mawk '{BY_FILE}' /proc/$pid/smaps | sort -rn | mawk '{LARGEST}'; \
             else echo \"{name} not running\"; fi; ",
            drawn_with(name, pid)
        );
    }
    println!(
        "{READ} by file, the session idle with no app\n{}",
        as_root(port, root, &script)
    );
    println!(
        "{READ} the drawing's libraries, by process\n{}",
        as_root(port, root, MAPPERS)
    );
}
