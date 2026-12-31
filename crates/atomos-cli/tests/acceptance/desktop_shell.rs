// SPDX-License-Identifier: Apache-2.0

//! The shell on a booted desktop (roadmap M22.12, M22.13; decisions
//! D-20261222-2030, D-20261223-0720-3, D-20261223-0822): each of its
//! components a system unit of its own, run as the person in the person's
//! session slice, started by the system's service manager with the session
//! and granted its role by the compositor by that unit -- and by nothing a
//! process of the person's can take: the person's own process may not
//! join a component's group. Its top bar drawn, its quick settings opened
//! and closed from the bar, and its power menu showing what the session
//! manager answers the person (roadmap M22.377); a component killed started again at its wait, a
//! crash loop's waits growing and never given up, a component that fails at
//! once at every start started again at a bounded pace and back once it
//! runs, and a new session's starts counted afresh (the coordinator's ruling of 2026-12-23 22:15). A
//! setting she changes in her first session on a fresh account followed by
//! the bar, as the places of her home it reads are made hers before it;
//! and settings a link of hers hands the bar that are not hers not read.
//!
//! Everything read is printed under lines that start [`READ`], so that a
//! run is read back, not only judged.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md \u{a7}6b)"
)]

use std::cell::RefCell;
use std::io::BufRead as _;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use atomos_journal::message::compositor::{
    COMPOSITOR_DRAWING_DECIDED, COMPOSITOR_DRAWS_IN_SOFTWARE, COMPOSITOR_DRAWS_ON_THE_GPU,
    COMPOSITOR_RENDER_NODE_RELEASED, COMPOSITOR_REVEALED_BY_A_CLIENT, COMPOSITOR_SHELL_PART_ENDED,
    COMPOSITOR_SHELL_PART_SERVED,
};
use atomos_journal::message::session_manager::SESSION_END_ALLOWANCE_UNKNOWN;
use atomos_journal::message::shell::{SHELL_POWER_MENU_ENTRIES, SHELL_SETTINGS_NOT_OWN};
use atomos_testkit::qemu::Machine;
use atomos_testkit::screen::{Button, Picture};
use atomos_testkit::timeout::Timeout;

use super::compositor::{self, IDENTIFIER};
use super::desktop::SCREEN;
use super::entries;
use super::pooled::as_root;

/// The compositor's bound on a ping's answer: `atomos_compositor::desktop`'s
/// `ANSWER_BOUND_US`, Mutter's `check-alive-timeout`.
pub(crate) const ANSWER_BOUND: Duration = Duration::from_secs(5);

/// What starts every line that names a part of the readout.
pub(crate) const READ: &str = "READ shell";

/// The top bar's colour, `#000000`, as the shell's stylesheet draws it
/// (`atomos-shell`'s `data/style.css`, `.panel`, gnome-shell's
/// `_panel.scss`).
const BAR: [u8; 3] = [0, 0, 0];

/// The rows of the screen the bar takes at the least: `min-height: 2.2em`
/// at the Desktop's 11 pt Cantarell is some 30 pixels.
pub(crate) const BAR_ROWS: usize = 24;

/// Where the system area of the bar is on the 1280x800 screen, which opens
/// the quick settings: the right end of the bar, at its middle.
const SYSTEM_AREA: (u32, u32) = (1250, 12);

/// The first wait of a part's unit before it starts the part again
/// (`RestartSec=`), in seconds.
const FIRST_WAIT: f64 = 0.1;

/// The steps a part's unit's waits grow in to the longest
/// (`RestartSteps=`).
const STEPS: f64 = 6.0;

/// How many times a component is killed in a row for its unit's waits to
/// grow: seven, the last of which waits the longest, 5 s (100 ms growing in
/// six steps).
const LOOP: usize = 7;

/// The longest wait of a part's unit before it starts the part again
/// (`RestartMaxDelaySec=`), and what a start and its end take on top of
/// it on a loaded machine.
const LONGEST_WAIT: f64 = 5.0;

/// The margin a start of the shell takes beyond its unit's wait, in
/// seconds: GTK's start in software on a loaded build machine.
const START_MARGIN: f64 = 3.0;

/// The unit of the shell's part `part`.
pub(crate) fn unit(part: &str) -> String {
    atomos_peer::unit::session_part(atomos_programs::SHELL.name, part)
}

/// One property of a unit, as systemd says it.
pub(crate) fn property(port: u16, root: &Path, unit: &str, name: &str) -> String {
    as_root(
        port,
        root,
        &format!("systemctl show --property={name} --value {unit}"),
    )
    .trim()
    .to_owned()
}

/// Asserts that `unit`'s process `pid` is a child of PID 1, read from its
/// `/proc/<pid>/status` by root: started by the service manager, so that
/// no process of the person's is its ancestor (Yama's scope 1).
fn started_by_pid_1(port: u16, root: &Path, unit: &str, pid: &str) {
    let parent = as_root(
        port,
        root,
        &format!("sed -n 's/^PPid:[[:space:]]*//p' /proc/{pid}/status"),
    );
    assert_eq!(parent.trim(), "1", "{unit}'s parent");
}

/// Every component runs in its unit, as `ada`, directly in her session
/// slice -- and so in her account's, `user-<uid>.slice`, under her bound
/// (Q-229) --, started again whenever it ends by itself and never given up,
/// and upheld by the session's unit; the compositor served each its role,
/// twice (the private protocol's connection and GTK's); and a process of
/// hers may not join a component's group: the kernel refuses her the
/// write, as the group is root's.
pub(crate) fn the_parts_are_units_of_her_session(port: u16, (key, root): (&Path, &Path)) {
    let uid = as_root(port, root, "id -u ada").trim().to_owned();
    let uid: u32 = uid
        .parse()
        .unwrap_or_else(|_| panic!("ada's id is no number: {uid}"));
    let slice = atomos_peer::unit::session_slice(uid);
    let served = compositor::entries_of(
        &as_root(
            port,
            root,
            // By its process, as the logout's readout reads it: the session
            // logind opens for it is its scope's, not its unit's.
            &compositor::query_where(
                "-b _PID=$(systemctl show --property=MainPID --value atomos-desktop.service)",
            ),
        ),
        &[&COMPOSITOR_SHELL_PART_SERVED],
    );
    let upheld = property(port, root, "atomos-desktop.service", "Upholds");
    println!("{READ} the session's unit upholds: {upheld}");
    // What the session holds beside its parts, for the parts' share of it.
    let session = as_root(
        port,
        root,
        &format!(
            "systemctl show --property=MemoryCurrent,MemoryPeak atomos-desktop.service \
             user-{uid}.slice"
        ),
    );
    println!("{READ} the session's and her slice's memory:\n{session}");
    her_session_slice_is_held_as_her_account(port, root, uid, &slice);
    for part in atomos_programs::SHELL_PARTS {
        let unit = unit(part);
        assert!(
            upheld.split_whitespace().any(|held| held == unit),
            "{unit} is not upheld: {upheld}"
        );
        let shown = as_root(
            port,
            root,
            &format!(
                "systemctl show --property=ActiveState,User,ControlGroup,Slice,MainPID,Restart,\
                 StartLimitIntervalUSec,MemoryCurrent,MemoryPeak {unit}"
            ),
        );
        let parts_of = as_root(
            port,
            root,
            &format!(
                "grep -E '^(anon|file|kernel|shmem) ' \
                 /sys/fs/cgroup/user.slice/user-{uid}.slice/{slice}/{unit}/memory.stat"
            ),
        );
        println!("{READ} {unit}\n{shown}\nits memory, by kind:\n{parts_of}");
        for wanted in [
            "ActiveState=active".to_owned(),
            "User=ada".to_owned(),
            format!("Slice={slice}"),
            format!("ControlGroup=/user.slice/user-{uid}.slice/{slice}/{unit}"),
            "Restart=on-failure".to_owned(),
            "StartLimitIntervalUSec=0".to_owned(),
        ] {
            assert!(
                shown.lines().any(|line| line == wanted),
                "{wanted}: {shown}"
            );
        }
        // Its process now, whose two connections were each served so --
        // started by PID 1, as Yama's scope 1 asks of what no process of
        // hers may trace (below).
        let pid = property(port, root, &unit, "MainPID");
        started_by_pid_1(port, root, &unit, &pid);
        let line =
            format!("the desktop shell's {part} is served, process {pid} of its unit {unit}");
        let lines: Vec<&str> = served
            .iter()
            .map(|entry| entry.text.as_str())
            .filter(|said| *said == line)
            .collect();
        println!("{READ} the compositor on {unit}\n{}", lines.join("\n"));
        assert!(
            lines.len() >= 2,
            "the compositor did not serve both connections of {unit} in its role"
        );
    }
    // No process of hers may reach into a part's memory to act as it: the
    // grant by unit rests on it. Yama's scope is 1 on a machine with a
    // desktop session (Q-577), under which a process traces only what it
    // started, or what runs in a user namespace it holds `CAP_SYS_PTRACE`
    // in -- and PID 1 started every part, none of her processes, which the
    // loop above read of each, and started it in the machine's namespace.
    let traced = as_root(port, root, "cat /proc/sys/kernel/yama/ptrace_scope");
    println!("{READ} Yama's ptrace scope: {}", traced.trim());
    assert_eq!(traced.trim(), "1");
    // The person's own process, asked to join the panel's group: refused by
    // the kernel, the group being root's.
    let group = format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/{slice}/{}/cgroup.procs",
        unit("panel")
    );
    let joined = super::desktop::as_ada(
        port,
        key,
        &format!("(echo $$ > {group}) 2>&1 || echo refused"),
        "her login could not ask to join the panel's group",
    );
    println!("{READ} her process asked to join the panel's group\n{joined}");
    assert!(
        joined.contains("Permission denied") && joined.trim_end().ends_with("refused"),
        "{joined}"
    );
    her_programs_reach_the_overview_s_shaders_by_no_path(port, (key, root));
    no_part_waits_for_a_service_the_image_lacks(port, root);
}

/// The place the overview keeps the shaders Mesa compiled for it in
/// (roadmap M22.802, measurement 0588; the coordinator's ruling of
/// 2027-01-01) is reached by no program of hers by a path, is found again
/// by a restart, and is bounded. Read by root: the runtime directory of
/// hers alone, named by her, which the unit keeps past each run, is
/// systemd's private place, below root's `0700` `/run/private`, `0700` and
/// `nobody`'s on the host, hers within the overview's namespace, which the
/// link Mesa is told leads to; bound writable into the
/// overview's own mount namespace, and Mesa told the place and the most it keeps there, said beside what
/// `/run` holds at most. Then tried by programs of hers -- her login and a
/// unit of her own manager, as her apps are -- each listing the place and
/// writing into it, by the link and by the private place: each refused by
/// the kernel's permission check, and nothing planted found by root; the
/// breaker, the same tries on a place of her own, `/run/user/<uid>`, listed
/// and written, so that a refusal is the place's and not the tries'. Then
/// a mark of root's laid in the place, and the overview restarted and
/// served again as a new process: the mark is still there. The overview's
/// own root, `/proc/<pid>/root`, is not tried: it opens every place the
/// overview writes to a process of hers that sees it in `/proc`
/// (measurement 0588), the way this place shares with all of them.
fn her_programs_reach_the_overview_s_shaders_by_no_path(port: u16, (key, root): (&Path, &Path)) {
    let unit = unit("overview");
    let pid = property(port, root, &unit, "MainPID");
    let place = atomos_programs::overview_shaders_kept("ada");
    let kept = atomos_programs::overview_shaders_private("ada");
    let held = as_root(
        port,
        root,
        &format!(
            "stat -c '%a %U %n' /run/private {kept}; readlink {place}; awk '$5 == \"{kept}\" {{ \
             print \"bound\", substr($6, 1, 3) }}' /proc/{pid}/mountinfo; tr '\\0' '\\n' < \
             /proc/{pid}/environ | grep '^MESA_SHADER_CACHE' | sort"
        ),
    );
    println!("{READ} the overview's place for its shaders, by root:\n{held}");
    assert_eq!(
        held.lines().collect::<Vec<_>>(),
        [
            "700 root /run/private".to_owned(),
            format!("700 nobody {kept}"),
            format!("private/{}", atomos_programs::overview_shaders("ada")),
            "bound rw,".to_owned(),
            format!("MESA_SHADER_CACHE_DIR={place}"),
            "MESA_SHADER_CACHE_MAX_SIZE=16M".to_owned(),
        ],
        "{held}"
    );
    hers_within_the_overview(port, root, &pid, &place);
    // The bound beside what `/run` holds at most: memory, as the place is.
    let run = as_root(port, root, "df --output=size -B1 /run | tail -n 1");
    println!(
        "{READ} /run holds at most {} bytes; Mesa keeps at most 16 MiB in the overview's place",
        run.trim()
    );
    let size: u64 = run
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("/run's size: {run}"));
    assert!(size > 16 << 20, "{size}");
    let uid = as_root(port, root, "id -u ada").trim().to_owned();
    let own = format!("/run/user/{uid}");
    let tried = super::desktop::as_ada(
        port,
        key,
        &format!(
            "tries='for p in {place} {kept} {own}; do if said=$( (ls \"$p\" > /dev/null) \
             2>&1); then echo \"listed $p\"; else echo \"refused listing $p: $said\" | tr -d \
             \"\\n\"; echo; fi; if said=$( (echo x > \"$p/planted\") 2>&1); then echo \"written \
             $p\"; else echo \"refused writing $p: $said\" | tr -d \"\\n\"; echo; fi; done; rm -f \
             {own}/planted'; sh -c \"$tries\" | sed 's/^/login: /'; systemd-run --user --wait \
             --pipe --quiet -- sh -c \"$tries\" | sed 's/^/unit: /'"
        ),
        "her programs could not try the overview's place",
    );
    println!("{READ} her programs tried the overview's place:\n{tried}");
    for by in ["login", "unit"] {
        // Each refused by the kernel's permission check, not for want of
        // the path: listing and writing, by the link and the private place.
        assert_eq!(
            tried
                .lines()
                .filter(|line| line.starts_with(&format!("{by}: refused "))
                    && line.ends_with("Permission denied"))
                .count(),
            4,
            "{tried}"
        );
        // The breaker: a place of her own, listed and written by the same
        // tries.
        for done in ["listed", "written"] {
            assert!(
                tried
                    .lines()
                    .any(|line| line == format!("{by}: {done} {own}")),
                "{by} {done}: {tried}"
            );
        }
    }
    let planted = as_root(
        port,
        root,
        &format!("find {kept} -name planted | sed 's/^/planted: /'"),
    );
    assert_eq!(planted.trim(), "", "{planted}");
    the_overview_s_place_is_found_again_by_its_restart(port, root, (&unit, &pid), &kept);
}

/// The overview's place for its shaders, `place` as its unit sees it, is
/// hers within the overview's own mount namespace, where Mesa writes it:
/// on the host systemd 257 keeps a runtime directory of a user of the
/// moment kept past its run `nobody`'s below root's `/run/private`, and
/// maps it to the account the unit runs as in the unit's namespace -- so
/// that no other account's process owns it by its uid, hers neither. Read
/// by root entering that namespace (`nsenter`), and written there as her,
/// the overview's process `pid` showing the way in.
fn hers_within_the_overview(port: u16, root: &Path, pid: &str, place: &str) {
    let seen = as_root(
        port,
        root,
        &format!(
            "in='nsenter --target {pid} --mount --'; $in stat -L -c '%a %U' {place}; $in setpriv \
             --reuid=$(id -u ada) --regid=$(id -g ada) --clear-groups -- sh -c 'echo x > \
             {place}/hers' && echo written; $in rm {place}/hers"
        ),
    );
    println!("{READ} the overview's place within its namespace, by root and as her:\n{seen}");
    assert_eq!(
        seen.lines().collect::<Vec<_>>(),
        ["700 ada", "written"],
        "{seen}"
    );
}

/// A restart of the overview finds its place for its shaders as it was
/// ([`her_programs_reach_the_overview_s_shaders_by_no_path`]): a mark of
/// root's laid in `kept`, the overview's unit `unit`, whose process is
/// `pid`, started anew and served again by the compositor as a new
/// process, and the mark still there, the place still `0700` and kept by
/// systemd as it was ([`hers_within_the_overview`]).
fn the_overview_s_place_is_found_again_by_its_restart(
    port: u16,
    root: &Path,
    (unit, pid): (&str, &str),
    kept: &str,
) {
    let laid = as_root(
        port,
        root,
        &format!("touch {kept}/restart-mark && date +%s.%N"),
    );
    let since: f64 = laid
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {laid}"));
    as_root(port, root, &format!("systemctl restart {unit}"));
    let again = property(port, root, unit, "MainPID");
    assert_ne!(again, pid, "{unit} was not started anew");
    entry_in_the_journal(
        port,
        root,
        since,
        (
            &[&COMPOSITOR_SHELL_PART_SERVED],
            &format!("{OVERVIEW_SERVED} {again} of its unit"),
        ),
        Timeout::Answer.duration(),
    );
    let found = as_root(
        port,
        root,
        &format!(
            "stat -c '%a %U %n' {kept}; stat -c '%U %n' {kept}/restart-mark && rm \
             {kept}/restart-mark"
        ),
    );
    println!("{READ} after the overview's restart, by root:\n{found}");
    assert_eq!(
        found.lines().collect::<Vec<_>>(),
        [
            format!("700 nobody {kept}"),
            format!("root {kept}/restart-mark"),
        ],
        "{found}"
    );
}

/// What GLib says of a D-Bus call that waited its whole deadline for an
/// answer (`G_IO_ERROR_TIMED_OUT`): the providers' second
/// (`atomos_shell_model::provided::DEADLINE_MILLISECONDS`), or GDBus's 25 s.
const WAITED_IN_VAIN: &str = "Timeout was reached";

/// Where the person's bus finds the owners it can start, each by its name.
const ACTIVATABLE: &str = "/usr/share/dbus-1/services";

/// A service the image does not carry -- the settings daemon, the
/// notification daemon, the network's half -- leaves the parts' controls
/// of it unavailable, and nothing waits for it (the brief's Do 2): the
/// parts ask their owners only by watching their names and by calls that
/// return as they are answered, so a name with no owner and no activation
/// is refused by the bus at once. Read here: which of those names the
/// person's bus could start, each part's calls the bus refused for want of
/// an owner, and every call of a part's that waited its deadline out --
/// each to an owner the image carries, one the bus can start: an app still
/// starting that answered late, never one the image lacks.
fn no_part_waits_for_a_service_the_image_lacks(port: u16, root: &Path) {
    let activatable = as_root(
        port,
        root,
        &format!(
            "ls {ACTIVATABLE} | grep -E 'SettingsDaemon|Notifications1|NetworkManager' || echo none"
        ),
    );
    println!("{READ} the owners of the quick settings the person's bus can start:\n{activatable}");
    for part in atomos_programs::SHELL_PARTS {
        let unit = unit(part);
        let journal = format!("journalctl --no-pager --quiet -b -o cat -u {unit}");
        let refused = as_root(
            port,
            root,
            &format!("{journal} | grep -E 'ServiceUnknown|NameHasNoOwner'; true"),
        );
        let waited = as_root(
            port,
            root,
            &format!("{journal} | grep '{WAITED_IN_VAIN}'; true"),
        );
        println!(
            "{READ} {unit}: its calls the bus refused for want of an owner:\n{refused}\nits calls \
             that waited their deadline out:\n{waited}"
        );
        for line in waited.lines() {
            let owner = owner_waited_for(line)
                .unwrap_or_else(|| panic!("{unit} waited for an owner it does not name: {line}"));
            assert!(
                carried(port, root, owner),
                "{unit} waited for {owner}, which the image does not carry: {line}"
            );
        }
    }
    // The breaker: a deadline run out on the settings daemon, which the
    // image does not carry, is judged one the check refuses.
    let absent = "de.ts13.atomos.SettingsDaemon";
    let line =
        format!("the brightness could not be read: {absent} did not answer: {WAITED_IN_VAIN}");
    assert_eq!(owner_waited_for(&line), Some(absent));
    assert!(
        !carried(port, root, absent),
        "the breaker's owner is one the image carries: {absent}"
    );
}

/// The bus name a part's line of a call that ran out its deadline names:
/// its first word of three dotted parts or more, made of a name's letters
/// alone.
fn owner_waited_for(line: &str) -> Option<&str> {
    line.split_whitespace().find(|word| {
        word.matches('.').count() >= 2
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
    })
}

/// Whether the image carries `owner`: the person's bus can start it, by
/// its file in [`ACTIVATABLE`].
fn carried(port: u16, root: &Path, owner: &str) -> bool {
    let file = format!("{ACTIVATABLE}/{owner}.service");
    as_root(port, root, &format!("ls {file} 2>&1; true")).trim() == file
}

/// Her session slice, the parts', held as her account and within it: its
/// bounds the kernel's own are her slice's -- not an account's quarter,
/// which a drop-in over `user-.slice` reaches by the name's prefix.
fn her_session_slice_is_held_as_her_account(port: u16, root: &Path, uid: u32, slice: &str) {
    let account = format!("/sys/fs/cgroup/user.slice/user-{uid}.slice");
    let bounds = as_root(
        port,
        root,
        &format!(
            "for group in {account} {account}/{slice}; do \
             echo $(cat $group/memory.max $group/memory.swap.max $group/memory.low); done"
        ),
    );
    println!("{READ} her slice's and her session slice's max, swap max and low:\n{bounds}");
    // What systemd read for the session slice: the drop-ins it took, and
    // the files beside them.
    let read = as_root(
        port,
        root,
        &format!(
            "systemctl show --property=DropInPaths,MemoryMax,MemorySwapMax,MemoryLow {slice}; \
             ls -la /etc/systemd/system/{slice}.d /etc/systemd/system/user-.slice.d"
        ),
    );
    println!("{READ} what systemd read for her session slice:\n{read}");
    let bounds: Vec<&str> = bounds.lines().collect();
    assert!(
        bounds.len() == 2 && bounds[0] == bounds[1] && !bounds[0].starts_with("max "),
        "her session slice is not held as her account: {bounds:?}"
    );
}

/// The share of the top `rows` rows of `picture` in `colour`, give or take
/// `slack`.
fn top_share(picture: &Picture, rows: usize, colour: [u8; 3], slack: u8) -> f64 {
    let top = &picture.pixels[..picture.width * rows];
    let near = |pixel: &&[u8; 3]| {
        pixel
            .iter()
            .zip(colour)
            .all(|(have, want)| have.abs_diff(want) <= slack)
    };
    #[expect(
        clippy::cast_precision_loss,
        reason = "a share of some ten thousand pixels"
    )]
    let share = top.iter().filter(near).count() as f64 / top.len() as f64;
    share
}

/// The smallest rectangle, `[left, top, right, bottom]`, holding every
/// pixel in which `before` and `after` differ, and how many differ: what
/// moved between them, or nothing.
fn moving(before: &Picture, after: &Picture) -> Option<([usize; 4], usize)> {
    let mut found: Option<([usize; 4], usize)> = None;
    for (at, (one, other)) in before.pixels.iter().zip(&after.pixels).enumerate() {
        if one != other {
            let (x, y) = (at % before.width, at / before.width);
            let ([left, top, right, bottom], count) = found.unwrap_or(([x, y, x, y], 0));
            found = Some((
                [left.min(x), top.min(y), right.max(x), bottom.max(y)],
                count + 1,
            ));
        }
    }
    found
}

/// The part of the screen the quick settings cover once open, `[left,
/// top, right, bottom)`: inside the menu, which hangs from the right end of
/// the bar, 455 pixels wide and some 130 high on the 1280x800 screen with
/// its toggles. The apps' windows behind it move -- the System Monitor's
/// graphs redraw every second -- so the menu is judged here alone.
const MENU: [usize; 4] = [840, 50, 1270, 130];

/// How many pixels of `region` differ between `one` and `other`, give or
/// take `slack`, and how many it holds.
pub(crate) fn differing_in(
    one: &Picture,
    other: &Picture,
    [left, top, right, bottom]: [usize; 4],
) -> (usize, usize) {
    let mut differ = 0;
    for y in top..bottom {
        for x in left..right {
            let at = y * one.width + x;
            if one.pixels[at]
                .iter()
                .zip(other.pixels[at])
                .any(|(a, b)| a.abs_diff(b) > 2)
            {
                differ += 1;
            }
        }
    }
    (differ, (right - left) * (bottom - top))
}

/// The first screen with the bar drawn across the top and its clock in
/// it: a frame the bar committed whole, whatever the apps below it redraw.
/// Each screen looked at as [`super::desktop::first_screen_that`] looks;
/// within [`Timeout::Answer`].
pub(crate) fn bar_drawn(machine: &Machine, what: &str) -> Picture {
    let deadline = Instant::now() + Timeout::Answer.duration();
    super::desktop::first_screen_that(machine, what, |now| {
        assert!(Instant::now() < deadline, "{what}: the bar was not drawn");
        top_share(now, BAR_ROWS, BAR, 8) > 0.85 && clock_width(now) > 0
    })
}

/// The quick settings opened by a click on the system area of the bar on
/// `desktop`, a screen with the bar drawn and the menu closed: the first
/// screen on which the menu covers its part of the screen.
pub(crate) fn quick_settings_opened(machine: &Machine, desktop: &Picture) -> Picture {
    let mut qmp = machine.monitor().expect("QMP");
    atomos_testkit::screen::click(&mut qmp, SYSTEM_AREA, SCREEN, Button::Left, 1)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(qmp);
    // The menu covers its part of the screen: most of it differs.
    super::desktop::first_screen_that(machine, "the quick settings open", |now| {
        let (differ, all) = differing_in(desktop, now, MENU);
        differ * 2 > all
    })
}

/// The top bar is drawn across the top of the screen, and the quick
/// settings open from its system area, cover a part of the screen below
/// the bar, and close again by Escape, leaving the screen as it was.
pub(crate) fn the_bar_is_drawn_and_its_quick_settings_open_and_close(machine: &Machine) {
    let desktop = bar_drawn(machine, "the desktop with its bar");
    let bar = top_share(&desktop, BAR_ROWS, BAR, 8);
    println!("{READ} the bar's colour in the top {BAR_ROWS} rows: {bar:.4}");
    // The bar's text and icons are white on it: most of it is black.
    assert!(bar > 0.85, "no top bar is drawn: {bar:.4} of the top rows");
    let open = quick_settings_opened(machine, &desktop);
    let (covered, all) = differing_in(&desktop, &open, MENU);
    println!("{READ} the quick settings opened: {covered} of the menu's {all} pixels changed");
    #[expect(
        clippy::disallowed_methods,
        reason = "the menu's rest, the case's subject: what still moves on the screen a second after it opened is read after that span, and no event says that nothing moves"
    )]
    std::thread::sleep(Duration::from_secs(1));
    let later = machine
        .screen()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    println!(
        "{READ} what moves on the screen within a second, the quick settings open: {:?}",
        moving(&open, &later)
    );
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The pointer away from the bar, where it hovers over nothing.
    atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), (640, 700), SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // What was behind the menu is shown again: little of it differs.
    let closed = super::desktop::first_screen_that(machine, "the quick settings closed", |now| {
        let (differ, all) = differing_in(&desktop, now, MENU);
        differ * 20 < all
    });
    let (left_over, _) = differing_in(&desktop, &closed, MENU);
    let left = top_share(
        &bar_drawn(machine, "the bar, the quick settings closed"),
        BAR_ROWS,
        BAR,
        8,
    );
    println!(
        "{READ} the quick settings closed: {left_over} of the menu's {all} pixels differ from \
         before, the bar {left:.4}"
    );
    assert!(
        left > 0.85,
        "the bar went with the quick settings: {left:.4}"
    );
}

/// The session manager's questions whether the power menu's actions may be
/// taken: each with logind's question it asks in turn and the verb the
/// session manager says of it where logind did not answer
/// (`atomos_session_manager::logind::Action::calls`), and the entry's name
/// in the menu, as the panel's journal says it (the shell's
/// `QuickSettingsMenu::power_entries`).
const QUESTIONS: [(&str, &str, &str, &str); 3] = [
    ("CanSuspend", "CanSuspend", "suspend", "Suspend"),
    ("CanReboot", "CanReboot", "restart", "Restart\u{2026}"),
    (
        "CanShutdown",
        "CanPowerOff",
        "power off",
        "Power Off\u{2026}",
    ),
];

/// An entry whose question the session manager refused: greyed, and why
/// under its name, as the menu says it (the shell's `messages`).
const NOT_ALLOWED: &str = "greyed (Not allowed on this computer)";

/// An entry whose question failed otherwise.
const NOT_ANSWERED: &str = "greyed (The computer did not answer)";

/// What the session manager's entry of a question logind did not answer
/// ([`SESSION_END_ALLOWANCE_UNKNOWN`]) says, the action's verb after it.
const LOGIND_SILENT: &str = "logind did not say whether the machine may ";

/// The line of a `dbus-send --print-reply` reply that says its answer: its
/// value's, or its error's.
fn answer_line(reply: &str) -> &str {
    reply
        .lines()
        .map(str::trim)
        .find(|line| {
            ["uint32 ", "string ", "boolean ", "Error "]
                .iter()
                .any(|kind| line.starts_with(kind))
        })
        .unwrap_or_default()
}

/// What the session manager is to answer, as `dbus-send` prints it, where
/// logind answered it `logind`: logind's word as gnome-session main reads
/// it (`can_take_action` in `gsm-systemd.c`: yes 3; challenge and
/// inhibited 2; inhibitor-blocked and challenge-inhibitor-blocked 1; no,
/// na and any other 0), and logind's error passed on as it is.
fn passed_on(logind: &str) -> String {
    let line = answer_line(logind);
    match line
        .strip_prefix("string ")
        .map(|word| word.trim_matches('"'))
    {
        Some("yes") => "uint32 3".to_owned(),
        Some("challenge" | "inhibited") => "uint32 2".to_owned(),
        Some("inhibitor-blocked" | "challenge-inhibitor-blocked") => "uint32 1".to_owned(),
        Some(_) => "uint32 0".to_owned(),
        None => line.to_owned(),
    }
}

/// How the panel shows an entry whose question the session manager
/// answered `answer` (`dbus-send`'s reply), as gnome-session main's
/// `ActionAvailability` and the D-Bus Specification's errors say, and
/// whether the answer is the session manager's own word -- a number, or an
/// error of the method's --, which serves the session's end: the oracle,
/// held apart from the shell's code.
fn shown_for(answer: &str) -> (&'static str, bool) {
    let line = answer_line(answer);
    let word = line.split_whitespace().collect::<Vec<_>>();
    match word.as_slice() {
        ["uint32", "1" | "2" | "3"] => ("offered", true),
        ["uint32", _] => ("hidden", true),
        [
            "Error",
            "org.freedesktop.DBus.Error.UnknownMethod:"
            | "org.freedesktop.DBus.Error.UnknownInterface:"
            | "org.freedesktop.DBus.Error.UnknownObject:",
            ..,
        ]
        | ["boolean" | "string", ..] => ("hidden", false),
        ["Error", "org.freedesktop.DBus.Error.AccessDenied:", ..] => (NOT_ALLOWED, true),
        [
            "Error",
            "org.freedesktop.DBus.Error.ServiceUnknown:"
            | "org.freedesktop.DBus.Error.NameHasNoOwner:"
            | "org.freedesktop.DBus.Error.NoReply:"
            | "org.freedesktop.DBus.Error.Disconnected:"
            | "org.freedesktop.DBus.Error.Timeout:"
            | "org.freedesktop.DBus.Error.TimedOut:",
            ..,
        ] => ("unreached", false),
        _ => (NOT_ANSWERED, true),
    }
}

/// The power menu in her session shows what the session manager answers
/// her (roadmap M22.377), and the session manager answers what logind
/// answers it: each question asked by a process of hers in the session
/// manager's slice -- started by root, as the session manager is started
/// -- on her session bus, held to logind's answer to the same question
/// asked by the same process, read as gnome-session main reads it; both
/// with no other user's session standing ([`asked_alone`]), and both again
/// with root's session open ([`asked_beside_root`]), where logind asks the
/// action's `-multiple-sessions` form, which no person is granted;
/// where its answer is an error, the session manager's own journal saying
/// logind did not answer it, so that the error is known to be logind's
/// passed on, not the bus's or the session manager's own; and the panel's
/// journal saying what the menu's entries show, read of its widgets -- each
/// shown or not, sensitive or not, and the reason under its name: an
/// answer it could not give greyed, with why. The widgets, not the
/// screen's pixels: the claim does not open the power menu itself, whose
/// toggle has no place on the screen the claim could derive. A suspend she
/// asks herself, from her shell and not the panel, is refused by the
/// session manager with its own words, logind not asked. Read out beside
/// it: logind's answer to root, whether polkit's name has an owner, and the
/// system bus's own rejections, which a refusal by the bus's policy would
/// leave.
pub(crate) fn the_power_menu_shows_what_the_session_manager_answers_her(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let slice = as_root(
        port,
        root,
        "systemctl show --property=Slice --value atomos-session-manager.service",
    );
    let slice = slice.trim();
    let mut shown = Vec::new();
    for (method, logind_method, verb, entry) in QUESTIONS {
        // With no other user's session standing: both say what she meets
        // alone at her machine.
        let (answer, logind) = asked_alone(machine, port, root, slice, (method, logind_method));
        println!("{READ} the session manager's {method} for ada, alone: {answer}");
        println!("{READ} logind's {logind_method} to ada in {slice}, alone: {logind}");
        assert_eq!(
            answer_line(&answer),
            passed_on(&logind),
            "the session manager's {method} is not logind's {logind_method} as gnome-session \
             reads it, with no other user's session"
        );
        // With root's session open, as while an administrator is logged
        // in: logind asks the action's `-multiple-sessions` form, which the
        // authority refuses a person (the coordinator's measure,
        // 2026-12-27), and the session manager passes the refusal on.
        let (beside, logind_beside) = asked_beside_root(port, root, slice, (method, logind_method));
        println!("{READ} the session manager's {method} for ada, root logged in: {beside}");
        println!("{READ} logind's {logind_method} to ada, root logged in: {logind_beside}");
        assert_eq!(
            answer_line(&beside),
            passed_on(&logind_beside),
            "the session manager's {method} is not logind's {logind_method} as gnome-session \
             reads it, with root's session open"
        );
        assert_ne!(
            passed_on(&logind_beside),
            "uint32 3",
            "logind granted {logind_method} to ada beside another user's session"
        );
        let how = shown_for(&answer);
        // Asked of a session manager the claim reached, a bus's word for
        // it would be the claim's failure, not an answer to judge.
        assert_ne!(
            how.0, "unreached",
            "the session manager was not reached: {answer}"
        );
        if let (Some(why), true) = (answer_line(&answer).strip_prefix("Error "), how.1) {
            silent_logind_said(port, root, verb, why);
        }
        shown.push((entry, how));
    }
    her_shell_s_suspend_is_refused(port, key);
    // A restart and a power off are shown only where the session manager
    // serves the session's end -- its CanShutdown its own word --, as Log
    // Out is offered.
    let session = shown.last().is_some_and(|(_, (_, served))| *served);
    let mut expected: Vec<String> = shown
        .iter()
        .map(|(entry, (how, _))| match *entry {
            "Suspend" => format!("{entry} {how}"),
            _ if session => format!("{entry} {how}"),
            _ => format!("{entry} hidden"),
        })
        .collect();
    expected.push(format!(
        "Log Out\u{2026} {}",
        if session { "offered" } else { "hidden" }
    ));
    let expected = format!("the power menu's entries: {}", expected.join(", "));
    println!("{READ} the panel is to say: {expected}");
    logind_s_side_read(port, root);
    // The panel says what the menu's entries show from their first state
    // on, and again at each change, in entries of
    // [`SHELL_POWER_MENU_ENTRIES`] found by their identity; the menu was
    // opened, which asks again. Its last word is what the entries show
    // now: an earlier entry of the same words would not tell a later
    // change.
    let entries = format!(
        "MESSAGE_ID={}",
        atomos_journal::message::id(&SHELL_POWER_MENU_ENTRIES)
    );
    let said = said_in_the_journal_of(
        port,
        root,
        (&entries, 0.0),
        &expected,
        Timeout::Answer.duration(),
    );
    println!("{READ} the panel said it at {said:.6}");
    let last = as_root(
        port,
        root,
        &format!("journalctl -b -q --no-pager -o cat {entries} | tail -n 1"),
    );
    assert_eq!(last.trim(), expected, "the panel's last word of its menu");
}

/// What a question's answers on the console are marked by, first.
const POWER_ASKED: &str = "ATOMOS-POWER-CLAIM|";

/// The commands, for `sh`, by which a process of hers asks the session
/// manager `method` and logind `logind_method`, setting `$m` and `$l` to
/// each reply's last line.
fn both_asked((method, logind_method): (&str, &str)) -> String {
    format!(
        "export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus; \
         m=$(dbus-send --session --print-reply --dest=org.gnome.SessionManager \
         /org/gnome/SessionManager org.gnome.SessionManager.{method} 2>&1 | tail -n 1); \
         l=$(dbus-send --system --print-reply --dest=org.freedesktop.login1 \
         /org/freedesktop/login1 org.freedesktop.login1.Manager.{logind_method} 2>&1 \
         | tail -n 1)"
    )
}

/// The session manager's and logind's answers to her questions `method`
/// and `logind_method`, with no other user's session standing: root's
/// login starts a unit of hers in the session manager's `slice` and ends at
/// once; the unit waits, within its bound, until logind lists no session
/// of root's -- whose own login would make logind ask the action's
/// `-multiple-sessions` form --, asks both, and says both on the machine's
/// console, read here without a login, within its patience. Past the
/// unit's bound it says the sessions it saw, and the claim fails naming
/// them.
fn asked_alone(
    machine: &Machine,
    port: u16,
    root: &Path,
    slice: &str,
    (method, logind_method): (&str, &str),
) -> (String, String) {
    // The mark the unit ends its line with, which its command's own text,
    // which systemd says on the console as it starts it, does not hold:
    // the word is the shell's variable there.
    let end = format!("|{method} alone said");
    let said_as = format!("|{method} $w said");
    let script = format!(
        "w=alone; i=0; while [ -n \"$(loginctl show-user root --property=Sessions --value \
         2>/dev/null)\" ]; do i=$((i+1)); if [ $i -gt 150 ]; then echo \"{POWER_ASKED}the \
         sessions of root stand: $(loginctl list-sessions --no-legend | tr \"\\n\" \";\")\
         |-{said_as}\"; exit 1; fi; sleep 0.2; done; {}; echo \"{POWER_ASKED}$m|$l{said_as}\"",
        both_asked((method, logind_method))
    );
    as_root(
        port,
        root,
        &format!(
            "systemd-run --no-block --quiet --collect --expand-environment=no --uid=ada \
             --slice={slice} --unit=atomos-test-power-{} \
             --property=StandardOutput=journal+console \
             --property=StandardError=journal+console /bin/sh -c '{script}'",
            method.to_lowercase()
        ),
    );
    let said = machine.until(&[end.as_str()], Timeout::Start.duration());
    let console = said.plain();
    let line = console
        .console()
        .lines()
        .rev()
        .find(|line| line.contains(POWER_ASKED) && line.contains(&end))
        .unwrap_or_default();
    let words = line
        .split_once(POWER_ASKED)
        .map_or("", |(_, words)| words)
        .trim_end()
        .trim_end_matches(end.as_str());
    let (answer, logind) = words.split_once('|').unwrap_or((words, ""));
    assert!(
        !answer.starts_with("the sessions of root stand"),
        "her {method} was not asked alone: {answer}"
    );
    (answer.trim().to_owned(), logind.trim().to_owned())
}

/// The session manager's and logind's answers to her questions `method`
/// and `logind_method`, asked by a process of hers in the session
/// manager's `slice` while root's login is open.
fn asked_beside_root(
    port: u16,
    root: &Path,
    slice: &str,
    (method, logind_method): (&str, &str),
) -> (String, String) {
    let said = as_root(
        port,
        root,
        &format!(
            "systemd-run --quiet --wait --pipe --collect --expand-environment=no --uid=ada \
             --slice={slice} /bin/sh -c '{}; echo \"{POWER_ASKED}$m|$l\"'; true",
            both_asked((method, logind_method))
        ),
    );
    let words = said
        .lines()
        .find_map(|line| line.split_once(POWER_ASKED).map(|(_, words)| words))
        .unwrap_or_else(|| panic!("her {method} beside root's session was not answered: {said}"));
    let (answer, logind) = words.split_once('|').unwrap_or((words, ""));
    (answer.trim().to_owned(), logind.trim().to_owned())
}

/// A suspend she asks herself, from her shell and not the shell's top bar:
/// refused by the session manager with its own words (roadmap M22.377,
/// `atomos_session_manager::caller`), as logind is not asked.
fn her_shell_s_suspend_is_refused(port: u16, key: &Path) {
    let refused = super::desktop::as_ada(
        port,
        key,
        "dbus-send --session --print-reply --dest=org.gnome.SessionManager \
         /org/gnome/SessionManager org.gnome.SessionManager.Suspend 2>&1; true",
        "the session manager asked to suspend by her shell",
    );
    println!(
        "{READ} the session manager's Suspend for ada's shell: {}",
        refused.trim()
    );
    let denied = "Error org.freedesktop.DBus.Error.AccessDenied: only the shell's top bar \
                  (atomos-shell-panel.service) may ask the machine's suspend: ";
    assert!(
        answer_line(&refused).starts_with(denied),
        "a suspend asked by her shell is not refused as asked by no top bar: {refused}"
    );
}

/// What lies beside the claim, read out: logind's answer to root, whether
/// polkit's name has an owner, the system bus's own rejections, which a
/// refusal by the bus's policy would leave, and the session manager's
/// word of logind.
fn logind_s_side_read(port: u16, root: &Path) {
    for (what, script) in [
        (
            "logind's CanSuspend to root",
            "busctl call org.freedesktop.login1 /org/freedesktop/login1 \
             org.freedesktop.login1.Manager CanSuspend 2>&1",
        ),
        (
            "polkit's name on the system bus",
            "busctl status org.freedesktop.PolicyKit1 2>&1 | head -n 3",
        ),
        (
            "the system bus's rejections",
            "journalctl -b -q --no-pager -o cat -u dbus.service --grep='Rejected' 2>&1 | tail -n 5",
        ),
        (
            "the session manager's word of logind",
            "journalctl -b -q --no-pager -o cat -u atomos-session-manager.service \
             --grep='logind' 2>&1 | tail -n 5",
        ),
    ] {
        println!(
            "{READ} {what}: {}",
            as_root(port, root, &format!("{script}; true")).trim()
        );
    }
}

/// The session manager's own word that logind did not say whether the
/// machine may take the action of `verb`, which it answered her with the
/// error `why` (`dbus-send`'s line, after `Error `): said once at the least
/// since the boot, and naming the error where the session manager passed
/// logind's on.
fn silent_logind_said(port: u16, root: &Path, verb: &str, why: &str) {
    let said = as_root(
        port,
        root,
        &format!(
            "journalctl -b -q --no-pager -o cat -u atomos-session-manager.service \
             MESSAGE_ID={} --grep='^{LOGIND_SILENT}{verb}: ' | tail -n 1; true",
            atomos_journal::message::id(&SESSION_END_ALLOWANCE_UNKNOWN)
        ),
    );
    let said = said.trim();
    println!("{READ} the session manager's word of logind's {verb}: {said}");
    assert!(
        said.starts_with(&format!("{LOGIND_SILENT}{verb}: ")),
        "the session manager answered {why:?} without saying logind did not answer"
    );
    let name = why.split(':').next().unwrap_or_default();
    assert!(
        name == "org.gnome.SessionManager.GeneralError" || said.contains(name),
        "the session manager passed on {name}, which logind did not answer: {said}"
    );
}

/// The columns of the bar's middle, where its clock is: the screen's middle
/// half, wide of the activities' button and the system area.
const CLOCK_COLUMNS: std::ops::Range<usize> = 320..960;

/// The setting the bar is seen to follow: whether its clock shows the
/// weekday, which gnome-desktop's schema has off and which adds a word of
/// some 25 pixels in front of the date.
const WEEKDAY: &str = "/org/gnome/desktop/interface/clock-show-weekday";

/// How many columns wider the clock is with its weekday at the least:
/// the columns its word lights vary with the day -- 14 for a Friday's
/// "Fri", the run of 2026-12-25 on build13, its letters narrow --, and 10
/// holds every day's word with room, well clear of [`CLOCK_SLACK`].
const WEEKDAY_COLUMNS: usize = 10;

/// How many columns the clock's width may change by itself: a minute's
/// digits drawn wider or narrower than the last's.
const CLOCK_SLACK: usize = 4;

/// The runtime drop-in that hides the person's settings from the bar: it
/// empties the unit's binds -- systemd keeps `BindPaths=` and
/// `BindReadOnlyPaths=` in one list, which an empty assignment of either
/// resets -- and binds the person's runtime directory again, so that the
/// bar still has her bus, and her settings alone are not there.
const UNBOUND: &str = "50-unbound.conf";

/// The width of the bar's clock in `picture`: the columns of
/// [`CLOCK_COLUMNS`] with a light pixel in the bar's rows, as its text is
/// white on the black bar.
fn clock_width(picture: &Picture) -> usize {
    CLOCK_COLUMNS
        .filter(|x| {
            (0..BAR_ROWS).any(|y| {
                picture.pixels[y * picture.width + x]
                    .iter()
                    .all(|channel| *channel > 128)
            })
        })
        .count()
}

/// The bar's clock widths seen until one is `ends`, within
/// [`Timeout::Answer`]: each screen's width, the ending one last. dconf's
/// writer tells GSettings on the bus, and the clock is drawn anew at the
/// next frame -- within some 2.5 s on a loaded build machine, drawn in
/// software.
fn clock_until(machine: &Machine, what: &str, ends: impl Fn(usize) -> bool) -> Vec<usize> {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let seen = RefCell::new(Vec::new());
    super::desktop::first_screen_that(machine, what, |now| {
        let width = clock_width(now);
        let mut seen = seen.borrow_mut();
        seen.push(width);
        assert!(
            Instant::now() < deadline,
            "{what}: never followed: {seen:?}"
        );
        ends(width)
    });
    seen.into_inner()
}

/// The runtime drop-in that holds a part's start while its
/// [`holding_file`] is there.
const HOLD: &str = "60-held.conf";

/// The file whose being there holds `part`'s start.
fn holding_file(part: &str) -> String {
    format!("/run/atomos-shell-{part}-held")
}

/// `shell_part`'s unit stopped, its start held until [`released_and_started`]:
/// by a runtime drop-in's condition on its [`holding_file`] -- the
/// compositor's unit upholds it (`Upholds=`) and would start it again at
/// once, and a runtime mask does not hide a unit of `/etc/systemd/system`.
fn stopped_and_held(port: u16, root: &Path, shell_part: &str) {
    let (unit, held) = (unit(shell_part), holding_file(shell_part));
    let drop_ins = format!("/run/systemd/system/{unit}.d");
    as_root(
        port,
        root,
        &format!(
            "mkdir -p {drop_ins} && printf '[Unit]\\nConditionPathExists=!{held}\\n' > \
             {drop_ins}/{HOLD} && touch {held} && systemctl daemon-reload && systemctl stop {unit}"
        ),
    );
}

/// `shell_part`'s unit held by [`stopped_and_held`] started again, its hold gone.
fn released_and_started(port: u16, root: &Path, shell_part: &str) {
    let (unit, held) = (unit(shell_part), holding_file(shell_part));
    let drop_ins = format!("/run/systemd/system/{unit}.d");
    as_root(
        port,
        root,
        &format!(
            "rm {drop_ins}/{HOLD} {held} && rmdir --ignore-fail-on-non-empty {drop_ins} && \
             systemctl daemon-reload && systemctl start {unit}"
        ),
    );
}

/// The panel's unit started anew, after `prepared`, where given, is run as
/// root: the clock's width once the compositor served the new process and
/// its bar is drawn still. The unit's start is held while it is stopped
/// ([`stopped_and_held`]) so that a frame
/// without the bar is drawn before the new bar: a restart takes some
/// 100 ms, less than the frame a machine drawing in software may take, and
/// the new bar's clock may be as wide as the old one's.
fn the_bar_again(
    machine: &Machine,
    (port, root): (u16, &Path),
    prepared: Option<&str>,
    what: &str,
) -> usize {
    let unit = unit("panel");
    if let Some(script) = prepared {
        as_root(port, root, script);
    }
    let now = as_root(port, root, "date +%s.%N");
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    let asked = Instant::now();
    stopped_and_held(port, root, "panel");
    let stopped = Instant::now();
    // The old bar gone first: a frame without a bar across the top, the
    // time from the stop to it, and each frame's bar and clock, read.
    let deadline = stopped + Timeout::Answer.duration();
    let frames = RefCell::new(Vec::new());
    super::desktop::first_screen_that(machine, what, |now| {
        let share = top_share(now, BAR_ROWS, BAR, 8);
        let width = clock_width(now);
        let mut frames = frames.borrow_mut();
        frames.push(format!(
            "{:.2}s {share:.2} {width}",
            stopped.elapsed().as_secs_f64()
        ));
        assert!(
            Instant::now() < deadline,
            "{what}: the old bar stayed: {frames:?}"
        );
        share < 0.85 || width == 0
    });
    let gone = asked.elapsed().as_secs_f64();
    let frames = frames.into_inner();
    released_and_started(port, root, "panel");
    // The panel's process ended, by the machine's clock from just before
    // the stop was asked: the time from its end to the first frame
    // without its bar is the screen's lag behind the kill (block
    // 00-ghostframe), read across the two clocks within the one SSH
    // answer between them.
    let ended = said_in_the_journal(
        port,
        root,
        since,
        &format!("Stopped {unit}"),
        Timeout::Answer.duration(),
    );
    println!(
        "{READ} {what}: the panel's process ended {:.2} s after the restart was asked; the first \
         frame without its bar {:.2} s after its end",
        ended - since,
        gone - (ended - since)
    );
    let served = entry_in_the_journal(
        port,
        root,
        since,
        (&[&COMPOSITOR_SHELL_PART_SERVED], PANEL_SERVED),
        Timeout::Answer.duration(),
    );
    let width = clock_width(&bar_drawn(machine, what));
    println!(
        "{READ} {what}: frames from its restart until the old bar was gone (time, bar, clock): \
         {frames:?}; served {:.2} s after the restart began; drawn still after {:.2} s",
        served - since,
        stopped.elapsed().as_secs_f64()
    );
    width
}

/// The place of her home the bar reads -- her settings' -- and its base
/// are hers, 0700, before any setting is made: made by her own unit, which
/// ran to its end as her and succeeded (D-20261226-1659).
fn her_home_places_are_hers(port: u16, root: &Path) {
    let places = as_root(
        port,
        root,
        &format!(
            "stat -c '%n %U %a %F' /home/ada/.config /home/ada/.config/dconf; ls -A \
             /home/ada/.config/dconf; systemctl show --property=ActiveState,Result,User {}",
            atomos_config::schema::desktop::places_unit("ada")
        ),
    );
    println!("{READ} the places of her home the bar sees, before any setting:\n{places}");
    for line in ["ActiveState=active", "Result=success", "User=ada"] {
        assert!(places.lines().any(|said| said == line), "{line}: {places}");
    }
    for place in [".config", ".config/dconf"] {
        assert!(
            places
                .lines()
                .any(|line| line == format!("/home/ada/{place} ada 700 directory")),
            "{place}: {places}"
        );
    }
    her_unit_refuses_what_is_not_hers(port, root);
}

/// How many starts of her places unit [`her_unit_refuses_what_is_not_hers`]
/// fails on purpose, each said by systemd as a unit that failed to start:
/// over her link, once by its own restart and once as the shell's part
/// started again meanwhile wants it; and over her home given to root, once.
pub(crate) const HER_UNIT_FAILED_ON_PURPOSE: usize = 3;

/// Her own unit, started again on the booted desktop over a home that is
/// not wholly hers, refuses it and re-owns nothing, and the shell's parts,
/// which want it and do not require it, run on (D-20261226-1659): her
/// `.config` a link of hers to a directory of root's -- nothing made
/// through it, the unsafe path said --, then her home given to root -- the
/// owner kept, "Permission denied" said; a part of the shell started again
/// meanwhile starts, its place not bound. Each put back after, her unit
/// started again and succeeding (systemd.unit(5)'s `Wants=`,
/// tmpfiles.d(5)).
fn her_unit_refuses_what_is_not_hers(port: u16, root: &Path) {
    let (started_again, still) = her_unit_and_the_parts();
    let parts = atomos_programs::SHELL_PARTS.len();
    let linked = as_root(
        port,
        root,
        &format!(
            "target=$(mktemp -d /var/lib/atomos-foreign-XXXXXX) && mv /home/ada/.config \
             /home/ada/.config.kept && ln -s \"$target\" /home/ada/.config && chown -h ada:ada \
             /home/ada/.config; {started_again}; listing=$(ls -A \"$target\"); echo \"listed \
             $?\"; printf '%s' \"$listing\" | sed 's/^/through the link: /'; systemctl restart \
             atomos-shell-close-dialog.service; echo \"part restarted $?\"; {still}; rm \
             /home/ada/.config; mv /home/ada/.config.kept /home/ada/.config; rm -r \"$target\"; \
             systemctl restart atomos-shell-close-dialog.service; {started_again}"
        ),
    );
    println!("{READ} her unit over a link of hers out of her home:\n{linked}");
    let (refused, mended) = linked
        .split_once("part restarted")
        .unwrap_or_else(|| panic!("the part's restart said: {linked}"));
    for line in ["ActiveState=failed", "Result=exit-code", "listed 0"] {
        assert!(refused.lines().any(|said| said == line), "{line}: {linked}");
    }
    assert!(
        refused
            .lines()
            .any(|line| line.starts_with("her unit: ") && line.contains("unsafe path transition")),
        "{linked}"
    );
    assert!(
        refused
            .lines()
            .all(|line| !line.starts_with("through the link: ")),
        "{linked}"
    );
    assert!(
        mended.starts_with(" 0\n"),
        "the part started again: {linked}"
    );
    assert_eq!(
        mended
            .lines()
            .filter(|line| *line == "part: active")
            .count(),
        parts,
        "{linked}"
    );
    assert!(
        mended.lines().any(|line| line == "Result=success"),
        "{linked}"
    );
    her_home_given_to_root_is_kept(port, root);
}

/// Her home given to root, her unit started again over it: it fails,
/// saying "Permission denied", the owner kept and nothing re-owned, the
/// shell's parts running on; her home given back, her unit succeeds
/// ([`her_unit_refuses_what_is_not_hers`]).
fn her_home_given_to_root_is_kept(port: u16, root: &Path) {
    let (started_again, still) = her_unit_and_the_parts();
    let parts = atomos_programs::SHELL_PARTS.len();
    let given = as_root(
        port,
        root,
        &format!(
            "chown root:root /home/ada; {started_again}; stat -c 'owner %n %U %a' /home/ada \
             /home/ada/.config; {still}; chown ada:ada /home/ada; {started_again}"
        ),
    );
    println!("{READ} her unit over her home given to root:\n{given}");
    let (refused, mended) = given
        .split_once("owner /home/ada ")
        .unwrap_or_else(|| panic!("the owners said: {given}"));
    for line in ["ActiveState=failed", "Result=exit-code"] {
        assert!(refused.lines().any(|said| said == line), "{line}: {given}");
    }
    assert!(
        refused
            .lines()
            .any(|line| line.starts_with("her unit: ") && line.contains("Permission denied")),
        "{given}"
    );
    assert!(mended.starts_with("root "), "kept as it was: {given}");
    assert!(
        mended
            .lines()
            .any(|line| line == "owner /home/ada/.config ada 700"),
        "nothing re-owned: {given}"
    );
    assert_eq!(
        mended
            .lines()
            .filter(|line| *line == "part: active")
            .count(),
        parts,
        "{given}"
    );
    assert!(
        mended.lines().any(|line| line == "Result=success"),
        "{given}"
    );
}

/// Her places unit started again, its exit, state, result and journal
/// said -- its start count set back first, so that the test's own starts
/// in quick succession never meet systemd's start limit; and each part of
/// the shell's state, said.
fn her_unit_and_the_parts() -> (String, String) {
    let unit = atomos_config::schema::desktop::places_unit("ada");
    let parts: Vec<String> = atomos_programs::SHELL_PARTS
        .iter()
        .map(|part| format!("atomos-shell-{part}.service"))
        .collect();
    let started_again = format!(
        "systemctl reset-failed {unit}; systemctl restart {unit}; echo \"restart $?\"; \
         systemctl show --property=ActiveState,Result {unit}; journalctl -b -q -o cat \
         --no-pager -u {unit} -n 20 | sed 's/^/her unit: /'"
    );
    let still = format!(
        "systemctl is-active {} | sed 's/^/part: /'",
        parts.join(" ")
    );
    (started_again, still)
}

/// A setting changed in her first session on a fresh account is followed
/// by the bar in that session (the coordinator's ruling (b) of 2026-12-23): the places of her home
/// the bar reads were made hers before the session, empty, so that the bar
/// sees the settings' database dconf's writer makes there. The clock shows
/// the weekday as she turns it on and hides it as she turns it off; and
/// the bar whose unit no longer binds her settings -- the breaker --
/// follows neither, until the bind is back. Settings a link of hers hands
/// it that are not hers it does not read
/// ([`settings_not_hers_are_not_read`]).
pub(crate) fn the_bar_follows_a_setting_she_changes_in_her_first_session(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    use super::desktop::{Setting, her_setting};

    her_home_places_are_hers(port, root);
    let narrow = clock_width(&bar_drawn(machine, "the bar before her setting"));
    her_setting(port, key, WEEKDAY, Setting::Boolean(true));
    let widened = clock_until(machine, "her weekday turned on", |width| {
        width >= narrow + WEEKDAY_COLUMNS
    });
    println!("{READ} the clock {narrow} columns wide, its weekday turned on: {widened:?}");
    assert!(
        widened
            .last()
            .is_some_and(|width| *width >= narrow + WEEKDAY_COLUMNS),
        "the bar did not follow her setting: {narrow} -> {widened:?}"
    );
    her_setting(port, key, WEEKDAY, Setting::Boolean(false));
    let narrowed = clock_until(machine, "her weekday turned off", |width| {
        width.abs_diff(narrow) <= CLOCK_SLACK
    });
    println!("{READ} its weekday turned off: {narrowed:?}");
    assert!(
        narrowed
            .last()
            .is_some_and(|width| width.abs_diff(narrow) <= CLOCK_SLACK),
        "the bar did not follow her setting back: {narrow} -> {narrowed:?}"
    );
    // The breaker: the bar started without her settings bound sees neither
    // the change nor the database, the whole time it is watched.
    let unit = unit("panel");
    let path = format!("/run/systemd/system/{unit}.d");
    let uid = as_root(port, root, "id -u ada").trim().to_owned();
    let own = unit.trim_end_matches(".service");
    let unbound = the_bar_again(
        machine,
        (port, root),
        Some(&format!(
            "mkdir -p {path} && printf '[Service]\\nBindPaths=\\nBindPaths=/run/user/{uid}:/run/{own}/runtime\\n' \
             > {path}/{UNBOUND} && systemctl daemon-reload"
        )),
        "the bar without her settings",
    );
    her_setting(port, key, WEEKDAY, Setting::Boolean(true));
    #[expect(
        clippy::disallowed_methods,
        reason = "the breaker's subject: that the bar does not follow is read after a span, four times the 2.5 s it took to follow where it could, and no event says that nothing is drawn"
    )]
    std::thread::sleep(Duration::from_secs(10));
    let ignored = clock_width(&bar_drawn(machine, "the bar without her settings"));
    println!(
        "{READ} the bar without her settings bound, {unbound} columns, her weekday turned on: \
         {ignored} columns 10 s later"
    );
    assert!(
        ignored.abs_diff(unbound) <= CLOCK_SLACK,
        "the breaker did not break: the bar followed a setting it cannot read: {unbound} -> \
         {ignored}"
    );
    let bound = the_bar_again(
        machine,
        (port, root),
        Some(&format!("rm -r {path} && systemctl daemon-reload")),
        "the bar with her settings again",
    );
    let seen = as_root(
        port,
        root,
        &format!(
            "ls -la /home/ada/.config/dconf; grep -c -a clock-show-weekday \
             /home/ada/.config/dconf/user; systemctl show --property=BindPaths \
             --property=BindReadOnlyPaths {unit}; nsenter --target=$(systemctl show \
             --property=MainPID --value {unit}) --mount ls -la /run/{own}/config/dconf; \
             journalctl --no-pager --quiet -b -o cat -u {unit} -n 5"
        ),
    );
    println!(
        "{READ} the bar with her settings bound again: {bound} columns; what it sees:\n{seen}"
    );
    assert!(
        bound >= narrow + WEEKDAY_COLUMNS,
        "the bar did not read her setting as it started: {narrow} -> {bound}"
    );
    her_setting(port, key, WEEKDAY, Setting::Boolean(false));
    let back = clock_until(machine, "her weekday turned off again", |width| {
        width.abs_diff(narrow) <= CLOCK_SLACK
    });
    assert!(
        back.last()
            .is_some_and(|width| width.abs_diff(narrow) <= CLOCK_SLACK),
        "{back:?}"
    );
    settings_not_hers_are_not_read(machine, (port, key, root), narrow);
}

/// Requirement: the coordinator's ruling on the bind of a part's settings
/// (block shellinimage, 2026-12-25) -- nothing she could not read herself
/// is read by a part. systemd binds her settings' directory as root,
/// following a link she lays where it would be; the bar judges the
/// directory mounted, not the path. Technique: a link of hers, to two
/// directories she cannot reach -- root's, below `/root`, and another
/// person's (the next uid's), below a home of theirs that is `0700` --,
/// each holding her own database with the weekday turned on, readable
/// once reached; the bar started anew over each. Oracle: the bar shows
/// the clock `narrow`, her own setting's, never the weekday the foreign
/// database holds; it says so in one entry of `shell-settings-not-own`,
/// found by its identity (`atomos_journal::identity`, decision 0256), naming the place
/// and the owner it found; and the place stands read-only in its mount
/// table. Her own directory back, the bar reads hers again and says no
/// entry of it.
fn settings_not_hers_are_not_read(
    machine: &Machine,
    (port, key, root): (u16, &Path, &Path),
    narrow: usize,
) {
    use super::desktop::{Setting, as_ada, her_setting};

    let unit = unit("panel");
    let own = unit.trim_end_matches(".service");
    let place = format!("/run/{own}/config/dconf");
    let uid: u32 = as_root(port, root, "id -u ada")
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("ada's uid"));
    let other = uid + 1;
    her_setting(port, key, WEEKDAY, Setting::Boolean(true));
    let laid = as_root(
        port,
        root,
        &format!(
            "install -d -m 700 /root/foreign && install -d -m 755 /root/foreign/dconf && \
             install -m 644 /home/ada/.config/dconf/user /root/foreign/dconf/user && \
             install -d -m 700 -o {other} -g {other} /var/tmp/other && \
             install -d -m 755 -o {other} -g {other} /var/tmp/other/dconf && \
             install -m 644 -o {other} -g {other} /home/ada/.config/dconf/user \
             /var/tmp/other/dconf/user && stat -c '%n %u %a' /root/foreign/dconf \
             /var/tmp/other/dconf"
        ),
    );
    println!("{READ} the directories she cannot reach, each with her weekday on:\n{laid}");
    her_setting(port, key, WEEKDAY, Setting::Boolean(false));
    for (foreign, owner) in [("/root/foreign/dconf", 0), ("/var/tmp/other/dconf", other)] {
        as_ada(
            port,
            key,
            &format!("mv ~/.config/dconf ~/.config/dconf.hers && ln -s {foreign} ~/.config/dconf"),
            "her link laid",
        );
        let since = as_root(port, root, "date +%s.%N");
        let width = the_bar_again(
            machine,
            (port, root),
            None,
            &format!("the bar over her link to {foreign}"),
        );
        let seen = as_root(
            port,
            root,
            &format!(
                "pid=$(systemctl show --property=MainPID --value {unit}); awk '$5 == \"{place}\" \
                 {{print $6}}' /proc/$pid/mountinfo; {}",
                entries::command(&format!("-u {unit} --since=@{}", since.trim()), &[])
            ),
        );
        println!(
            "{READ} the bar over her link to {foreign}: {width} columns; its mount's options and \
             its entries of {}:\n{seen}",
            SHELL_SETTINGS_NOT_OWN.id
        );
        assert!(
            width.abs_diff(narrow) <= CLOCK_SLACK,
            "the bar read the settings of {foreign}: {narrow} -> {width}"
        );
        assert!(
            seen.lines()
                .next()
                .is_some_and(|options| options.split(',').any(|option| option == "ro")),
            "{place} is not read-only in the bar's namespace:\n{seen}"
        );
        // One entry, saying whose it found the settings, never where: the
        // place lies below the person's home (CONTRIBUTING §12d).
        let said = entries::texts(&seen, &[&SHELL_SETTINGS_NOT_OWN]);
        assert!(
            matches!(&said[..], [entry] if !entry.contains(&place)
                && entry.contains(&format!("it is uid {owner}'s, not uid {uid}'s"))),
            "the bar did not say once whose settings it was handed:\n{seen}"
        );
        as_ada(
            port,
            key,
            "rm ~/.config/dconf && mv ~/.config/dconf.hers ~/.config/dconf",
            "her own directory back",
        );
    }
    let since = as_root(port, root, "date +%s.%N");
    let back = the_bar_again(
        machine,
        (port, root),
        None,
        "the bar over her own settings again",
    );
    let written = as_root(
        port,
        root,
        &format!(
            "{}; rm -r /root/foreign /var/tmp/other",
            entries::command(&format!("-u {unit} --since=@{}", since.trim()), &[])
        ),
    );
    let said = entries::texts(&written, &[&SHELL_SETTINGS_NOT_OWN]);
    assert!(
        back.abs_diff(narrow) <= CLOCK_SLACK && said.is_empty(),
        "the bar over her own settings again: {narrow} -> {back}:\n{said:?}"
    );
}

/// The time a line of `journalctl -o short-unix` starts with, in seconds,
/// where it contains `words` and that time is at or after `since`.
///
/// `--since` alone does not hold the second condition: journalctl seeks by
/// the time journald received an entry (its header's, in systemd 257's
/// `sd_journal_seek_realtime_usec`), while `short-unix` prints the time its
/// sender's datagram reached the socket (`_SOURCE_REALTIME_TIMESTAMP`,
/// journald's `SCM_TIMESTAMP`, in `parse_display_realtime`). A busy
/// journald receives a line sent just before `since` after it: systemd's
/// `Started` of a start begun before a unit was mended, printed 0.00 s
/// before the mend (a capture of 2026-12-25). A line counts from the time
/// it was said, the time it shows.
fn said_from(line: &str, since: f64, words: &str) -> Option<f64> {
    let at: f64 = line.split_whitespace().next()?.parse().ok()?;
    (at >= since && line.contains(words)).then_some(at)
}

/// The time of the first line of the journal said at or after `since` (a
/// `short-unix` stamp) that contains `words` ([`said_from`]), waited for
/// until `within` ([`said_in_the_journal_of`]).
pub(crate) fn said_in_the_journal(
    port: u16,
    root: &Path,
    since: f64,
    words: &str,
    within: Duration,
) -> f64 {
    said_in_the_journal_of(port, root, ("", since), words, within)
}

/// What the shell's parts' entries of their serving
/// ([`COMPOSITOR_SHELL_PART_SERVED`]) start with for the panel.
const PANEL_SERVED: &str = "the desktop shell's panel is served, process";

/// What they start with for the overview.
const OVERVIEW_SERVED: &str = "the desktop shell's overview is served, process";

/// What they start with for the switcher.
const SWITCHER_SERVED: &str = "the desktop shell's switcher is served, process";

/// The time of the first entry of the compositor's said at or after
/// `since` that is an instance of any of `messages` and whose text holds
/// `words` -- what the entry names, never which message it is -- waited
/// for until `within` ([`said_in_the_journal_of`]).
fn entry_in_the_journal(
    port: u16,
    root: &Path,
    since: f64,
    (messages, words): (&[&atomos_catalogue::Entry], &str),
    within: Duration,
) -> f64 {
    let selected = format!("SYSLOG_IDENTIFIER={IDENTIFIER}");
    let names: Vec<&str> = messages.iter().map(|message| message.id).collect();
    found_in_the_followed_journal(
        port,
        root,
        (
            &entries::command(&format!("-b --since=@{since:.6} --follow {selected}"), &[]),
            within,
        ),
        |line| {
            let said = entries::Said::of_line(line)?;
            let at = said.at()?;
            (at >= since
                && messages.iter().any(|message| said.is(message))
                && said.text().contains(words))
            .then_some(at)
        },
    )
    .unwrap_or_else(|why| {
        panic!(
            "{words:?} was not said within {within:?} from {since} in the entries of {names:?} \
             of {selected:?}:\n{why}"
        )
    })
}

/// [`said_in_the_journal`] of the entries `selected` keeps -- journalctl's
/// matches, `_SYSTEMD_USER_UNIT=<unit>` say, never a `MESSAGE_ID`, which a
/// stream's entry does not carry ([`entry_in_the_journal`]); every
/// entry where it is empty: the journal followed over one login, each line
/// read as journald writes it, and the follow ended by the machine's own
/// `timeout` at `within` should the line not come.
pub(crate) fn said_in_the_journal_of(
    port: u16,
    root: &Path,
    (selected, since): (&str, f64),
    words: &str,
    within: Duration,
) -> f64 {
    found_in_the_followed_journal(
        port,
        root,
        (
            &format!(
                "journalctl --no-pager --quiet -b -o short-unix --since=@{since:.6} --follow \
                 {selected}"
            ),
            within,
        ),
        |line| said_from(line, since, words),
    )
    .unwrap_or_else(|why| {
        panic!(
            "{words:?} was not said within {within:?} from {since} in the entries of \
             {selected:?}:\n{why}"
        )
    })
}

/// What `finds` finds first among the lines of `command`, a journalctl that
/// follows the journal, run by root in a session on the kept connection
/// ([`super::login::kept_ssh_as`]) and ended by the machine's own `timeout`
/// at `within` should the line not come; else the last lines it wrote, and
/// how the login ended.
///
/// On the kept connection, as a killed part is followed several times
/// within a few seconds: each follow on a connection of its own spent the
/// firewall's allowance of new ones, and one past it is refused. Once the
/// line is found the follow's input is closed, at whose end the login ends
/// the journalctl, so that its session is over on the machine too before
/// its place is given back.
fn found_in_the_followed_journal(
    port: u16,
    root: &Path,
    (command, within): (&str, Duration),
    mut finds: impl FnMut(&str) -> Option<f64>,
) -> Result<f64, String> {
    let (mut ssh, session) = super::login::kept_ssh_as(
        "root",
        port,
        root,
        &format!(
            "exec 3<&0; timeout {} {command} 3<&- & follow=$!; \
             {{ cat <&3; kill \"$follow\"; }} >/dev/null 2>&1 & exec 3<&-; wait \"$follow\"",
            within.as_secs().max(1)
        ),
    )?;
    let mut follow = ssh
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("ssh runs; the effect stage checks that it is installed");
    let input = follow.stdin.take();
    let said = follow.stdout.take().expect("its output");
    let mut last = std::collections::VecDeque::new();
    let mut lines = std::io::BufReader::new(said).lines().map_while(Result::ok);
    let found = lines.find_map(|line| {
        let at = finds(&line);
        if last.len() == 40 {
            last.pop_front();
        }
        last.push_back(line);
        at
    });
    drop(input);
    // Read to its end, so that nothing it still writes holds it.
    lines.for_each(drop);
    let ended = follow.wait().expect("ssh is waited for");
    found.ok_or_else(|| {
        let said = Vec::from(last).join("\n");
        // How the connection stands is asked only where ssh itself failed:
        // a follow that ran its time out found nothing, and no more.
        if ended.code().is_none_or(|code| code == 255) {
            format!("{said}\n(its login ended with {ended}; {})", session.told())
        } else {
            format!("{said}\n(its login ended with {ended})")
        }
    })
}

/// The wait of a part's unit before its `restart`-th restart in a
/// session, in seconds: systemd's `RestartSteps=`, growing from
/// [`FIRST_WAIT`] to [`LONGEST_WAIT`] by the same factor at each step.
fn wait_before(restart: u32) -> f64 {
    let step = f64::from(restart.saturating_sub(1)).min(STEPS);
    FIRST_WAIT * (LONGEST_WAIT / FIRST_WAIT).powf(step / STEPS)
}

/// The wait `unit` will take before its next restart, in seconds, as
/// systemd computes it from its unit's `RestartSteps=` and its count of
/// restarts (`RestartUSecNext`, read as the microseconds of its D-Bus
/// property): the wait its timer is armed with, which a loaded machine may
/// fire late but systemd never shortens.
fn next_wait(port: u16, root: &Path, unit: &str) -> f64 {
    let said = as_root(
        port,
        root,
        &format!(
            "busctl get-property org.freedesktop.systemd1 \"$(busctl call \
             org.freedesktop.systemd1 /org/freedesktop/systemd1 \
             org.freedesktop.systemd1.Manager GetUnit s {unit} | cut -d'\"' -f2)\" \
             org.freedesktop.systemd1.Service RestartUSecNext"
        ),
    );
    let microseconds: u32 = said
        .trim()
        .strip_prefix("t ")
        .and_then(|microseconds| microseconds.parse().ok())
        .unwrap_or_else(|| panic!("RestartUSecNext of {unit}: {said}"));
    f64::from(microseconds) / 1e6
}

/// A killed panel's way back, in seconds from its unit's word of its end:
/// when its unit scheduled its restart, when the compositor served its
/// first connection; and the unit's count of restarts then.
struct Back {
    /// Its unit's wait: the end to the restart scheduled.
    waited: f64,
    /// The end to the new process's first connection served.
    served: f64,
    /// `NRestarts` once it is back.
    restarts: u32,
}

/// The panel killed, and back ([`Back`]): the wait systemd armed its
/// restart with is its wait ([`wait_before`]), the restart scheduled no
/// earlier, and its process served within [`Timeout::Answer`], a liveness
/// bound: how late a loaded machine's timer fires, and how long a start
/// takes, is the laptop's to measure (M22.12), not a loaded build
/// machine's.
fn killed_and_back(port: u16, root: &Path) -> Back {
    let unit = unit("panel");
    let armed = next_wait(port, root, &unit);
    let now = as_root(port, root, "date +%s.%N");
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    as_root(
        port,
        root,
        &format!("systemctl kill --signal=SIGKILL --kill-whom=main {unit}"),
    );
    let ended = said_in_the_journal(
        port,
        root,
        since,
        &format!("{unit}: Main process exited, code=killed, status=9/KILL"),
        Timeout::Answer.duration(),
    );
    let scheduled = said_in_the_journal(
        port,
        root,
        ended,
        &format!("{unit}: Scheduled restart job, restart counter is at"),
        Timeout::Answer.duration(),
    );
    let served = entry_in_the_journal(
        port,
        root,
        scheduled,
        (&[&COMPOSITOR_SHELL_PART_SERVED], PANEL_SERVED),
        Timeout::Answer.duration(),
    );
    let restarts = property(port, root, &unit, "NRestarts");
    let restarts: u32 = restarts
        .parse()
        .unwrap_or_else(|_| panic!("NRestarts of {unit}: {restarts}"));
    let back = Back {
        waited: scheduled - ended,
        served: served - ended,
        restarts,
    };
    let wait = wait_before(restarts);
    println!(
        "{READ} the panel killed: its restart {restarts} armed with {armed:.3} s (its wait \
         {wait:.3} s), scheduled after {:.3} s, served after {:.3} s",
        back.waited, back.served
    );
    assert!(
        (armed - wait).abs() < 0.001,
        "restart {restarts} was armed with {armed:.3} s, not with its wait of {wait:.3} s"
    );
    assert!(
        back.waited > wait - 0.02,
        "restart {restarts} was scheduled after {:.3} s, before its wait of {wait:.3} s",
        back.waited
    );
    back
}

/// A component killed [`LOOP`] times in a row comes back every time, each
/// restart armed by systemd with its wait, and scheduled no earlier -- 0.1 s
/// growing to 5 s in six steps, never given up -- and served once started: the panel's, as the one each person
/// sees. That it is back within its wait and 0.9 s (M22.12) is measured on
/// the laptop. Answers the unit's count of restarts after the loop.
pub(crate) fn a_killed_component_comes_back(port: u16, root: &Path) -> u32 {
    let first = killed_and_back(port, root).restarts;
    let mut counted = first;
    let mut backs = Vec::new();
    for _ in 1..LOOP {
        let back = killed_and_back(port, root);
        backs.push(format!("{:.3}/{:.3}", back.waited, back.served));
        counted = back.restarts;
    }
    println!(
        "{READ} the panel killed {LOOP} times in a row, scheduled/served after (s): {}; \
         {counted} restarts counted",
        backs.join(", ")
    );
    assert_eq!(counted, first + u32::try_from(LOOP - 1).unwrap_or(u32::MAX));
    // The last wait the longest: the loop costs the machine one start in
    // five seconds at most.
    assert!(
        (wait_before(counted) - LONGEST_WAIT).abs() < 0.001,
        "the waits did not grow to 5 s by restart {counted}"
    );
    counted
}

/// The overview opened by Super, wholly open -- its own colour round its
/// workspace, a fifth of the screen and more --, and closed again by
/// Escape. Waited for, not waited to settle: its windows' pictures are
/// live.
fn the_overview_opened_and_closed(machine: &Machine, what: &str) {
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    super::desktop::first_screen_that(machine, what, |picture| {
        picture.share_of(atomos_palette::BACKDROP, 2) > 0.15
    });
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// When the session's compositor that serves now started, as a
/// `short-unix` stamp of the journal, to the second: what the first
/// overview of the session it serves is read from, never an earlier
/// compositor's of the same boot.
pub(crate) fn session_started(port: u16, root: &Path) -> f64 {
    let started = as_root(
        port,
        root,
        "systemctl show --property=ExecMainStartTimestamp --timestamp=unix --value \
         atomos-desktop.service",
    );
    started
        .trim()
        .trim_start_matches('@')
        .parse()
        .unwrap_or_else(|_| panic!("the session's start: {started}"))
}

/// The machine's time now, as a `short-unix` stamp of the journal.
pub(crate) fn machine_now(port: u16, root: &Path) -> f64 {
    let now = as_root(port, root, "date +%s.%N");
    now.trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"))
}

/// A part of the shell whose main loop hangs is ended and its unit starts
/// it again (`desktop::liveness`, the coordinator's ruling of 2026-12-25):
/// the overview's process held by `SIGSTOP`, as a loop held for good is
/// to the compositor, Super opens the overview -- its surface due to show,
/// the moment the compositor asks the part whether it answers. Within the
/// answer's bound and a start, the compositor says it sent `SIGKILL`
/// through the part's pidfd, systemd says the main process was killed by
/// it, and the compositor serves a new process of the part's unit. Its
/// surface is back: the overview opened again asks the new process as its
/// surface is due to show, and it answers within the bound -- no second
/// "did not answer" is said.
pub(crate) fn a_hung_part_is_ended_and_its_unit_starts_it_again(
    machine: &Machine,
    port: u16,
    root: &Path,
) {
    let unanswered_words = format!(
        "the desktop shell's overview did not answer a ping within {} ms",
        ANSWER_BOUND.as_millis()
    );
    let unit = unit("overview");
    the_overview_opened_and_closed(machine, "the overview before its part hangs");
    let held = property(port, root, &unit, "MainPID");
    let since = machine_now(port, root);
    as_root(
        port,
        root,
        &format!("systemctl kill --signal=SIGSTOP --kill-whom=main {unit}"),
    );
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The answer's bound, then the end said; a loaded machine's margin on
    // top.
    let within = ANSWER_BOUND + Timeout::Answer.duration();
    let ended = entry_in_the_journal(
        port,
        root,
        since,
        (
            &[&COMPOSITOR_SHELL_PART_ENDED],
            &format!("{unanswered_words}: SIGKILL sent through the pidfd of its process"),
        ),
        within,
    );
    let killed = said_in_the_journal(
        port,
        root,
        since,
        &format!("{unit}: Main process exited, code=killed, status=9/KILL"),
        within,
    );
    // Served twice: a part connects for its private protocol and for GTK,
    // each said as the grant judges it; the second is the one its surface
    // comes on.
    let served = entry_in_the_journal(
        port,
        root,
        killed,
        (&[&COMPOSITOR_SHELL_PART_SERVED], OVERVIEW_SERVED),
        Timeout::Answer.duration(),
    );
    let served = entry_in_the_journal(
        port,
        root,
        served + 0.000_001,
        (&[&COMPOSITOR_SHELL_PART_SERVED], OVERVIEW_SERVED),
        Timeout::Answer.duration(),
    );
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let again = property(port, root, &unit, "MainPID");
    println!(
        "{READ} the overview held: ended {:.3} s after it was held, served again {:.3} s \
         after its end, process {held} then {again}",
        ended - since,
        served - killed
    );
    assert_ne!(again, held, "the overview's unit kept its held process");
    assert_ne!(again, "0", "the overview's unit is not running again");
    let asked = machine_now(port, root);
    the_overview_opened_and_closed(machine, "the overview after its part is back");
    // The journal followed past the bound of the ping its showing sent the
    // new process, with the same margin: the entry is its silence, never
    // said while it answers.
    let written = as_root(
        port,
        root,
        &format!(
            "timeout {} {} 2>/dev/null || true",
            within.as_secs(),
            entries::command(
                &format!("-b --since=@{asked:.6} --follow SYSLOG_IDENTIFIER={IDENTIFIER}"),
                &[]
            )
        ),
    );
    let unanswered = entries::texts(&written, &[&COMPOSITOR_SHELL_PART_ENDED]);
    assert!(
        !unanswered
            .iter()
            .any(|text| text.contains(unanswered_words.as_str())),
        "the overview's new process did not answer the ping its showing sent: {unanswered:?}"
    );
}

// The first overview of a session, whole at the first press of Super.
#[path = "desktop_shell_first_overview.rs"]
pub(crate) mod first_overview;

// A click on the dock right after Super.
#[path = "desktop_shell_first_click.rs"]
pub(crate) mod first_click;

/// A new session's components: each running again, started anew by the
/// session's start -- which systemd counts afresh, so that the first
/// restart of the new session's panel is its first, scheduled after
/// 100 ms again.
pub(crate) fn a_new_session_starts_every_component_afresh(port: u16, root: &Path, before: u32) {
    for part in atomos_programs::SHELL_PARTS {
        let unit = unit(part);
        let state = property(port, root, &unit, "ActiveState");
        let restarts = property(port, root, &unit, "NRestarts");
        println!("{READ} the new session's {unit}: {state}, {restarts} restart(s) counted");
        assert_eq!(state, "active", "{unit}");
        assert_eq!(restarts, "0", "{unit}: the count was not begun afresh");
    }
    let back = killed_and_back(port, root);
    println!(
        "{READ} the new session's panel killed: restart {} (the session before: {before})",
        back.restarts
    );
    assert_eq!(back.restarts, 1);
}

/// What the drawing unit writes on a machine that draws in software, as
/// the test's does -- bochs-drm's card, with no render node: the
/// compositor's `drawing::SOFTWARE`, which its own tests hold.
const DRAWN_IN_SOFTWARE: &str = "GALLIUM_DRIVER=softpipe\nGSK_RENDERER=cairo\n";

/// The variables of `unit`'s main process that say what it draws with.
fn renderer_variables(port: u16, root: &Path, unit: &str) -> String {
    as_root(
        port,
        root,
        &format!(
            "tr '\\0' '\\n' < /proc/$(systemctl show --property=MainPID --value {unit})/environ \
             | grep -E '^(GALLIUM_DRIVER|GSK_RENDERER)=' | sort"
        ),
    )
}

/// The drawing unit (the coordinator's ruling of 2026-12-24) runs again
/// when the session's unit restarts by itself, not only when somebody
/// restarts it: the compositor killed, the session's `Restart=` starts it
/// again directly (`RestartMode=direct`), and that start job runs the
/// exited drawing unit anew -- a new invocation, whose word is said before
/// the new compositor's of what it draws with -- and the panel is served
/// again. Its file is the software environment, read by systemd into the
/// compositor and each of the shell's parts, and nothing else.
pub(crate) fn the_drawing_unit_runs_again_as_the_session_restarts_by_itself(
    port: u16,
    root: &Path,
) {
    use atomos_modules::desktop::{DRAWING, DRAWING_FILE};
    let drawing = format!("{DRAWING}.service");
    let session = "atomos-desktop.service";
    let written = as_root(port, root, &format!("cat {DRAWING_FILE}"));
    assert_eq!(written, DRAWN_IN_SOFTWARE);
    for drawn in std::iter::once(session.to_owned())
        .chain(atomos_programs::SHELL_PARTS.iter().map(|part| unit(part)))
    {
        let variables = renderer_variables(port, root, &drawn);
        println!("{READ} {drawn} draws with:\n{variables}");
        assert_eq!(variables, DRAWN_IN_SOFTWARE, "{drawn}");
    }
    let before = property(port, root, &drawing, "InvocationID");
    let pid = property(port, root, session, "MainPID");
    let now = as_root(port, root, "date +%s.%N");
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    as_root(
        port,
        root,
        &format!("systemctl kill --signal=SIGKILL --kill-whom=main {session}"),
    );
    let ended = said_in_the_journal(
        port,
        root,
        since,
        &format!("{session}: Main process exited, code=killed, status=9/KILL"),
        Timeout::Answer.duration(),
    );
    let found = entry_in_the_journal(
        port,
        root,
        ended,
        (&[&COMPOSITOR_DRAWING_DECIDED], ""),
        Timeout::Start.duration(),
    );
    let drawn = entry_in_the_journal(
        port,
        root,
        found,
        (
            &[&COMPOSITOR_DRAWS_ON_THE_GPU, &COMPOSITOR_DRAWS_IN_SOFTWARE],
            "",
        ),
        Timeout::Start.duration(),
    );
    entry_in_the_journal(
        port,
        root,
        drawn,
        (&[&COMPOSITOR_SHELL_PART_SERVED], PANEL_SERVED),
        Timeout::Start.duration(),
    );
    let after = property(port, root, &drawing, "InvocationID");
    let result = property(port, root, &drawing, "Result");
    let again = property(port, root, session, "MainPID");
    println!(
        "{READ} the compositor {pid} killed: {drawing} ran again ({before} -> {after}, {result}) \
         {:.3} s after its end, the compositor {again} drawing {:.3} s after",
        found - ended,
        drawn - ended
    );
    assert!(
        !before.is_empty() && !after.is_empty(),
        "{before:?} {after:?}"
    );
    assert_ne!(before, after, "{drawing} did not run again");
    assert_eq!(result, "success");
    assert_ne!(pid, again, "the compositor was not started again");
    assert_eq!(renderer_variables(port, root, session), DRAWN_IN_SOFTWARE);
}

/// A compositor whose loop stands still is found by systemd's watchdog
/// (archreview-r73 R73-22): the session's compositor stopped (`SIGSTOP`)
/// while it works tells systemd nothing more, and systemd says its
/// watchdog's timeout -- at the time the unit names (`WatchdogSec=`,
/// `atomos_config::schema::desktop::COMPOSITOR_WATCHDOG`), the kiosk's
/// compositor's too --, ends the run as the watchdog's failure, and the
/// unit's own `Restart=` schedules its restart, counted. A compositor at
/// rest is not watched (`atomos_journal::notify::Watch`): root's one
/// script asks it a round trip on its socket (`wl_display.sync`), a wake
/// whose first act told systemd it is watched again, and stops it as the
/// answer comes, long before it could rest again; `WatchdogUSec` shows it
/// watched after the stop -- systemd reads what it is told before what it
/// is asked (`EVENT_PRIORITY_NOTIFY` above `EVENT_PRIORITY_IPC`,
/// src/core/manager.h). What comes of the restart is only waited for
/// ([`session_back`]), as the test stops the machine next, and a unit
/// stopped before it said it is ready has failed (`Type=notify`); what
/// the session does after a crash waits for the owner's answer on one
/// restart form for the whole session (nick-bericht M2). A wait of liveness
/// alone, the watchdog's time and [`Timeout::Answer`]: how soon systemd's
/// timer fires is systemd's, not a loaded build machine's to judge.
pub(crate) fn a_stalled_compositor_is_found_by_its_watchdog(port: u16, root: &Path) {
    use atomos_config::schema::desktop::{COMPOSITOR_WATCHDOG, SESSION, compositor_watchdog_span};
    let session = format!("{SESSION}.service");
    let watched = compositor_watchdog_span();
    let pid = property(port, root, &session, "MainPID");
    let restarts = property(port, root, &session, "NRestarts");
    let restarts: u32 = restarts
        .parse()
        .unwrap_or_else(|_| panic!("NRestarts of {session}: {restarts}"));
    // The round trip's twelve bytes, octal escapes for printf(1); the
    // answer's first event, the callback's done, twelve bytes too.
    let sync = atomos_testkit::wire::sync(2)
        .iter()
        .fold(String::new(), |mut escaped, byte| {
            use std::fmt::Write as _;

            write!(escaped, "\\{byte:03o}").expect("written to a string");
            escaped
        });
    let now = as_root(
        port,
        root,
        &format!(
            "set -e\n\
             asked=$(mktemp -d)\n\
             mkfifo \"$asked/answer\"\n\
             printf '{sync}' | timeout 20 socat -t 20 - UNIX-CONNECT:{socket} \
             > \"$asked/answer\" 2> /dev/null &\n\
             head -c 12 \"$asked/answer\" > /dev/null\n\
             date +%s.%N\n\
             kill -STOP {pid}\n\
             rm -r \"$asked\"",
            socket = atomos_modules::desktop::SOCKET
        ),
    );
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    assert_eq!(
        property(port, root, &session, "WatchdogUSec"),
        watched,
        "the compositor stopped as it answered a client is watched"
    );
    let within = COMPOSITOR_WATCHDOG + Timeout::Answer.duration();
    let timed_out = said_in_the_journal(
        port,
        root,
        since,
        &format!("{session}: Watchdog timeout (limit {watched})!"),
        within,
    );
    let failed = said_in_the_journal(
        port,
        root,
        timed_out,
        &format!("{session}: Failed with result 'watchdog'"),
        Timeout::Answer.duration(),
    );
    // The very restart counted: the one after the restarts before it,
    // read in systemd's own line, never from a later look a further
    // restart could have moved.
    let counted = restarts + 1;
    let scheduled = said_in_the_journal(
        port,
        root,
        failed,
        &format!("{session}: Scheduled restart job, restart counter is at {counted}."),
        Timeout::Answer.duration(),
    );
    println!(
        "{READ} the compositor {pid} stopped: systemd's watchdog timed out {:.3} s after, the \
         run failed {:.3} s after that, its restart {counted} scheduled {:.3} s after its \
         failure",
        timed_out - since,
        failed - timed_out,
        scheduled - failed
    );
    session_back(port, root, scheduled);
}

/// The session whose restart was scheduled at `scheduled`, on the machine's
/// clock, back: systemd says its unit started, and each of the shell's
/// parts and the clipboard history, and the compositor that a client's
/// surface is drawn -- the panel's, the session's first picture.
fn session_back(port: u16, root: &Path, scheduled: f64) {
    let started = |unit: &str, since: f64| {
        said_in_the_journal(
            port,
            root,
            since,
            &format!("Started {unit} - "),
            Timeout::Start.duration(),
        )
    };
    let session = started(
        &format!("{}.service", atomos_config::schema::desktop::SESSION),
        scheduled,
    );
    for part in atomos_programs::SHELL_PARTS {
        let _ = started(&unit(part), session);
    }
    let _ = started("atomos-clipboard-history.service", session);
    let drawn = entry_in_the_journal(
        port,
        root,
        session,
        (&[&COMPOSITOR_REVEALED_BY_A_CLIENT], ""),
        Timeout::Start.duration(),
    );
    println!(
        "{READ} the session back: its unit started {:.3} s after its restart was scheduled, its \
         first picture drawn {:.3} s after that",
        session - scheduled,
        drawn - session
    );
}

/// The runtime drop-in that makes a part fail at every start: it starts the
/// program with a role it refuses, which ends it with status 1 at once.
const FAILING: &str = "50-failing.conf";

/// A drawing unit that fails -- a GPU's driver that crashes or hangs as the
/// unit makes its renderer -- gives the screen to the consoles (decision
/// 0269), never leaves the firmware's logo standing: the session's start
/// job fails by dependency, which systemd answers with the session's own
/// `OnFailure=` (src/core/job.c, `job_finish_and_invalidate`), read here
/// from its journal line, and that starts the consoles' unit; the
/// compositor never runs. Here the unit's program is made to fail as
/// the session is started anew after it failed for good
/// ([`super::desktop_start::a_session_that_cannot_start_gives_the_screen_to_the_consoles`]):
/// the compositor's own program asked to write its file where no directory
/// is, which ends it with status 1.
pub(crate) fn a_drawing_unit_that_fails_gives_the_screen_to_the_consoles(
    machine: &Machine,
    port: u16,
    root: &Path,
) {
    use atomos_modules::desktop::DRAWING;
    let drawing = format!("{DRAWING}.service");
    let session = "atomos-desktop.service";
    let consoles = "atomos-consoles.service";
    let path = format!("/run/systemd/system/{drawing}.d");
    let ran = |port, root| -> u64 {
        let at = property(port, root, consoles, "ExecMainExitTimestampMonotonic");
        at.parse()
            .unwrap_or_else(|_| panic!("ExecMainExitTimestampMonotonic of {consoles}: {at}"))
    };
    let before = ran(port, root);
    let now = as_root(
        port,
        root,
        &format!(
            "mkdir -p {path} && printf '[Service]\\nExecStart=\\nExecStart={} --drawing \
             /nonexistent/atomos-drawing/drawing.env\\n' > {path}/{FAILING} && systemctl \
             daemon-reload && systemctl reset-failed {session} && date +%s.%N && systemctl \
             start --no-block {session}",
            atomos_programs::COMPOSITOR.path
        ),
    );
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    let failed = said_in_the_journal(
        port,
        root,
        since,
        &format!("{drawing}: Failed with result 'exit-code'"),
        Timeout::Start.duration(),
    );
    let answered = said_in_the_journal(
        port,
        root,
        failed,
        &format!("{session}: Triggering OnFailure= dependencies."),
        Timeout::Start.duration(),
    );
    let finished = said_in_the_journal(
        port,
        root,
        answered,
        &format!("Finished {consoles}"),
        Timeout::Start.duration(),
    );
    let after = ran(port, root);
    let state = property(port, root, session, "ActiveState");
    let compositor = property(port, root, session, "MainPID");
    let result = property(port, root, &drawing, "Result");
    let put_back = property(port, root, consoles, "Result");
    println!(
        "{READ} {drawing} failed ({result}): {consoles} ran {:.3} s after ({put_back}, \
         {before} -> {after}); {session} {state}, its main process {compositor}",
        finished - failed
    );
    assert_eq!(result, "exit-code");
    assert_eq!(put_back, "success");
    assert!(
        after > before,
        "{consoles} did not run again: {before} -> {after}"
    );
    assert!(
        state != "active" && compositor == "0",
        "the compositor ran: {session} {state}, {compositor}"
    );
    let screen = machine
        .screen()
        .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
    let console = screen.share_of([0, 0, 0], 0);
    assert!(
        console > 0.5,
        "the screen shows no console: {console:.3} of it black, the commonest colour {:?}",
        screen.commonest()
    );
    as_root(
        port,
        root,
        &format!("rm -r {path} && systemctl daemon-reload"),
    );
}

/// What the drawing unit's entry that it lets go of the render node
/// ([`COMPOSITOR_RENDER_NODE_RELEASED`]) names where the compositor's open
/// of the card let it go (`atomos_compositor::drawing::let_go`): the card.
const LET_GO: &str = "/dev/dri/card0 is open";

/// The drawing unit holds the render node it opened until the compositor
/// has the card -- its exit before that would be the device's last close,
/// at which the kernel puts its console's picture on the screen -- and its
/// hold ends one of two ways, both held here on a machine whose GPU has a
/// render node: at the compositor's open of the card, said in its journal
/// as the session, stopped and started anew, came up, the unit then exited
/// with success; and at
/// systemd's stop once nothing needs it, started while the session's
/// compositor already has the card, so that no open ends its hold, and the
/// session then stopped for good. Its stop is the last close: the screen
/// shows the console's picture again, never the session's last frame.
pub(crate) fn the_drawing_unit_lets_go_at_the_card_s_open_or_at_its_stop(
    machine: &Machine,
    port: u16,
    root: &Path,
) {
    use atomos_modules::desktop::DRAWING;
    let drawing = format!("{DRAWING}.service");
    let session = "atomos-desktop.service";
    // The session stopped and started anew, its compositor with the card,
    // so that its drawing unit starts with it and lets go at that open --
    // the steps before stopped the session, and systemd starts it again
    // when it will: a start of the session once it is up again starts the
    // drawing unit alone, which then holds, as below.
    let started = as_root(
        port,
        root,
        &format!("systemctl stop {session} && date +%s.%N && systemctl start {session}"),
    );
    let opened = entry_in_the_journal(
        port,
        root,
        started
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("the machine's time: {started}")),
        (&[&COMPOSITOR_RENDER_NODE_RELEASED], LET_GO),
        Timeout::Start.duration(),
    );
    let (state, result) = (
        property(port, root, &drawing, "ActiveState"),
        property(port, root, &drawing, "Result"),
    );
    println!("{READ} {drawing} let go at the card's open ({opened:.3}): {state}, {result}");
    assert_eq!((state.as_str(), result.as_str()), ("inactive", "success"));
    // Started again with the card already the compositor's: it holds, as
    // the session that requires it is up.
    let now = as_root(
        port,
        root,
        &format!("date +%s.%N && systemctl start {drawing}"),
    );
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    let holding = property(port, root, &drawing, "ActiveState");
    assert_eq!(holding, "active", "{drawing} does not hold the node");
    // What it holds then: its process, idle on its watch, and the node.
    let memory = property(port, root, &drawing, "MemoryCurrent");
    as_root(port, root, &format!("systemctl stop {session}"));
    // systemd stops it once its session's stop leaves nothing that needs
    // it, which systemd 257 says only as the stop itself.
    let ended = said_in_the_journal(
        port,
        root,
        since,
        &format!("Stopped {session}"),
        Timeout::Start.duration(),
    );
    let stopped = said_in_the_journal(
        port,
        root,
        ended,
        &format!("Stopping {drawing}"),
        Timeout::Start.duration(),
    );
    let gone = said_in_the_journal(
        port,
        root,
        stopped,
        &format!("Stopped {drawing}"),
        Timeout::Start.duration(),
    );
    let written = as_root(
        port,
        root,
        &format!(
            "{} || true",
            entries::command(&format!("-b --since=@{since:.6} -u {drawing}"), &[])
        ),
    );
    let let_go = entries::texts(&written, &[&COMPOSITOR_RENDER_NODE_RELEASED])
        .iter()
        .filter(|text| text.contains(LET_GO))
        .count()
        .to_string();
    let screen = machine
        .screen()
        .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
    let console = screen.share_of([0, 0, 0], 0);
    println!(
        "{READ} {drawing} held while needed ({memory} bytes), stopped {:.3} s after its \
         session, gone {:.3} s later: {} open(s) let it go; the screen {console:.3} black",
        stopped - ended,
        gone - stopped,
        let_go.trim()
    );
    assert_eq!(let_go.trim(), "0", "an open of the card let it go");
    assert_eq!(property(port, root, &drawing, "ActiveState"), "inactive");
    assert!(
        console > 0.5,
        "the screen shows no console once the session ended for good: {console:.3} of it \
         black, the commonest colour {:?}",
        screen.commonest()
    );
}

/// The starts of `unit` that ended with status 1 from `since` on, by the
/// times of its unit's word of each ([`said_from`]).
fn failures(port: u16, root: &Path, unit: &str, since: f64) -> Vec<f64> {
    as_root(
        port,
        root,
        &format!("journalctl --no-pager --quiet -b -o short-unix --since=@{since:.6} -u {unit}"),
    )
    .lines()
    .filter_map(|line| said_from(line, since, FAILED_AT_ONCE))
    .collect()
}

/// systemd's word of a start of a part that exited with status 1: the
/// shell's when the compositor's socket its unit names cannot be reached.
const FAILED_AT_ONCE: &str = "Main process exited, code=exited, status=1/FAILURE";

/// The compositor's socket a failing part is pointed at, which is not
/// there: the part fails at once at every start, in one line of its own.
/// Not a role the tree refuses: that is a usage error, said in GNU's words
/// with the roles listed (REQ-ARG-2, REQ-ARG-16), the more lines a person
/// at a terminal is owed, where this case holds a crash loop's lines to
/// [`OWN_LINES`].
const NO_SOCKET: &str = "/nonexistent/atomos-shell-test/wayland";

/// A part that fails at once at every start, while the compositor serves:
/// started again at a bounded pace -- the waits between its starts growing
/// to the longest, never shorter than the first, never given up --, each
/// end counted (`NRestarts`) and said by its unit, and running again once
/// it no longer fails: the switcher's, as Alt+Tab's list waits for it.
pub(crate) fn a_part_that_fails_at_every_start_comes_back_at_a_bounded_pace(
    port: u16,
    root: &Path,
) {
    let unit = unit("switcher");
    let path = format!("/run/systemd/system/{unit}.d");
    let before: u32 = property(port, root, &unit, "NRestarts")
        .parse()
        .unwrap_or_else(|_| panic!("NRestarts of {unit}"));
    let now = as_root(port, root, "date +%s.%N");
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    as_root(
        port,
        root,
        &format!(
            "mkdir -p {path} && printf '[Service]\\nEnvironment=WAYLAND_DISPLAY={NO_SOCKET}\\n' \
             > {path}/{FAILING} && systemctl daemon-reload && systemctl kill \
             --signal=SIGKILL --kill-whom=main {unit}"
        ),
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "the subject is a while: the part fails at every start for 20 s, and its unit's starts within that span are counted and their gaps measured"
    )]
    std::thread::sleep(Duration::from_secs(20));
    let failed = failures(port, root, &unit, since);
    let counted: u32 = property(port, root, &unit, "NRestarts")
        .parse()
        .unwrap_or_else(|_| panic!("NRestarts of {unit}"));
    let gaps: Vec<f64> = failed.windows(2).map(|pair| pair[1] - pair[0]).collect();
    let shown: Vec<String> = gaps.iter().map(|gap| format!("{gap:.3}")).collect();
    let scheduled = as_root(
        port,
        root,
        &format!(
            "journalctl --no-pager --quiet -b -o cat --since=@{since:.6} -u {unit} \
             --grep='restart counter is at'"
        ),
    );
    println!(
        "{READ} {unit} failing at every start for 20 s: {} failures, {before} -> \
         {counted} restarts counted, between them (s): {}\n{scheduled}",
        failed.len(),
        shown.join(", ")
    );
    // Some eight starts in 20 s: 0.1, 0.2, 0.4, 0.7, 1.4, 2.6 and 5 s apart,
    // and each start's own time.
    assert!(failed.len() >= 6, "it was not started again: {failed:?}");
    assert!(
        counted >= before + u32::try_from(failed.len()).unwrap_or(u32::MAX) - 1,
        "its ends were not counted: {before} -> {counted}"
    );
    assert!(
        scheduled.lines().count() >= failed.len() - 1,
        "its unit did not say each restart:\n{scheduled}"
    );
    assert!(
        gaps.iter()
            .all(|gap| *gap > 0.09 && *gap < LONGEST_WAIT + START_MARGIN),
        "its starts were not paced: {shown:?}"
    );
    assert!(
        gaps.last().is_some_and(|last| *last > LONGEST_WAIT / 2.0),
        "its waits did not grow: {shown:?}"
    );
    the_journal_holds_a_day_of_it(port, root, &unit, since, failed.len());
    runs_on_once_mended(port, root, (&unit, &path));
}

/// `unit`'s part, made to fail by the drop-in directory `path`, no longer
/// failing once it is taken away: its unit starts it again within its
/// longest wait, the compositor serves it, and it runs on.
fn runs_on_once_mended(port: u16, root: &Path, (unit, path): (&str, &str)) {
    // The machine's time is taken before the mend.
    let mending = as_root(
        port,
        root,
        &format!("date +%s.%N && rm -r {path} && systemctl daemon-reload"),
    );
    let mending: f64 = mending
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {mending}"));
    // The start that counts is the one that ran the mended unit: the part
    // itself, which the compositor serves, whenever the start began. One
    // begun as the reload came may run either command: the failing one,
    // its `Started` after the mend's time and failing again -- begun at
    // 341.598 s, the reload at 341.611 s (2026-12-26) --, or the mended
    // one, and then no start follows it -- begun 3.4 ms before a time read
    // after the reload (2026-12-29). A start of the failing command is
    // never served.
    let within = Duration::from_secs_f64(LONGEST_WAIT + START_MARGIN) * 2;
    let served = entry_in_the_journal(
        port,
        root,
        mending,
        (&[&COMPOSITOR_SHELL_PART_SERVED], SWITCHER_SERVED),
        within,
    );
    let restarts = property(port, root, unit, "NRestarts");
    #[expect(
        clippy::disallowed_methods,
        reason = "the part's run, the case's subject: that it runs on and is not started again is read after a span, and no event says that nothing ends"
    )]
    std::thread::sleep(Duration::from_secs(2));
    let state = property(port, root, unit, "SubState");
    let running = property(port, root, unit, "NRestarts");
    let main = property(port, root, unit, "MainPID");
    println!(
        "{READ} {unit} served again {:.2} s after it was mended, {state} 2 s later as process \
         {main}, {restarts} -> {running} restarts counted",
        served - mending
    );
    assert!(
        state == "running" && running == restarts,
        "{unit} did not run on: {state}, {restarts} -> {running} restarts"
    );
    // What runs on is the process the compositor served after the mend.
    entry_in_the_journal(
        port,
        root,
        mending,
        (
            &[&COMPOSITOR_SHELL_PART_SERVED],
            &format!("{SWITCHER_SERVED} {main} of its unit"),
        ),
        within,
    );
}

/// The most lines a part says of its own as it fails at once at a start:
/// what failed, and nothing more.
const OWN_LINES: u64 = 2;

/// The starts of a part failing at the longest wait in a day: one in 5 s.
const A_DAY_OF_FAILURES: u64 = 24 * 60 * 60 / 5;

/// The bytes `size` says -- journald's `4.0G`, `512.0M`, `8.0K` or plain
/// bytes -- where it says some.
fn bytes(size: &str) -> Option<u64> {
    let (number, unit) = size.split_at(size.find(|c: char| c.is_ascii_alphabetic())?);
    let number: f64 = number.parse().ok()?;
    let scale = match unit {
        "B" => 1.0,
        "K" => 1024.0,
        "M" => 1024.0 * 1024.0,
        "G" => 1024.0 * 1024.0 * 1024.0,
        "T" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a size journald said, far below 2^52 and never negative"
    )]
    let bytes = (number * scale) as u64;
    Some(bytes)
}

/// What a part failing at every start costs the journal, read, and what
/// of it is the part's own: the entries of its failures watched -- every
/// entry of the part's unit, of systemd's about it and of the compositor's
/// in their span, exported whole, which is more than journald stores -- a
/// failure's share of them, a day's at the longest wait, and the hours
/// until it fills what journald said it keeps (its `max` at the start),
/// printed: a part that fails all day pushes the oldest entries out
/// (the coordinator's ruling of 2026-12-23 22:15, its second condition; reported by
/// 04-restartloops). Held: each failure says what failed in at most
/// [`OWN_LINES`] lines of the part's own, and no core is kept anywhere
/// (`kernel.core_pattern`, the hardening's).
fn the_journal_holds_a_day_of_it(port: u16, root: &Path, unit: &str, since: f64, failed: usize) {
    let counted = as_root(
        port,
        root,
        &format!(
            "journalctl --no-pager -b -o export --since=@{since:.6} _SYSTEMD_UNIT={unit} + \
             UNIT={unit} + _PID=$(systemctl show --property=MainPID --value \
             atomos-desktop.service) | wc -c; journalctl --no-pager -b -o cat \
             --since=@{since:.6} _SYSTEMD_UNIT={unit} + UNIT={unit} + _PID=$(systemctl show \
             --property=MainPID --value atomos-desktop.service) | wc -l; journalctl --no-pager \
             -b -o cat --since=@{since:.6} _SYSTEMD_UNIT={unit} | wc -l"
        ),
    );
    let numbers: Vec<u64> = counted
        .lines()
        .filter_map(|line| line.trim().parse().ok())
        .collect();
    let [exported, entries, own] = numbers[..] else {
        panic!("the journal's counts: {counted}");
    };
    let failures = u64::try_from(failed.max(1)).unwrap_or(1);
    let each = exported / failures;
    let day = each * A_DAY_OF_FAILURES;
    let kept = as_root(
        port,
        root,
        "journalctl --no-pager -b -o cat -u systemd-journald --grep=' max ' | tail -n 1; \
         cat /proc/sys/kernel/core_pattern",
    );
    let most = kept
        .lines()
        .next()
        .and_then(|line| line.split(" max ").nth(1))
        .and_then(|rest| rest.split(',').next())
        .and_then(bytes)
        .unwrap_or_else(|| panic!("journald did not say what it keeps: {kept}"));
    #[expect(
        clippy::cast_precision_loss,
        reason = "sizes of the journal, far below 2^52"
    )]
    let hours = most as f64 / (each.max(1) as f64 * 720.0);
    println!(
        "{READ} {failed} failures of {unit}: {entries} entries, {own} of its own, {exported} \
         bytes exported; a failure {each} bytes at most, a day of them at 5 s {day} bytes, \
         the journal's {most} bytes filled in {hours:.1} h; journald and the kernel say:\n{kept}"
    );
    assert!(
        own <= OWN_LINES * failures,
        "{unit} said {own} lines of its own in {failed} failures"
    );
    assert_eq!(kept.lines().nth(1), Some("|/bin/false"), "{kept}");
}

#[test]
fn each_answer_of_the_session_manager_shows_its_entry_as_gnome_session_numbers_it() {
    // Requirement: M22.377. Technique: partition of dbus-send's replies.
    // Oracle: gnome-session main's ActionAvailability (0 unavailable, 1
    // blocked, 2 challenge, 3 available) and the D-Bus Specification's
    // errors.
    let reply = |number: u32| {
        format!(
            "method return time=1.0 sender=:1.4 -> destination=:1.9 serial=7 reply_serial=2\n   uint32 {number}"
        )
    };
    assert_eq!(shown_for(&reply(0)), ("hidden", true));
    for offered in [1, 2, 3] {
        assert_eq!(shown_for(&reply(offered)), ("offered", true));
    }
    assert_eq!(
        shown_for("Error org.freedesktop.DBus.Error.AccessDenied: Permission denied"),
        (NOT_ALLOWED, true)
    );
    assert_eq!(
        shown_for(
            "Error org.freedesktop.DBus.Error.UnknownMethod: the session manager serves the inhibitions alone"
        ),
        ("hidden", false)
    );
    assert_eq!(
        shown_for("Error org.gnome.SessionManager.GeneralError: logind did not answer"),
        (NOT_ANSWERED, true)
    );
    // The other errors of a method not served, a former shape's answer,
    // and a session manager not reached.
    for unserved in ["UnknownInterface", "UnknownObject"] {
        assert_eq!(
            shown_for(&format!(
                "Error org.freedesktop.DBus.Error.{unserved}: not served"
            )),
            ("hidden", false)
        );
    }
    assert_eq!(
        shown_for("method return time=1.0\n   boolean true"),
        ("hidden", false)
    );
    for unreached in ["ServiceUnknown", "NameHasNoOwner", "NoReply", "Timeout"] {
        assert_eq!(
            shown_for(&format!(
                "Error org.freedesktop.DBus.Error.{unreached}: not reached"
            )),
            ("unreached", false)
        );
    }
}

#[test]
fn the_session_manager_passes_on_logind_s_word_as_gnome_session_reads_it() {
    // Requirement: M22.377. Technique: partition of logind's words and
    // errors. Oracle: gnome-session main's `can_take_action`
    // (gsm-systemd.c) and logind's words (org.freedesktop.login1(5)).
    let said = |word: &str| format!("method return time=1.0 serial=7\n   string \"{word}\"\n");
    assert_eq!(passed_on(&said("yes")), "uint32 3");
    for challenged in ["challenge", "inhibited"] {
        assert_eq!(passed_on(&said(challenged)), "uint32 2");
    }
    for blocked in ["inhibitor-blocked", "challenge-inhibitor-blocked"] {
        assert_eq!(passed_on(&said(blocked)), "uint32 1");
    }
    for refused in ["no", "na", "a word logind may add"] {
        assert_eq!(passed_on(&said(refused)), "uint32 0");
    }
    // logind's refusal, as logind says it to a person where no polkit
    // answers, is passed on as it is.
    let refusal = "Error org.freedesktop.DBus.Error.AccessDenied: Permission denied";
    assert_eq!(passed_on(&format!("{refusal}\n")), refusal);
    assert_eq!(
        answer_line("method return time=1.0\n   uint32 2\n"),
        "uint32 2"
    );
    assert_eq!(answer_line("no answer at all"), "");
}

#[test]
fn a_journal_line_counts_from_the_time_it_was_said_not_from_when_journald_received_it() {
    // The switcher's lines as `journalctl -o short-unix
    // --since=@1798204140.566000` prints them after its mend (the capture
    // of 2026-12-25, its times set on that day): the `Started` of the start
    // begun before the mend, said 3 ms before `since` and received after
    // it, and the start after its longest wait.
    let since = 1_798_204_140.566;
    let started = "Started atomos-shell-switcher.service";
    let said = [
        format!("1798204140.563069 atomos systemd[1]: {started} - The desktop shell."),
        format!(
            "1798204140.581815 atomos systemd[1]: atomos-shell-switcher.service: {FAILED_AT_ONCE}"
        ),
        "1798204145.690722 atomos systemd[1]: atomos-shell-switcher.service: Scheduled restart \
         job, restart counter is at 11."
            .to_owned(),
        format!("1798204145.761088 atomos systemd[1]: {started} - The desktop shell."),
    ];
    assert_eq!(
        said.iter().find_map(|line| said_from(line, since, started)),
        Some(1_798_204_145.761_088),
        "the first start said after the mend"
    );
    // Said before `since`, at it and after it.
    assert_eq!(said_from(&said[0], since, started), None);
    let at = format!("1798204140.566000 atomos systemd[1]: {started} - The desktop shell.");
    assert_eq!(said_from(&at, since, started), Some(since));
    assert_eq!(
        said_from(&said[1], since, FAILED_AT_ONCE),
        Some(1_798_204_140.581_815)
    );
    // Other words, and a line of journalctl's own without a time.
    assert_eq!(said_from(&said[2], since, started), None);
    assert_eq!(said_from("-- No entries --", 0.0, "entries"), None);
}
