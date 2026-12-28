// SPDX-License-Identifier: Apache-2.0

//! The image's caches on a booted desktop (CONTRIBUTING §15.18, Q-664,
//! D-20261227-1526-2, roadmap M22.390, M15.102): each cache an install
//! builds is in the image, built last over the finished tree, and names
//! that tree -- every font, icon, schema, module, type and loader the
//! image holds, a device's vendor, every message of atomos's; its reader
//! takes it; and a first start builds none of its own.
//!
//! Everything read is printed under lines that start [`READ`], so that a
//! run is read back, not only judged.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md \u{a7}6b)"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use atomos_statistics::Sample;

use super::desktop::as_ada;
use super::pooled::as_root;

/// The prefix of every line this module prints of what it read.
const READ: &str = "READ caches";

/// What a check says of each thing of the tree its cache lacks, or of a
/// cache that is not there or its reader refuses: a check of the caches
/// says nothing else on a line that begins so.
const LACKS: &str = "lacks ";

/// The names of `tree` that `cached` does not name, each a line of its
/// own: what a cache built before them lacks.
fn uncached<'a>(tree: &'a str, cached: &str) -> Vec<&'a str> {
    let cached: BTreeSet<&str> = cached.lines().map(str::trim).collect();
    tree.lines()
        .map(str::trim)
        .filter(|name| !name.is_empty() && !cached.contains(name))
        .collect()
}

/// fontconfig's caches name every font file the image holds: the font
/// files' names, read from the tree, against those the caches name, read
/// by fontconfig's own reader of its caches (`fc-cat`) -- which reads a
/// cache only where it is valid. A breaker first: a font laid after the
/// cache was built is one the comparison finds missing.
fn the_font_caches_name_every_font(port: u16, root: &Path) {
    assert_eq!(
        uncached("a.ttf\nadded.ttf\n", "a.ttf\n"),
        ["added.ttf"],
        "the breaker, a font laid after its cache: the comparison would find nothing"
    );
    let caches = as_root(port, root, "ls -l /var/cache/fontconfig");
    println!("{READ} the image's font caches:\n{caches}");
    let fonts = as_root(
        port,
        root,
        "find /usr/share/fonts -type f \\( -name '*.ttf' -o -name '*.otf' -o -name '*.ttc' -o \
         -name '*.pfb' -o -name '*.pcf.gz' \\) -printf '%f\\n' | sort -u",
    );
    let named = as_root(
        port,
        root,
        "fc-cat -r 2>/dev/null | sed -n 's/^\"\\([^\"]*\\)\" [0-9][0-9]* \".*/\\1/p' | sort -u",
    );
    println!("{READ} the font files of the tree:\n{fonts}\nthose its caches name:\n{named}");
    assert!(!fonts.trim().is_empty(), "the desktop image holds no font");
    let missing = uncached(&fonts, &named);
    assert!(
        missing.is_empty(),
        "fonts of the image no cache of it names: {missing:?}\n{caches}"
    );
}

/// The script that says, for each cache of `kind` it checks, what of the
/// tree the cache lacks or that its reader refuses it, each on a line of
/// [`LACKS`]: GTK's icon caches, one per theme, validated by GTK's own
/// builder and searched for every icon of the theme -- a theme of no icon,
/// as `default` names the cursors' alone, has none, GTK's builder writing
/// no cache of nothing (GTK 4.18.6, `tools/updateiconcache.c`: an empty
/// table removes the file); GSettings' compiled
/// schemas for every schema of the directory; GIO's index for every
/// module; the shared MIME database atomos-mime writes, its cache of
/// version 1.2 and a document for every type the packages define -- named
/// in lower case, as GIO finds it; gdk-pixbuf's index for every loader; the linker's cache read
/// by `ldconfig`. And, for the record, what the units systemd runs where
/// `/etc` or `/var` lacks its `.updated` did at this boot, and when
/// (`ConditionNeedsUpdate=`, systemd.unit(5)).
const EACH_CACHE: &str = r#"
names=$(mktemp); found=$(mktemp)
for theme in /usr/share/icons/*/; do
  theme=${theme%/}
  [ -f "$theme/index.theme" ] || continue
  cache=$theme/icon-theme.cache
  find "$theme" -type f \( -name '*.png' -o -name '*.svg' -o -name '*.xpm' \) -printf '%f\n' \
    | sed 's/\.[^.]*$//' | sort -u > "$names"
  if [ ! -s "$names" ]; then echo "icons $theme: no icon, so no cache: $(ls "$theme")"; continue; fi
  if [ ! -f "$cache" ]; then echo "lacks $cache"; continue; fi
  gtk4-update-icon-cache --validate "$theme" > /dev/null 2>&1 || echo "lacks a valid $cache"
  grep -a -o -F -f "$names" "$cache" | sort -u > "$found"
  comm -23 "$names" "$found" | sed "s#^#lacks $theme: #"
  echo "icons $theme: $(wc -l < "$names") in the theme, $(wc -l < "$found") in its cache"
done
schemas=/usr/share/glib-2.0/schemas
sed -n 's/.*<schema [^>]*id="\([^"]*\)".*/\1/p' "$schemas"/*.gschema.xml | sort -u > "$names"
grep -a -o -F -f "$names" "$schemas/gschemas.compiled" | sort -u > "$found"
comm -23 "$names" "$found" | sed "s#^#lacks $schemas/gschemas.compiled: #"
echo "schemas: $(wc -l < "$names") defined, $(wc -l < "$found") compiled"
modules=/usr/lib/x86_64-linux-gnu/gio/modules
for module in "$modules"/*.so; do
  grep -q "^$(basename "$module"): " "$modules/giomodule.cache" || echo "lacks $modules/giomodule.cache: $module"
done
echo "gio modules: $(cat "$modules/giomodule.cache")"
sed -n 's/.*<mime-type type="\([^"]*\)".*/\1/p' /usr/share/mime/packages/*.xml | tr 'A-Z' 'a-z' | sort -u > "$names"
find /usr/share/mime -mindepth 2 -maxdepth 2 -name '*.xml' ! -path '/usr/share/mime/packages/*' \
  | sed 's#^/usr/share/mime/##; s#\.xml$##' | sort -u > "$found"
[ "$(head -c 4 /usr/share/mime/mime.cache | od -A n -t x1 | tr -d ' ')" = 00010002 ] \
  || echo "lacks a /usr/share/mime/mime.cache of version 1.2"
comm -23 "$names" "$found" | sed 's#^#lacks /usr/share/mime/#; s#$#.xml#'
echo "types: $(wc -l < "$names") defined, $(wc -l < "$found") in the database"
pixbuf=/usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/2.10.0
for loader in "$pixbuf"/loaders/*.so; do
  grep -q -F "\"$loader\"" "$pixbuf/loaders.cache" || echo "lacks $pixbuf/loaders.cache: $loader"
done
echo "pixbuf loaders: $(grep -c '^"/' "$pixbuf/loaders.cache")"
ldconfig -p > "$found" 2>&1 || echo "lacks a /etc/ld.so.cache ldconfig reads"
echo "linker: $(head -n 1 "$found")"
for unit in ldconfig.service systemd-hwdb-update.service systemd-journal-catalog-update.service systemd-update-done.service; do
  echo "$unit: $(systemctl show --property=ActiveState,ConditionResult,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic "$unit" | tr '\n' ' ')"
done
echo "/etc/.updated: $(stat -c %Y /etc/.updated 2>&1); /var/.updated: $(stat -c %Y /var/.updated 2>&1); /usr: $(stat -c %Y /usr)"
rm -f "$names" "$found"
"#;

/// systemd's two caches, read by systemd's own readers (D-20261227-1526-2):
/// `systemd-hwdb` finds the Linux Foundation's USB vendor in the hardware
/// database the build compiled, and `journalctl` explains every message
/// of atomos's catalogue from the journal's catalogue the build made, in
/// the catalogue's words.
fn systemd_s_caches_are_read(port: u16, root: &Path) {
    let hardware = as_root(port, root, "systemd-hwdb query usb:v1D6Bp0001");
    println!("{READ} the hardware database, asked of the Linux Foundation's root hub:\n{hardware}");
    assert!(
        hardware
            .lines()
            .any(|line| line.trim() == "ID_VENDOR_FROM_DATABASE=Linux Foundation"),
        "the hardware database lacks the Linux Foundation's USB vendor:\n{hardware}"
    );
    // Each entry of atomos's catalogue as the catalogue writes it, from its
    // `-- ` and identifier on, one for each message.
    let written = atomos_journal::message::catalogue();
    let entries: Vec<&str> = written.split("\n-- ").skip(1).collect();
    assert_eq!(entries.len(), atomos_journal::message::MESSAGES.len());
    let ids: Vec<&str> = entries
        .iter()
        .map(|entry| entry.lines().next().unwrap_or_default())
        .collect();
    let explained = as_root(
        port,
        root,
        &format!("journalctl --dump-catalog {}", ids.join(" ")),
    );
    println!("{READ} the journal's catalogue, asked of atomos's messages:\n{explained}");
    for (id, entry) in ids.iter().zip(&entries) {
        assert!(
            explained.contains(&format!("-- {entry}")),
            "the journal's catalogue does not explain {id}:\n{explained}"
        );
    }
}

/// Each cache of the image names what the image holds of its kind, and
/// its reader takes it ([`EACH_CACHE`]); fontconfig's names every font
/// ([`the_font_caches_name_every_font`]); systemd's two are read by
/// systemd's readers ([`systemd_s_caches_are_read`]).
pub(crate) fn the_image_s_caches_name_its_tree(port: u16, root: &Path) {
    the_font_caches_name_every_font(port, root);
    systemd_s_caches_are_read(port, root);
    let said = as_root(port, root, EACH_CACHE);
    println!("{READ} each cache against the tree:\n{said}");
    let lacks: Vec<&str> = said
        .lines()
        .filter(|line| line.starts_with(LACKS))
        .collect();
    assert!(
        lacks.is_empty(),
        "caches of the image lack what it holds:\n{said}"
    );
    for kind in [
        "icons /usr/share/icons/hicolor:",
        "schemas:",
        "gio modules:",
        "types:",
    ] {
        assert!(said.contains(kind), "no {kind} was checked:\n{said}");
    }
}

/// A first start builds no cache of its own: a program of `ada`'s that
/// draws text, `fc-match`, run with a cache directory of its own that is
/// empty, leaves it empty -- fontconfig writes a cache there only for a
/// font directory whose cache in the image it does not find valid.
pub(crate) fn a_first_start_builds_no_font_cache(port: u16, key: &Path) {
    let said = as_ada(
        port,
        key,
        "cache=$(mktemp -d); XDG_CACHE_HOME=$cache fc-match sans; \
         echo written: $(find \"$cache\" -type f | wc -l); find \"$cache\" -type f; rm -rf \"$cache\"",
        "fc-match as ada",
    );
    println!("{READ} a first start of fontconfig with a cache of its own:\n{said}");
    assert!(
        said.lines().any(|line| line.trim() == "written: 0"),
        "a start of ada's built font caches of its own:\n{said}"
    );
}

/// The parts read the image's caches as they draw, read from the maps of
/// each part's process: fontconfig maps its caches in every part, as each
/// lays text out at its start; GTK maps each icon theme's cache it looks
/// an icon up in, and gdk-pixbuf loads the loader its index names for an
/// icon drawn from a file -- the panel, which draws its icons at its
/// start, where the overview and the switcher look theirs up only once
/// opened. So every cache built has a reader in the image (Q-664: a cache
/// nobody reads is not written).
pub(crate) fn the_parts_read_the_image_s_caches(port: u16, root: &Path) {
    let mut every = BTreeSet::new();
    for part in atomos_programs::SHELL_PARTS {
        let unit = format!("{}-{part}.service", atomos_programs::SHELL.name);
        let mapped = as_root(
            port,
            root,
            &format!(
                "grep -o -E '/[^ ]*(icon-theme\\.cache|\\.cache-9|libpixbufloader[^ ]*\\.so)$' \
                 /proc/$(systemctl show --property=MainPID --value {unit})/maps | sort -u"
            ),
        );
        println!("{READ} what {unit} maps of the image's caches:\n{mapped}");
        assert!(
            mapped
                .lines()
                .any(|line| line.starts_with("/var/cache/fontconfig/")),
            "{unit} maps no font cache of the image's:\n{mapped}"
        );
        every.extend(mapped.lines().map(str::to_owned));
    }
    for (read, by) in [
        ("/usr/share/icons/Adwaita/icon-theme.cache", "GTK"),
        ("/usr/share/icons/hicolor/icon-theme.cache", "GTK"),
        (
            "/libpixbufloader_svg.so",
            "gdk-pixbuf, by its loaders' index",
        ),
    ] {
        assert!(
            every.iter().any(|mapped| mapped.ends_with(read)),
            "no part maps {read}, which {by} reads: {every:?}"
        );
    }
}

/// The parts draw with the image's fonts through the image's own
/// fontconfig cache alone (the coordinator's ruling of 2026-12-24 on
/// review finding 4): no cache of her home is bound into a part, so
/// nothing a process of hers writes there is read by one; and the image
/// ships a cache valid for each of its font directories as the image holds
/// them, so that no part's start builds one: a part says no word of
/// fontconfig's, which says "No writable cache directories" for each
/// directory whose cache it does not find valid and cannot write.
pub(crate) fn the_parts_draw_with_the_image_s_font_cache_alone(port: u16, root: &Path) {
    for part in atomos_programs::SHELL_PARTS {
        let unit = format!("{}-{part}.service", atomos_programs::SHELL.name);
        let binds = as_root(
            port,
            root,
            &format!("systemctl show --property=BindPaths,BindReadOnlyPaths --value {unit}"),
        );
        let said = as_root(
            port,
            root,
            &format!(
                "journalctl --no-pager --quiet -b -o short-monotonic -u {unit} | grep -i \
                 fontconfig; true"
            ),
        );
        println!("{READ} {unit} binds:\n{binds}\nits words of fontconfig:\n{said}");
        assert!(!binds.contains("/.cache"), "{unit} binds a cache: {binds}");
        assert!(
            said.trim().is_empty(),
            "{unit} found a font cache of the image's not valid:\n{said}"
        );
    }
}

/// The prefix of measurement 0359's lines.
const MEASURED: &str = "MEASURED 0359";

/// How often each program is started (Q-664: at least twenty times).
const STARTS: u32 = 20;

/// The apps whose starts are measured beside the shell's parts, by their
/// application identifiers: one that lists files with their icons, one that
/// lays out text, and a small one -- each opened by its name on the session
/// bus, as a launcher opens it, the bus starting its unit.
pub(crate) const MEASURED_APPS: [&str; 3] = [
    "de.ts13.atomos.Files",
    "de.ts13.atomos.TextEditor",
    "de.ts13.atomos.Calculator",
];

/// The script that starts `unit` of the service manager `systemctl`
/// speaks to [`STARTS`] times, each start by `start` -- a part's unit
/// started again, an app's unit stopped and the app opened -- and says for
/// each start the processor time the unit's processes spent, read from its
/// control group's `cpu.stat` five seconds after the start -- the start and
/// its first frames, which end well within them, and whatever the program
/// does idle until then -- and the time spent when its start returned: the
/// program's line, its run, both in microseconds.
fn starts(systemctl: &str, unit: &str, start: &str) -> String {
    format!(
        "for run in $(seq {STARTS}); do \
           {start} || exit 1; \
           group=/sys/fs/cgroup$({systemctl} show --property=ControlGroup --value {unit}); \
           begun=$(sed -n 's/^usage_usec //p' \"$group/cpu.stat\"); \
           sleep 5; \
           echo \"{MEASURED} {unit} $run $(sed -n 's/^usage_usec //p' \"$group/cpu.stat\") $begun\"; \
         done"
    )
}

/// What a start of fontconfig costs where it can write no cache, as the
/// parts start: `fc-match` as `ada`, an empty cache directory of its own
/// each time, by the wall's clock, [`STARTS`] times, in microseconds.
fn fontconfig_starts() -> String {
    format!(
        "for run in $(seq {STARTS}); do \
           cache=$(mktemp -d); begun=$(date +%s%N); \
           XDG_CACHE_HOME=$cache fc-match sans > /dev/null; ended=$(date +%s%N); \
           echo \"{MEASURED} fc-match $run $(( (ended - begun) / 1000 ))\"; rm -rf \"$cache\"; \
         done"
    )
}

/// Measurement 0359 (Q-664): the start of each of the shell's parts and of
/// [`MEASURED_APPS`], [`STARTS`] times each, by the processor time each
/// start spent, and fontconfig's start alone by the wall's clock -- on the
/// image as it is built, and on one built without its caches, for the
/// difference the caches make. Each start is said on a line of its own
/// that begins [`MEASURED`], and each program's spread after them: its
/// first start, which for an app is the first of her session with no cache
/// of her home (taken out before it), the median, the least and the most.
pub(crate) fn the_starts_measured(port: u16, (key, root): (&Path, &Path)) {
    let mut said = String::new();
    for part in atomos_programs::SHELL_PARTS {
        let unit = format!("{}-{part}.service", atomos_programs::SHELL.name);
        let start = format!("systemctl restart {unit}");
        said.push_str(&as_root(port, root, &starts("systemctl", &unit, &start)));
    }
    for app in MEASURED_APPS {
        let unit = atomos_app_id::app_unit(app);
        let start = format!(
            "systemctl --user stop {unit} && {}",
            super::desktop_apps::activations(&[app])
        );
        said.push_str(&as_ada(
            port,
            key,
            &format!(
                "rm -rf \"$HOME/.cache/fontconfig\"; {}",
                starts("systemctl --user", &unit, &start)
            ),
            "her apps could not be started again",
        ));
    }
    said.push_str(&as_ada(
        port,
        key,
        &fontconfig_starts(),
        "fontconfig could not be started as ada",
    ));
    println!("{said}");
    for (program, spent) in starts_by_program(&said) {
        let first = spent.first().copied().unwrap_or_default();
        let microseconds: Vec<i64> = spent
            .iter()
            .map(|&start| i64::try_from(start).expect("microseconds within i64"))
            .collect();
        // In microseconds, the median by the one definition of a median.
        let sample = Sample::of_integers(&microseconds).expect("a start or more");
        println!(
            "{MEASURED} {program}: {} starts, the first {:.1} ms, the median {:.1} ms, the \
             least {:.1} ms, the most {:.1} ms",
            spent.len(),
            milliseconds(first),
            sample.median() / 1000.0,
            sample.least() / 1000.0,
            sample.most() / 1000.0,
        );
    }
}

/// Microseconds as milliseconds, for the lines said.
fn milliseconds(microseconds: u64) -> f64 {
    Duration::from_micros(microseconds).as_secs_f64() * 1000.0
}

/// Each program's starts of what [`the_starts_measured`] said, in the order
/// they were made: the first number after a line's program and run.
fn starts_by_program(said: &str) -> BTreeMap<&str, Vec<u64>> {
    let mut starts: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    for line in said.lines() {
        let Some(rest) = line.strip_prefix(MEASURED) else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        if let (Some(program), Some(_run), Some(Ok(spent))) = (
            fields.next(),
            fields.next(),
            fields.next().map(str::parse::<u64>),
        ) {
            starts.entry(program).or_default().push(spent);
        }
    }
    starts
}
