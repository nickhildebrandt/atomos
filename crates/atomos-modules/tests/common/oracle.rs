// SPDX-License-Identifier: Apache-2.0

//! What an oracle test of the resolver, the DHCP server and NetworkManager
//! needs: the files a build wrote laid out where the oracle reads them, a
//! script run in namespaces of its own with Debian's programs laid over the
//! machine's (decision 0077), and a test's own directory -- and what one of
//! the firewall needs: a ruleset loaded where a router is, between network
//! namespaces of the test's own, by Debian's programs laid over the
//! machine's too ([`behaviour`]) -- and what one of a unit's exposure
//! needs: systemd's score of units a build wrote, check by check
//! ([`scored`]), against the derivation's ([`differing`]).

use std::collections::BTreeMap;

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::exposure::{Exposure, Reading, badnesses};

/// Every file of `image` under each of `prefixes`, written beneath `root`
/// at its own path with its own mode; how many.
pub(crate) fn laid_out(image: &Rootfs, prefixes: &[&str], root: &std::path::Path) -> usize {
    let mut written = 0;
    for path in image.entries().keys() {
        if !prefixes.iter().any(|prefix| path.starts_with(prefix)) {
            continue;
        }
        let Some(contents) = image.read(&format!("/{path}")) else {
            continue;
        };
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("beneath the root")).expect("a directory");
        let mode = image.entry(&format!("/{path}")).expect("there").mode & 0o777;
        // A program the oracle starts is written apart (rule 36).
        if mode & 0o111 == 0 {
            std::fs::write(&at, contents).expect("written");
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the laid-out file gets its mode right after it is written"
            )]
            std::fs::set_permissions(
                &at,
                <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(mode),
            )
            .expect("its mode");
        } else {
            atomos_testkit::executable::write(&at, contents, mode);
        }
        written += 1;
    }
    written
}

/// A shell function every oracle script is given: `namespaced NAME
/// COMMAND...` starts `COMMAND` -- an `unshare` that holds namespaces of its
/// own -- in the background and sets `NAME` to its process ID once its
/// network namespace is no longer the script's.
///
/// `$!` names the process before it has unshared anything: a card moved
/// `netns $!` at once lands in the script's own namespace, and the namespace
/// meant to hold it later has no such card ("Cannot find device"), which a
/// fixed pause only covers on an idle machine. Measured: of 200 holders
/// started, all 200 were still in the starting shell's namespace when `$!`
/// was read. So the function waits for the namespace itself, and says why
/// when the holder ended or made none within 30 s -- or the seconds
/// `namespaced_within` says, where the script sets it -- a holder that made
/// none it ends then, which the caller's name for it, never set, could not
/// end: left, it would hold the script's output open as long as it holds.
pub(crate) const NAMESPACED: &str = "namespaced() { namespaced_name=$1; shift; \
\"$@\" & namespaced_pid=$!; namespaced_own=$(readlink /proc/$$/ns/net); \
namespaced_until=$(( $(date +%s) + ${namespaced_within:-30} )); \
while :; do namespaced_now=$(readlink /proc/$namespaced_pid/ns/net) || \
{ echo \"$namespaced_name: its namespaces' holder ended\"; return 1; }; \
[ \"$namespaced_now\" = \"$namespaced_own\" ] || break; \
[ $(date +%s) -lt $namespaced_until ] || \
{ kill $namespaced_pid 2>/dev/null || :; \
echo \"$namespaced_name: no network namespace of its own within ${namespaced_within:-30} s\"; \
return 1; }; \
sleep 0.01; done; eval \"$namespaced_name=$namespaced_pid\"; }";

/// `script`, run by `sh` as root of a user, mount, network and process
/// namespace of its own, `layers` -- the topmost first -- and Debian's
/// programs the oracles ask laid over the machine's in one overlay a
/// directory (decision 0077): what it said, and whether it ended well.
pub(crate) fn contained(layers: &[&std::path::Path], script: &str) -> (bool, String) {
    contained_as(&["--map-root-user"], layers, script)
}

/// [`contained`], in a user namespace that maps the subordinate IDs of
/// `/etc/subuid` and `/etc/subgid` beside root: `script` may become an
/// account of a daemon's and a member of its group, as a unit starts them
/// (`setpriv --reuid`), where [`contained`]'s namespace has no ID but root.
pub(crate) fn contained_with_accounts(layers: &[&std::path::Path], script: &str) -> (bool, String) {
    contained_as(
        &["--map-root-user", "--map-users=auto", "--map-groups=auto"],
        layers,
        script,
    )
}

/// What [`contained`] and [`contained_with_accounts`] share: the user
/// namespace's IDs mapped as `mapped` says.
fn contained_as(mapped: &[&str], layers: &[&std::path::Path], script: &str) -> (bool, String) {
    let out = atomos_testkit::run::command("unshare")
        .arg("--user")
        .args(mapped)
        .args([
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "timeout",
            "120",
            "sh",
            "-c",
        ])
        .arg(format!(
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin; set -e; {}; {NAMESPACED}\n{script}",
            atomos_testkit::oracle::laid_over_with(layers)
        ))
        .output()
        .expect("unshare runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// What the image's `systemd-analyze security --offline` -- Debian's,
/// pinned (decision 0077) -- says of `unit`, one of atomos's own the build
/// wrote into `image`, with `programs` -- what its `ExecStart=` runs --
/// stood in for by empty files: whether it is under `ceiling`, in tenths,
/// the line with its score, and all it said.
pub(crate) fn exposure(
    image: &Rootfs,
    unit: &str,
    programs: &[&str],
    ceiling: u32,
) -> (bool, String, String) {
    let temporary = scratch("atomos-exposure-");
    let root = temporary.path();
    laid_out(image, &["etc/systemd/system/"], root);
    for program in programs {
        let at = root.join(program.trim_start_matches('/'));
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(&at, b"").expect("the program");
    }
    let out = atomos_testkit::run::pinned("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!("--threshold={ceiling}"))
        .arg(unit)
        .env("LANG", "C")
        .output()
        .expect("unshare runs");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_else(|| panic!("no overall level in:\n{said}"))
        .to_owned();
    (out.status.success(), score, said)
}

/// What `sh -c` runs, as root of a user, mount and network namespace of the
/// test's own, before a fixture's script -- named as its `$0`, its
/// arguments following: Debian's programs the oracles ask laid over the
/// machine's (decision 0077), and the script read by the shell, which
/// [`NAMESPACED`] is defined in for it to make each of its namespaces with.
/// Every `nft`, `ip` and `ping` it runs, by its path or by name, is then
/// the image's, and so is the `python3` a fixture's harness runs; what the
/// environment does not hold, the machine's.
pub(crate) fn laid_over_then_script() -> String {
    format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; {NAMESPACED}\n. \"$0\"",
        atomos_testkit::oracle::laid_over()
    )
}

/// A test's own directory, in the target directory.
pub(crate) fn scratch(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// What `behaviour.sh` prints asked `what` of `ruleset`, loaded where the
/// router is, whose namespace runs under the kernel settings `image`
/// applies at its start ([`super::files::settings`]), with `environment`
/// set for it: by Debian's `nft` and `ip`, pinned, laid over the machine's
/// ([`laid_over_then_script`]).
pub(crate) fn behaviour(
    image: &Rootfs,
    ruleset: &str,
    what: &str,
    environment: &[(&str, &str)],
) -> String {
    let written = |contents: String| {
        let temporary = tempfile::Builder::new()
            .suffix(".conf")
            .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a file of the test's own");
        std::fs::write(temporary.path(), contents).expect("a writable temporary directory");
        temporary
    };
    let (ruleset, settings) = (
        written(ruleset.to_owned()),
        written(super::files::settings(image)),
    );
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/filtering/behaviour.sh"
    );
    let asked = atomos_testkit::run::command("timeout")
        .args([
            "90",
            "unshare",
            "--map-root-user",
            "--net",
            "--mount",
            "sh",
            "-c",
        ])
        .arg(laid_over_then_script())
        .arg(script)
        .arg(ruleset.path())
        .arg(what)
        .arg(settings.path())
        .envs(environment.iter().copied())
        .output()
        .expect("timeout, unshare and sh are installed");
    format!(
        "{}{}",
        String::from_utf8_lossy(&asked.stdout),
        String::from_utf8_lossy(&asked.stderr)
    )
}

/// The ruleset `written` without its lines holding `needle`: the property
/// those lines make, broken, so that each answer below is seen to depend on
/// them.
pub(crate) fn without(written: &str, needle: &str) -> String {
    written
        .lines()
        .filter(|line| !line.contains(needle))
        .flat_map(|line| [line, "\n"])
        .collect()
}

/// `program` of atomos's laid in `at` where the image carries it -- the
/// service that names the leases, the resolver's reload, the test daemon a
/// breaker tells: built from this checkout as the oracle starts
/// (`atomos_testkit::workspace`).
pub(crate) fn program_laid(at: &std::path::Path, program: &atomos_programs::Program) {
    let built = atomos_testkit::workspace::program(
        program.package,
        program.name,
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
    let laid = at.join(program.path.trim_start_matches('/'));
    std::fs::create_dir_all(laid.parent().expect("beneath the root")).expect("a directory");
    std::fs::copy(&built, &laid).unwrap_or_else(|error| {
        panic!(
            "{} is the program cargo built: {}",
            built.display(),
            atomos_error::said(&error)
        )
    });
}

/// Where atomos's own units are written, and the drop-ins it lays over a
/// package's, as the image's tree keys them.
pub(crate) const WRITTEN: &str = "etc/systemd/system";

/// Where a package's units lie, as the image's tree keys them.
pub(crate) const PACKAGED: &str = "usr/lib/systemd/system";

/// A unit's score as systemd gives it, and each of its checks' badness by
/// its field, none where systemd passes it over.
pub(crate) type Scored = (Exposure, BTreeMap<String, Option<u64>>);

/// What `systemd-analyze security --offline` -- Debian's, pinned (decision
/// 0077) -- scores each of `units` at, with each check's badness, in a tree of its own holding what
/// `image` holds of units, atomos's and its packages' with every drop-in,
/// and each program a unit runs stood in for by an empty file.
pub(crate) fn scored(image: &Rootfs, units: &[String]) -> BTreeMap<String, Scored> {
    let temporary = scratch("atomos-exposure-");
    let root = temporary.path();
    laid_out(
        image,
        &[&format!("{WRITTEN}/"), &format!("{PACKAGED}/")],
        root,
    );
    for path in image.entries().keys() {
        if !(path.starts_with(&format!("{WRITTEN}/")) || path.starts_with(&format!("{PACKAGED}/")))
        {
            continue;
        }
        let Some(text) = super::files::contents(image, &super::files::InImage::keyed(path)) else {
            continue;
        };
        // Each program it runs, there to be found.
        for line in text.lines().filter(|line| super::units::is_command(line)) {
            let Some(program) = line
                .split_once('=')
                .and_then(|(_, command)| command.split_whitespace().next())
                .map(|program| program.trim_start_matches(['-', '+', '!', '@', ':']))
                .filter(|program| program.starts_with('/'))
            else {
                continue;
            };
            let program = root.join(program.trim_start_matches('/'));
            if !program.exists() {
                std::fs::create_dir_all(program.parent().expect("a directory")).expect("a tree");
                std::fs::write(&program, b"").expect("the program");
            }
        }
    }
    let analyse = |json: bool| {
        let mut command = atomos_testkit::run::pinned("systemd-analyze");
        command
            .args(["security", "--offline=true", "--no-pager"])
            .arg(format!("--root={}", root.display()))
            .args(units)
            .env("LANG", "C");
        if json {
            // Every column, each check's badness among them.
            command
                .arg("--json=short")
                .env("SYSTEMD_ANALYZE_DEBUG", "1");
        }
        let out = command
            .output()
            .expect("systemd-analyze runs; the mechanism stage lays the environment out");
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (said, errors) = analyse(false);
    let mut scores = BTreeMap::new();
    for line in said.lines() {
        let Some(rest) = line.split("Overall exposure level for ").nth(1) else {
            continue;
        };
        let (unit, level) = rest.split_once(": ").expect("a unit and its level");
        let level = level.split_whitespace().next().expect("a level");
        let (whole, tenth) = level.split_once('.').expect("one decimal");
        scores.insert(
            unit.to_owned(),
            Exposure(
                whole.parse::<u32>().expect("a number") * 10
                    + tenth.parse::<u32>().expect("a number"),
            ),
        );
    }
    assert_eq!(
        scores.len(),
        units.len(),
        "systemd scored {} of {} units:\n{said}\n{errors}",
        scores.len(),
        units.len(),
    );
    // Each unit's checks, one table a line in the order asked.
    let (tables, _) = analyse(true);
    let tables: Vec<&str> = tables
        .lines()
        .filter(|line| line.starts_with('['))
        .collect();
    assert_eq!(tables.len(), units.len(), "a table of checks for each unit");
    units
        .iter()
        .zip(tables)
        .map(|(unit, table)| {
            let rows: Vec<atomos_json::Value> =
                atomos_json::from_str(table).expect("systemd's checks as JSON");
            let checks = rows
                .iter()
                .map(|row| {
                    let field = row["json_field"].as_str().expect("a field").to_owned();
                    // A check passed over is said as the largest number.
                    let badness = row["badness"]
                        .as_u64()
                        .filter(|badness| *badness != u64::MAX);
                    (field, badness)
                })
                .collect();
            (unit.clone(), (scores[unit], checks))
        })
        .collect()
}

/// The checks of a unit's whose badness the derivation reads otherwise than
/// systemd does, each `field=derived/systemd's`, `-` where one passes it
/// over.
pub(crate) fn differing(texts: &[&str], checks: &BTreeMap<String, Option<u64>>) -> String {
    use std::fmt::Write as _;
    let shown = |badness: Option<u64>| badness.map_or_else(|| "-".to_owned(), |b| b.to_string());
    badnesses(texts, Reading::Offline)
        .into_iter()
        .filter(|(field, derived)| checks.get(*field) != Some(derived))
        .fold(String::new(), |mut out, (field, derived)| {
            let systemd = checks
                .get(field)
                .map_or_else(|| "?".to_owned(), |b| shown(*b));
            let _ = write!(out, " {field}={}/{systemd}", shown(derived));
            out
        })
}

/// `word` as one word of `sh`'s, whatever it holds.
fn single_quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// What each of `claims` of the ruleset comes to on `written`, loaded by
/// Debian's `nft`, pinned and laid over the machine's (decision 0077), in
/// a user, mount and network namespace of the test's own: each claim asked
/// of `nft` as the prober asks it -- a command's success, or what the
/// command prints holding its needle or not -- before, then its breaker
/// run, asked broken, its mender run and asked mended, a line `<id> <step>
/// held` or `<id> <step> failed` for each step in that order. Asked of
/// nft's own listing of what it loaded, never of the file written: nft
/// spells a rule its own way.
pub(crate) fn held_broken_mended(
    written: &str,
    claims: &[atomos_config::expectations::Expectation],
) -> String {
    use std::fmt::Write as _;

    use atomos_config::expectations::Breaker;
    use atomos_test_world::claim::Check;
    let file = tempfile::Builder::new()
        .suffix(".conf")
        .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a file of the test's own");
    std::fs::write(file.path(), written).expect("a writable temporary directory");
    // A breaker keeps what it took away under /run.
    let mut script = format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n{}\nmount -t tmpfs tmpfs /run\nnft -f \"$1\"\n",
        atomos_testkit::oracle::laid_over()
    );
    let words = |argv: &[String]| {
        argv.iter()
            .map(|word| single_quoted(word))
            .collect::<Vec<_>>()
            .join(" ")
    };
    for claim in claims {
        // A needle is one line: `grep -F` reads each line of one as a
        // pattern of its own, any one of which would do.
        if let Check::CommandOutputContains { needle, .. }
        | Check::CommandOutputExcludes { needle, .. } = &claim.check
        {
            assert!(
                !needle.contains('\n'),
                "{}: {needle:?} is one line",
                claim.id
            );
        }
        let asked = match &claim.check {
            Check::CommandSucceeds { argv } => words(argv),
            Check::CommandOutputContains { argv, needle } => {
                format!("{} | grep -qF -- {}", words(argv), single_quoted(needle))
            }
            // What a failed command did not print is not an answer.
            Check::CommandOutputExcludes { argv, needle } => format!(
                "said=$({}) && ! printf '%s\\n' \"$said\" | grep -qF -- {}",
                words(argv),
                single_quoted(needle)
            ),
            other => panic!("{} is a command's: {other:?}", claim.id),
        };
        let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
            panic!("{} is broken by commands: {:?}", claim.id, claim.breaker);
        };
        for (step, command) in [
            ("before", &asked),
            ("breaking", breaks),
            ("broken", &asked),
            ("mending", mends),
            ("mended", &asked),
        ] {
            let _ = writeln!(
                script,
                "if sh -c {} >/dev/null 2>&1; then echo {said} held; else echo {said} failed; fi",
                single_quoted(command),
                said = single_quoted(&format!("{} {step}", claim.id))
            );
        }
    }
    let ran = atomos_testkit::run::command("timeout")
        .args([
            "120",
            "unshare",
            "--map-root-user",
            "--mount",
            "--net",
            "sh",
            "-c",
            &script,
            "sh",
        ])
        .arg(file.path())
        .output()
        .expect("timeout and unshare are installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(ran.status.success(), "{said}");
    said
}

/// What [`held_broken_mended`] says of `claims` that each hold, fail once
/// broken and hold again once mended.
pub(crate) fn each_held_broken_mended(
    claims: &[atomos_config::expectations::Expectation],
) -> Vec<String> {
    claims
        .iter()
        .flat_map(|claim| {
            [
                ("before", "held"),
                ("breaking", "held"),
                ("broken", "failed"),
                ("mending", "held"),
                ("mended", "held"),
            ]
            .map(|(step, verdict)| format!("{} {step} {verdict}", claim.id))
        })
        .collect()
}
