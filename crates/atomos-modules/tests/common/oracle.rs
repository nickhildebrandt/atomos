// SPDX-License-Identifier: Apache-2.0

//! What an oracle test of the resolver, the DHCP server and NetworkManager
//! needs: the files a build wrote laid out where the oracle reads them, a
//! script run in namespaces of its own with Debian's programs laid over the
//! machine's (decision 0077), and a test's own directory -- and what one of
//! the firewall needs: a ruleset loaded where a router is, between network
//! namespaces of the test's own, by Debian's programs laid over the
//! machine's too ([`behaviour`]).

use atomos_modulekit::rootfs::Rootfs;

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
/// when the holder ended or made none within 30 s -- a holder that made
/// none it ends then, which the caller's name for it, never set, could not
/// end: left, it would hold the script's output open as long as it holds.
pub(crate) const NAMESPACED: &str = "namespaced() { namespaced_name=$1; shift; \
\"$@\" & namespaced_pid=$!; namespaced_own=$(readlink /proc/$$/ns/net); \
namespaced_until=$(( $(date +%s) + 30 )); \
while :; do namespaced_now=$(readlink /proc/$namespaced_pid/ns/net) || \
{ echo \"$namespaced_name: its namespaces' holder ended\"; return 1; }; \
[ \"$namespaced_now\" = \"$namespaced_own\" ] || break; \
[ $(date +%s) -lt $namespaced_until ] || \
{ kill $namespaced_pid 2>/dev/null || :; \
echo \"$namespaced_name: no network namespace of its own within 30 s\"; return 1; }; \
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
/// machine's (decision 0077), with atomos's own accounts ([`accounts`]),
/// and the script read by the shell, which [`NAMESPACED`] is defined in for
/// it to make each of its namespaces with. Every `nft`, `ip` and `ping` it
/// runs, by its path or by name, is then the image's, and so is the
/// `python3` a fixture's harness runs; what the environment does not hold,
/// the machine's.
pub(crate) fn laid_over_then_script() -> String {
    format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; {NAMESPACED}\n. \"$0\"",
        atomos_testkit::oracle::laid_over_with(&[accounts()])
    )
}

/// A layer of `/etc` that holds the environment's account database -- its
/// `passwd` and `group`, or the machine's where it has none -- with every
/// account atomos makes for itself added (`atomos_config::accounts::ATOMOS`),
/// each with a group of its own, numbered where neither file numbers
/// anything: what a ruleset names by `meta skuid`, which nftables resolves
/// as it loads the ruleset, as the image's own database has it. Written
/// once for the test process, in the target directory.
pub(crate) fn accounts() -> &'static std::path::Path {
    static LAID: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    LAID.get_or_init(|| {
        let layer = scratch("oracle-accounts-");
        let etc = layer.path().join("etc");
        std::fs::create_dir(&etc).expect("a directory of the test's own");
        let environment = std::path::PathBuf::from(
            std::env::var_os(atomos_testkit::oracle::ENVIRONMENT).unwrap_or_default(),
        );
        let held = |file: &str| {
            let laid = environment.join("etc").join(file);
            let from = if laid.is_file() {
                laid
            } else {
                std::path::Path::new("/etc").join(file)
            };
            std::fs::read_to_string(&from).expect("an account database to begin from")
        };
        let (mut passwd, mut group) = (held("passwd"), held("group"));
        let numbered = |text: &str| -> Vec<u32> {
            text.lines()
                .filter_map(|line| line.split(':').nth(2)?.parse().ok())
                .collect()
        };
        let taken: Vec<u32> = numbered(&passwd)
            .into_iter()
            .chain(numbered(&group))
            .collect();
        let mut free = (61_000..65_000).filter(|id| !taken.contains(id));
        for own in atomos_config::accounts::ATOMOS {
            let id = free.next().expect("a free number").to_string();
            for text in [&mut passwd, &mut group] {
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
            }
            passwd.push_str(
                &[
                    own.name,
                    ":x:",
                    &id,
                    ":",
                    &id,
                    "::/nonexistent:/usr/sbin/nologin\n",
                ]
                .concat(),
            );
            group.push_str(&[own.name, ":x:", &id, ":\n"].concat());
        }
        std::fs::write(etc.join("passwd"), passwd).expect("a writable directory");
        std::fs::write(etc.join("group"), group).expect("a writable directory");
        layer
    })
    .path()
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
