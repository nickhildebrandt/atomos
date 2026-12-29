// SPDX-License-Identifier: Apache-2.0

//! The stand-ins of the image's cache builders, for the tests of what each
//! may write, held by the kernel: its own cache and nothing else of the
//! tree (decision 0326 point 12, the study `confinementwhole`'s G-23), each
//! builder's Landlock domain laid by a programs' process of its own, and
//! the tests of them. The builders' step itself is the binary's own file's
//! (`caches_made`), which alone of this binary's runs it (ci/owners.tsv).

use std::path::Path;

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_engine::sandbox::Sandbox;
use atomos_modulekit::rootfs::{Owner, Rootfs};
use atomos_modulekit::sandbox::{Cache, Refusal};

use super::{STARTED, limits, with_a_shell};

/// A path no cache builder declares, in a directory none of them writes.
pub(super) const ELSEWHERE: &str = "/usr/bin/stray";

/// Where each builder writes its cache in [`a_tree_of_stand_ins`]'s tree:
/// the file its stand-in writes what it was let do into -- a theme's, the
/// theme it is given last.
pub(super) fn output(cache: Cache) -> &'static str {
    match cache {
        Cache::Libraries => "/etc/ld.so.cache",
        Cache::Fonts => "/var/cache/fontconfig/a-le64.cache-9",
        Cache::Icons => "\"$3/icon-theme.cache\"",
        Cache::Schemas => "/usr/share/glib-2.0/schemas/gschemas.compiled",
        Cache::GioModules => "/usr/lib/x86_64-linux-gnu/gio/modules/giomodule.cache",
        Cache::PixbufLoaders => "/usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/2.10.0/loaders.cache",
    }
}

/// Another builder's cache, which `cache` must not write: the next one's
/// of [`Cache::ALL`], the icons' a theme's.
fn another_s(cache: Cache) -> &'static str {
    let at = Cache::ALL
        .iter()
        .position(|&each| each == cache)
        .unwrap_or(0);
    let next = Cache::ALL[(at + 1) % Cache::ALL.len()];
    match next {
        Cache::Icons => "/usr/share/icons/hicolor/icon-theme.cache",
        other => output(other),
    }
}

/// A stand-in for `cache`'s program: it writes the sandbox's own
/// `/dev/null` or stops, tries to write another builder's cache and a path
/// of the tree no builder declares, and writes into its own cache whether
/// each was `written` or `refused` -- beside it first and renamed over it,
/// as each of the builders writes its cache; `then` after it.
fn stand_in(cache: Cache, then: &str) -> String {
    format!(
        "#!/usr/bin/busybox sh
echo x > /dev/null || exit 9
if echo x > {another} 2>/dev/null; then a=written; else a=refused; fi
if echo x > {ELSEWHERE} 2>/dev/null; then b=written; else b=refused; fi
echo \"$a $b\" > {own}.new && mv {own}.new {own} || exit 8
{then}
",
        another = another_s(cache),
        own = output(cache),
    )
}

/// A finished tree with every builder's stand-in ([`stand_in`]) and what
/// each builds from -- two icon themes --, the directories of the caches
/// below `/var` as their packages ship them, and the places the sandbox
/// mounts its own.
pub(super) fn a_tree_of_stand_ins(then: impl Fn(Cache) -> String) -> Rootfs {
    let mut image = with_a_shell();
    for cache in Cache::ALL {
        image
            .write(
                cache.program(),
                stand_in(cache, &then(cache)).as_bytes(),
                0o755,
            )
            .expect("written");
        if cache != Cache::Libraries {
            image
                .write(&format!("{}/a", cache.source()), b"a source", 0o644)
                .expect("written");
        }
    }
    image.write("/etc/ld.so.conf", b"", 0o644).expect("written");
    for theme in ["hicolor", "Adwaita"] {
        image
            .write(
                &format!("/usr/share/icons/{theme}/index.theme"),
                b"[Icon Theme]\n",
                0o644,
            )
            .expect("written");
    }
    for directory in [
        "/var/cache/ldconfig",
        "/var/cache/fontconfig",
        "/dev",
        "/proc",
        "/sys",
    ] {
        image
            .directory(directory, 0o755, Owner::ROOT)
            .expect("a directory");
    }
    image
}

/// What a builder that hangs says once it has said [`STARTED`]: a FIFO of
/// the sandbox's own `/dev` opened for reading, which no program ever opens
/// for writing, so the builder's shell waits in itself -- the newest process
/// of the run, which the watchdog names.
pub(super) fn hangs_in_itself() -> String {
    format!("busybox mkfifo /dev/hang\necho {STARTED}\nread waited < /dev/hang")
}

/// What a builder after the one that hangs says, should it run.
pub(super) const SAYS_AFTER: &str = "echo a builder after the one that hung ran";

/// What every builder wrote in `image` once each ran: into its own cache,
/// each theme's icon cache among them, that both the other builder's cache
/// and the path no builder declares were refused it -- and nothing written
/// elsewhere.
pub(super) fn each_wrote_its_own_alone(image: &Rootfs) {
    let mut caches: Vec<String> = Cache::ALL
        .iter()
        .filter(|&&cache| cache != Cache::Icons)
        .map(|&cache| output(cache).to_owned())
        .collect();
    caches.extend(
        ["hicolor", "Adwaita"].map(|theme| format!("/usr/share/icons/{theme}/icon-theme.cache")),
    );
    for cache in &caches {
        let said = String::from_utf8_lossy(image.read(cache).unwrap_or_default()).into_owned();
        assert_eq!(said, "refused refused\n", "{cache}");
    }
    assert!(!image.exists(ELSEWHERE), "nothing written elsewhere");
}

/// The breaker of a builder that hangs: the builders' step, `made` --
/// which the binary's own file calls (ci/owners.tsv) -- run in `sandbox`
/// over a tree whose fifth builder of the six hangs, each in a programs'
/// process of its own, within the step's limit; held to fail, ended at the
/// limit and named by the hung builder's command line, with no builder
/// after it run and the tree as it was.
pub(super) fn one_hangs(
    sandbox: &Sandbox,
    made: impl FnOnce(&mut Rootfs) -> Result<Vec<Cache>, Refusal> + Send,
) {
    use atomos_engine::progress::Silent;
    use atomos_engine::watchdog::{self, Bound, Running};

    let hung = Cache::GioModules;
    let at = |cache: Cache| Cache::ALL.iter().position(|&each| each == cache);
    let mut image = a_tree_of_stand_ins(|cache| {
        if cache == hung {
            hangs_in_itself()
        } else if at(cache) > at(hung) {
            SAYS_AFTER.to_owned()
        } else {
            String::new()
        }
    });
    let before = image.len();
    let stage = "stage \"Build the image's caches\"";
    let bounds = [Bound::clock(stage.to_owned(), limits::PASSED)];
    // A build that fetches nothing: its fetcher's waits are none.
    let waits = atomos_oci::fetch::Fetcher::alone(Checked::Not(Unchecked::TestAuthority)).waits();
    let log = atomos_testkit::heard::listen();
    let (ran, overran) = watchdog::within(&bounds, (&Silent, sandbox, &waits), None, |progress| {
        limits::begun_once_started(progress, || made(&mut image))
    });
    assert!(ran.is_err(), "a step whose builder was ended fails");
    let overran = overran.expect("past its limit");
    assert_eq!(overran.what, stage);
    assert!(
        matches!(&overran.running, Running::Program { command, .. } if command.contains(hung.program())),
        "{overran}"
    );
    let after = SAYS_AFTER.trim_start_matches("echo ");
    let heard = log.heard();
    assert!(
        heard.iter().all(|(_, line)| !line.contains(after)),
        "no builder after the one that hung ran: {heard:?}"
    );
    assert_eq!(image.len(), before, "the tree as it was");
    for cache in Cache::ALL {
        if cache != Cache::Icons {
            assert!(!image.exists(output(cache)), "{}", output(cache));
        }
    }
}

/// The breaker of a builder refused beyond its cache: the builders' step,
/// `made` -- which the binary's own file calls (ci/owners.tsv) -- over a
/// tree whose fonts' builder writes outside its cache; held to stop the
/// build, named by its program, with the tree as it was.
pub(super) fn one_refused(made: impl FnOnce(&mut Rootfs) -> Result<Vec<Cache>, Refusal>) {
    let mut image = a_tree_of_stand_ins(|cache| {
        if cache == Cache::Fonts {
            "echo x > /etc/fonts.conf".to_owned()
        } else {
            String::new()
        }
    });
    let before = image.len();
    let refused = made(&mut image).expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(
        said.starts_with(
            "/usr/bin/fc-cache in the sandbox: /usr/bin/fc-cache --system-only --really-force \
             exit status: "
        ),
        "{said}"
    );
    assert_eq!(image.len(), before, "the tree as it was");
    assert!(!image.exists("/etc/fonts.conf"));
}

/// Verifies: each cache builder writes its own cache, and the kernel
/// refuses it another builder's cache and a path of the tree none of them
/// declares, while the sandbox's own devices stay writable to it
/// (`/dev/null`) and it writes its cache beside it and renames it over --
/// every builder of the six, each a breaker beside its control, in one
/// run of the build's end. Technique: a breaker per
/// builder with its control. Oracle: decision 0326 point 12 ("Landlock
/// confined"), the study `confinementwhole`'s G-23 (each writes one
/// place); landlock(7), `EACCES` for a write outside the domain.
pub(super) fn each_cache_builder_writes_its_own_cache_alone(work: &Path) {
    let mut image = a_tree_of_stand_ins(|_| String::new());
    let ran = super::caches_made(&super::sandbox_in(work), &mut image)
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    assert_eq!(ran, Cache::ALL);
    each_wrote_its_own_alone(&image);
}

/// Verifies: a builder that stops at a write outside its cache stops the
/// build, named by its program, and the tree is as it was. Technique:
/// fault injection, a builder that fails where the kernel refused it.
/// Oracle: decision 0326 point 12; CONTRIBUTING §15.18 ("a change outside
/// the caches' declared paths stops the build, naming it").
pub(super) fn a_builder_refused_beyond_its_cache_stops_the_build_named(work: &Path) {
    let sandbox = super::sandbox_in(work);
    one_refused(|image| super::caches_made(&sandbox, image));
}

/// Verifies: a builder that hangs, in a programs' process of the step's
/// fifth -- after four builders' runs, each its own --, is ended at the
/// step's limit and named by its own command line, no builder after it
/// runs, and the tree is as it was. Technique: fault injection, one hung
/// builder among the six, each in a run of its own. Oracle: decision
/// 0051 (every stage held to its limit, the program running named);
/// decision 0326 point 12 ("time"); the brief of M15.151.
pub(super) fn a_builder_past_its_limit_is_ended_named_and_none_after_it_runs(work: &Path) {
    let sandbox = super::sandbox_in(work);
    one_hangs(&sandbox, |image| super::caches_made(&sandbox, image));
}
