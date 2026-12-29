// SPDX-License-Identifier: Apache-2.0

//! The stand-ins of the image's cache builders, for the tests of what each
//! may write, held by the kernel: its own cache and nothing else of the
//! tree (decision 0326 point 12, the study `confinementwhole`'s G-23), each
//! builder's Landlock domain laid by a programs' process of its own. The
//! tests themselves stand in the binary's own file, which alone of this
//! binary's runs the builders' step (ci/owners.tsv).

use atomos_modulekit::rootfs::{Owner, Rootfs};
use atomos_modulekit::sandbox::Cache;

use super::{STARTED, with_a_shell};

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
        Cache::MimeTypes => "/usr/share/mime/mime.cache",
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
