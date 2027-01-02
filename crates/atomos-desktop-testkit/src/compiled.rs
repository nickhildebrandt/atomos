// SPDX-License-Identifier: Apache-2.0

//! What GLib's compilers make of an app's sources, held to the files the
//! app commits: its settings schema compiled into the `gschemas.compiled`
//! its window tests read (rule R8.4), and its own icons and sounds into
//! the GResource its program embeds (decision 0109). Each is compiled into
//! a scratch directory by GLib's own compiler, the oracle, and the bytes
//! are the committed file's golden ([`atomos_testkit::golden::held`]):
//! `ATOMOS_BLESS=1` writes the file where it differs, and nothing else
//! makes it -- no script, and no build, which runs no compiler of GLib's
//! (rule R5.2).
//!
//! Both compilers write neither a time, a path nor a random number, so two
//! runs give the same bytes. Each runs as a program a test starts, with an
//! environment written whole ([`atomos_testkit::run::cleared`]); the
//! resource compiler is told where `xmllint` is, which strips an icon's
//! blanks (`preprocess="xml-stripblanks"`), so that a missing one fails.

use std::path::Path;

use atomos_testkit::golden::Mode;

/// GLib's schema compiler.
const SCHEMAS: &str = "/usr/bin/glib-compile-schemas";

/// GLib's resource compiler.
const RESOURCES: &str = "/usr/bin/glib-compile-resources";

/// libxml2's reader, which the resource compiler strips an XML file's
/// blanks with.
const XMLLINT: &str = "/usr/bin/xmllint";

/// The schemas of `data`, an app's directory of `*.gschema.xml`, compiled
/// strictly as `glib-compile-schemas --strict` compiles them in a directory
/// of the test's own under `under` -- its target's `CARGO_TARGET_TMPDIR`
/// (§5d rule 31) -- and held to the `gschemas.compiled` of `fixture`, the
/// window tests' settings fixture.
///
/// # Panics
///
/// Where the compiler cannot be started or fails, or the committed file is
/// not what it makes and the run does not bless.
#[track_caller]
pub fn schemas(data: &Path, fixture: &Path, under: &Path) {
    schemas_in(Mode::asked(), data, fixture, under);
}

/// [`schemas`], in `mode`.
#[track_caller]
fn schemas_in(mode: Mode, data: &Path, fixture: &Path, under: &Path) {
    let scratch = scratch(under);
    atomos_testkit::golden::held_in(
        mode,
        &fixture.join("gschemas.compiled"),
        &compiled_schemas(data, scratch.path()),
        |_| None,
    );
}

/// The schemas of `data`, compiled strictly into `directory`: the bytes of
/// their `gschemas.compiled`.
#[track_caller]
fn compiled_schemas(data: &Path, directory: &Path) -> Vec<u8> {
    let mut command = atomos_testkit::run::cleared(SCHEMAS);
    command
        .arg("--strict")
        .arg("--targetdir")
        .arg(directory)
        .arg(data);
    ran(command, SCHEMAS);
    made(&directory.join("gschemas.compiled"))
}

/// The resource bundle `manifest` lists, its sources in the manifest's
/// directory, compiled as `glib-compile-resources` compiles it in a
/// directory of the test's own under `under`, and held to `committed`, the
/// bundle the program embeds.
///
/// # Panics
///
/// Where the compiler cannot be started or fails, or the committed bundle
/// is not what it makes and the run does not bless.
#[track_caller]
pub fn resource(manifest: &Path, committed: &Path, under: &Path) {
    resource_in(Mode::asked(), manifest, committed, under);
}

/// [`resource`], in `mode`.
#[track_caller]
fn resource_in(mode: Mode, manifest: &Path, committed: &Path, under: &Path) {
    let scratch = scratch(under);
    let bundle = bundled(manifest, scratch.path());
    atomos_testkit::golden::held_in(mode, committed, &bundle, |_| None);
}

/// The bundle `manifest` lists, compiled into `directory`: its bytes.
#[track_caller]
fn bundled(manifest: &Path, directory: &Path) -> Vec<u8> {
    let target = directory.join("resource.gresource");
    let sources = manifest.parent().unwrap_or_else(|| Path::new("."));
    let mut command = atomos_testkit::run::cleared(RESOURCES);
    command
        .env("XMLLINT", XMLLINT)
        .arg("--sourcedir")
        .arg(sources)
        .arg("--target")
        .arg(&target)
        .arg(manifest);
    ran(command, RESOURCES);
    made(&target)
}

/// A directory of the compiler's own under `under`, removed when the
/// comparison ends.
#[track_caller]
fn scratch(under: &Path) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("compiled-")
        .tempdir_in(under)
        .unwrap_or_else(|error| {
            panic!(
                "no directory to compile into: {}",
                atomos_error::said(&error)
            )
        })
}

/// `command`, `program`'s, run to its end and held to have succeeded.
#[track_caller]
fn ran(mut command: std::process::Command, program: &str) {
    let status = command.status().unwrap_or_else(|error| {
        panic!(
            "{program} could not be started: {}",
            atomos_error::said(&error)
        )
    });
    assert!(status.success(), "{program}: {status}");
}

/// What a compiler wrote at `path`.
#[track_caller]
fn made(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|error| {
        panic!(
            "{} was not made: {}",
            path.display(),
            atomos_error::said(&error)
        )
    })
}

#[cfg(test)]
mod tests {
    use atomos_testkit::golden::Mode;

    /// What `run` said as it panicked.
    fn said(run: impl FnOnce() + std::panic::UnwindSafe) -> String {
        let payload = std::panic::catch_unwind(run).expect_err("it panics");
        payload
            .downcast_ref::<String>()
            .expect("said as text")
            .clone()
    }

    /// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
    #[test]
    fn a_bundle_is_held_to_what_glib_compiles_and_another_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let manifest = directory.path().join("app.gresource.xml");
        std::fs::write(directory.path().join("note.txt"), "a note\n").expect("written");
        std::fs::write(
            &manifest,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<gresources>\n  \
             <gresource prefix=\"/test\">\n    <file>note.txt</file>\n  </gresource>\n\
             </gresources>\n",
        )
        .expect("written");
        let committed = directory.path().join("app.gresource");
        let bundle = super::bundled(&manifest, directory.path());
        // Two runs give the same bytes.
        assert_eq!(super::bundled(&manifest, directory.path()), bundle);
        std::fs::write(&committed, &bundle).expect("written");
        super::resource(&manifest, &committed, directory.path());
        std::fs::write(&committed, b"another bundle").expect("written");
        // Refused by a run that compares, whichever this run is; one that
        // blesses writes what GLib compiles.
        let held = |mode| super::resource_in(mode, &manifest, &committed, directory.path());
        let refused = said(|| held(Mode::Compare));
        assert!(refused.contains("is other than"), "{refused}");
        held(Mode::Bless);
        assert_eq!(std::fs::read(&committed).expect("read"), bundle);
    }

    /// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
    #[test]
    fn a_schema_is_held_to_what_glib_compiles_and_another_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let data = directory.path().join("data");
        let fixture = directory.path().join("settings");
        std::fs::create_dir(&data).expect("made");
        std::fs::create_dir(&fixture).expect("made");
        std::fs::write(
            data.join("org.example.Test.gschema.xml"),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<schemalist>\n  \
             <schema id=\"org.example.Test\" path=\"/org/example/Test/\">\n    \
             <key name=\"shown\" type=\"b\">\n      <default>true</default>\n    \
             </key>\n  </schema>\n</schemalist>\n",
        )
        .expect("written");
        let compiled = super::compiled_schemas(&data, directory.path());
        // Two runs give the same bytes.
        assert_eq!(super::compiled_schemas(&data, directory.path()), compiled);
        let committed = fixture.join("gschemas.compiled");
        std::fs::write(&committed, &compiled).expect("written");
        super::schemas(&data, &fixture, directory.path());
        std::fs::write(&committed, b"another schema").expect("written");
        // Refused by a run that compares, whichever this run is; one that
        // blesses writes what GLib compiles.
        let held = |mode| super::schemas_in(mode, &data, &fixture, directory.path());
        let refused = said(|| held(Mode::Compare));
        assert!(refused.contains("is other than"), "{refused}");
        held(Mode::Bless);
        assert_eq!(std::fs::read(&committed).expect("read"), compiled);
    }

    /// Verifies: REQ-CI-796. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_compiler_that_cannot_run_or_write_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let missing = directory.path().join("none");
        assert!(
            said(|| drop(super::scratch(&missing))).starts_with("no directory to compile into: "),
        );
        let started = said(|| {
            super::ran(
                atomos_testkit::run::cleared(&missing),
                "a compiler that is not there",
            );
        });
        assert!(
            started.starts_with("a compiler that is not there could not be started: "),
            "{started}"
        );
        assert!(said(|| drop(super::made(&missing))).contains("was not made: "));
    }
}
