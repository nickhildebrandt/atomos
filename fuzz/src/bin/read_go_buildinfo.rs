// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-383. Technique: property. Oracle: invariant.
//!
//! A Go program's build information as `atomos_elf::go_build` reads it of
//! a program -- its section `.go.buildinfo` found through the section
//! headers, then read -- and as `atomos_elf::go::read` reads the section
//! alone: the Go release that built the program and the Go modules it
//! holds, which the image build lists in the image's bill of materials of
//! every Go program it downloads, k3s among them (roadmap M15.69; §7: every
//! parser boundary); and as `atomos_elf::go::read_listed` reads the same
//! lines as `go version -m` lists them, which `atomos_recipe::effective`
//! reads a Go recipe's record by: one reader for both callers. The input is
//! handed to all three whole, to the listing as UTF-8 with what is not
//! replaced. Whatever it holds
//! -- a header cut short, the form of a Go before 1.18, a length past the
//! section or past 64 bits, text that is not UTF-8, a line none of Go's, a
//! replacement of no module -- each reading ends in the build information,
//! in none, or in a message, never in a panic; what is read names a
//! release, every module and replacement read has a path, no field read is
//! empty or holds a tab or a line's end, and the section read again is read
//! alike. Its seeds are programs of Go 1.22, 1.23, 1.24, 1.25 and 1.26, one
//! of them stripped of its symbols, and one holding k3s's own module lines
//! and replacements as Go 1.26.12 wrote them, and the sections of three of
//! them alone: each written by a script after `cmd/link`'s layout of the
//! section and `runtime/debug`'s of the lines, in a program for x86-64
//! linked statically whose one loaded segment and section headers hold it;
//! and k3s v1.37.4+k3s1's programs as `go version -m` listed them, the
//! seed of `read_go_build_information`. A listing read names each
//! program's Go, no field of its lines read is empty or holds a tab or a
//! line's end, no setting's key is empty, and the text read again is read
//! alike.
//!
//! Checksums: none.

use atomos_elf::go::{Build, Line, Listed};

/// One run: the input read as a program, as the section alone, and as the
/// programs `go version -m` lists.
fn exercise(data: &[u8]) {
    match atomos_elf::go_build(data) {
        Ok(Some(build)) => held(&build),
        Ok(None) => {}
        Err(error) => {
            let _ = error.to_string();
        }
    }
    match atomos_elf::go::read(data) {
        Ok(build) => {
            held(&build);
            assert_eq!(atomos_elf::go::read(data), Ok(build));
        }
        Err(error) => {
            let _ = error.to_string();
        }
    }
    let text = String::from_utf8_lossy(data);
    match atomos_elf::go::read_listed(&text) {
        Ok(listed) => {
            listed.iter().for_each(said);
            assert_eq!(atomos_elf::go::read_listed(&text), Ok(listed));
        }
        Err(error) => {
            let _ = error.to_string();
        }
    }
}

/// What every program listed keeps.
fn said(program: &Listed) {
    assert_ne!(program.go, "");
    for (_, line) in &program.lines {
        match line {
            Line::Go(_) | Line::Empty => {}
            Line::Path(path) => assert!(a_field(path)),
            Line::Main(module) | Line::Dependency(module) => {
                assert!(a_field(&module.path));
                assert!(!module.version.contains(['\t', '\n']));
                assert!(module.sum.as_deref().is_none_or(a_field));
            }
            Line::Replaced(replacement) => {
                assert!(a_field(&replacement.path));
                assert!(replacement.version.as_deref().is_none_or(a_field));
                assert!(replacement.sum.as_deref().is_none_or(a_field));
            }
            Line::Setting(key, _) => assert_ne!(key, ""),
        }
    }
}

/// Whether `text`, a field read, says something: not empty, and no tab or
/// line's end in it, which part the fields and the lines.
fn a_field(text: &str) -> bool {
    !text.is_empty() && !text.contains(['\t', '\n'])
}

/// What every build information read keeps.
fn held(build: &Build) {
    assert_ne!(build.go, "");
    assert!(build.path.as_deref().is_none_or(a_field));
    for module in build.main.iter().chain(&build.modules) {
        assert!(a_field(&module.path));
        assert!(!module.version.contains(['\t', '\n']));
        assert!(module.sum.as_deref().is_none_or(a_field));
        if let Some(replacement) = &module.replacement {
            assert!(a_field(&replacement.path));
            assert!(replacement.version.as_deref().is_none_or(a_field));
            assert!(replacement.sum.as_deref().is_none_or(a_field));
        }
        let (path, _) = module.linked();
        assert!(a_field(path));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
