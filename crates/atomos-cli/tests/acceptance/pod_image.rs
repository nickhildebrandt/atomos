// SPDX-License-Identifier: Apache-2.0

//! A container image a QEMU test builds and hands a member of a cluster,
//! whose k3s asks no registry: one static program of the test's own, built
//! from its one file by `rustc` alone, and Docker's archive of an image of
//! it alone, which `k3s ctr images import` reads -- the image a pod runs,
//! and its pause image too, so that nothing is pulled.

use std::path::{Path, PathBuf};

/// The program of `source`, a file below the crate, built into `at` as
/// `name`: optimised, linked statically, as it runs in an image of nothing
/// else, and refused for any warning.
pub(crate) fn program(at: &Path, source: &str, name: &str) -> PathBuf {
    let built = at.join(name);
    let out = atomos_testkit::run::command("rustc")
        .args([
            "--edition",
            "2024",
            "-D",
            "warnings",
            "-C",
            "opt-level=2",
            "-C",
            "target-feature=+crt-static",
            "-C",
            "panic=abort",
            "-C",
            "strip=symbols",
            "-o",
        ])
        .arg(&built)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join(source))
        .output()
        .expect("rustc runs");
    assert!(
        out.status.success(),
        "rustc built no program of {source}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    built
}

/// A tar archive of `files`, each a name, its bytes and its permission
/// bits, written by atomos's own writer as Docker's archive of an image and
/// its one layer are read: ustar, every member root's and dated the epoch,
/// in the order of their names, so that the same files make the same bytes.
fn tar(mut files: Vec<(&str, Vec<u8>, u32)>) -> Vec<u8> {
    files.sort_by_key(|(name, _, _)| *name);
    let mut writer =
        atomos_archive::tar::Writer::new(Vec::new(), atomos_archive::tar::Format::Ustar);
    for (name, bytes, mode) in &files {
        let size = u64::try_from(bytes.len()).expect("a member's size");
        let header = atomos_archive::tar::Header {
            mode: *mode,
            ..atomos_archive::tar::Header::file(name.as_bytes(), size)
        };
        writer
            .put(&header, &mut bytes.as_slice())
            .expect("a member written");
    }
    writer.finish().expect("the archive's end written")
}

/// Docker's archive of an image of `program` alone, at `/<its name>`,
/// tagged `tag` and starting it with `arguments`, written beside it as
/// `<its name>.tar`.
pub(crate) fn image(program: &Path, tag: &str, arguments: &[&str]) -> PathBuf {
    let name = program
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .expect("the program's name");
    let layer = tar(vec![(
        name,
        std::fs::read(program).expect("the program"),
        0o755,
    )]);
    let digest = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&layer));
    let entrypoint: Vec<String> = std::iter::once(format!("\"/{name}\""))
        .chain(arguments.iter().map(|argument| format!("\"{argument}\"")))
        .collect();
    let config = format!(
        "{{\"architecture\":\"amd64\",\"os\":\"linux\",\"config\":{{\"Entrypoint\":\
         [{}]}},\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"sha256:{digest}\"]}}}}",
        entrypoint.join(",")
    );
    let manifest = format!(
        "[{{\"Config\":\"config.json\",\"RepoTags\":[\"{tag}\"],\"Layers\":[\"layer.tar\"]}}]"
    );
    let archive = program.with_extension("tar");
    std::fs::write(
        &archive,
        tar(vec![
            ("config.json", config.into_bytes(), 0o644),
            ("layer.tar", layer, 0o644),
            ("manifest.json", manifest.into_bytes(), 0o644),
        ]),
    )
    .expect("the archive");
    archive
}
