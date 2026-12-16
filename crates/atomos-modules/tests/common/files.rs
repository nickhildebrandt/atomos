// SPDX-License-Identifier: Apache-2.0

//! The files a build wrote, read back as text.

use atomos_modulekit::rootfs::Rootfs;

/// The file at `path` in `image`, as text.
pub(crate) fn text(image: &Rootfs, path: &str) -> String {
    String::from_utf8(
        image
            .read(path)
            .unwrap_or_else(|| panic!("{path} is not a file in the image"))
            .to_vec(),
    )
    .expect("a text file")
}

/// The ruleset an image carries, `/etc/nftables.conf` -- with each file it
/// includes written in its place, as nftables reads them: the SYN proxy's
/// thresholds, and the sets of countries the image's floor fills -- so that
/// the text is the whole ruleset wherever it is loaded.
pub(crate) fn rules(image: &Rootfs) -> String {
    let mut written = text(image, "/etc/nftables.conf");
    for (indent, path) in [
        ("\t", atomos_config::filtering::HANDSHAKE_LIMITS),
        ("", atomos_feeds::floor::SETS),
    ] {
        let included = format!("{indent}include \"{path}\"\n");
        if written.contains(&included) {
            written = written.replace(&included, &text(image, path));
        }
    }
    written
}

/// The kernel settings an image applies at its start: each file of
/// `/etc/sysctl.d`, one after another in the order systemd-sysctl reads
/// them, by name.
pub(crate) fn settings(image: &Rootfs) -> String {
    image
        .entries()
        .keys()
        .filter(|path| {
            path.starts_with("etc/sysctl.d/")
                && std::path::Path::new(path)
                    .extension()
                    .is_some_and(|extension| extension == "conf")
        })
        .map(|path| text(image, &format!("/{path}")))
        .collect()
}

/// One line of a colon-separated file -- `/etc/passwd`, `/etc/group` and
/// their shadows -- by the name in its first field, split into its fields.
pub(crate) fn line(image: &Rootfs, path: &str, name: &str) -> Vec<String> {
    let contents = text(image, path);
    contents
        .lines()
        .find(|line| line.split(':').next() == Some(name))
        .unwrap_or_else(|| panic!("{path} has no entry for {name}:\n{contents}"))
        .split(':')
        .map(str::to_owned)
        .collect()
}
