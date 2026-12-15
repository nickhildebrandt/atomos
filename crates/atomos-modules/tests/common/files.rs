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

/// The ruleset an image carries, `/etc/nftables.conf` -- with the SYN
/// proxy's thresholds it includes written in its place, as nftables reads
/// them, so that the text is the whole ruleset wherever it is loaded.
pub(crate) fn rules(image: &Rootfs) -> String {
    let written = text(image, "/etc/nftables.conf");
    let included = format!(
        "\tinclude \"{}\"\n",
        atomos_config::filtering::HANDSHAKE_LIMITS
    );
    if written.contains(&included) {
        written.replace(
            &included,
            &text(image, atomos_config::filtering::HANDSHAKE_LIMITS),
        )
    } else {
        written
    }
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
