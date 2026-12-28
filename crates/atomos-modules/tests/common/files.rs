// SPDX-License-Identifier: Apache-2.0

//! The files a build wrote, read back as text.

use atomos_modulekit::rootfs::Rootfs;

/// A path of an image's tree, absolute by construction: made of a key the
/// tree's [`Rootfs::entries`] keys an entry by -- which has no leading `/`
/// -- or of a directory so keyed and a name in it. [`Rootfs::read`]
/// refuses a path without the leading `/`, answering "no file" whatever
/// the tree holds; a path of this type is one it reads, and names a file
/// or nothing.
pub(crate) struct InImage(String);

impl InImage {
    /// The entry the tree keys by `key`.
    pub(crate) fn keyed(key: &str) -> Self {
        Self(format!("/{key}"))
    }

    /// `name` in the directory the tree keys by `directory`.
    pub(crate) fn within(directory: &str, name: &str) -> Self {
        Self(format!("/{directory}/{name}"))
    }

    /// The path, as [`Rootfs`] takes one.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// The text of the file at `path` of `image`; none where it holds no file
/// there.
pub(crate) fn contents(image: &Rootfs, path: &InImage) -> Option<String> {
    image.read(path.as_str()).map(|bytes| {
        String::from_utf8(bytes.to_vec()).unwrap_or_else(|_| panic!("{} is UTF-8", path.as_str()))
    })
}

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
/// thresholds, those of the least table the image carries and those
/// `atomos-connection-table` writes from them where it sizes the least
/// table, and the sets of countries the image's floor fills -- so that the
/// text is the whole ruleset wherever it is loaded.
pub(crate) fn rules(image: &Rootfs) -> String {
    use atomos_connection_table::{LEAST_HANDSHAKES, SIZED_HANDSHAKES};
    let mut written = text(image, "/etc/nftables.conf");
    let least = format!("\tinclude \"{LEAST_HANDSHAKES}\"\n");
    if written.contains(&least) {
        let carried = text(image, LEAST_HANDSHAKES);
        let sized = atomos_connection_table::handshakes(atomos_connection_table::LEAST, &carried);
        written = written
            .replace(&least, &carried)
            .replace(&format!("\tinclude \"{SIZED_HANDSHAKES}\"\n"), &sized);
    }
    let countries = format!("include \"{}\"\n", atomos_feeds::floor::SETS);
    if written.contains(&countries) {
        written = written.replace(&countries, &text(image, atomos_feeds::floor::SETS));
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
