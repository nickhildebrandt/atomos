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

/// The ruleset an image carries, as a person is shown it: the value of
/// the firewall's declaration
/// ([`atomos_firewall_interface::file::PLACE`]), read by the one reader
/// of its form, each part at its line -- the text `nft --check` takes, the
/// SYN proxy's thresholds those of the least table, as the build writes
/// them.
pub(crate) fn rules(image: &Rootfs) -> String {
    use atomos_firewall_interface::file::{self, PLACE};
    let declaration = image
        .read(PLACE)
        .unwrap_or_else(|| panic!("{PLACE} is not a file in the image"));
    let mut ruleset = file::read(declaration)
        .unwrap_or_else(|error| panic!("{PLACE}: {}", atomos_error::said(&error)))
        .ruleset;
    ruleset.lay_out();
    ruleset.to_string()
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
