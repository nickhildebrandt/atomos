// SPDX-License-Identifier: Apache-2.0

//! A directory of [`super`]'s copied as it is, the symbolic links a build
//! leaves into its outputs with it.

use std::path::Path;

/// The directory `from` copied into `to` as it is: each directory made,
/// each file copied, each symbolic link made again to where it points --
/// the links a build leaves into its outputs among them; nothing else
/// (a socket) is a project's.
pub(super) fn copied_with_links(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("a directory for the copy");
    for entry in std::fs::read_dir(from).expect("the directory") {
        let entry = entry.expect("an entry");
        let (path, into) = (entry.path(), to.join(entry.file_name()));
        let kind = entry.file_type().expect("its type");
        if kind.is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(&path).expect("its target"), &into)
                .expect("the link");
        } else if kind.is_dir() {
            copied_with_links(&path, &into);
        } else if kind.is_file() {
            std::fs::copy(&path, &into).expect("the file");
        }
    }
}
