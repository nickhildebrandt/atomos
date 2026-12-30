// SPDX-License-Identifier: Apache-2.0

//! What a power cut leaves of the device vault's file, for the model its
//! tests hold the vault to (Q-335, roadmap M0.32): as the replacement
//! leaves it, and as a writer in place would, the model's breaker.

/// The device vault at `file` as a power cut left it while a keep wrote
/// over `before`, its old bytes: the new file, where it had its name;
/// the old one otherwise, and a staging file of the new beside it where
/// `staged`.
pub(crate) fn cut_off(file: &std::path::Path, before: &[u8], named: bool, staged: bool) {
    if named {
        return;
    }
    let directory = file.parent().expect("its directory");
    if staged {
        let new = std::fs::read(file).expect("the new file");
        std::fs::write(
            directory.join(format!(
                "{}{}",
                atomos_syscall_process::replacement::STAGING_PREFIX,
                "aB3xY9"
            )),
            new,
        )
        .expect("the staging file left");
    }
    std::fs::write(file, before).expect("the old file, as the cut left it");
}

/// The breaker's cut: the device vault at `file` written in place over
/// `before` and cut halfway, its first half the new file's and the rest
/// the old one's -- whatever the cut's place, as a writer that writes in
/// place and no replacement leaves it.
pub(crate) fn torn(file: &std::path::Path, before: &[u8], _named: bool, _staged: bool) {
    let new = std::fs::read(file).expect("the new file");
    let half = new.len() / 2;
    let mut left = new[..half].to_vec();
    left.extend_from_slice(before.get(half..).unwrap_or_default());
    std::fs::write(file, left).expect("the half-written file");
}
