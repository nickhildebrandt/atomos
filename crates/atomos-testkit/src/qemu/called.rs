// SPDX-License-Identifier: Apache-2.0

// A caller of the workspace in a source file of its own, included by the
// test module of `qemu/mod.rs`: the file a workspace's name is made of is
// its caller's (`#[track_caller]`), which a call from the workspace's own
// file could not tell from the line inside it.

use std::path::Path;

use super::super::workspaces::workspace_in;
use super::super::{Workspace, workspace};

/// This file, as a workspace asked from it names it.
pub(super) const FILE: &str = file!();

/// [`workspace_in`] `under`, asked from this file.
pub(super) fn in_directory(under: &Path) -> Workspace {
    workspace_in(under)
}

/// [`workspace`], asked from this file.
pub(super) fn under_var_tmp() -> Workspace {
    workspace()
}
