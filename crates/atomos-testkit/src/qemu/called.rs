// SPDX-License-Identifier: Apache-2.0

// A caller of the workspace in a source file of its own, included by the
// harness's tests (`qemu/tests.rs`), and reached from the workspaces'
// tests (`qemu/workspaces.rs`): the file a workspace's name is made of
// is its caller's (`#[track_caller]`), which a call from the tests' own
// file could not tell from the line inside it.

use std::path::Path;

use super::super::workspaces::workspace_in;
use super::super::{Workspace, workspace};

/// This file, as a workspace asked from it names it.
pub(in crate::qemu) const FILE: &str = file!();

/// [`workspace_in`] `under`, asked from this file.
pub(in crate::qemu) fn in_directory(under: &Path) -> Workspace {
    workspace_in(under)
}

/// [`workspace`], asked from this file.
pub(super) fn under_var_tmp() -> Workspace {
    workspace()
}
