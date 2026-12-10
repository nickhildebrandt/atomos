// SPDX-License-Identifier: Apache-2.0

//! Renaming and removing what the table keeps an owner for: its paths followed
//! once the call is done.

use std::ffi::OsStr;
use std::os::fd::{AsRawFd as _, OwnedFd};

use rustix::fs::{AtFlags, CWD, StatxFlags};

use super::creating::split_leaf;
use super::processes::{Calling, in_call};
use super::{Answer, Answering, Asked, ByPath, Moving, RENAME_EXCHANGE, identity, readlink};

impl Answering {
    /// `rename(2)` of something the table keeps an owner for, itself or
    /// below it, or over something it keeps one for: followed there once it
    /// is done.
    pub(super) fn move_listed(
        &mut self,
        asked: &Asked<'_>,
        from: (i32, u64),
        to: (i32, u64),
        flags: u64,
    ) -> Answer {
        if self.report.by_path.is_empty() {
            return Answer::Continue;
        }
        // The kernel says why it cannot be moved.
        let Some((key, found)) = asked
            .object(from.0, Some(from.1), false, false)
            .ok()
            .and_then(|moved| listed_as(&moved))
        else {
            return Answer::Continue;
        };
        let Some(target) = asked.string(to.1).ok().and_then(|name| {
            let (directory, leaf) = split_leaf(&name)?;
            let parent = asked.object_at(to.0, directory, true, false).ok()?;
            let at = readlink(&format!("/proc/self/fd/{}", parent.as_raw_fd())).ok()?;
            Some(join_key(&at, leaf))
        }) else {
            return Answer::Continue;
        };
        let exchange = flags & RENAME_EXCHANGE != 0;
        // Moved over something kept here, whatever it is that moves: what
        // was there goes, as `ln -sf` and dpkg's `.dpkg-new` replace a link.
        if !(self.lists(&key) || self.lists(&target)) {
            return Answer::Continue;
        }
        self.moving.push(Moving {
            from: key,
            identity: found,
            to: Some(target),
            exchange,
            by: asked.request.pid,
            call: i32::from(asked.request.data.syscall),
        });
        Answer::Continue
    }

    /// `unlink(2)` of something the table keeps an owner for: the owner goes
    /// with it once it is gone.
    pub(super) fn unlist(&mut self, asked: &Asked<'_>, dirfd: i32, path: u64) -> Answer {
        if self.report.by_path.is_empty() {
            return Answer::Continue;
        }
        let Some((key, found)) = asked
            .object(dirfd, Some(path), false, false)
            .ok()
            .and_then(|removed| listed_as(&removed))
        else {
            return Answer::Continue;
        };
        if self.report.by_path.contains_key(&key) {
            self.moving.push(Moving {
                from: key,
                identity: found,
                to: None,
                exchange: false,
                by: asked.request.pid,
                call: i32::from(asked.request.data.syscall),
            });
        }
        Answer::Continue
    }

    /// Whether the table keeps an owner at a path or below it.
    fn lists(&self, key: &str) -> bool {
        let below = format!("{key}/");
        self.report.by_path.contains_key(key)
            || self
                .report
                .by_path
                .range(below.clone()..)
                .next()
                .is_some_and(|(path, _)| path.starts_with(&below))
    }

    /// Follow what was moved or removed, once it is: kept while the call may
    /// still be going, as what is being made is ([`Self::settle`]).
    pub(super) fn settle_moves(&mut self, asking: Option<u32>) {
        for item in std::mem::take(&mut self.moving) {
            let at = |key: &str| {
                rustix::fs::statx(
                    CWD,
                    format!("/{key}"),
                    AtFlags::SYMLINK_NOFOLLOW,
                    StatxFlags::INO,
                )
                .ok()
                .map(|found| identity(&found))
            };
            let done = match &item.to {
                Some(to) => at(to) == Some(item.identity),
                None => at(&item.from) != Some(item.identity),
            };
            if done {
                self.moved(&item);
                continue;
            }
            if asking == Some(item.by) {
                continue;
            }
            match in_call(item.by) {
                Calling::Running => self.moving.push(item),
                Calling::Waiting(call) if call == i64::from(item.call) => self.moving.push(item),
                Calling::Waiting(_) | Calling::Gone => {}
            }
        }
    }

    /// The table's paths at and below one moved, or removed.
    fn moved(&mut self, item: &Moving) {
        let take = |table: &mut ByPath, key: &str| -> Vec<(String, (u32, u32))> {
            let below = format!("{key}/");
            let mut taken: Vec<String> = table
                .range(below.clone()..)
                .map(|(path, _)| path)
                .take_while(|path| path.starts_with(&below))
                .cloned()
                .collect();
            if table.contains_key(key) {
                taken.push(key.to_owned());
            }
            taken
                .into_iter()
                .filter_map(|path| {
                    let owner = table.remove(&path)?;
                    Some((path[key.len()..].to_owned(), owner))
                })
                .collect()
        };
        let table = &mut self.report.by_path;
        let from = take(table, &item.from);
        let Some(to) = &item.to else {
            return;
        };
        // What was there is replaced -- or, exchanged, goes where this was.
        let there = take(table, to);
        for (rest, owner) in from {
            table.insert(format!("{to}{rest}"), owner);
        }
        if item.exchange {
            for (rest, owner) in there {
                table.insert(format!("{}{rest}", item.from), owner);
            }
        }
    }
}

/// What the table would keep for something: its path in the tree, and the
/// file it is.
fn listed_as(object: &OwnedFd) -> Option<(String, (u64, u64))> {
    let found = rustix::fs::statx(object, "", AtFlags::EMPTY_PATH, StatxFlags::INO).ok()?;
    let key = readlink(&format!("/proc/self/fd/{}", object.as_raw_fd())).ok()?;
    Some((key, identity(&found)))
}

/// A path in the tree, as the table spells it, from a directory's and a
/// name.
fn join_key(directory: &str, leaf: &OsStr) -> String {
    let leaf = leaf.to_string_lossy();
    if directory.is_empty() {
        leaf.into_owned()
    } else {
        format!("{directory}/{leaf}")
    }
}
