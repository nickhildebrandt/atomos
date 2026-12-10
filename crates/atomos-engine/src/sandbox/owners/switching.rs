// SPDX-License-Identifier: Apache-2.0

//! Who a process is, followed as the kernel follows it: its ids and switching
//! them, its capabilities and securebits, and what running a set-ID program, or
//! one with file capabilities, grants.

use std::fs::File;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::fs::FileExt as _;

use rustix::fs::{AtFlags, CWD, StatxFlags};
use rustix::io::Errno;

use super::processes::{children, comm, origin, own_ids, started_of, tgid_of};
use super::{
    AMBIENT_CLEAR_ALL, AMBIENT_IS_SET, AMBIENT_LOWER, AMBIENT_RAISE, AT_EMPTY_PATH,
    AT_SYMLINK_NOFOLLOW, Answer, Answering, Asked, CAP_FS_MASK, CAP_SETPCAP, Capabilities,
    Credentials, EXECS_KEPT, FileCapabilities, Grants, Ids, KEEP, PR_CAP_AMBIENT, PR_CAPBSET_DROP,
    PR_GET_KEEPCAPS, PR_GET_SECUREBITS, PR_SET_KEEPCAPS, PR_SET_NO_NEW_PRIVS, PR_SET_SECUREBITS,
    Running, S_IFMT, S_IFREG, S_ISGID, S_ISUID, S_IXGRP, SECBIT_KEEP_CAPS, SECBIT_KEEP_CAPS_LOCKED,
    SECBIT_NO_CAP_AMBIENT_RAISE, SECBIT_NO_SETUID_FIXUP, SECBIT_NOROOT, SECBITS_ALL, SECBITS_LOCKS,
    identity, owner_of,
};

impl Ids {
    fn has(&self, id: u32) -> bool {
        id == self.real || id == self.effective || id == self.saved
    }

    /// `setuid(2)`.
    pub(super) fn set(&mut self, id: u32, privileged: bool) -> Result<(), Errno> {
        if privileged {
            *self = Self {
                real: id,
                effective: id,
                saved: id,
                fs: id,
            };
        } else if id == self.real || id == self.saved {
            self.effective = id;
            self.fs = id;
        } else {
            return Err(Errno::PERM);
        }
        Ok(())
    }

    /// `setreuid(2)`.
    pub(super) fn set_re(
        &mut self,
        real: u32,
        effective: u32,
        privileged: bool,
    ) -> Result<(), Errno> {
        let old = *self;
        if !privileged
            && ((real != KEEP && real != old.real && real != old.effective)
                || (effective != KEEP && !old.has(effective)))
        {
            return Err(Errno::PERM);
        }
        if real != KEEP {
            self.real = real;
        }
        if effective != KEEP {
            self.effective = effective;
        }
        if real != KEEP || (effective != KEEP && effective != old.real) {
            self.saved = self.effective;
        }
        self.fs = self.effective;
        Ok(())
    }

    /// `setresuid(2)`.
    pub(super) fn set_res(&mut self, ids: [u32; 3], privileged: bool) -> Result<(), Errno> {
        let old = *self;
        if !privileged && ids.iter().any(|id| *id != KEEP && !old.has(*id)) {
            return Err(Errno::PERM);
        }
        if ids[0] != KEEP {
            self.real = ids[0];
        }
        if ids[1] != KEEP {
            self.effective = ids[1];
        }
        if ids[2] != KEEP {
            self.saved = ids[2];
        }
        self.fs = self.effective;
        Ok(())
    }

    /// `setfsuid(2)`, which answers the old one whatever it does.
    pub(super) fn set_fs(&mut self, id: u32, privileged: bool) -> u32 {
        let old = self.fs;
        if id != KEEP && (privileged || self.has(id) || id == self.fs) {
            self.fs = id;
        }
        old
    }

    /// What running a program does: the effective id is the program's owner
    /// if it is set-ID, and the saved and file-system ids follow it.
    fn after_exec(&mut self, set: Option<u32>) {
        if let Some(id) = set {
            self.effective = id;
        }
        self.saved = self.effective;
        self.fs = self.effective;
    }
}

impl Capabilities {
    /// Root's in a namespace of its own, as the sandbox starts its
    /// programs: everything effective and permitted, nothing inheritable.
    const ROOT: Self = Self {
        effective: u64::MAX,
        permitted: u64::MAX,
        inheritable: 0,
        ambient: 0,
        bounding: u64::MAX,
    };

    /// A thread's, as the kernel holds them (proc(5): `CapInh`, `CapPrm`,
    /// `CapEff`, `CapBnd`, `CapAmb`) -- the truth for a thread whose ids the
    /// answers never changed.
    fn of(tid: u32) -> Option<Self> {
        let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
        Self::from_status(&status)
    }

    fn from_status(status: &str) -> Option<Self> {
        let field = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
        };
        Some(Self {
            effective: field("CapEff:")?,
            permitted: field("CapPrm:")?,
            inheritable: field("CapInh:")?,
            ambient: field("CapAmb:").unwrap_or(0),
            bounding: field("CapBnd:")?,
        })
    }

    fn holds(&self, capability: u32) -> bool {
        self.effective & 1 << capability != 0
    }
}

impl FileCapabilities {
    fn read(value: &[u8]) -> Option<Self> {
        let word = |at: usize| {
            value.get(at..at + 4).map(|bytes| {
                u64::from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            })
        };
        let magic = word(0)?;
        let effective = magic & 1 != 0;
        match (magic & 0xff00_0000, value.len()) {
            (0x0100_0000, 12) => Some(Self {
                permitted: word(4)?,
                inheritable: word(8)?,
                effective,
            }),
            (0x0200_0000, 20) => Some(Self {
                permitted: word(4)? | word(12)? << 32,
                inheritable: word(8)? | word(16)? << 32,
                effective,
            }),
            _ => None,
        }
    }
}

impl Credentials {
    /// Root as the sandbox starts it, with its capabilities written down.
    #[cfg(test)]
    fn root() -> Self {
        Self {
            caps: Some(Capabilities::ROOT),
            ..Self::default()
        }
    }

    /// Its capabilities, as the kernel holds them where the answers never
    /// changed them.
    pub(super) fn materialise(&mut self, tid: u32) {
        if self.caps.is_none() {
            self.caps = Some(Capabilities::of(tid).unwrap_or(Capabilities::ROOT));
        }
    }

    fn capabilities(&self) -> Capabilities {
        self.caps.unwrap_or(Capabilities::ROOT)
    }

    /// Holds a capability in its effective set.
    pub(super) fn holds(&self, capability: u32) -> bool {
        self.capabilities().holds(capability)
    }

    /// Belongs to a group: its own, or one of its supplementary ones.
    pub(super) fn in_group(&self, gid: u32) -> bool {
        gid == self.gid.fs
            || self
                .groups
                .as_ref()
                .is_some_and(|groups| groups.contains(&gid))
    }

    /// What the kernel does to capabilities when user ids change by
    /// `setuid`, `setreuid` or `setresuid` (capabilities(7), "Effect of
    /// user ID changes on capabilities").
    pub(super) fn after_switching(&mut self, old: Ids) {
        if self.secure & SECBIT_NO_SETUID_FIXUP != 0 {
            return;
        }
        let mut caps = self.capabilities();
        let was_root = old.real == 0 || old.effective == 0 || old.saved == 0;
        let is_root = self.uid.real == 0 || self.uid.effective == 0 || self.uid.saved == 0;
        if was_root && !is_root {
            if self.secure & SECBIT_KEEP_CAPS == 0 {
                caps.permitted = 0;
                caps.effective = 0;
            }
            caps.ambient = 0;
        }
        if old.effective == 0 && self.uid.effective != 0 {
            caps.effective = 0;
        }
        if old.effective != 0 && self.uid.effective == 0 {
            caps.effective = caps.permitted;
        }
        self.caps = Some(caps);
    }

    /// And when only the file-system user id changes (`setfsuid`).
    pub(super) fn after_switching_fs(&mut self, old: u32) {
        if self.secure & SECBIT_NO_SETUID_FIXUP != 0 {
            return;
        }
        let mut caps = self.capabilities();
        if old == 0 && self.uid.fs != 0 {
            caps.effective &= !CAP_FS_MASK;
        }
        if old != 0 && self.uid.fs == 0 {
            caps.effective |= caps.permitted & CAP_FS_MASK;
        }
        self.caps = Some(caps);
    }

    /// What running a program does (capabilities(7), "Transformation of
    /// capabilities during `execve()`" and "Capabilities and execution of
    /// programs by root"; prctl(2), `PR_SET_NO_NEW_PRIVS`): a set-ID
    /// program's owner becomes the effective id, and the capabilities are
    /// worked out from the thread's and the file's.
    ///
    /// # Errors
    ///
    /// `EPERM` where the kernel refuses the program: one whose capabilities
    /// are to be effective at once, which would not get all it is given.
    fn after_exec(&mut self, grants: &Grants) -> Result<(), Errno> {
        let caps = self.capabilities();
        if let Some(file) = grants.file
            && file.effective
            && file.permitted
                & !((caps.bounding & file.permitted) | (caps.inheritable & file.inheritable))
                != 0
        {
            return Err(Errno::PERM);
        }
        self.uid.after_exec(grants.set_uid);
        self.gid.after_exec(grants.set_gid);
        let (mut permitted_file, mut inheritable_file, mut effective_file) =
            grants.file.map_or((0, 0, false), |file| {
                (file.permitted, file.inheritable, file.effective)
            });
        if self.secure & SECBIT_NOROOT == 0 {
            // A set-user-ID-root program with capabilities of its own, run
            // by somebody else, is given those and no more.
            let exception =
                grants.file.is_some() && grants.set_uid == Some(0) && self.uid.real != 0;
            if !exception && (self.uid.real == 0 || self.uid.effective == 0) {
                permitted_file = u64::MAX;
                inheritable_file = u64::MAX;
            }
            if !exception && self.uid.effective == 0 {
                effective_file = true;
            }
        }
        let privileged_file =
            grants.file.is_some() || grants.set_uid.is_some() || grants.set_gid.is_some();
        let mut permitted =
            (caps.inheritable & inheritable_file) | (permitted_file & caps.bounding);
        if self.no_new_privs
            && (self.uid.effective != self.uid.real
                || self.gid.effective != self.gid.real
                || permitted & !caps.permitted != 0)
        {
            self.uid.effective = self.uid.real;
            self.gid.effective = self.gid.real;
            permitted &= caps.permitted;
        }
        self.uid.saved = self.uid.effective;
        self.uid.fs = self.uid.effective;
        self.gid.saved = self.gid.effective;
        self.gid.fs = self.gid.effective;
        let ambient = if privileged_file { 0 } else { caps.ambient };
        let permitted = permitted | ambient;
        self.caps = Some(Capabilities {
            effective: if effective_file { permitted } else { ambient },
            permitted,
            inheritable: caps.inheritable,
            ambient,
            bounding: caps.bounding,
        });
        self.secure &= !SECBIT_KEEP_CAPS;
        Ok(())
    }
}

impl Answering {
    /// Who a thread is: what it switched to, or what the thread or process it
    /// came from was when it came.
    pub(super) fn credentials(&mut self, tid: u32) -> Credentials {
        // Nobody switched: everybody is root, and nothing need be read.
        if self.who.is_empty() {
            return Credentials::default();
        }
        let started = started_of(tid);
        if let Some((when, credentials)) = self.who.get(&tid)
            && *when == started
        {
            return credentials.clone();
        }
        let mut from = tid;
        let mut found = Credentials::default();
        // A thread is its process's; a process is its parent's until it
        // switches. Whoever switched wrote down what it had started before
        // ([`Self::hand_down`]), so the nearest one written down is the one.
        for _ in 0..64 {
            let Some(next) = origin(from) else { break };
            if next == 0 || next == from {
                break;
            }
            if self.execs.contains_key(&next) {
                self.check_exec(next);
            }
            if let Some((when, credentials)) = self.who.get(&next)
                && *when == started_of(next)
            {
                found = credentials.clone();
                break;
            }
            from = next;
        }
        // Kept: what it inherited does not change when the one it inherited
        // from switches later, and it may outlive it.
        self.who.insert(tid, (started, found.clone()));
        found
    }

    /// `getsockopt(SO_PEERCRED)`: the other end of the socket as it is now --
    /// who it was when it connected, unless it switched since -- with its
    /// ids as the answers give them, not the kernel's one. Root everywhere,
    /// nobody having switched, is the kernel's own answer.
    pub(super) fn peer(
        &mut self,
        asked: &Asked<'_>,
        socket: i32,
        value: u64,
        length: u64,
    ) -> Result<Answer, Errno> {
        let theirs = asked.base(socket)?;
        // Through nix, whose `ucred` takes the pid 0 the kernel gives a
        // socket without a peer (rustix's would be undefined behaviour).
        // A socket the kernel has an error for, or no peer of, it answers.
        let Ok(found) =
            nix::sys::socket::getsockopt(&theirs, nix::sys::socket::sockopt::PeerCredentials)
        else {
            return Ok(Answer::Continue);
        };
        let Some(peer) = u32::try_from(found.pid()).ok().filter(|pid| *pid != 0) else {
            return Ok(Answer::Continue);
        };
        let who = self.credentials(peer);
        if who == Credentials::default() {
            return Ok(Answer::Continue);
        }
        // `struct ucred` as the asker's PID namespace numbers the peer.
        let pid = own_ids(peer).map_or(0, |(process, _)| process);
        let mut ucred = Vec::with_capacity(12);
        ucred.extend_from_slice(&pid.to_ne_bytes());
        ucred.extend_from_slice(&who.uid.effective.to_ne_bytes());
        ucred.extend_from_slice(&who.gid.effective.to_ne_bytes());
        // As much of it as there is room for, and the room it took, as the
        // kernel gives it (`sk_getsockopt`).
        let room = asked.bytes(length, 4)?;
        let room = i32::from_ne_bytes([room[0], room[1], room[2], room[3]]);
        let room = usize::try_from(room).map_err(|_| Errno::INVAL)?;
        let taken = room.min(ucred.len());
        asked.put(value, &ucred[..taken])?;
        asked.put(length, &u32::try_from(taken).unwrap_or(12).to_ne_bytes())?;
        Ok(Answer::Value(0))
    }

    /// What a thread is from now on.
    fn remember(&mut self, tid: u32, credentials: Credentials) {
        // Root with the kernel's own capabilities is what everybody is
        // while nobody has been anybody else: nothing to write down.
        let plain = Credentials {
            caps: None,
            ..credentials.clone()
        } == Credentials::default()
            && credentials
                .caps
                .is_none_or(|caps| Some(caps) == Capabilities::of(tid));
        if self.who.is_empty() && plain {
            return;
        }
        self.who.insert(tid, (started_of(tid), credentials));
    }

    /// Before a process changes who it is, or ends: what it started so far
    /// is what it was, and is written down as such -- a process started
    /// before its parent switched did not switch, and one whose parent is gone
    /// cannot be traced back to it.
    ///
    /// Root's too, before the first switch of all: a child that is root
    /// stays root when its parent becomes somebody else.
    pub(super) fn hand_down(&mut self, tid: u32, what: &Credentials) {
        let process = tgid_of(tid).unwrap_or(tid);
        for child in children(process) {
            let started = started_of(child);
            // Kept where it is the child's own already -- it switched, or
            // asked -- and written over where the id was somebody else's.
            if self
                .who
                .get(&child)
                .is_none_or(|(when, _)| *when != started)
            {
                self.who.insert(child, (started, what.clone()));
            }
        }
    }

    /// A thread is somebody else from now on: what it started so far keeps
    /// what it was, and the change is counted.
    pub(super) fn change(&mut self, tid: u32, old: &Credentials, new: Credentials) {
        if *old == new {
            return;
        }
        self.hand_down(tid, old);
        if new.uid != Ids::default() {
            *self
                .report
                .switched
                .entry(format!("{} as {}", comm(tid), new.uid.effective))
                .or_default() += 1;
        }
        self.remember(tid, new);
    }

    /// The `prctl` options that change capabilities or what running a
    /// program may grant (prctl(2), capabilities(7)). The kernel applies
    /// each to the process as well: it is root to the kernel and allowed
    /// everything the answer allows.
    pub(super) fn prctl(&mut self, tid: u32, a: [u64; 6]) -> Result<Answer, Errno> {
        let mut old = self.credentials(tid);
        let mut new = old.clone();
        match a[0] {
            PR_GET_KEEPCAPS | PR_GET_SECUREBITS => {
                // Nobody switched: the kernel's own answer is everybody's.
                if old == Credentials::default() {
                    return Ok(Answer::Continue);
                }
                let secure = old.secure;
                return Ok(Answer::Value(i64::from(if a[0] == PR_GET_KEEPCAPS {
                    u32::from(secure & SECBIT_KEEP_CAPS != 0)
                } else {
                    secure
                })));
            }
            PR_SET_KEEPCAPS => {
                // The kernel says whether the value is one it takes.
                if a[1] > 1 {
                    return Ok(Answer::Continue);
                }
                if old.secure & SECBIT_KEEP_CAPS_LOCKED != 0 {
                    return Err(Errno::PERM);
                }
                if a[1] == 1 {
                    new.secure |= SECBIT_KEEP_CAPS;
                } else {
                    new.secure &= !SECBIT_KEEP_CAPS;
                }
            }
            PR_SET_SECUREBITS => {
                old.materialise(tid);
                new.materialise(tid);
                let wanted = u32::try_from(a[1]).map_err(|_| Errno::INVAL)?;
                // Bits newer than the kernel this was reviewed against
                // (Linux 6.14's SECBIT_EXEC_*) are refused as 6.12 refuses
                // a bit it does not have (`cap_task_prctl`): EPERM.
                if wanted & !SECBITS_ALL != 0 {
                    return Err(Errno::PERM);
                }
                // A locked bit stays as it is, a lock stays on, and only the
                // bits there are (prctl(2): EPERM).
                let locked = old.secure & SECBITS_LOCKS;
                let changed_locked = (wanted ^ old.secure) & (locked >> 1);
                if changed_locked != 0 || locked & !wanted != 0 || !old.holds(CAP_SETPCAP) {
                    return Err(Errno::PERM);
                }
                new.secure = wanted;
            }
            PR_SET_NO_NEW_PRIVS => {
                if a[1] != 1 || a[2] != 0 || a[3] != 0 || a[4] != 0 {
                    return Ok(Answer::Continue);
                }
                new.no_new_privs = true;
            }
            PR_CAPBSET_DROP => {
                // Nobody's capabilities changed by an answer: the kernel's
                // are the truth, and it decides.
                if old.caps.is_none() {
                    return Ok(Answer::Continue);
                }
                let Some(bit) = capability_bit(a[1]) else {
                    return Ok(Answer::Continue);
                };
                if !old.holds(CAP_SETPCAP) {
                    return Err(Errno::PERM);
                }
                let mut caps = new.capabilities();
                caps.bounding &= !bit;
                new.caps = Some(caps);
            }
            PR_CAP_AMBIENT => {
                if old.caps.is_none() {
                    return Ok(Answer::Continue);
                }
                let mut caps = new.capabilities();
                match a[1] {
                    AMBIENT_CLEAR_ALL => caps.ambient = 0,
                    AMBIENT_IS_SET | AMBIENT_RAISE | AMBIENT_LOWER => {
                        let Some(bit) = capability_bit(a[2]) else {
                            return Ok(Answer::Continue);
                        };
                        match a[1] {
                            AMBIENT_IS_SET => {
                                return Ok(Answer::Value(i64::from(caps.ambient & bit != 0)));
                            }
                            AMBIENT_RAISE => {
                                if caps.permitted & caps.inheritable & bit == 0
                                    || old.secure & SECBIT_NO_CAP_AMBIENT_RAISE != 0
                                {
                                    return Err(Errno::PERM);
                                }
                                caps.ambient |= bit;
                            }
                            _ => caps.ambient &= !bit,
                        }
                    }
                    _ => return Ok(Answer::Continue),
                }
                new.caps = Some(caps);
            }
            _ => return Ok(Answer::Continue),
        }
        self.change(tid, &old, new);
        Ok(Answer::Continue)
    }

    /// `capset(2)`, for a thread whose capabilities an answer changed: held
    /// to the kernel's rules (capabilities(7), "Programmatically adjusting
    /// capability sets"), and then applied by the kernel too. One whose
    /// capabilities no answer changed is the kernel's alone.
    pub(super) fn capset(
        &mut self,
        asked: &Asked<'_>,
        header: u64,
        data: u64,
    ) -> Result<Answer, Errno> {
        let tid = asked.request.pid;
        let old = self.credentials(tid);
        let Some(caps) = old.caps else {
            return Ok(Answer::Continue);
        };
        let Some((words, own)) = asked.capability_header(header, tid)? else {
            return Ok(Answer::Continue);
        };
        if !own {
            return Ok(Answer::Continue);
        }
        let read = asked.bytes(data, words * 12)?;
        let word = |at: usize| {
            u64::from(u32::from_ne_bytes([
                read[at],
                read[at + 1],
                read[at + 2],
                read[at + 3],
            ]))
        };
        let set = |index: usize| {
            (0..words).fold(0, |all, struct_at| {
                all | word(struct_at * 12 + index * 4) << (32 * struct_at)
            })
        };
        let (effective, permitted, inheritable) = (set(0), set(1), set(2));
        let inheritable_allowed = if caps.holds(CAP_SETPCAP) {
            caps.inheritable | caps.bounding
        } else {
            caps.inheritable | caps.permitted
        };
        if inheritable & !inheritable_allowed != 0
            || inheritable & !(caps.inheritable | caps.bounding) != 0
            || permitted & !caps.permitted != 0
            || effective & !permitted != 0
        {
            return Err(Errno::PERM);
        }
        let mut new = old.clone();
        new.caps = Some(Capabilities {
            effective,
            permitted,
            inheritable,
            ambient: caps.ambient & permitted & inheritable,
            bounding: caps.bounding,
        });
        self.change(tid, &old, new);
        Ok(Answer::Continue)
    }

    /// `capget(2)` of itself, for a thread whose capabilities an answer
    /// changed: what it holds as the answers keep it. Everybody else's is
    /// the kernel's.
    pub(super) fn capget(
        &mut self,
        asked: &Asked<'_>,
        header: u64,
        data: u64,
    ) -> Result<Answer, Errno> {
        let tid = asked.request.pid;
        let Some(caps) = self.credentials(tid).caps else {
            return Ok(Answer::Continue);
        };
        let Some((words, own)) = asked.capability_header(header, tid)? else {
            return Ok(Answer::Continue);
        };
        if !own || data == 0 {
            return Ok(Answer::Continue);
        }
        let mut written = Vec::with_capacity(words * 12);
        for at in 0..words {
            for set in [caps.effective, caps.permitted, caps.inheritable] {
                let word =
                    u32::try_from(set >> (32 * at) & u64::from(u32::MAX)).unwrap_or(u32::MAX);
                written.extend_from_slice(&word.to_ne_bytes());
            }
        }
        asked.put(data, &written)?;
        Ok(Answer::Value(0))
    }

    /// `execve(2)`: a set-user-ID or set-group-ID program makes whoever runs
    /// it its owner in effect -- its owner as written down, which the kernel
    /// cannot see -- and running anything changes capabilities.
    pub(super) fn exec(&mut self, asked: &Asked<'_>, dirfd: i32, path: u64, flags: u64) -> Answer {
        let tid = asked.request.pid;
        let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
        // Not found, or not a program: the kernel says so.
        let Ok(program) = asked.object(dirfd, Some(path), follow, flags & AT_EMPTY_PATH != 0)
        else {
            return Answer::Continue;
        };
        let grants = grants_of(&program);
        // Nobody is anybody else, and the program makes nobody so: the
        // kernel works out the same, capabilities and all.
        if self.who.is_empty()
            && grants.set_uid.unwrap_or(0) == 0
            && grants.set_gid.unwrap_or(0) == 0
        {
            return Answer::Continue;
        }
        let mut old = self.credentials(tid);
        old.materialise(tid);
        let mut new = old.clone();
        if let Err(refused) = new.after_exec(&grants) {
            return Answer::Failed(refused);
        }
        if old == new {
            return Answer::Continue;
        }
        // Taken as run: whoever asks before the thread does again asks a
        // process running it. Undone once the thread asks again and is
        // still running what it was ([`Self::check_exec`]).
        let program = rustix::fs::statx(&program, "", AtFlags::EMPTY_PATH, StatxFlags::INO)
            .map_or_default(|found| identity(&found));
        // A thread that is not its process's first becomes it.
        if let Some(process) = tgid_of(tid)
            && process != tid
        {
            let leader = self.credentials(process);
            self.execs.insert(
                process,
                Running {
                    old: leader,
                    started: started_of(process),
                    before: running(process),
                    program,
                },
            );
            self.remember(process, new.clone());
        }
        // Those whose threads are gone, which nobody will ask about again.
        if self.execs.len() >= EXECS_KEPT {
            self.execs
                .retain(|tid, running| started_of(*tid) == running.started);
        }
        self.execs.insert(
            tid,
            Running {
                old: old.clone(),
                started: started_of(tid),
                before: running(tid),
                program,
            },
        );
        self.change(tid, &old, new);
        Answer::Continue
    }

    /// A thread that asked to run a program, asking again or asked about:
    /// if it still runs what it ran before, the program never ran, and it is
    /// who it was.
    pub(super) fn check_exec(&mut self, tid: u32) {
        let Some(asked) = self.execs.remove(&tid) else {
            return;
        };
        // Another thread with the id of one that ran a program and is gone,
        // as a thread that is not its process's first is once its program
        // runs.
        if started_of(tid) != asked.started {
            return;
        }
        let now = running(tid);
        if now.is_some() && now == asked.before && now != Some(asked.program) {
            self.who.insert(tid, (asked.started, asked.old));
        }
    }
}

/// What running a program grants (execve(2)): its owner's ids if it is
/// set-user-ID or set-group-ID, and the capabilities written on it -- none
/// of either from a file system mounted `nosuid`, or for a script, which
/// runs as its interpreter does.
fn grants_of(program: &OwnedFd) -> Grants {
    let Ok(found) = rustix::fs::statx(program, "", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS)
    else {
        return Grants::default();
    };
    let mode = u32::from(found.stx_mode);
    if mode & S_IFMT != S_IFREG
        || rustix::fs::fstatvfs(program).is_ok_and(|mounted| {
            mounted
                .f_flag
                .contains(rustix::fs::StatVfsMountFlags::NOSUID)
        })
    {
        return Grants::default();
    }
    let place = format!("/proc/self/fd/{}", program.as_raw_fd());
    let mut start = [0u8; 2];
    if File::open(&place)
        .and_then(|file| file.read_exact_at(&mut start, 0))
        .is_ok()
        && &start == b"#!"
    {
        return Grants::default();
    }
    let set_uid = mode & S_ISUID != 0;
    // Set-group-ID without group execution marks mandatory locking, not a
    // program to run as its group.
    let set_gid = mode & S_ISGID != 0 && mode & S_IXGRP != 0;
    let (uid, gid) = if set_uid || set_gid {
        owner_of(&place).unwrap_or((0, 0))
    } else {
        (0, 0)
    };
    let mut value = [0u8; 24];
    let file = rustix::fs::fgetxattr(program, "security.capability", &mut value)
        .ok()
        .and_then(|length| FileCapabilities::read(&value[..length]));
    Grants {
        set_uid: set_uid.then_some(uid),
        set_gid: set_gid.then_some(gid),
        file,
    }
}

/// What a thread runs now, as the file it is.
fn running(tid: u32) -> Option<(u64, u64)> {
    rustix::fs::statx(
        CWD,
        format!("/proc/{tid}/exe"),
        AtFlags::empty(),
        StatxFlags::INO,
    )
    .ok()
    .map(|found| identity(&found))
}

/// A capability's bit, if the kernel has a capability of that number
/// (capabilities(7): `/proc/sys/kernel/cap_last_cap`).
fn capability_bit(number: u64) -> Option<u64> {
    static LAST: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let last = *LAST.get_or_init(|| {
        std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
            .ok()
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(40)
    });
    (number <= last && number < 64).then(|| 1 << number)
}

#[cfg(test)]
mod tests {
    use rustix::io::Errno;

    use crate::sandbox::owners::{
        CAP_CHOWN, CAP_SETUID, Capabilities, Credentials, FileCapabilities, Grants, Ids, KEEP,
        SECBIT_KEEP_CAPS, SECBIT_NO_SETUID_FIXUP, SECBIT_NOROOT,
    };

    /// `setuid` as root gives up root for good; as anybody else it only
    /// moves between what the process has.
    #[test]
    fn switching_users_as_the_kernel_does() {
        let mut ids = Ids::default();
        ids.set(42, true).expect("root may");
        assert_eq!(
            (ids.real, ids.effective, ids.saved, ids.fs),
            (42, 42, 42, 42)
        );
        assert!(ids.set(0, false).is_err(), "and cannot come back");

        // seteuid(42) as root -- setresuid(-1, 42, -1), as glibc has it --
        // keeps the saved id, so it can come back.
        let mut ids = Ids::default();
        ids.set_res([KEEP, 42, KEEP], true).expect("root may");
        assert_eq!((ids.real, ids.effective, ids.saved), (0, 42, 0));
        ids.set_res([KEEP, 0, KEEP], false)
            .expect("back to what it saved");
        assert_eq!(ids.effective, 0);

        // setreuid(-1, 42) is another matter: an effective id other than the
        // real one is saved too.
        let mut ids = Ids::default();
        ids.set_re(KEEP, 42, true).expect("root may");
        assert_eq!((ids.real, ids.effective, ids.saved), (0, 42, 42));

        // A real id changed makes the saved one the effective one.
        let mut ids = Ids::default();
        ids.set_re(42, 43, true).expect("root may");
        assert_eq!((ids.real, ids.effective, ids.saved), (42, 43, 43));
    }

    /// Giving up root takes the capabilities with it unless they are kept,
    /// and taking it back gives them back only if they were.
    #[test]
    fn capabilities_follow_the_user() {
        let permitted = |who: &Credentials| who.capabilities().permitted != 0;
        // Root giving up every root id: nothing permitted, nothing held.
        let mut gone = Credentials::root();
        let old = gone.uid;
        gone.uid.set(42, true).expect("root may");
        gone.after_switching(old);
        assert!(!permitted(&gone) && !gone.holds(CAP_SETUID));

        // With SECBIT_KEEP_CAPS: permitted still, but not effective, and the
        // ambient set goes all the same.
        let mut kept = Credentials {
            secure: SECBIT_KEEP_CAPS,
            caps: Some(Capabilities {
                ambient: 1 << CAP_CHOWN,
                inheritable: 1 << CAP_CHOWN,
                ..Capabilities::ROOT
            }),
            ..Credentials::default()
        };
        let old = kept.uid;
        kept.uid.set_res([42, 42, 42], true).expect("root may");
        kept.after_switching(old);
        assert!(
            permitted(&kept) && !kept.holds(CAP_SETUID),
            "permitted, not effective"
        );
        assert_eq!(kept.capabilities().ambient, 0);

        // Root only in the saved id: permitted, not effective, and effective
        // again as soon as the effective id is root.
        let mut back = Credentials::root();
        let old = back.uid;
        back.uid.set_res([KEEP, 42, KEEP], true).expect("root may");
        back.after_switching(old);
        assert!(permitted(&back) && !back.holds(CAP_SETUID));
        let old = back.uid;
        back.uid
            .set_res([KEEP, 0, KEEP], false)
            .expect("its saved id");
        back.after_switching(old);
        assert!(
            back.holds(CAP_SETUID),
            "root in effect again, with what it kept"
        );

        // The file-system id alone: the file-system capabilities go and come
        // back, and nothing else moves.
        let mut fs = Credentials::root();
        let before = fs.uid.set_fs(42, true);
        fs.after_switching_fs(before);
        assert!(!fs.holds(CAP_CHOWN) && fs.holds(CAP_SETUID));
        let before = fs.uid.set_fs(0, true);
        fs.after_switching_fs(before);
        assert!(fs.holds(CAP_CHOWN));

        // SECBIT_NO_SETUID_FIXUP: switching changes no capability.
        let mut fixed = Credentials {
            secure: SECBIT_NO_SETUID_FIXUP,
            ..Credentials::root()
        };
        let old = fixed.uid;
        fixed.uid.set(42, true).expect("root may");
        fixed.after_switching(old);
        assert!(fixed.holds(CAP_SETUID));
    }

    /// A set-user-ID program run by root makes it its owner in effect, with
    /// root's capabilities permitted but not held; one owned by root makes
    /// anybody root.
    #[test]
    fn running_a_set_id_program() {
        let set = |uid: Option<u32>, gid: Option<u32>| Grants {
            set_uid: uid,
            set_gid: gid,
            file: None,
        };
        let mut root = Credentials::root();
        root.after_exec(&set(Some(42), None)).expect("run");
        assert_eq!(
            (root.uid.real, root.uid.effective, root.uid.saved),
            (0, 42, 42)
        );
        assert!(root.capabilities().permitted != 0 && !root.holds(CAP_SETUID));

        let mut somebody = Credentials::root();
        somebody.uid.set(42, true).expect("root may");
        somebody.after_switching(Ids::default());
        somebody.after_exec(&set(Some(0), Some(5))).expect("run");
        assert_eq!((somebody.uid.effective, somebody.gid.effective), (0, 5));
        assert!(somebody.holds(CAP_SETUID));

        let mut plain = Credentials::root();
        plain.uid.set(42, true).expect("root may");
        plain.secure = SECBIT_KEEP_CAPS;
        plain.after_exec(&Grants::default()).expect("run");
        assert!(
            plain.capabilities().permitted == 0 && plain.secure & SECBIT_KEEP_CAPS == 0,
            "nothing kept past a program"
        );

        // No new privileges: a set-ID program runs as whoever ran it.
        let mut promised = Credentials::root();
        promised.uid.set(42, true).expect("root may");
        promised.after_switching(Ids::default());
        promised.no_new_privs = true;
        promised.after_exec(&set(Some(0), None)).expect("run");
        assert_eq!(promised.uid.effective, 42);
        assert!(!promised.holds(CAP_SETUID));
    }

    /// File capabilities, as capabilities(7) works them out: somebody who is
    /// not root gets what the file permits, within the bounding set; the
    /// ambient set survives a plain program and not a privileged one; and a
    /// program that is to hold its capabilities at once is refused where it
    /// would not get them all.
    #[test]
    fn a_program_s_capabilities() {
        const RAW: u32 = 13;
        let raw = FileCapabilities {
            permitted: 1 << RAW,
            inheritable: 0,
            effective: true,
        };
        let with = |file| Grants {
            set_uid: None,
            set_gid: None,
            file: Some(file),
        };
        let mut somebody = Credentials::root();
        somebody.uid.set(42, true).expect("root may");
        somebody.after_switching(Ids::default());
        somebody.after_exec(&with(raw)).expect("run");
        let caps = somebody.capabilities();
        assert_eq!((caps.permitted, caps.effective), (1 << RAW, 1 << RAW));

        // Outside the bounding set: the kernel refuses to run it.
        let mut bounded = Credentials::root();
        bounded.uid.set(42, true).expect("root may");
        bounded.after_switching(Ids::default());
        bounded.caps = Some(Capabilities {
            bounding: !(1 << RAW),
            ..bounded.capabilities()
        });
        assert_eq!(bounded.after_exec(&with(raw)), Err(Errno::PERM));

        // The ambient set, through a plain program and not a capable one.
        let ambient = |who: &mut Credentials| {
            who.caps = Some(Capabilities {
                permitted: 1 << CAP_CHOWN,
                inheritable: 1 << CAP_CHOWN,
                ambient: 1 << CAP_CHOWN,
                effective: 0,
                bounding: u64::MAX,
            });
        };
        let mut plain = Credentials::root();
        plain.uid.set(42, true).expect("root may");
        ambient(&mut plain);
        plain.after_exec(&Grants::default()).expect("run");
        assert!(plain.holds(CAP_CHOWN), "the ambient set is held");
        let mut capable = Credentials::root();
        capable.uid.set(42, true).expect("root may");
        ambient(&mut capable);
        capable.after_exec(&with(raw)).expect("run");
        assert!(!capable.holds(CAP_CHOWN) && capable.holds(RAW));

        // Root: everything within the bounding set, the file's sets aside.
        let mut root = Credentials::root();
        root.after_exec(&with(raw)).expect("run");
        assert!(root.holds(CAP_SETUID) && root.holds(RAW));
        // SECBIT_NOROOT: root is given what the file says, like anybody.
        let mut noroot = Credentials {
            secure: SECBIT_NOROOT,
            ..Credentials::root()
        };
        noroot.after_exec(&Grants::default()).expect("run");
        assert_eq!(noroot.capabilities().permitted, 0);
    }

    #[test]
    fn a_file_s_capabilities_are_read_as_setcap_writes_them() {
        // `setcap cap_net_raw+ep`, revision 2.
        let two = [
            1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(
            FileCapabilities::read(&two),
            Some(FileCapabilities {
                permitted: 1 << 13,
                inheritable: 0,
                effective: true
            })
        );
        // Revision 1, 32 bits, without the effective flag.
        let one = [0, 0, 0, 1, 1, 0, 0, 0, 2, 0, 0, 0];
        assert_eq!(
            FileCapabilities::read(&one),
            Some(FileCapabilities {
                permitted: 1,
                inheritable: 2,
                effective: false
            })
        );
        // Revision 3, for another namespace's root, and nonsense: nothing.
        let mut three = [0u8; 24];
        three[3] = 3;
        assert_eq!(FileCapabilities::read(&three), None);
        assert_eq!(FileCapabilities::read(&two[..19]), None);
    }

    #[test]
    fn a_thread_s_capabilities_are_the_kernel_s_until_an_answer_changes_them() {
        let status = "Name:\tx\nCapInh:\t0000000000000000\nCapPrm:\t000001ffffffffff\n\
                      CapEff:\t000001ffffffffff\nCapBnd:\t000001ffffffffff\n\
                      CapAmb:\t0000000000000000\n";
        let caps = Capabilities::from_status(status).expect("read");
        assert_eq!(caps.permitted, 0x01ff_ffff_ffff);
        assert!(Capabilities::from_status("Name:\tx\n").is_none());
        // This thread's own, as the kernel says them.
        let own = Capabilities::of(std::process::id()).expect("this thread's");
        assert_eq!(
            own.bounding & 1,
            1,
            "CAP_CHOWN is in every bounding set here"
        );
        let mut plain = Credentials::default();
        assert_eq!(plain.caps, None);
        plain.materialise(std::process::id());
        assert_eq!(plain.caps, Some(own));
        assert_eq!(super::capability_bit(0), Some(1));
        assert_eq!(super::capability_bit(64), None);
    }
}
