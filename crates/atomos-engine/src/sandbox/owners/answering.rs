// SPDX-License-Identifier: Apache-2.0

//! The answering thread: it serves the listener, holds a question until its
//! asker's start has settled, and answers each call by its family.

use std::collections::{BTreeMap, HashMap};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::sync::mpsc;

use libseccomp::{ScmpFd, ScmpNotifReq, ScmpNotifResp, ScmpNotifRespFlags, ScmpSyscall};
use rustix::fs::{Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use super::asked::follows;
use super::changing::{acl_refused, only_the_mode};
use super::filter::{answerable, flags_refused};
use super::processes::{Calling, in_call, pidfd_process, started_of, status_field, tgid_of};
use super::{
    ACLS, AT_EMPTY_PATH, AT_FDCWD, AT_SYMLINK_NOFOLLOW, ATTRIBUTE, Answer, Answering, Asked,
    ByPath, CAP_SETGID, CAP_SETUID, Credentials, FAILING_TOLERATED, FAILURES_TOLERATED, Failing,
    Home, KEEP, O_CREAT, OPEN_HOW_SIZE, Report, by_whom, in_the_tree, readlink,
};

impl Failing {
    fn failed(&mut self, why: &str) {
        let (since, count) = self.0.get_or_insert_with(|| (std::time::Instant::now(), 0));
        *count += 1;
        if *count >= FAILURES_TOLERATED && since.elapsed() >= FAILING_TOLERATED {
            // Ends the programs' process, and with it every program: the
            // build fails, and the build that started it says why.
            crate::sandbox::notice(&format!("the owners thread cannot answer: {why}"));
            std::process::abort();
        }
    }
}

impl Answering {
    /// The answering thread before it serves: the table it was handed,
    /// the root it stands in, and the calls it answers by their numbers.
    pub(super) fn new(by_path: ByPath, home: Home) -> Self {
        let mut names = BTreeMap::new();
        for name in answerable() {
            if let Ok(call) = ScmpSyscall::from_name(name) {
                names.insert(i32::from(call), name);
            }
        }
        Self {
            report: Report {
                by_path,
                ..Report::default()
            },
            names,
            home,
            who: HashMap::new(),
            pending: Vec::new(),
            forking: Vec::new(),
            held: Vec::new(),
            moving: Vec::new(),
            execs: HashMap::new(),
        }
    }

    /// Answer the questions of every listener `added` hands it, for as long
    /// as one is left or `woken` may still tell it something: what it learned
    /// is sent to `report` when `woken` says the programs are finished.
    pub(super) fn serve(
        mut self,
        added: &mpsc::Receiver<OwnedFd>,
        woken: &OwnedFd,
        report: &mpsc::Sender<Report>,
    ) {
        use rustix::event::{PollFd, PollFlags, poll};
        // A working directory of this thread's own, in its descriptors
        // ([`Home::place`]); where it cannot have one, every place is named
        // in full.
        // From here a relative path this thread opens is one of its own
        // descriptors: every other path it names is absolute.
        self.home.in_descriptors = nix::sched::unshare(nix::sched::CloneFlags::CLONE_FS).is_ok()
            && rustix::process::chdir("/proc/self/fd").is_ok();
        let mut listeners: Vec<OwnedFd> = Vec::new();
        // Until the other end is gone, after which there is nothing more to
        // be told, only programs to answer.
        let mut told = true;
        let mut failing = Failing::default();
        loop {
            while let Ok(listener) = added.try_recv() {
                listeners.push(listener);
            }
            if !told && listeners.is_empty() {
                return;
            }
            let mut fds: Vec<PollFd<'_>> = Vec::with_capacity(listeners.len() + 1);
            // Left out once closed: a closed pipe is a hang-up at every
            // poll, asked for or not.
            if told {
                fds.push(PollFd::new(woken, PollFlags::IN));
            }
            for listener in &listeners {
                fds.push(PollFd::new(listener, PollFlags::IN));
            }
            // What is being made is written down as soon as it is there,
            // whether or not anybody asks about it.
            let wait = (!self.pending.is_empty()
                || !self.moving.is_empty()
                || !self.forking.is_empty()
                || !self.held.is_empty())
            .then_some(rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: 1_000_000,
            });
            match poll(&mut fds, wait.as_ref()) {
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                // The thread never ends while the process lives: the library
                // holds the listener too, so a program asking a thread that
                // is gone would wait for ever. The run is not to be trusted,
                // and says so when it ends.
                Err(error) => {
                    let why = format!("waiting for a question: {error}");
                    failing.failed(&why);
                    self.report.broken.get_or_insert(why);
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }
            }
            let events: Vec<PollFlags> = fds.iter().map(PollFd::revents).collect();
            drop(fds);
            self.settle(None);
            self.answer_held();
            let (wake, asking) = events.split_at(usize::from(told));
            if wake
                .first()
                .is_some_and(|wake| wake.intersects(PollFlags::IN | PollFlags::HUP))
            {
                let mut said = [0u8; 64];
                match rustix::io::read(woken, &mut said) {
                    Ok(0) | Err(_) => told = false,
                    Ok(length) => {
                        if said[..length].contains(&b'f') {
                            self.conclude();
                            let _ = report.send(std::mem::take(&mut self.report));
                        }
                    }
                }
            }
            let mut gone = Vec::new();
            for (index, revents) in asking.iter().enumerate() {
                if revents.contains(PollFlags::IN) {
                    let fd = listeners[index].as_raw_fd();
                    // A program that is gone before it was read has nothing
                    // to be answered.
                    let request = match ScmpNotifReq::receive(fd) {
                        Ok(request) => request,
                        Err(error) => {
                            failing.failed(&format!("reading a question: {error}"));
                            continue;
                        }
                    };
                    failing = Failing::default();
                    self.answer_or_hold(fd, request);
                } else if revents.intersects(PollFlags::HUP | PollFlags::ERR) {
                    gone.push(index);
                }
            }
            for index in gone.into_iter().rev() {
                listeners.swap_remove(index);
            }
        }
    }

    /// Whether a thread is of a child started beside its starter -- a new
    /// child of a parent one of whose children is starting one beside itself
    /// -- before that start is settled. Asked now, it would be answered as
    /// whoever its parent is rather than its starter: a child asking at once
    /// may ask before its starter's `clone` is through, and where the two
    /// bear one name nothing tells them apart until then. So it waits: its
    /// question is answered once the start is settled, at most
    /// [`FORK_FOLLOWED`] on. A child of the parent's own waits as long, and
    /// is answered as before.
    fn awaits_its_start(&self, tid: u32) -> bool {
        if self.forking.is_empty() {
            return false;
        }
        let process = tgid_of(tid).unwrap_or(tid);
        if self
            .who
            .get(&process)
            .is_some_and(|(when, _)| *when == started_of(process))
        {
            return false;
        }
        let Some(parent) = status_field(process, "PPid:") else {
            return false;
        };
        self.forking.iter().any(|item| {
            !item.found
                && item.process != process
                && item
                    .beside
                    .as_ref()
                    .is_some_and(|(of, known)| *of == parent && !known.contains(&process))
        })
    }

    /// The questions held for a start to settle, answered once it has.
    fn answer_held(&mut self) {
        for (fd, request) in std::mem::take(&mut self.held) {
            self.answer_or_hold(fd, request);
        }
    }

    /// A question answered now, or held while its asker waits for its start
    /// to settle ([`Self::awaits_its_start`]).
    fn answer_or_hold(&mut self, fd: ScmpFd, request: ScmpNotifReq) {
        if self.awaits_its_start(request.pid) {
            self.held.push((fd, request));
        } else {
            self.answer_guarded(fd, &request);
        }
    }

    /// Answer a question; one whose answering panicked is refused rather
    /// than left waiting, and the run is not to be trusted. (A release build
    /// aborts on a panic: the programs' process ends, and every program with
    /// it -- as loud.)
    fn answer_guarded(&mut self, fd: ScmpFd, request: &ScmpNotifReq) {
        let began = std::time::Instant::now();
        let handled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.handle(fd, request);
        }));
        if handled.is_err() {
            let _ = ScmpNotifResp::new_error(
                request.id,
                -Errno::NOSYS.raw_os_error(),
                ScmpNotifRespFlags::empty(),
            )
            .respond(fd);
            self.report.broken.get_or_insert_with(|| {
                format!(
                    "answering a program's call {} panicked",
                    request.data.syscall
                )
            });
        }
        self.report.nanos += began.elapsed().as_nanos();
    }

    /// Every program has ended: what they made is all there is.
    fn conclude(&mut self) {
        for item in std::mem::take(&mut self.pending) {
            if let Ok(made) = rustix::fs::openat(
                &item.parent,
                item.leaf.as_os_str(),
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                self.own_new(&made, item.owner);
            }
        }
    }

    /// Give what processes that are somebody else made to them, once it is
    /// there.
    ///
    /// `asking` is a thread asking something now: whatever it was making is
    /// made by then, or never will be.
    fn settle(&mut self, asking: Option<u32>) {
        if !self.moving.is_empty() {
            self.settle_moves(asking);
        }
        if !self.forking.is_empty() {
            self.settle_forks();
        }
        if self.pending.is_empty() {
            return;
        }
        for item in std::mem::take(&mut self.pending) {
            match rustix::fs::openat(
                &item.parent,
                item.leaf.as_os_str(),
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(made) => self.own_new(&made, item.owner),
                Err(_) if asking == Some(item.by) => {}
                // Not there yet: kept while the call that makes it may still
                // be going -- a thread let go on it reads as running until it
                // is through -- and dropped once the thread waits in another
                // call, or is gone. Never made, or gone again.
                Err(_) => match in_call(item.by) {
                    Calling::Running => self.pending.push(item),
                    Calling::Waiting(call) if call == i64::from(item.call) => {
                        self.pending.push(item);
                    }
                    Calling::Waiting(_) | Calling::Gone => {}
                },
            }
        }
    }

    fn handle(&mut self, listener: ScmpFd, request: &ScmpNotifReq) {
        let name = self
            .names
            .get(&i32::from(request.data.syscall))
            .copied()
            .unwrap_or("?");
        *self.report.answered.entry(name).or_default() += 1;
        // Whatever was being made is made by now, if the kernel made it:
        // written down before anything is asked about it, or moved.
        self.settle(Some(request.pid));
        if !self.execs.is_empty() {
            self.check_exec(request.pid);
        }
        let asked = Asked {
            listener,
            request,
            home: self.home,
            walked: std::cell::Cell::new(0),
        };
        let answer = self.answer(name, &asked).unwrap_or_else(Answer::Failed);
        self.report.walked += asked.walked.get();
        let response = match answer {
            Answer::Value(value) => {
                ScmpNotifResp::new_val(request.id, value, ScmpNotifRespFlags::empty())
            }
            Answer::Failed(errno) => ScmpNotifResp::new_error(
                request.id,
                -errno.raw_os_error(),
                ScmpNotifRespFlags::empty(),
            ),
            Answer::Continue => {
                ScmpNotifResp::new_continue(request.id, ScmpNotifRespFlags::empty())
            }
        };
        // A program that is gone has nobody to answer.
        let _ = response.respond(listener);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per call, each a line or a few"
    )]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "arguments are registers; ids and fds are their low half"
    )]
    fn answer(&mut self, name: &str, asked: &Asked<'_>) -> Result<Answer, Errno> {
        let a = asked.request.data.args;
        let fd = |raw: u64| raw as i32;
        // A call that takes a descriptor only: AT_FDCWD is no descriptor.
        let only_fd = |raw: u64| match raw as i32 {
            AT_FDCWD => Err(Errno::BADF),
            fd => Ok(fd),
        };
        let tid = asked.request.pid;
        if flags_refused(name, &a) {
            return Err(Errno::INVAL);
        }
        match name {
            "chown" => self.chown(asked, AT_FDCWD, Some(a[0]), a[1], a[2], 0),
            "lchown" => self.chown(asked, AT_FDCWD, Some(a[0]), a[1], a[2], AT_SYMLINK_NOFOLLOW),
            "fchown" => self.chown(asked, only_fd(a[0])?, None, a[1], a[2], AT_EMPTY_PATH),
            "fchownat" => self.chown(asked, fd(a[0]), Some(a[1]), a[2], a[3], a[4]),
            "stat" => asked.stat(AT_FDCWD, Some(a[0]), 0, a[1], None, &self.report.by_path),
            "lstat" => asked.stat(
                AT_FDCWD,
                Some(a[0]),
                AT_SYMLINK_NOFOLLOW,
                a[1],
                None,
                &self.report.by_path,
            ),
            "fstat" => asked.stat(
                only_fd(a[0])?,
                None,
                AT_EMPTY_PATH,
                a[1],
                None,
                &self.report.by_path,
            ),
            "newfstatat" => {
                asked.stat(fd(a[0]), Some(a[1]), a[3], a[2], None, &self.report.by_path)
            }
            "statx" => asked.stat(
                fd(a[0]),
                Some(a[1]),
                a[2],
                a[4],
                Some(a[3] as u32),
                &self.report.by_path,
            ),
            "getxattr" | "lgetxattr" | "fgetxattr" => Ok(match asked.string(a[1])? {
                name if name == ATTRIBUTE => Answer::Failed(Errno::NODATA),
                name if ACLS.iter().any(|acl| name == *acl) => Answer::Failed(Errno::OPNOTSUPP),
                _ => Answer::Continue,
            }),
            "setxattr" | "lsetxattr" | "fsetxattr" | "removexattr" | "lremovexattr"
            | "fremovexattr" => Ok(match asked.string(a[1])? {
                attribute if attribute == ATTRIBUTE => Answer::Failed(Errno::PERM),
                attribute if ACLS.iter().any(|acl| attribute == *acl) => {
                    // Never in the image (Q-305), and said each time one would
                    // have said more than the file's mode: a package that
                    // wanted that is a package somebody may want to know
                    // about. coreutils' `install` and `cp` set each file's
                    // mode as an ACL first, and lose nothing when refused.
                    let attribute = attribute.to_string_lossy();
                    let value = if name.contains("set") {
                        usize::try_from(a[3])
                            .ok()
                            .filter(|size| *size <= 4 + 8 * 64)
                            .and_then(|size| asked.bytes(a[2], size).ok())
                    } else {
                        None
                    };
                    // Removing the access ACL leaves the mode, which is all
                    // it can have said; one set that is larger than any the
                    // mode makes, or cannot be read, may say more.
                    let nothing_lost = attribute == ACLS[0]
                        && value
                            .as_deref()
                            .map_or(!name.contains("set"), only_the_mode);
                    let path = if name.starts_with('f') {
                        readlink(&format!("/proc/{tid}/fd/{}", a[0]))
                    } else {
                        asked.string(a[0]).map(|path| in_the_tree(tid, &path))
                    };
                    let said = acl_refused(
                        &attribute,
                        &path.unwrap_or_else(|_| "?".to_owned()),
                        &by_whom(tid),
                    );
                    if nothing_lost {
                        tracing::debug!("{said}, and it said no more than the mode");
                    } else {
                        crate::sandbox::notice(&said);
                    }
                    Answer::Failed(Errno::OPNOTSUPP)
                }
                _ => Answer::Continue,
            }),
            "listxattr" => asked.list(AT_FDCWD, Some(a[0]), 0, a[1], a[2]),
            "llistxattr" => asked.list(AT_FDCWD, Some(a[0]), AT_SYMLINK_NOFOLLOW, a[1], a[2]),
            "flistxattr" => asked.list(only_fd(a[0])?, None, AT_EMPTY_PATH, a[1], a[2]),
            "getuid" | "geteuid" | "getgid" | "getegid" => {
                let who = self.credentials(tid);
                if who == Credentials::default() {
                    return Ok(Answer::Continue);
                }
                Ok(Answer::Value(i64::from(match name {
                    "getuid" => who.uid.real,
                    "geteuid" => who.uid.effective,
                    "getgid" => who.gid.real,
                    _ => who.gid.effective,
                })))
            }
            "getresuid" | "getresgid" => {
                let who = self.credentials(tid);
                if who == Credentials::default() {
                    return Ok(Answer::Continue);
                }
                let ids = if name == "getresuid" {
                    who.uid
                } else {
                    who.gid
                };
                for (address, id) in [(a[0], ids.real), (a[1], ids.effective), (a[2], ids.saved)] {
                    asked.put(address, &id.to_ne_bytes())?;
                }
                Ok(Answer::Value(0))
            }
            "getgroups" => {
                // Root's own until set: none -- not the build's, which the
                // kernel would give as the overflow group, once each.
                let groups = self.credentials(tid).groups.unwrap_or_default();
                let size = usize::try_from(a[0] as i32).map_err(|_| Errno::INVAL)?;
                if size == 0 {
                    return Ok(Answer::Value(
                        i64::try_from(groups.len()).unwrap_or(i64::MAX),
                    ));
                }
                if size < groups.len() {
                    return Err(Errno::INVAL);
                }
                let bytes: Vec<u8> = groups.iter().flat_map(|id| id.to_ne_bytes()).collect();
                asked.put(a[1], &bytes)?;
                Ok(Answer::Value(
                    i64::try_from(groups.len()).unwrap_or(i64::MAX),
                ))
            }
            "setgroups" => {
                let mut old = self.credentials(tid);
                old.materialise(tid);
                if !old.holds(CAP_SETGID) {
                    return Err(Errno::PERM);
                }
                let count = (a[0] as u32) as usize;
                if count > 65_536 {
                    return Err(Errno::INVAL);
                }
                let bytes = asked.bytes(a[1], count * 4)?;
                let groups: Vec<u32> = bytes
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|chunk| u32::from_ne_bytes(*chunk))
                    .collect();
                // -1 is nobody's id (`gid_valid`).
                if groups.contains(&KEEP) {
                    return Err(Errno::INVAL);
                }
                let mut new = old.clone();
                // Kept in order, as the kernel keeps them (`groups_sort`).
                let mut groups = groups;
                groups.sort_unstable();
                new.groups = Some(groups);
                self.change(tid, &old, new);
                Ok(Answer::Value(0))
            }
            "setuid" | "setgid" | "setreuid" | "setregid" | "setresuid" | "setresgid" => {
                // -1 keeps an id where there are several; as the one id, it
                // is nobody's (`uid_valid`).
                if matches!(name, "setuid" | "setgid") && a[0] as u32 == KEEP {
                    return Err(Errno::INVAL);
                }
                let mut old = self.credentials(tid);
                old.materialise(tid);
                let mut new = old.clone();
                let users = name.contains("uid");
                let privileged = old.holds(if users { CAP_SETUID } else { CAP_SETGID });
                let ids = if users { &mut new.uid } else { &mut new.gid };
                let id = |raw: u64| raw as u32;
                match name {
                    "setuid" | "setgid" => ids.set(id(a[0]), privileged)?,
                    "setreuid" | "setregid" => ids.set_re(id(a[0]), id(a[1]), privileged)?,
                    _ => ids.set_res([id(a[0]), id(a[1]), id(a[2])], privileged)?,
                }
                if users {
                    new.after_switching(old.uid);
                }
                self.change(tid, &old, new);
                Ok(Answer::Value(0))
            }
            "setfsuid" | "setfsgid" => {
                let mut old = self.credentials(tid);
                old.materialise(tid);
                let mut new = old.clone();
                let before = if name == "setfsuid" {
                    let before = new.uid.set_fs(a[0] as u32, old.holds(CAP_SETUID));
                    new.after_switching_fs(before);
                    before
                } else {
                    new.gid.set_fs(a[0] as u32, old.holds(CAP_SETGID))
                };
                self.change(tid, &old, new);
                Ok(Answer::Value(i64::from(before)))
            }
            "prctl" => self.prctl(tid, a),
            "capset" => self.capset(asked, a[0], a[1]),
            "capget" => self.capget(asked, a[0], a[1]),
            "execve" => Ok(self.exec(asked, AT_FDCWD, a[0], 0)),
            "execveat" => Ok(self.exec(asked, fd(a[0]), a[1], a[4])),
            // An open that creates follows a link where it would make a
            // file: one that leads nowhere makes the file it leads to.
            "open" => self.create_resolved(asked, AT_FDCWD, a[0], follows(a[1]), false),
            "creat" => self.create_resolved(asked, AT_FDCWD, a[0], true, false),
            "openat" => self.create_resolved(asked, fd(a[0]), a[1], follows(a[2]), false),
            "mkdir" | "mknod" => self.create(asked, AT_FDCWD, a[0]),
            "mkdirat" | "mknodat" => self.create(asked, fd(a[0]), a[1]),
            // `struct open_how`: its flags, of which only O_CREAT makes
            // something, its mode, and how the path is looked up. Of those
            // ways, RESOLVE_IN_ROOT alone changes where a path leads; the
            // others only refuse paths, which the kernel does.
            "openat2" => {
                if a[3] < OPEN_HOW_SIZE {
                    return Ok(Answer::Continue);
                }
                let how = asked.bytes(a[2], 24)?;
                let word =
                    |at: usize| u64::from_ne_bytes(how[at..at + 8].try_into().unwrap_or_default());
                if word(0) & O_CREAT == 0 {
                    return Ok(Answer::Continue);
                }
                let resolve = word(16);
                let in_root = resolve & ResolveFlags::IN_ROOT.bits() != 0;
                let follows = follows(word(0)) && resolve & ResolveFlags::NO_SYMLINKS.bits() == 0;
                self.create_resolved(asked, fd(a[0]), a[1], follows, in_root)
            }
            "symlink" => self.create(asked, AT_FDCWD, a[1]),
            "symlinkat" => self.create(asked, fd(a[1]), a[2]),
            "rename" => Ok(self.move_listed(asked, (AT_FDCWD, a[0]), (AT_FDCWD, a[1]), 0)),
            "renameat" => Ok(self.move_listed(asked, (fd(a[0]), a[1]), (fd(a[2]), a[3]), 0)),
            "renameat2" => Ok(self.move_listed(asked, (fd(a[0]), a[1]), (fd(a[2]), a[3]), a[4])),
            "unlink" => Ok(self.unlist(asked, AT_FDCWD, a[0])),
            "unlinkat" => Ok(self.unlist(asked, fd(a[0]), a[1])),
            "link" => Ok(self.name_unnamed(asked, AT_FDCWD, a[0], 0)),
            "linkat" => Ok(self.name_unnamed(asked, fd(a[0]), a[1], a[4])),
            "getsockopt" => self.peer(asked, only_fd(a[0])?, a[3], a[4]),
            "fork" | "vfork" => Ok(self.forking(tid, i32::from(asked.request.data.syscall), 0)),
            "clone" => Ok(self.forking(tid, i32::from(asked.request.data.syscall), a[0])),
            "kill" | "rt_sigqueueinfo" => Ok(self.signalling(asked, fd(a[0]), a[1])),
            "tgkill" | "rt_tgsigqueueinfo" => Ok(self.signalling(asked, fd(a[0]).max(1), a[2])),
            "tkill" => {
                let process = u32::try_from(fd(a[0])).ok().and_then(tgid_of);
                Ok(
                    match process.and_then(|process| i32::try_from(process).ok()) {
                        Some(process) => self.signalling(asked, process, a[1]),
                        None => Answer::Continue,
                    },
                )
            }
            "pidfd_send_signal" => {
                let process = asked
                    .base(fd(a[0]))
                    .ok()
                    .and_then(|pidfd| pidfd_process(&pidfd));
                Ok(match process {
                    Some(process) => self.signalling(asked, process, a[1]),
                    None => Answer::Continue,
                })
            }
            // From now on, a root is asked after: written down before the
            // kernel changes it, as the answer lets it go on.
            "chroot" => {
                self.home.rooted = true;
                Ok(Answer::Continue)
            }
            "exit_group" => {
                if !self.who.is_empty() {
                    let what = self.credentials(tid);
                    self.hand_down(tid, &what);
                    let process = tgid_of(tid).unwrap_or(tid);
                    for item in &mut self.forking {
                        if item.process == process {
                            item.ended = true;
                        }
                    }
                }
                Ok(Answer::Continue)
            }
            // `rename` and the rest: what was made is written down already.
            _ => Ok(Answer::Continue),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::sandbox::owners::{ByPath, Credentials};

    #[test]
    fn a_child_started_beside_its_starter_waits_until_whose_it_is_is_known() {
        use crate::sandbox::owners::processes::started_of;
        use crate::sandbox::owners::{Answering, Forking, Home};
        // A child of this process stands for the new one: this process is
        // the parent one of whose children -- another, the starter -- is
        // starting one beside itself.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("a child");
        let pid = child.id();
        let parent = std::process::id();
        let mut answering =
            Answering::new(ByPath::new(), Home::here().expect("this process's root"));
        let start = |known: Vec<u32>, found: bool| Forking {
            by: u32::MAX,
            process: u32::MAX,
            ended: false,
            what: Credentials::default(),
            command: "perl".to_owned(),
            before: Vec::new(),
            found,
            call: 0,
            since: std::time::Instant::now(),
            beside: Some((parent, known)),
        };
        assert!(!answering.awaits_its_start(pid), "nobody is starting one");
        answering.forking.push(start(Vec::new(), false));
        assert!(
            answering.awaits_its_start(pid),
            "new beside a start not settled"
        );
        answering.forking.clear();
        // Known before the start, or found already, or the starter itself,
        // or another parent's: none waits.
        answering.forking.push(start(vec![pid], false));
        assert!(!answering.awaits_its_start(pid), "there before the start");
        answering.forking[0] = start(Vec::new(), true);
        assert!(
            !answering.awaits_its_start(pid),
            "the start found its child"
        );
        answering.forking[0] = Forking {
            process: pid,
            ..start(Vec::new(), false)
        };
        assert!(!answering.awaits_its_start(pid), "the starter itself");
        answering.forking[0] = Forking {
            beside: Some((u32::MAX, Vec::new())),
            ..start(Vec::new(), false)
        };
        assert!(!answering.awaits_its_start(pid), "another parent's");
        // Written down already: it is who it is.
        answering.forking[0] = start(Vec::new(), false);
        answering
            .who
            .insert(pid, (started_of(pid), Credentials::default()));
        assert!(!answering.awaits_its_start(pid), "written down");
        let _ = child.kill();
        let _ = child.wait();
    }
}
