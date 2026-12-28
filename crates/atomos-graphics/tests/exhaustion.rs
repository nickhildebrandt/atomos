// SPDX-License-Identifier: Apache-2.0

//! The read backs out of descriptors: without one to spare for the
//! descriptor their thread tells by, none are made, and the error says why
//! -- the renderer is left whole, and read backs are made once a descriptor
//! is free again.
//!
//! A test binary of its own: the limit of descriptors is the process's,
//! and no other test may run beside it while it is lowered.

use atomos_graphics::{Display, Error, Readbacks, Renderer};
use atomos_syscall_process::limit::{Resource, getrlimit, setrlimit};

#[test]
fn read_backs_without_a_descriptor_to_spare_are_refused_and_made_once_one_is_free() {
    let display = Display::surfaceless().expect("the surfaceless display");
    let renderer = Renderer::new(&display).expect("a renderer");
    let before = getrlimit(Resource::Nofile).expect("the limit");
    let mut none = before;
    none.current = Some(0);
    setrlimit(Resource::Nofile, none).expect("the soft limit lowered");
    let refused = Readbacks::new(&renderer);
    setrlimit(Resource::Nofile, before).expect("the limit restored");
    match refused {
        Err(Error::Waiter(error)) => assert_eq!(error.raw_os_error(), Some(24), "EMFILE"),
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert!(Readbacks::new(&renderer).is_ok());
}
