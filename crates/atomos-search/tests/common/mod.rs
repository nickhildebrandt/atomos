// SPDX-License-Identifier: Apache-2.0

//! What the search's integration tests share: the shell's terms as the
//! bus carries them, a file of the test's own, opened as the descriptor
//! the index and the feed are handed, and a home's index walked and served
//! on a bus of the test's own. A feed relayed as the
//! feed's service relays one is the feed's own tests'
//! (`atomos-search-feed`'s `tests/followed.rs`), which link the service.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::fs;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;

use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_search::follower::CatchingUp;
use atomos_search::home::Home;
use atomos_search::index::Index;
use atomos_search::names::Names;
use atomos_search::serving;
use atomos_testkit_bus::bus::Bus;

/// An `as` of `texts`, as the shell passes its terms.
pub(crate) fn strings(texts: &[&str]) -> Value {
    Value::Array(
        Array::new(
            Type::String,
            texts.iter().map(|&text| text.into()).collect(),
        )
        .expect("an as"),
    )
}

/// The file or directory at `path`, opened for reading.
pub(crate) fn opened(path: &Path) -> OwnedFd {
    OwnedFd::from(fs::File::open(path).expect("the file"))
}

/// The service served on `bus` from `index` of `home` on a thread, until
/// the stop handed back is written; the thread's end.
pub(crate) fn serving_on(
    bus: &Bus,
    index: &Arc<RwLock<Index>>,
    home: &Path,
) -> (OwnedFd, JoinHandle<Result<(), serving::Error>>) {
    let mut connection = bus.connect();
    serving::named(&mut connection).expect("the name taken");
    let stop = serving::stop().expect("a stop");
    let theirs = stop.try_clone().expect("cloned");
    let (index, home) = (Arc::clone(index), home.to_path_buf());
    let serving = std::thread::spawn(move || {
        let catching_up = CatchingUp::new().expect("the descriptors of catching up");
        serving::serve(
            &mut connection,
            &index,
            &home,
            &catching_up,
            &[theirs.as_fd()],
        )
    });
    (stop, serving)
}

/// The index of the home at `home`, walked.
pub(crate) fn walked_index(home: &Path) -> Arc<RwLock<Index>> {
    let mut index = Index::new(Home::new(opened(home)), Names::new(), 2);
    index.rescan();
    Arc::new(RwLock::new(index))
}
