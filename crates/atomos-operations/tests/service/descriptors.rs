// SPDX-License-Identifier: Apache-2.0

//! The service where the process's descriptors run out: the bus's own
//! handed to the loop finds none left.

use std::fs;
use std::os::fd::AsRawFd as _;
use std::sync::Arc;

use atomos_event_loop::{EventLoop, Signals};
use atomos_operations::serving;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_testkit::bus::Bus;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use super::{BOOT, Gated, HOST, Place, Store, service_with_source};

/// Set in the test binary run again by
/// [`a_bus_the_loop_cannot_be_handed_ends_the_service_saying_so`], which
/// lowers its own descriptor limit.
const CHILD: &str = "ATOMOS_OPERATIONS_SERVICE_TEST_CHILD";

/// Verifies: REQ-OPS-15. Technique: fault injection -- the process's
/// descriptor limit (`RLIMIT_NOFILE`) met by the loop's own descriptors, so
/// that the bus's copy for the loop finds none left, in a process of the
/// test's own. Oracle: the error said, the kernel's `EMFILE`.
#[test]
fn a_bus_the_loop_cannot_be_handed_ends_the_service_saying_so() {
    if std::env::var_os(CHILD).is_none() {
        let output = Run::new(std::env::current_exe().expect("the test binary"))
            .args([
                "--exact",
                "descriptors::a_bus_the_loop_cannot_be_handed_ends_the_service_saying_so",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .timeout(Timeout::Answer)
            .stderr_to_stdout()
            .output()
            .expect("the test again");
        let said = String::from_utf8_lossy(&output.stdout);
        // Run indeed, and passed: a name that matched no test would pass
        // as well, having run nothing.
        assert!(
            output.status.success() && said.contains("test result: ok. 1 passed"),
            "{said}"
        );
        return;
    }
    let place = Place::new(HOST);
    let bus = Bus::start("operations");
    let runner = Arc::new(Gated::default());
    let (mut service, ended) = service_with_source(&place, &runner, Store::default(), BOOT);
    let signals = Signals::new(&[]).expect("a source of no signals");
    let mut connection = bus.connect();
    // The first descriptor past a loop's own, measured by a loop of the
    // test's: the lowest number free while one stands, which the service's
    // loop takes the same numbers below.
    let past_the_loop = {
        let _measured = EventLoop::<()>::new().expect("a loop");
        let free = fs::File::open("/dev/null").expect("a descriptor");
        u64::try_from(free.as_raw_fd()).expect("a descriptor's number")
    };
    let before = getrlimit(Resource::Nofile).expect("the limit");
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(past_the_loop),
            maximum: before.maximum,
        },
    )
    .expect("lowered");
    let mut out = Vec::new();
    let served = serving::serve(
        &mut service,
        &mut connection,
        (signals, ended),
        Vec::new(),
        &mut out,
    );
    setrlimit(Resource::Nofile, before).expect("restored");
    match served {
        Err(serving::Error::Descriptor(error)) => {
            assert_eq!(
                error.raw_os_error(),
                Some(EMFILE),
                "{}",
                atomos_error::said(&error)
            );
        }
        other => panic!("{:?}", other.map_err(|error| atomos_error::said(&error))),
    }
}

/// `EMFILE`: the process has every descriptor its limit lets it.
const EMFILE: i32 = 24;
