// SPDX-License-Identifier: Apache-2.0

//! A thread the system will not make: the pool draws the blocks on the
//! threads it made, the caller's the first of them, and never aborts
//! (REQ-PAINT-12). The only test of its program, for the limit it lowers
//! is the whole process's.

mod common;

use std::num::NonZeroUsize;

use atomos_error::said;
use atomos_paint::kurbo::Rect;
use atomos_paint::pool::Pool;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};

use common::{ample, drawn, filled, list, request, rgb};

/// The address space the process has mapped, in bytes.
fn mapped() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status")
        .unwrap_or_else(|error| panic!("/proc/self/status: {}", said(&error)));
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmSize:"))
        .and_then(|value| value.trim().strip_suffix(" kB")?.parse::<u64>().ok())
        .map_or_else(|| panic!("no VmSize in /proc/self/status"), |kib| kib << 10)
}

/// Verifies: REQ-PAINT-12. Technique: fault injection (an address space at its limit, so that no thread's stack of two MiB can be mapped). Oracle: the page drawn on the caller's thread alone, before the limit.
#[test]
fn a_thread_the_system_will_not_make_is_gone_without() {
    let page = list(vec![filled(
        Rect::new(3.5, 4.25, 300.0, 200.0),
        rgb(0.2, 0.6, 0.4),
    )]);
    let region = request(0, 0, 300, 200);
    let rasteriser = ample();
    // Drawn once before the limit: what the pool is to draw, and the
    // caller's arena grown to what drawing it takes, so that drawing it
    // again maps nothing new.
    let expected = drawn(&page, &region);
    let before = getrlimit(Resource::AddressSpace)
        .unwrap_or_else(|errno| panic!("the limit: {}", said(&errno)));
    // A MiB and a half more than is mapped: less than a thread's stack.
    setrlimit(
        Resource::AddressSpace,
        Rlimit {
            current: Some(mapped() + (3 << 19)),
            maximum: before.maximum,
        },
    )
    .unwrap_or_else(|errno| panic!("the limit lowered: {}", said(&errno)));
    let refused = std::thread::Builder::new().spawn(|| ()).is_err();
    let tiles =
        Pool::new(NonZeroUsize::new(8).expect("eight")).draw(&rasteriser, &[(&page, region)]);
    setrlimit(Resource::AddressSpace, before)
        .unwrap_or_else(|errno| panic!("the limit put back: {}", said(&errno)));
    assert!(refused, "no thread is made within the limit");
    let tile = tiles[0]
        .as_ref()
        .unwrap_or_else(|stop| panic!("stopped: {}", said(stop)));
    assert_eq!(tile.pixels, expected);
}
