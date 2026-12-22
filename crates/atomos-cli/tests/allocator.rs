// SPDX-License-Identifier: Apache-2.0

//! The allocator the program runs on, as the dynamic loader binds it.

#[expect(
    dead_code,
    reason = "the one way a test starts atomos: this target asks only its version"
)]
mod common;

#[test]
fn the_program_allocates_through_debian_s_jemalloc() {
    // Decision 0020's allocator, as decision 0039 links it: a library that is
    // only loaded, and not where `malloc` and `free` resolve, gives nothing
    // back -- which is what a library named after the C library would be. The
    // loader says where it binds each symbol when asked to.
    let out = common::atomos(env!("CARGO_BIN_EXE_atomos"))
        .args(["--version"])
        .env("LD_DEBUG", "bindings")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success());
    let said = String::from_utf8_lossy(&out.stderr);
    for symbol in ["malloc", "free"] {
        let bound: Vec<&str> = said
            .lines()
            .filter(|line| {
                line.contains("binding file ")
                    && line.contains("atomos [0] to ")
                    && line.contains(&format!("normal symbol `{symbol}'"))
            })
            .collect();
        assert!(
            !bound.is_empty(),
            "the loader said nothing of {symbol}:\n{said}"
        );
        assert!(
            bound.iter().all(|line| line.contains("libjemalloc.so")),
            "{symbol} is bound elsewhere:\n{}",
            bound.join("\n")
        );
    }
}
