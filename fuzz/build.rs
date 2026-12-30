// SPDX-License-Identifier: Apache-2.0

//! Tells the harness which build it is in (C-FUZZ-1): for AddressSanitizer's
//! target, `atomos_address_sanitizer`, under which every input runs on the
//! larger stack that build's frames need (`atomos_fuzz::STACK_BYTES`;
//! measurement 0546). The compiler sets no configuration of its own for the
//! sanitizer on a stable toolchain -- `cfg(sanitize)` is unstable -- so the
//! target cargo builds for is what says it, here, once.

/// AddressSanitizer's target, as the sanitizers' job builds for it
/// (`atomos_ci::sanitizers::selection::Sanitizer::target`).
const ADDRESS_SANITIZER: &str = "x86_64-unknown-linux-gnuasan";

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    if std::env::var_os("TARGET").is_some_and(|target| target == ADDRESS_SANITIZER) {
        println!("cargo::rustc-cfg=atomos_address_sanitizer");
    }
}
