// SPDX-License-Identifier: GPL-3.0-or-later

//! What `atomos-compositor` is linked against: Debian's libraries, as shared
//! objects, by the names decisions 0113 and 0116 give them -- and nothing
//! else. A `-sys` crate that found no library falls back to compiling its
//! own copy, which would leave its name out of this list; a library added is
//! one more package the desktop's image needs.

#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked =
        atomos_testkit::linked::read(env!("CARGO_BIN_EXE_atomos-compositor")).expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    // The C library; Mesa's EGL, GLES and GBM (0113; DRM is spoken through
    // atomos-syscall's own ioctls, 0157, never libdrm); libinput and libudev,
    // to read the seat's devices; xkbcommon, to compile keymaps (0116); and
    // OpenSSL, the one source of randomness (decision 0040), for an
    // activation token's 128 bits; glibc's libm, for the powers of sRGB's
    // transfer a colour step's tables are sampled from (0430). logind is
    // asked through atomos-dbus (0150), which links nothing.
    assert_eq!(
        linked.libraries,
        [
            "libEGL.so.1",
            "libGLESv2.so.2",
            "libc.so.6",
            "libcrypto.so.3",
            "libgbm.so.1",
            "libgcc_s.so.1",
            "libinput.so.10",
            "libm.so.6",
            "libssl.so.3",
            "libudev.so.1",
            "libxkbcommon.so.0"
        ]
    );
}
