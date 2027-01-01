// SPDX-License-Identifier: Apache-2.0

//! The foreign calls into the C library's gettext and locales, and the only
//! module of this crate that may say `unsafe`: CONTRIBUTING §3's third
//! granted exception (decision 0120, amended 2026-12-24 by decision 0331).
//!
//! Each binding function makes one call, `bindtextdomain(3)` or
//! `bind_textdomain_codeset(3)`, and says whether the C library took it;
//! what a refusal means is decided in the safe crate root, which tests it
//! without this module. The reading of a locale's conventions makes the
//! calls of one reading: `newlocale(3)`, `nl_langinfo_l(3)` for each item,
//! and `freelocale(3)`, the object freed on every path; what the items
//! mean is decided in the safe `conventions` module. No function here is
//! `unsafe` to call: what each call needs is held by the types it takes.
//! The preconditions are named once, here, so that each `SAFETY:` comment
//! says only which it relies on, and each has a test that names it.
//!
//! - **TD-1** Every string handed to the C library is a `CStr`: it ends at
//!   its one zero byte, which the C library reads it up to, and lives for
//!   the whole call.
//! - **TD-2** What the C library returns is a pointer into its own storage,
//!   valid until the next binding of the domain: it is compared with null
//!   and nothing else, but in this module's tests, which copy the string it
//!   points to at once, before any other call.
//! - **TD-3** The two functions are safe to call from several threads at
//!   once: glibc takes its own lock of the bindings for each (the GNU C
//!   Library's manual marks them `MT-Safe`). Nothing here reads or sets the
//!   process's locale, which is not.
//! - **TD-4** `newlocale(3)` is handed a `CStr` (TD-1) and the mask of
//!   every category, `LC_ALL_MASK`, and no base object: it makes a locale
//!   object of its own, or returns null and leaves the error number. One
//!   safe type owns the object, `Object`: made by `newlocale`, it is the
//!   reading's alone, never shared between threads, and its drop hands it
//!   to `freelocale(3)` exactly once, after its last use. Neither call, nor
//!   anything else of this crate, reads or sets the process's locale -- no
//!   `setlocale(3)` and no `uselocale(3)` (the owner's grant of 2026-12-24,
//!   D-20261224-0545-3). Neither call touches the process's locale,
//!   so both are safe beside other threads (POSIX.1-2008 introduced the thread-safe
//!   locale objects, which glibc's manual marks `MT-Safe`) -- but for the
//!   environment: the name `""` has `newlocale` read `LC_ALL`, each
//!   category's variable and `LANG` (`MT-Safe env`), so no thread sets the
//!   environment meanwhile, which Rust's `std::env::set_var` is `unsafe`
//!   for already.
//! - **TD-5** `nl_langinfo_l(3)` is handed a live object (TD-4) and an item
//!   `<langinfo.h>` defines -- the five items' constants below, their
//!   values glibc's ABI, of which `OUTDIGIT0_MB` stands for ten items, the
//!   digits nought to nine in order -- and returns a pointer into the
//!   object's own data, valid until the object is freed: what it points to
//!   is copied at once, before the object is. The pointer is never null:
//!   glibc answers an item a locale lacks with `""` (`nl_langinfo(3)`),
//!   which reads as no character.
//! - **TD-6** Two items are no text: `_NL_TIME_WEEK_1STDAY` is a word that
//!   glibc returns in the pointer's place (its `union locale_data_value`),
//!   read from the pointer's representation and never dereferenced, as
//!   GTK's `gtkcalendar.c` reads it; `_NL_TIME_FIRST_WEEKDAY` points to one
//!   byte, which is read alone, as GTK reads `string[0]` -- the byte after
//!   it is the next item, no terminator.
//!
//! The functions are glibc's own, declared as `<libintl.h>`, `<locale.h>`
//! and `<langinfo.h>` declare them; the C library every program links
//! holds them, so nothing more is linked.

// The one place this crate lifts the lint, and the reason §3 names this file.
#![expect(
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3 in this crate, worded as it words it and as its CI stage counts it"
)]
#![allow(unsafe_code)] // §3, decisions 0120 and 0331: the calls into the C library's gettext and locales, and nothing beyond them.

use std::ffi::{CStr, c_char, c_int};
use std::ptr::NonNull;

/// `<locale.h>`'s `LC_ALL_MASK`: every category, as `setlocale(LC_ALL,
/// "")` loads every one, so that a locale is read where the process would
/// run in it.
const LC_ALL_MASK: c_int = 0x1FBF;

/// `<langinfo.h>`'s `RADIXCHAR`: `LC_NUMERIC`'s `decimal_point`.
const RADIXCHAR: c_int = 0x1_0000;

/// `<langinfo.h>`'s `THOUSEP`: `LC_NUMERIC`'s `thousands_sep`.
const THOUSEP: c_int = 0x1_0001;

/// `<langinfo.h>`'s `_NL_CTYPE_OUTDIGIT0_MB`: `LC_CTYPE`'s `outdigit`, the
/// digit nought a number is written in; the nine after it follow it in
/// order (`_NL_CTYPE_OUTDIGIT1_MB` to `_NL_CTYPE_OUTDIGIT9_MB`), the 42nd
/// to 51st items of `LC_CTYPE`, category 0.
const OUTDIGIT0_MB: c_int = 0x29;

/// `<langinfo.h>`'s `_NL_TIME_WEEK_1STDAY`: the date, `YYYYMMDD`, a week
/// of `LC_TIME`'s counts from.
const WEEK_1STDAY: c_int = 0x2_0066;

/// `<langinfo.h>`'s `_NL_TIME_FIRST_WEEKDAY`: the day of that week, from
/// 1, a calendar's week starts on.
const FIRST_WEEKDAY: c_int = 0x2_0068;

/// A locale object of the C library's, which Rust only ever points to.
#[repr(C)]
struct Locale {
    /// No field Rust reads.
    _opaque: [u8; 0],
}

/// What the C library says of a locale's numbers and weeks, copied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Langinfo {
    /// `RADIXCHAR`, in the locale's character set.
    pub(crate) radix: Vec<u8>,
    /// `THOUSEP`, likewise; empty where the locale groups no digits.
    pub(crate) thousands: Vec<u8>,
    /// `_NL_TIME_WEEK_1STDAY`.
    pub(crate) week_origin: u32,
    /// `_NL_TIME_FIRST_WEEKDAY`.
    pub(crate) first_weekday: u8,
    /// `_NL_CTYPE_OUTDIGIT0_MB` to `_NL_CTYPE_OUTDIGIT9_MB`, nought first.
    pub(crate) digits: [Vec<u8>; 10],
}

// SAFETY: TD-1, TD-2, the declarations are `<libintl.h>`'s: each function
// takes two pointers to zero-ended strings and returns one into the C
// library's own storage, or null where it refuses.
unsafe extern "C" {
    fn bindtextdomain(domain: *const c_char, directory: *const c_char) -> *mut c_char;
    fn bind_textdomain_codeset(domain: *const c_char, codeset: *const c_char) -> *mut c_char;
}

// SAFETY: the declarations are `<locale.h>`'s and `<langinfo.h>`'s, with
// `locale_t` a pointer to an object Rust never reads and `nl_item` an
// `int` (TD-4, TD-5).
unsafe extern "C" {
    fn newlocale(category_mask: c_int, locale: *const c_char, base: *mut Locale) -> *mut Locale;
    fn nl_langinfo_l(item: c_int, locale: *mut Locale) -> *const c_char;
    fn freelocale(locale: *mut Locale);
}

/// `bindtextdomain(3)`: `domain`'s catalogues under `directory`; whether
/// the C library took it.
pub(crate) fn bind_directory(domain: &CStr, directory: &CStr) -> bool {
    // SAFETY: TD-1, both are `CStr`s borrowed for the call; TD-2, what is
    // returned is only compared with null; TD-3.
    let bound = unsafe { bindtextdomain(domain.as_ptr(), directory.as_ptr()) };
    !bound.is_null()
}

/// `bind_textdomain_codeset(3)`: `domain`'s messages handed over in
/// `codeset`; whether the C library took it.
pub(crate) fn bind_codeset(domain: &CStr, codeset: &CStr) -> bool {
    // SAFETY: TD-1, both are `CStr`s borrowed for the call; TD-2, what is
    // returned is only compared with null; TD-3.
    let bound = unsafe { bind_textdomain_codeset(domain.as_ptr(), codeset.as_ptr()) };
    !bound.is_null()
}

/// A locale object of the C library's, the one owner of it: made by
/// `newlocale(3)` for one reading and freed by `freelocale(3)` as it is
/// dropped, so that it is freed once, after its last use (TD-4). It is
/// neither `Send` nor `Sync`: each thread reads with an object of its own.
struct Object(NonNull<Locale>);

impl Object {
    /// The locale `name` names -- the empty name the one the environment
    /// names, as `setlocale(LC_ALL, "")` reads it; none where the C library
    /// has no such locale, the error number left.
    fn named(name: &CStr) -> Option<Self> {
        // SAFETY: TD-1, the name is a `CStr` borrowed for the call; TD-4,
        // every category and no base object, the result compared with null
        // before any use.
        let made = unsafe { newlocale(LC_ALL_MASK, name.as_ptr(), std::ptr::null_mut()) };
        NonNull::new(made).map(Self)
    }

    /// The text item `item` holds, copied.
    fn text(&self, item: c_int) -> Vec<u8> {
        // SAFETY: TD-4, the object lives while `self` does; TD-5, an item
        // `<langinfo.h>` defines.
        let answer = unsafe { nl_langinfo_l(item, self.0.as_ptr()) };
        // SAFETY: TD-5, a text item's answer is a zero-ended string in the
        // object's data, never null, copied before the object can be freed.
        unsafe { CStr::from_ptr(answer) }.to_bytes().to_vec()
    }

    /// The word item `item` holds in the pointer's place.
    fn word(&self, item: c_int) -> u32 {
        // SAFETY: TD-4, TD-5; TD-6, the answer is a word in the pointer's
        // place, which is never dereferenced.
        word(unsafe { nl_langinfo_l(item, self.0.as_ptr()) })
    }

    /// The one byte item `item` points to.
    fn byte(&self, item: c_int) -> u8 {
        // SAFETY: TD-4, TD-5 -- the object `newlocale` made, alive while
        // `self` is, and an item the C library knows.
        let answer = unsafe { nl_langinfo_l(item, self.0.as_ptr()) };
        // SAFETY: TD-6, the answer points to one byte in the object's data,
        // read alone while the object lives.
        unsafe { answer.cast::<u8>().read() }
    }
}

impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: TD-4, the object `newlocale` made, owned by `self` alone,
        // freed once, after its last use.
        unsafe { freelocale(self.0.as_ptr()) };
    }
}

/// What the C library says of the locale `name` names -- the empty name
/// the one the environment names -- copied; none where it has no such
/// locale, the error number left.
pub(crate) fn langinfo(name: &CStr) -> Option<Langinfo> {
    let object = Object::named(name)?;
    Some(Langinfo {
        radix: object.text(RADIXCHAR),
        thousands: object.text(THOUSEP),
        week_origin: object.word(WEEK_1STDAY),
        first_weekday: object.byte(FIRST_WEEKDAY),
        digits: std::array::from_fn(|digit| {
            object.text(OUTDIGIT0_MB + c_int::try_from(digit).unwrap_or_default())
        }),
    })
}

/// The word glibc returns in a pointer's place (TD-6): the first four bytes
/// of the pointer's representation, as C reads the `unsigned int` member of
/// a union whose other member is the pointer.
fn word(answer: *const c_char) -> u32 {
    let [first, second, third, fourth, ..] = answer.addr().to_ne_bytes();
    u32::from_ne_bytes([first, second, third, fourth])
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, CString};
    use std::ptr;

    use super::{
        Langinfo, bind_codeset, bind_directory, bind_textdomain_codeset, bindtextdomain, langinfo,
        word,
    };

    /// What the C library holds for `domain`, asked with a null second
    /// argument, which asks without changing it: its directory and its
    /// character set, each copied at once (TD-2).
    fn held(domain: &CStr) -> (Option<CString>, Option<CString>) {
        // SAFETY: TD-1, the domain is a `CStr`, and a null second argument
        // asks for the binding without changing it (bindtextdomain(3)); TD-2,
        // the string returned is copied before the next call.
        let directory = unsafe { bindtextdomain(domain.as_ptr(), ptr::null()) };
        let directory = (!directory.is_null())
            // SAFETY: TD-2, a non-null answer is the C library's own
            // zero-ended string, valid until the domain is bound again.
            .then(|| unsafe { CStr::from_ptr(directory) }.to_owned());
        // SAFETY: TD-1, TD-2, as above.
        let codeset = unsafe { bind_textdomain_codeset(domain.as_ptr(), ptr::null()) };
        let codeset = (!codeset.is_null())
            // SAFETY: TD-2, as above.
            .then(|| unsafe { CStr::from_ptr(codeset) }.to_owned());
        (directory, codeset)
    }

    /// The C library reads each string it is told up to its zero byte, and
    /// what it hands back, copied at once, is what it was told.
    ///
    /// Verifies: TD-1, TD-2
    #[test]
    fn the_c_library_holds_the_directory_and_codeset_it_was_told() {
        let domain = c"atomos-textdomain-held";
        assert!(bind_directory(domain, c"/var/lib/atomos-test/locale"));
        assert!(bind_codeset(domain, c"UTF-8"));
        assert_eq!(
            held(domain),
            (
                Some(c"/var/lib/atomos-test/locale".to_owned()),
                Some(c"UTF-8".to_owned())
            )
        );
        assert!(bind_directory(domain, c"/usr/share/locale"));
        assert_eq!(held(domain).0, Some(c"/usr/share/locale".to_owned()));
    }

    #[test]
    fn an_empty_domain_is_refused_by_the_c_library_itself() {
        // TD-1 holds for an empty string too; the C library refuses it, which
        // is why the crate root refuses it before the call.
        assert!(!bind_directory(c"", c"/usr/share/locale"));
        assert!(!bind_codeset(c"", c"UTF-8"));
    }

    /// Eight threads bind domains of their own at once, and each binding is
    /// held afterwards as its thread made it.
    ///
    /// Verifies: TD-3
    #[test]
    fn bindings_made_from_several_threads_at_once_are_each_held() {
        // TD-3: each thread binds a domain of its own, many times over.
        let threads: Vec<_> = (0..8)
            .map(|thread| {
                std::thread::spawn(move || {
                    let domain = CString::new(format!("atomos-textdomain-thread-{thread}"))
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    let directory = CString::new(format!("/var/lib/atomos-test/{thread}"))
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    for _ in 0..1_000 {
                        assert!(bind_directory(&domain, &directory));
                    }
                    (domain, directory)
                })
            })
            .collect();
        for thread in threads {
            let (domain, directory) = thread
                .join()
                .unwrap_or_else(|_| panic!("a thread binding its domain panicked"));
            assert_eq!(held(&domain).0, Some(directory));
        }
    }

    /// glibc's C locale, read from eight threads at once, each reading with
    /// an object of its own: its radix, separator, week origin, first
    /// weekday and output digits, each copied before the object is freed.
    ///
    /// Verifies: TD-4, TD-5, TD-6
    #[test]
    fn the_c_locale_says_the_conventions_glibc_gives_it() {
        // glibc's built-in C locale (locale/C-numeric.c, C-time.c,
        // C-ctype.c): a full stop, no separator, the week of 1997-11-30, a
        // Sunday, which starts on its first day, and ASCII's digits. Asked
        // from several threads at once (TD-4: each reading's object is its
        // own; TD-5: each answer copied before its object is freed; TD-6:
        // the word and the one byte).
        let threads: Vec<_> = (0..8)
            .map(|_| std::thread::spawn(|| (0..200).map(|_| langinfo(c"C")).collect::<Vec<_>>()))
            .collect();
        for thread in threads {
            let read = thread
                .join()
                .unwrap_or_else(|_| panic!("a thread reading the C locale panicked"));
            for each in read {
                assert_eq!(
                    each,
                    Some(Langinfo {
                        radix: b".".to_vec(),
                        thousands: Vec::new(),
                        week_origin: 19_971_130,
                        first_weekday: 1,
                        digits: std::array::from_fn(|digit| {
                            vec![b'0' + u8::try_from(digit).unwrap_or_default()]
                        }),
                    })
                );
            }
        }
    }

    /// `newlocale(3)` refuses a name it has no locale by, returning null
    /// and leaving the error number, and nothing is freed.
    ///
    /// Verifies: TD-4
    #[test]
    fn a_locale_the_c_library_does_not_have_is_none_with_its_error_number() {
        assert_eq!(langinfo(c"xx_NOWHERE.UTF-8"), None);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(2),
            "newlocale(3): ENOENT"
        );
    }

    /// A word glibc returns in a pointer's place is read from the
    /// pointer's representation alone, never through it.
    ///
    /// Verifies: TD-6
    #[test]
    fn a_word_in_a_pointer_s_place_is_its_first_four_bytes() {
        // TD-6: the word is read from the pointer's representation alone;
        // this pointer points nowhere, and is not dereferenced.
        let answer = ptr::without_provenance::<std::ffi::c_char>(19_971_201);
        assert_eq!(word(answer), 19_971_201);
    }
}
