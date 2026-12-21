// SPDX-License-Identifier: Apache-2.0

//! A back buffer's age, as `EGL_EXT_buffer_age` says it: how many frames
//! ago the buffer the next frame draws into was drawn, 0 where what it
//! holds is unknown. What [`crate::gbm::GbmTarget::buffer_age`] decides
//! before and after EGL's one question, apart from the question itself, so
//! that every decision is a test's.

use crate::error::Error;

/// The age of the next back buffer of a surface: refused while no buffer
/// is free (`free`), since the question would choose one; 0 where the
/// display does not have the extension (`extension`), so that the whole
/// frame is drawn; otherwise what `asked` -- EGL's question -- answers, and
/// 0 for an answer below zero, which no age is.
///
/// # Errors
///
/// [`Error::NoFreeBuffer`] while every buffer is held; the question's own
/// error.
pub(crate) fn decided(
    free: bool,
    extension: bool,
    asked: impl FnOnce() -> Result<i32, Error>,
) -> Result<u32, Error> {
    if !free {
        return Err(Error::NoFreeBuffer);
    }
    if !extension {
        return Ok(0);
    }
    Ok(u32::try_from(asked()?).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::decided;
    use crate::error::Error;

    /// EGL's answer, 2, counted in `asked`.
    fn counted(asked: &Cell<u32>) -> impl FnOnce() -> Result<i32, Error> + '_ {
        || {
            asked.set(asked.get() + 1);
            Ok(2)
        }
    }

    #[test]
    fn a_surface_with_every_buffer_held_is_not_asked() {
        let asked = Cell::new(0);
        let age = decided(false, true, counted(&asked));
        assert!(matches!(age, Err(Error::NoFreeBuffer)), "{age:?}");
        assert_eq!(asked.get(), 0);
    }

    #[test]
    fn a_display_without_the_extension_draws_whole_unasked() {
        let asked = Cell::new(0);
        let age = decided(true, false, counted(&asked));
        assert_eq!(age.expect("an age"), 0);
        assert_eq!(asked.get(), 0);
    }

    #[test]
    fn the_answer_is_the_age_and_none_below_zero() {
        let asked = Cell::new(0);
        assert_eq!(decided(true, true, counted(&asked)).expect("an age"), 2);
        assert_eq!(asked.get(), 1);
        assert_eq!(decided(true, true, || Ok(0)).expect("an age"), 0);
        assert_eq!(decided(true, true, || Ok(-1)).expect("an age"), 0);
        let refused = decided(true, true, || Err(Error::Query { code: 0x300D }));
        assert!(
            matches!(refused, Err(Error::Query { code: 0x300D })),
            "{refused:?}"
        );
    }
}
