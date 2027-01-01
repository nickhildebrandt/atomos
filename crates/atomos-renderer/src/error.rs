// SPDX-License-Identifier: Apache-2.0

//! Why a scene was not drawn.

use atomos_scene::TextureHandle;

atomos_error::error! {
    /// Why a scene was not drawn.
    #[derive(Debug)]
    pub enum Error {
        /// The scene draws a texture by a handle the runtime did not hand over.
        #[error("the scene draws the texture {0:?}, which was not handed over")]
        UnknownTexture(TextureHandle),
        /// Mesa refused what was asked of it.
        #[error("the graphics unit refused the frame")]
        Graphics(#[from] atomos_graphics::Error),
    }
}
