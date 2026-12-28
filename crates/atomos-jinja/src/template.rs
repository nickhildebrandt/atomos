// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `template` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: a template stands alone,
// with no blocks, macros or loader.

//! A template compiled against its environment, and the step from source to
//! instructions: lexed, parsed and generated once, rendered as often as it is
//! asked.

use std::{fmt, io};

use crate::compiler::codegen::CodeGenerator;
use crate::compiler::instructions::Instructions;
use crate::compiler::parser;
use crate::environment::Environment;
use crate::error::{Error, ErrorKind};
use crate::output::{Output, WriteWrapper};
use crate::value::Value;
use crate::vm::Vm;

/// The longest template compiled: far past any written by hand, and short
/// enough that every offset into it, and the index of every instruction it
/// compiles to, is held in a u32.
pub(crate) const MAX_SOURCE_LEN: usize = 16 << 20;

/// A template, compiled, and the environment it renders in.
pub struct Template<'env: 'source, 'source> {
    env: &'env Environment<'env>,
    compiled: CompiledTemplate<'source>,
}

impl fmt::Debug for Template<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Template")
            .field("name", &self.compiled.instructions.name())
            .finish()
    }
}

impl<'env, 'source> Template<'env, 'source> {
    /// A template of `compiled` instructions that renders in `env`.
    pub(crate) fn new(
        env: &'env Environment<'env>,
        compiled: CompiledTemplate<'source>,
    ) -> Template<'env, 'source> {
        Template { env, compiled }
    }

    /// Render the template with `context`, writing what it renders to `w`.
    ///
    /// # Errors
    ///
    /// What the template could not render, or what the writer refused.
    pub fn render_to_write<W: io::Write>(&self, context: Value, w: W) -> Result<(), Error> {
        let mut w = WriteWrapper { w, error: None };
        Vm::new(self.env)
            .eval(
                &self.compiled.instructions,
                context,
                &mut Output::new(&mut w),
            )
            .map(drop)
            .map_err(|error| w.take_error(error))
    }
}

/// Represents a compiled template in memory.
pub(crate) struct CompiledTemplate<'source> {
    /// The root instructions.
    pub(crate) instructions: Instructions<'source>,
}

impl<'source> CompiledTemplate<'source> {
    /// Creates a compiled template from name and source using the given settings.
    pub(crate) fn new(
        name: &'source str,
        source: &'source str,
    ) -> Result<CompiledTemplate<'source>, Error> {
        if source.len() > MAX_SOURCE_LEN {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                format!(
                    "the template is longer than {}, which no template comes near",
                    atomos_quantity_notation::Memory(
                        u64::try_from(MAX_SOURCE_LEN).unwrap_or(u64::MAX)
                    )
                    .written(&atomos_quantity_notation::Notation::ENGLISH)
                ),
            ));
        }
        let ast = parser::read(source, name)?;
        let mut g = CodeGenerator::new(name);
        g.compile_stmt(&ast);
        Ok(CompiledTemplate {
            instructions: g.finish(),
        })
    }
}
