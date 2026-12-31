// SPDX-License-Identifier: Apache-2.0

//! The fields that hold a URL, as the schema registry finds them -- by the
//! value kind `url`, never by a list of their names (REQ-CONFIG-727): what
//! the properties of their refusals and a block's own tests name them by.

use atomos_config::schema::registry::{Block, Field, File, Shape, Value, registry};

/// Every URL field of `file`'s block `block` -- the registry's name of its
/// type -- by its path, a list of URLs (`listed`) or one.
pub(crate) fn url_paths_of(file: File, block: &str, listed: bool) -> Vec<String> {
    url_fields()
        .into_iter()
        .filter(|(of, _, written_in, field)| {
            *of == file
                && written_in.name == block
                && matches!(field.shape, Shape::List(_)) == listed
        })
        .map(|(_, path, ..)| path)
        .collect()
}

/// The field `path` of `file` names, and the block it is a field of, as the
/// registry describes them: walked key by key from the file's top.
pub(crate) fn field_of(file: File, path: &str) -> Option<(&'static Block, &'static Field)> {
    let mut block = file.root();
    let mut keys = path.split('.').peekable();
    while let Some(key) = keys.next() {
        let field = block.fields.iter().find(|field| field.key == key)?;
        if keys.peek().is_none() {
            return Some((block, field));
        }
        block = match field.shape {
            Shape::Block(inner) => inner,
            Shape::List(Shape::Block(inner)) => inner,
            _ => return None,
        };
    }
    None
}

/// Every field of either file that holds a URL, or a list of them, as the
/// registry finds them: the fields whose type is the address read as
/// written -- never a list of their names here.
pub(crate) fn url_fields() -> Vec<(File, String, &'static Block, &'static Field)> {
    File::ALL
        .into_iter()
        .flat_map(|file| {
            registry()
                .paths(file)
                .into_iter()
                .filter(|path| {
                    matches!(
                        path.field.shape,
                        Shape::Value(Value::Url) | Shape::List(Shape::Value(Value::Url))
                    )
                })
                .filter_map(move |path| {
                    let (block, field) = field_of(file, &path.path)?;
                    Some((file, path.path, block, field))
                })
        })
        .collect()
}
