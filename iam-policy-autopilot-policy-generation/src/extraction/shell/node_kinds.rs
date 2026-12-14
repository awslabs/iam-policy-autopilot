//! Tree-sitter node kind constants for the Bash grammar.
//!
//! These are node kinds returned by the `tree-sitter-bash` grammar that the shell
//! extractor compares against. Using constants instead of string literals follows the
//! `node_kind_literal` lint used across this crate. The values come from the grammar
//! and cannot be changed.

/// The `number` node kind.
pub(crate) const NUMBER: &str = "number";

/// The `raw_string` node kind: a single-quoted string.
pub(crate) const RAW_STRING: &str = "raw_string";

/// The `string` node kind: a double-quoted string.
pub(crate) const STRING: &str = "string";

/// The `string_content` node kind: literal text inside a double-quoted string.
pub(crate) const STRING_CONTENT: &str = "string_content";

/// The `word` node kind.
pub(crate) const WORD: &str = "word";
