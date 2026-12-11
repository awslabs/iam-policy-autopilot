//! Tree-sitter node kind constants for the Rust grammar.
//!
//! These are node kinds returned by the `tree-sitter-rust` grammar that the Rust
//! extractor compares against. Using constants instead of string literals follows the
//! `node_kind_literal` lint used across this crate (see the Go and Python `node_kinds`
//! modules). The values come from the grammar and cannot be changed.

/// The `block_comment` node kind.
pub(crate) const BLOCK_COMMENT: &str = "block_comment";

/// The `call_expression` node kind.
pub(crate) const CALL_EXPRESSION: &str = "call_expression";

/// The `declaration_list` node kind.
pub(crate) const DECLARATION_LIST: &str = "declaration_list";

/// The `field_declaration` node kind.
pub(crate) const FIELD_DECLARATION: &str = "field_declaration";

/// The `field_expression` node kind.
pub(crate) const FIELD_EXPRESSION: &str = "field_expression";

/// The `field_identifier` node kind.
pub(crate) const FIELD_IDENTIFIER: &str = "field_identifier";

/// The `field_pattern` node kind.
pub(crate) const FIELD_PATTERN: &str = "field_pattern";

/// The `function_item` node kind.
pub(crate) const FUNCTION_ITEM: &str = "function_item";

/// The `impl_item` node kind.
pub(crate) const IMPL_ITEM: &str = "impl_item";

/// The `inner_attribute_item` node kind.
pub(crate) const INNER_ATTRIBUTE_ITEM: &str = "inner_attribute_item";

/// The `let_condition` node kind.
pub(crate) const LET_CONDITION: &str = "let_condition";

/// The `let_declaration` node kind.
pub(crate) const LET_DECLARATION: &str = "let_declaration";

/// The `line_comment` node kind.
pub(crate) const LINE_COMMENT: &str = "line_comment";

/// The `mod_item` node kind.
pub(crate) const MOD_ITEM: &str = "mod_item";

/// The `parameter` node kind.
pub(crate) const PARAMETER: &str = "parameter";

/// The `token_tree` node kind.
pub(crate) const TOKEN_TREE: &str = "token_tree";

/// The `trait_item` node kind.
pub(crate) const TRAIT_ITEM: &str = "trait_item";

/// The `type_item` node kind.
pub(crate) const TYPE_ITEM: &str = "type_item";

/// The `type_parameter` node kind.
pub(crate) const TYPE_PARAMETER: &str = "type_parameter";

/// The `where_clause` node kind.
pub(crate) const WHERE_CLAUSE: &str = "where_clause";

/// The `where_predicate` node kind.
pub(crate) const WHERE_PREDICATE: &str = "where_predicate";

/// The `tuple_struct_pattern` node kind.
pub(crate) const TUPLE_STRUCT_PATTERN: &str = "tuple_struct_pattern";
