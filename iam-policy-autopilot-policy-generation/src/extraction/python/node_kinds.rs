//! Tree-sitter node kind constants for Python AST
//!
//! These constants represent the node kinds returned by Tree-sitter's Python grammar.
//! Using constants instead of string literals provides:
//! - Compile-time checking of constant names
//! - IDE autocomplete support
//! - Centralized documentation of node kinds
//! - Easier refactoring
//!
//! Note: The actual values come from the Tree-sitter Python grammar and cannot be
//! changed. We're just providing named constants to avoid magic strings.

/// A comment node
pub(crate) const COMMENT: &str = "comment";

/// A keyword argument in a function call (e.g., `key=value`)
pub(crate) const KEYWORD_ARGUMENT: &str = "keyword_argument";

/// A dictionary splat/unpacking operator (e.g., `**kwargs`)
pub(crate) const DICTIONARY_SPLAT: &str = "dictionary_splat";

/// A function definition node (e.g., `def func_name(args): body`)
pub(crate) const FUNCTION_DEFINITION: &str = "function_definition";

/// An identifier node (e.g., variable names, function names)
pub(crate) const IDENTIFIER: &str = "identifier";

/// A class definition node (e.g., `class MyClass: ...`)
pub(crate) const CLASS_DEFINITION: &str = "class_definition";

/// A block node (indented body of a function, class, if, etc.)
pub(crate) const BLOCK: &str = "block";

/// A decorated definition (function or class with decorators)
pub(crate) const DECORATED_DEFINITION: &str = "decorated_definition";

/// A function/method call node (e.g., `f(x)`, `obj.method(x)`)
pub(crate) const CALL: &str = "call";

/// An attribute access node (e.g., `obj.attr`)
pub(crate) const ATTRIBUTE: &str = "attribute";

/// A string literal node (e.g., `'s3'`, `"s3"`)
pub(crate) const STRING: &str = "string";

/// An interpolated expression inside an f-string (e.g., `{name}` in `f"{name}"`)
pub(crate) const INTERPOLATION: &str = "interpolation";
