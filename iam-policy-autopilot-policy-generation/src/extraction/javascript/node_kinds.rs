//! Tree-sitter node kind constants for the JavaScript and TypeScript ASTs
//!
//! Both grammars use the same names for the nodes listed here.

/// The part of an import statement between `import` and `from`
pub(crate) const IMPORT_CLAUSE: &str = "import_clause";

/// The braces of an import clause (e.g., `{ S3Client, GetObjectCommand }`)
pub(crate) const NAMED_IMPORTS: &str = "named_imports";

/// One entry of named imports (e.g., `S3Client`, `S3Client as Client`)
pub(crate) const IMPORT_SPECIFIER: &str = "import_specifier";

/// A destructuring pattern (e.g., `{ S3Client, GetObjectCommand: Get }`)
pub(crate) const OBJECT_PATTERN: &str = "object_pattern";

/// A renamed property of a destructuring pattern (e.g., `GetObjectCommand: Get`)
pub(crate) const PAIR_PATTERN: &str = "pair_pattern";

/// A property of a destructuring pattern that keeps its name (e.g., `S3Client`)
pub(crate) const SHORTHAND_PROPERTY_IDENTIFIER_PATTERN: &str =
    "shorthand_property_identifier_pattern";

/// A plain identifier
pub(crate) const IDENTIFIER: &str = "identifier";

/// The `type` modifier of a TypeScript import (e.g., `type S3Client`)
pub(crate) const TYPE: &str = "type";
