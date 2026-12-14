//! Rust-specific intermediate types for the extraction phase.
//!
//! These types are produced by the Rust extractors and consumed by
//! [`RustLanguageExtractor::match_calls`]. They are **not** exposed outside the
//! `extraction::rust` module.
//!
//! The extraction phase is pure AST work: it records what the source says (bindings,
//! declared types, receiver expressions). All resolution against the AWS service model
//! happens in the matcher, where the IR of every file is available, so a client stored
//! in a struct declared in one file and used in another can still be resolved.
//!
//! [`RustLanguageExtractor::match_calls`]: super::RustLanguageExtractor

use std::path::PathBuf;

use crate::extraction::framework::IrExtend;
use crate::extraction::Parameter;
use crate::Location;

/// One name brought into scope by a `use` declaration or a `type` alias.
///
/// `use aws_sdk_s3::{Client as S3Client, types::Tag};` yields two bindings:
/// `S3Client -> [aws_sdk_s3, Client]` and `Tag -> [aws_sdk_s3, types, Tag]`.
/// A glob (`use aws_sdk_s3::*;`) is recorded with `glob: true` and `local: "*"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UseBinding {
    pub(crate) file: PathBuf,
    /// Name visible in the file (the alias when `as` is used).
    pub(crate) local: String,
    /// Full path the name refers to, one entry per `::` segment.
    pub(crate) path: Vec<String>,
    /// `true` for `use path::*;` (every item of `path` is in scope).
    pub(crate) glob: bool,
    /// Byte offset of the `use` declaration.
    pub(crate) offset: usize,
    /// Byte range of the block or module body the declaration sits in (the whole file
    /// for a top-level `use`): the binding is visible inside it.
    pub(crate) scope: (usize, usize),
    /// Byte range of the body of the inline `mod` the declaration belongs to, `None` at
    /// file level. Rust modules do not inherit their parent's imports.
    pub(crate) module: Option<(usize, usize)>,
}

/// The body of an inline `mod name { .. }`, so that a position can be placed in its module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModRange {
    pub(crate) file: PathBuf,
    pub(crate) name: String,
    pub(crate) range: (usize, usize),
}

/// `#[cfg(test)] mod name;`: the module's file (`name.rs` or `name/mod.rs`, or the
/// `#[path]` given) holds test-only code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TestModDecl {
    pub(crate) file: PathBuf,
    pub(crate) name: String,
    pub(crate) path_attr: Option<String>,
}

/// `impl Deref for Name { type Target = <type>; }`: method calls on `Name` reach `<type>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DerefTarget {
    pub(crate) file: PathBuf,
    pub(crate) type_name: String,
    pub(crate) target: String,
    pub(crate) offset: usize,
}

/// `type Name = <type>;`
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TypeAlias {
    pub(crate) file: PathBuf,
    pub(crate) name: String,
    pub(crate) type_text: String,
    pub(crate) offset: usize,
    /// Body of the inline `mod` the alias is declared in, `None` at file level.
    pub(crate) module: Option<(usize, usize)>,
}

/// A named field of a struct, with its declared type as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StructField {
    pub(crate) file: PathBuf,
    pub(crate) struct_name: String,
    pub(crate) field_name: String,
    pub(crate) type_text: String,
    pub(crate) offset: usize,
}

/// A function or method signature with a declared return type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FnSig {
    pub(crate) file: PathBuf,
    pub(crate) name: String,
    /// Name of the `impl` block's self type when the function is a method or
    /// associated function, `None` for free functions.
    pub(crate) owner: Option<String>,
    /// Return type as written, with `Self` replaced by the owner type.
    pub(crate) return_type: String,
    pub(crate) offset: usize,
}

/// A struct, enum, union or trait declared in the analyzed sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalType {
    pub(crate) file: PathBuf,
    pub(crate) name: String,
}

/// An `aws_sdk_<module>` identifier that appears in a file (in a `use` path, a type or an
/// expression). Used as the file-level evidence for calls whose receiver type is unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CrateRef {
    pub(crate) file: PathBuf,
    /// The part after `aws_sdk_`, e.g. `"s3"` or `"cloudwatchlogs"`.
    pub(crate) module: String,
    /// The reference names the crate's service client (`aws_sdk_s3::Client`,
    /// `aws_sdk_s3::client::..`), not only its data types.
    pub(crate) client: bool,
}

/// What a local name was bound to, found by the scope walk from the use site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Binding {
    /// `let x: T = ...`, `fn f(x: T)`, `|x: T| ...`: the declared type text.
    Typed(String),
    /// `let x = <expr>`: the initializer.
    Init(Box<Receiver>),
    /// `let x;` (assigned later): bound, but nothing to follow.
    Opaque,
    /// A parameter whose type is a generic type parameter (`fn f<S: Storage>(s: &S)`):
    /// its first trait bound as written, `None` when unbounded.
    Generic(Option<String>),
}

/// The receiver of a method call, as a small expression tree.
///
/// Wrappers that do not change which client is used (`&x`, `x.clone()`, `x.as_ref()`,
/// `Arc::new(x)`, `Some(x)`, `x.await`, `x?`, parentheses) are removed during extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Receiver {
    /// `self` inside an `impl` block (`impl_type` is its self type as written) or a
    /// trait's default method (`impl_type` is the trait name).
    SelfValue { impl_type: Option<String> },
    /// A local name, with the binding the scope walk found (if any).
    Ident {
        name: String,
        binding: Option<Binding>,
    },
    /// `<base>.<field>`
    Field { base: Box<Self>, field: String },
    /// `<base>.<method>()` with no arguments (a getter).
    Getter { base: Box<Self>, method: String },
    /// A path call: `aws_sdk_s3::Client::new(&c)`, `S3Client::from_conf(c)`,
    /// `make_client(&c)`, `Self::client_for(c)`. The last segment is the function name.
    PathCall { path: Vec<String> },
    /// Anything else; the text is kept for diagnostics.
    Unknown { text: String },
}

/// What follows the operation call in the builder chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Terminal {
    /// `.send()` (fluent builder or paginator) or `.presigned(..)` appears later in the
    /// chain.
    Send,
    /// `.wait(...)` appears later in the chain (waiter).
    Wait,
    /// Neither.
    None,
}

/// A zero-argument method call `receiver.method()`: the shape of every AWS SDK for Rust
/// operation and waiter entry point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Call {
    /// Text of the whole builder chain the call heads.
    pub(crate) expr: String,
    /// Method name, e.g. `"get_object"` or `"wait_until_bucket_exists"`.
    pub(crate) method: String,
    pub(crate) receiver: Receiver,
    /// Receiver text as written, e.g. `"self.client"`.
    pub(crate) receiver_text: String,
    pub(crate) terminal: Terminal,
    /// Builder setters called later in the chain, e.g. `.bucket("b")`.
    pub(crate) setters: Vec<Parameter>,
    pub(crate) location: Location,
    /// Byte offset used to decide which `use` bindings are in scope (for a call inside a
    /// macro, the macro's offset).
    pub(crate) offset: usize,
}

/// A credential-provider construction that signs an IAM-authorized call with the
/// caller's own credentials, e.g. `aws_config::sts::AssumeRoleProvider::builder(arn)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CredentialHelper {
    pub(crate) expr: String,
    /// The called path as written, last segment is the function (`builder`, `new`).
    pub(crate) path: Vec<String>,
    pub(crate) location: Location,
    pub(crate) offset: usize,
}

/// All data extracted from Rust source files by [`RustLanguageExtractor`].
///
/// [`RustLanguageExtractor`]: super::RustLanguageExtractor
#[derive(Default, Debug)]
pub(crate) struct ExtractionResult {
    pub(crate) uses: Vec<UseBinding>,
    pub(crate) aliases: Vec<TypeAlias>,
    pub(crate) fields: Vec<StructField>,
    pub(crate) fns: Vec<FnSig>,
    pub(crate) local_types: Vec<LocalType>,
    pub(crate) crate_refs: Vec<CrateRef>,
    pub(crate) calls: Vec<Call>,
    pub(crate) helpers: Vec<CredentialHelper>,
    pub(crate) mods: Vec<ModRange>,
    pub(crate) test_mods: Vec<TestModDecl>,
    pub(crate) derefs: Vec<DerefTarget>,
    /// Per file, while it is scanned: where its test-only code and its too deeply nested
    /// code are (made on the file's first match; not merged across files).
    pub(crate) scan: Option<FileScan>,
}

/// Byte ranges of disjoint subtrees of a syntax tree, in order.
#[derive(Debug, Default)]
pub(crate) struct NodeRanges(pub(crate) Vec<(usize, usize)>);

/// One walk over a file's syntax tree.
#[derive(Debug, Default)]
pub(crate) struct FileScan {
    /// Outermost subtrees that are test-only code.
    pub(crate) test_code: NodeRanges,
    /// Outermost subtrees that start too deep to analyze.
    pub(crate) too_deep: NodeRanges,
}

impl IrExtend for ExtractionResult {
    fn extend_from(&mut self, other: Self) {
        self.uses.extend(other.uses);
        self.aliases.extend(other.aliases);
        self.fields.extend(other.fields);
        self.fns.extend(other.fns);
        self.local_types.extend(other.local_types);
        self.crate_refs.extend(other.crate_refs);
        self.calls.extend(other.calls);
        self.helpers.extend(other.helpers);
        self.mods.extend(other.mods);
        self.test_mods.extend(other.test_mods);
        self.derefs.extend(other.derefs);
    }
}
