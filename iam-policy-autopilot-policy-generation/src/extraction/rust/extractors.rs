//! AST extractors for AWS SDK for Rust source files.
//!
//! Each [`SdkExtractor`] matches one syntactic construct. All of them run in a single
//! AST scan per file through the framework's [`LanguageExtractorSet`]:
//!
//! - [`RustUseExtractor`]: `use` declarations, flattened into [`UseBinding`]s.
//! - [`RustItemExtractor`]: structs (field types), functions (return types), type aliases
//!   and locally declared type names.
//! - [`RustCrateRefExtractor`]: every `aws_sdk_<module>` identifier.
//! - [`RustMethodCallExtractor`]: zero-argument method calls, the shape of every SDK
//!   operation (`client.get_object()`) and waiter (`client.wait_until_bucket_exists()`)
//!   entry point, with the receiver captured as a [`Receiver`] tree.
//! - [`RustCredentialHelperExtractor`]: `Type::builder(..)` / `Type::new(..)` calls; the
//!   matcher keeps those whose type resolves to a credential provider such as
//!   `aws_config::sts::AssumeRoleProvider` (also through a `use .. as` alias).
//! - [`RustMacroExtractor`]: macro bodies (`tokio::join!(..)`, `println!(..)`) are token
//!   trees to tree-sitter; their contents are re-parsed as expressions and the method
//!   calls inside are recorded like any other, with bindings looked up from the macro's
//!   position.
//!
//! Code gated by `#[cfg(test)]`, and functions marked `#[test]` (or `#[tokio::test]` and
//! the like), is skipped: Rust unit tests live in the same file as production code, so a
//! caller cannot leave them out by choosing files, and they mostly exercise mocks.
//!
//! [`LanguageExtractorSet`]: crate::extraction::framework::LanguageExtractorSet

use crate::extraction::rust::node_kinds::{
    BLOCK_COMMENT, CALL_EXPRESSION, DECLARATION_LIST, FIELD_DECLARATION, FIELD_EXPRESSION,
    FIELD_IDENTIFIER, FIELD_PATTERN, FUNCTION_ITEM, IMPL_ITEM, INNER_ATTRIBUTE_ITEM, LET_CONDITION,
    LET_DECLARATION, LINE_COMMENT, MOD_ITEM, PARAMETER, TOKEN_TREE, TRAIT_ITEM,
    TUPLE_STRUCT_PATTERN, TYPE_ITEM, TYPE_PARAMETER, WHERE_CLAUSE, WHERE_PREDICATE,
};
use std::cell::Cell;
use std::path::Path;

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{Node, NodeMatch};
use ast_grep_language::{LanguageExt, Rust};

use crate::extraction::framework::SdkExtractor;
use crate::extraction::rust::resolve::generic_args;
use crate::extraction::rust::types::{
    Binding, Call, CrateRef, CredentialHelper, DerefTarget, ExtractionResult, FileScan, FnSig,
    LocalType, ModRange, NodeRanges, Receiver, StructField, Terminal, TestModDecl, TypeAlias,
    UseBinding,
};
use crate::extraction::{Parameter, ParameterValue};
use crate::Location;
use crate::SourceFile;

pub(crate) type RustNode<'a> = Node<'a, StrDoc<Rust>>;
pub(crate) type RustNodeMatch<'a> = NodeMatch<'a, StrDoc<Rust>>;

/// Maximum nesting followed when converting an expression into a [`Receiver`] tree
/// (initializers of initializers, and so on). Bounds work on pathological input.
const MAX_RECEIVER_DEPTH: usize = 6;

/// A call is recorded only when at most this many zero-argument method calls sit below it
/// in its receiver (`self.clients().s3().clone().get_object()` has three). An SDK
/// operation is reached through a few getters; a longer run is not an SDK call shape and
/// following it is quadratic in the chain length.
const MAX_RECEIVER_CALL_LINKS: usize = 8;

/// Builder-chain links followed above a call (setters, `.send()`).
const MAX_CHAIN_LINKS: usize = 256;

/// Statements of a block scanned for a `let` binding before the use site; a longer
/// block is passed over (the walk continues outwards). Bounds the scan in very long
/// generated blocks.
const MAX_BLOCK_STATEMENTS: usize = 256;

/// Enclosing nodes visited when looking for a binding; past this it is unknown.
const MAX_BINDING_ANCESTORS: usize = 256;

/// A pattern or `if`/`while` condition larger than this is not searched for a binding.
const MAX_PATTERN_BYTES: usize = 4096;

/// Receiver nodes converted and bindings looked up per recorded call; when spent, the
/// receiver is unknown. Within [`MAX_RECEIVER_DEPTH`] a receiver takes about twenty steps,
/// so this is a backstop against work that does not grow the depth.
const RECEIVER_BUDGET: usize = 256;

thread_local! {
    /// Steps left of the current call's [`RECEIVER_BUDGET`]; reset per recorded call.
    static RECEIVER_STEPS: Cell<usize> = const { Cell::new(RECEIVER_BUDGET) };
}

/// Take one step of the receiver budget; `false` when it is spent.
fn spend_receiver_step() -> bool {
    RECEIVER_STEPS.with(|steps| {
        let left = steps.get();
        steps.set(left.saturating_sub(1));
        left > 0
    })
}

/// Macros whose arguments are not evaluated as code; their bodies are not re-parsed.
const NON_EVALUATING_MACROS: &[&str] = &[
    "stringify",
    "concat",
    "concat_idents",
    "include",
    "include_str",
    "include_bytes",
    "env",
    "option_env",
    "compile_error",
    "cfg",
    "file",
    "line",
    "column",
    "module_path",
    // Token-generating macros: their bodies are code to emit, not code that runs.
    "quote",
    "quote_spanned",
    "parse_quote",
    "parse_quote_spanned",
];

/// Syntax nodes nested deeper than this are not analyzed. Looking up from a node (test
/// attributes, bindings, the enclosing `impl`) is linear in its depth, so without a cap a
/// file of deeply nested blocks or `use` lists costs its node count times its depth. Real
/// code stays far below: a 200-setter builder chain inside 200 nested blocks puts its
/// operation call about 800 deep.
const MAX_NODE_DEPTH: usize = 1024;

/// `use` declarations larger than this add no bindings. Each binding copies the path
/// before its list, so a long path over a long list costs their product; real
/// declarations are a few hundred bytes.
const MAX_USE_BYTES: usize = 16 * 1024;

/// Bytes a `use` declaration's bindings may spend copying the path before their list
/// (each segment's text and `String`), as a multiple of the declaration's size plus a
/// floor; past it the declaration adds no bindings. Real lists copy up to about 30 times
/// their size (one-letter names under a five-segment path).
const USE_COPY_FACTOR: usize = 48;
const USE_COPY_FLOOR: usize = 4096;

/// Nesting of `use` lists followed (`use a::{b::{C}};` has two); a list nested deeper
/// adds no bindings. Bounds recursion on crafted input; real code nests two or three.
const MAX_USE_LIST_DEPTH: usize = 16;

/// Recent crate references checked for a duplicate before a new one is recorded.
const CRATE_REF_DEDUP_WINDOW: usize = 32;

/// Nesting of macros inside macros whose bodies are re-parsed.
const MAX_MACRO_DEPTH: usize = 3;

/// Macro bodies larger than this are not re-parsed.
const MAX_MACRO_BYTES: usize = 64 * 1024;

/// Name of the function a macro body is wrapped in for re-parsing.
const MACRO_FN: &str = "__ipa_macro_body__";

/// Builder methods that never name an AWS operation; calls to them are not recorded.
const NON_OPERATION_METHODS: &[&str] = &[
    "send",
    "presigned",
    "wait",
    "build",
    "customize",
    "into_paginator",
    "items",
    "clone",
    "unwrap",
    "as_ref",
    "to_string",
    "to_owned",
    "iter",
    "len",
    "is_empty",
    "is_some",
    "is_none",
    "is_ok",
    "is_err",
    "collect",
    "next",
    "into_iter",
    "default",
];

/// Methods that return (a reference to) their receiver's client unchanged.
const PASSTHROUGH_METHODS: &[&str] = &[
    "clone",
    "as_ref",
    "borrow",
    "borrow_mut",
    "deref",
    "to_owned",
    "unwrap",
    "expect",
    "as_deref",
    "lock",
    "read",
    "write",
    "blocking_lock",
    "blocking_read",
    "unwrap_or_else",
    "context",
    "with_context",
    // `OnceLock`/`OnceCell`/`LazyLock`: the initialized value.
    "get_or_init",
    "get_or_try_init",
];

/// Generic containers whose `new(x)` keeps `x`'s client.
const PASSTHROUGH_CONTAINERS: &[&str] = &["Arc", "Rc", "Box", "Mutex", "RwLock", "RefCell", "Cell"];

// ================================================================================================
// Shared helpers
// ================================================================================================

/// Split a Rust path as written (`aws_sdk_s3 :: Client`, `::std::sync::Arc`) into segments,
/// dropping turbofish generics (`Vec::<u8>::new` -> `Vec`, `new`).
pub(crate) fn split_path(text: &str) -> Vec<String> {
    let mut cleaned = String::with_capacity(text.len());
    let mut depth = 0usize;
    for c in text.chars() {
        match c {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            c if depth == 0 && !c.is_whitespace() => cleaned.push(c),
            _ => {}
        }
    }
    cleaned
        .split("::")
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// `true` when an attribute marks test-only code: `#[cfg(test)]`, `#![cfg(test)]`,
/// `#[cfg(all(test, ...))]`, `#[test]`, `#[tokio::test]`, `#[rstest]`, `#[test_case(..)]`.
pub(crate) fn is_test_attribute(text: &str) -> bool {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let inner = compact
        .trim_start_matches("#!")
        .trim_start_matches('#')
        .trim_start_matches('[')
        .trim_end_matches(']');
    if let Some(predicate) = inner.strip_prefix("cfg(").and_then(|r| r.strip_suffix(')')) {
        return cfg_implies_test(predicate, 0);
    }
    // `test`, `tokio::test`, `test_log::test`, `rstest`, `rstest::rstest`,
    // `test_case`, `test_case::test_case`.
    let path = inner.split('(').next().unwrap_or("");
    let last = path.rsplit("::").next().unwrap_or(path);
    matches!(last, "test" | "rstest" | "test_case")
}

/// Nesting of `all(..)` followed in a `cfg` predicate; a deeper predicate is not test-only.
/// Bounds recursion on crafted input; real predicates nest one or two.
const MAX_CFG_DEPTH: usize = 16;

/// `true` when a `cfg` predicate (whitespace removed) can only hold in a test build:
/// `test`, or `all(..)` with such an argument. `any(test, ..)` and `not(test)` do not.
/// `depth` is the number of `all(..)` around `predicate`.
fn cfg_implies_test(predicate: &str, depth: usize) -> bool {
    if predicate == "test" {
        return true;
    }
    depth < MAX_CFG_DEPTH
        && predicate
            .strip_prefix("all(")
            .and_then(|r| r.strip_suffix(')'))
            .is_some_and(|args| {
                split_args(args)
                    .iter()
                    .any(|a| cfg_implies_test(a, depth + 1))
            })
}

/// Split on commas at parenthesis depth zero.
fn split_args(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in text.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if c == ',' && depth == 0 {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

/// Node kinds an outer attribute can mark as test-only code.
const ATTRIBUTED_KINDS: &[&str] = &[
    "function_item",
    "mod_item",
    "impl_item",
    "struct_item",
    "trait_item",
    "enum_item",
    "use_declaration",
    "type_item",
    "const_item",
    "static_item",
    "let_declaration",
    "expression_statement",
    "macro_invocation",
];

impl NodeRanges {
    /// `true` when `node` lies inside one of the ranges (they are disjoint and in order).
    fn contains(&self, node: &RustNode<'_>) -> bool {
        let r = node.range();
        let i = self.0.partition_point(|(start, _)| *start <= r.start);
        i > 0 && r.end <= self.0[i - 1].1
    }
}

impl FileScan {
    /// One cursor walk over the tree under `root` (no recursion, and no per-node walk up
    /// the tree, which tree-sitter makes linear in the depth): the outermost subtrees that
    /// start deeper than [`MAX_NODE_DEPTH`] (not entered), and the outermost items marked
    /// test-only by an attribute directly before them (comments aside), or the whole file
    /// for a leading `#![cfg(test)]`.
    fn of(root: &RustNode<'_>) -> Self {
        let mut scan = Self::default();
        let mut cursor = root.get_inner_node().walk();
        let top = cursor.node();
        // `root.text()` starts where the tree does, after any leading whitespace, while
        // node offsets count from the start of the file.
        let source = root.text();
        let base = top.start_byte();
        let text = |start: usize, end: usize| {
            source
                .get(start.saturating_sub(base)..end.saturating_sub(base))
                .unwrap_or("")
        };
        let mut leading = top.walk();
        let file_is_test = top
            .children(&mut leading)
            .take_while(|c| {
                matches!(
                    c.kind(),
                    INNER_ATTRIBUTE_ITEM | LINE_COMMENT | BLOCK_COMMENT
                )
            })
            .any(|c| {
                c.kind() == INNER_ATTRIBUTE_ITEM
                    && is_test_attribute(text(c.start_byte(), c.end_byte()))
            });
        if file_is_test {
            scan.test_code.0.push((top.start_byte(), top.end_byte()));
        }
        // Per open level: whether the run of attributes before the current node marks it.
        let mut marked = vec![false];
        loop {
            let n = cursor.node();
            let depth = marked.len() - 1;
            // An attributed item is recorded whole; nothing inside it needs a range.
            let marks_test = !file_is_test && marked[depth] && ATTRIBUTED_KINDS.contains(&n.kind());
            if marks_test {
                scan.test_code.0.push((n.start_byte(), n.end_byte()));
            }
            if depth >= MAX_NODE_DEPTH {
                scan.too_deep.0.push((n.start_byte(), n.end_byte()));
            } else if !marks_test && cursor.goto_first_child() {
                marked.push(false);
                continue;
            }
            loop {
                let n = cursor.node();
                let depth = marked.len() - 1;
                marked[depth] = match n.kind() {
                    "attribute_item" => {
                        marked[depth] || is_test_attribute(text(n.start_byte(), n.end_byte()))
                    }
                    LINE_COMMENT | BLOCK_COMMENT => marked[depth],
                    _ => false,
                };
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return scan;
                }
                marked.pop();
            }
        }
    }
}

/// The scan of the file `node` belongs to, made on the file's first match. A file with
/// code nested too deep to analyze is logged once.
fn file_scan<'r>(
    node: &RustNode<'_>,
    file: &Path,
    result: &'r mut ExtractionResult,
) -> &'r FileScan {
    result.scan.get_or_insert_with(|| {
        let scan = FileScan::of(&node.root().root());
        if !scan.too_deep.0.is_empty() {
            log::warn!(
                "{}: code nested more than {MAX_NODE_DEPTH} levels deep is not analyzed",
                file.display()
            );
        }
        scan
    })
}

/// `true` when `node` is nested deeper than [`MAX_NODE_DEPTH`]; such nodes are skipped.
fn too_deep(node: &RustNode<'_>, file: &Path, result: &mut ExtractionResult) -> bool {
    file_scan(node, file, result).too_deep.contains(node)
}

/// `true` when `node` sits in test-only code (see the module docs).
pub(crate) fn is_test_code(
    node: &RustNode<'_>,
    file: &Path,
    result: &mut ExtractionResult,
) -> bool {
    file_scan(node, file, result).test_code.contains(node)
}

/// Path of a type as written, without generics or references: `&'a Foo<T>` -> `Foo`,
/// `crate::m::Foo<T>` -> `crate::m::Foo`.
pub(crate) fn type_head(text: &str) -> String {
    let mut t = text.trim();
    loop {
        let before = t;
        t = t.trim_start_matches('&').trim_start();
        if let Some(rest) = t.strip_prefix('\'') {
            t = rest
                .trim_start_matches(|c: char| c.is_alphanumeric() || c == '_')
                .trim_start();
        }
        t = t.strip_prefix("mut ").unwrap_or(t).trim_start();
        t = t.strip_prefix("dyn ").unwrap_or(t).trim_start();
        if t == before {
            break;
        }
    }
    let end = t.find('<').unwrap_or(t.len());
    t[..end].trim().to_string()
}

/// The self type of the `impl` block enclosing `node`, as written, or the trait's name
/// inside a trait's default method. For a node of a re-parsed macro body, the macro's
/// (`outer`) enclosing block.
fn enclosing_impl_type(node: &RustNode<'_>, outer: Option<&RustNode<'_>>) -> Option<String> {
    let find = |n: &RustNode<'_>| {
        n.ancestors().find_map(|a| match a.kind().as_ref() {
            "impl_item" => a.field("type").map(|t| t.text().to_string()),
            "trait_item" => a.field("name").map(|t| t.text().to_string()),
            _ => None,
        })
    };
    find(node).or_else(|| outer.and_then(find))
}

fn named_args<'a>(call: &RustNode<'a>) -> Vec<RustNode<'a>> {
    call.field("arguments")
        .map(|args| {
            args.children()
                .filter(|c| {
                    c.is_named()
                        && !matches!(
                            c.kind().as_ref(),
                            "attribute_item" | "line_comment" | "block_comment"
                        )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn literal_value(node: &RustNode<'_>) -> ParameterValue {
    let text = node.text().to_string();
    match node.kind().as_ref() {
        "string_literal" | "raw_string_literal" => string_body(&text)
            .map_or(ParameterValue::Unresolved(text.clone()), |b| {
                ParameterValue::Resolved(b.to_string())
            }),
        "integer_literal" | "float_literal" | "boolean_literal" => ParameterValue::Resolved(text),
        _ => ParameterValue::Unresolved(text),
    }
}

/// The body of a string literal as written (escapes kept): `"a\""` -> `a\"`,
/// `b"k"` -> `k`, `r#"x"#` -> `x`. Exactly one delimiter is removed on each side.
fn string_body(text: &str) -> Option<&str> {
    let t = text.strip_prefix('b').unwrap_or(text);
    let t = t.strip_prefix('c').unwrap_or(t);
    if let Some(raw) = t.strip_prefix('r') {
        let hashes = raw.len() - raw.trim_start_matches('#').len();
        let closing = format!("\"{}", "#".repeat(hashes));
        return raw[hashes..]
            .strip_prefix('"')?
            .strip_suffix(closing.as_str());
    }
    t.strip_prefix('"')?.strip_suffix('"')
}

fn same_node(a: &RustNode<'_>, b: &RustNode<'_>) -> bool {
    a.range() == b.range() && a.kind() == b.kind()
}

// ================================================================================================
// Receiver extraction (scope walk)
// ================================================================================================

/// Convert an expression into a [`Receiver`] tree, following local bindings. `outer` is
/// the macro invocation when `node` belongs to a re-parsed macro body.
pub(crate) fn expr_to_receiver(
    node: &RustNode<'_>,
    depth: usize,
    outer: Option<&RustNode<'_>>,
) -> Receiver {
    if depth > MAX_RECEIVER_DEPTH || !spend_receiver_step() {
        return Receiver::Unknown {
            text: node.text().to_string(),
        };
    }
    match node.kind().as_ref() {
        "self" => Receiver::SelfValue {
            impl_type: enclosing_impl_type(node, outer),
        },
        "identifier" => {
            let name = node.text().to_string();
            let mut binding = find_binding(&name, node, depth, outer);
            // A unit struct value (`let c = Local;`) has its own type.
            if binding.is_none() && name.starts_with(|c: char| c.is_ascii_uppercase()) {
                binding = Some(Binding::Typed(name.clone()));
            }
            Receiver::Ident { name, binding }
        }
        // `Local { .. }` has the struct's type.
        "struct_expression" => match node.field("name") {
            Some(name) => Receiver::Ident {
                name: name.text().to_string(),
                binding: Some(Binding::Typed(name.text().to_string())),
            },
            None => unknown(node),
        },
        "field_expression" => match (node.field("value"), node.field("field")) {
            (Some(value), Some(field)) => Receiver::Field {
                base: Box::new(expr_to_receiver(&value, depth + 1, outer)),
                field: field.text().to_string(),
            },
            _ => unknown(node),
        },
        "reference_expression" => node
            .field("value")
            .map(|v| expr_to_receiver(&v, depth + 1, outer))
            .unwrap_or_else(|| unknown(node)),
        "await_expression" | "try_expression" | "parenthesized_expression" => node
            .children()
            .find(Node::is_named)
            .map(|c| expr_to_receiver(&c, depth + 1, outer))
            .unwrap_or_else(|| unknown(node)),
        "call_expression" => call_to_receiver(node, depth, outer),
        _ => unknown(node),
    }
}

fn unknown(node: &RustNode<'_>) -> Receiver {
    Receiver::Unknown {
        text: node.text().to_string(),
    }
}

fn call_to_receiver(node: &RustNode<'_>, depth: usize, outer: Option<&RustNode<'_>>) -> Receiver {
    let Some(function) = node.field("function") else {
        return unknown(node);
    };
    let args = named_args(node);
    match function.kind().as_ref() {
        "field_expression" => {
            let (Some(value), Some(field)) = (function.field("value"), function.field("field"))
            else {
                return unknown(node);
            };
            let method = field.text().to_string();
            if PASSTHROUGH_METHODS.contains(&method.as_str()) {
                return expr_to_receiver(&value, depth + 1, outer);
            }
            if args.is_empty() {
                Receiver::Getter {
                    base: Box::new(expr_to_receiver(&value, depth + 1, outer)),
                    method,
                }
            } else {
                unknown(node)
            }
        }
        "identifier" | "scoped_identifier" | "generic_function" => {
            let mut path = split_path(&function.text());
            let is_container_new = path.len() >= 2
                && path.last().map(String::as_str) == Some("new")
                && PASSTHROUGH_CONTAINERS.contains(&path[path.len() - 2].as_str());
            let is_wrapper_variant = path.len() == 1 && matches!(path[0].as_str(), "Some" | "Ok");
            if is_container_new || is_wrapper_variant {
                return args
                    .first()
                    .map(|a| expr_to_receiver(a, depth + 1, outer))
                    .unwrap_or_else(|| unknown(node));
            }
            if path.first().map(String::as_str) == Some("Self") {
                if let Some(impl_type) = enclosing_impl_type(node, outer) {
                    let mut replaced = split_path(&type_head(&impl_type));
                    replaced.extend(path.drain(1..));
                    path = replaced;
                }
            }
            Receiver::PathCall { path }
        }
        _ => unknown(node),
    }
}

/// Walk outwards from `from` to the nearest binding of `name`: the last `let` that binds
/// it before the use site in an enclosing block (shadowing respected: only that `let` is
/// followed, so repeated rebinding stays linear), a pattern (`if let`, `while let`,
/// `for`, a `match` arm), a closure parameter, or a parameter of the enclosing function.
/// In a re-parsed macro body the walk continues from the macro invocation (`outer`).
///
/// Work per call is bounded: at most [`MAX_BLOCK_STATEMENTS`] statements of a block are
/// scanned (in a longer block, a name used past that point is bound to an unknown value), at most
/// [`MAX_BINDING_ANCESTORS`] enclosing nodes are visited, and a pattern or condition
/// larger than [`MAX_PATTERN_BYTES`] is not searched (the name is treated as bound there,
/// to an unknown value). Each lookup takes a step of the [`RECEIVER_BUDGET`]; with none
/// left the name is bound to an unknown value.
fn find_binding(
    name: &str,
    from: &RustNode<'_>,
    depth: usize,
    outer: Option<&RustNode<'_>>,
) -> Option<Binding> {
    if !spend_receiver_step() {
        return Some(Binding::Opaque);
    }
    let mut child = from.clone();
    for (visited, anc) in from.ancestors().enumerate() {
        if visited >= MAX_BINDING_ANCESTORS {
            return Some(Binding::Opaque);
        }
        match anc.kind().as_ref() {
            "block" => {
                let use_start = child.range().start;
                let mut nearest = None;
                for (scanned, stmt) in anc.children().enumerate() {
                    if stmt.range().end > use_start {
                        break;
                    }
                    if scanned >= MAX_BLOCK_STATEMENTS {
                        // A later statement could rebind the name: unknown, not stale.
                        return Some(Binding::Opaque);
                    }
                    if stmt.kind().as_ref() == LET_DECLARATION && let_binds(&stmt, name) {
                        nearest = Some(stmt);
                    }
                }
                if let Some(stmt) = nearest {
                    return let_binding(&stmt, name, depth, outer);
                }
            }
            // `for x in ..`: the element type is not followed.
            "for_expression"
                if anc.field("body").is_some_and(|b| same_node(&b, &child))
                    && anc
                        .field("pattern")
                        .is_some_and(|p| pattern_mentions(&p, name)) =>
            {
                return Some(Binding::Opaque);
            }
            "if_expression" | "while_expression"
                if anc
                    .field("consequence")
                    .or_else(|| anc.field("body"))
                    .is_some_and(|b| same_node(&b, &child)) =>
            {
                if let Some(condition) = anc.field("condition") {
                    if let Some(b) = condition_binding(&condition, name, depth, outer) {
                        return Some(b);
                    }
                }
            }
            "match_arm"
                if anc.field("value").is_some_and(|v| same_node(&v, &child))
                    && anc
                        .field("pattern")
                        .is_some_and(|p| pattern_mentions(&p, name)) =>
            {
                let scrutinee = anc
                    .parent()
                    .and_then(|block| block.parent())
                    .and_then(|m| m.field("value"));
                let pattern = anc.field("pattern");
                return Some(
                    pattern
                        .as_ref()
                        .and_then(|p| p.children().find(Node::is_named).or(Some(p.clone())))
                        .and_then(|p| unwrap_pattern_binding(&p, name, scrutinee, depth, outer))
                        .unwrap_or(Binding::Opaque),
                );
            }
            "closure_expression" => {
                if let Some(params) = anc.field("parameters") {
                    for p in params.children() {
                        match p.kind().as_ref() {
                            "parameter" => {
                                if let Some(b) = param_binding(&p, name) {
                                    return Some(b);
                                }
                            }
                            "identifier" if p.text() == name => return None,
                            _ if p.is_named() && pattern_mentions(&p, name) => {
                                return Some(Binding::Opaque);
                            }
                            _ => {}
                        }
                    }
                }
            }
            "function_item" => {
                if anc.field("name").is_some_and(|n| n.text() == MACRO_FN) {
                    return outer.and_then(|o| find_binding(name, o, depth, None));
                }
                if let Some(params) = anc.field("parameters") {
                    for p in params.children() {
                        if p.kind().as_ref() == PARAMETER {
                            if let Some(b) = param_binding(&p, name) {
                                return Some(b);
                            }
                        }
                    }
                }
                return None;
            }
            _ => {}
        }
        child = anc;
    }
    None
}

/// The binding of `name` made by the `let` conditions of an `if`/`while` condition
/// (`if let Some(c) = &self.s3`, also in `&&` chains): the inner value for `Some(c)` /
/// `Ok(c)`, unknown for any other pattern that mentions `name`, `None` when no `let`
/// condition binds it.
fn condition_binding(
    condition: &RustNode<'_>,
    name: &str,
    depth: usize,
    outer: Option<&RustNode<'_>>,
) -> Option<Binding> {
    if condition.range().len() > MAX_PATTERN_BYTES {
        return Some(Binding::Opaque);
    }
    // The last `let` that binds `name` is the one in scope; only it is followed.
    let (cond, pattern) = condition
        .dfs()
        .filter(|n| n.kind().as_ref() == LET_CONDITION)
        .filter_map(|c| c.field("pattern").map(|p| (c, p)))
        .filter(|(_, p)| pattern_mentions(p, name))
        .last()?;
    Some(
        unwrap_pattern_binding(&pattern, name, cond.field("value"), depth, outer)
            .unwrap_or(Binding::Opaque),
    )
}

/// `Some(name)` or `Ok(name)` (also `ref`/`mut`): `name` is the inner value of `value`,
/// which the resolver reaches through `Option` and `Result` as transparent wrappers.
fn unwrap_pattern_binding(
    pattern: &RustNode<'_>,
    name: &str,
    value: Option<RustNode<'_>>,
    depth: usize,
    outer: Option<&RustNode<'_>>,
) -> Option<Binding> {
    if pattern.kind().as_ref() != TUPLE_STRUCT_PATTERN || pattern.range().len() > MAX_PATTERN_BYTES
    {
        return None;
    }
    let type_node = pattern.field("type")?;
    if !matches!(type_node.text().as_ref(), "Some" | "Ok") {
        return None;
    }
    let inner: Vec<RustNode<'_>> = pattern
        .children()
        .filter(|c| {
            c.is_named()
                && !same_node(&type_node, c)
                && !matches!(c.kind().as_ref(), LINE_COMMENT | BLOCK_COMMENT)
        })
        .collect();
    if inner.len() != 1 || pattern_name(inner.first()).as_deref() != Some(name) {
        return None;
    }
    let value = value?;
    Some(Binding::Init(Box::new(expr_to_receiver(
        &value,
        depth + 1,
        outer,
    ))))
}

/// `true` when `name` occurs as an identifier anywhere in `pattern` (tuple, slice,
/// nested patterns); used where the exact binding cannot be followed. A pattern larger
/// than [`MAX_PATTERN_BYTES`] is not searched and counts as mentioning `name`.
fn pattern_mentions(pattern: &RustNode<'_>, name: &str) -> bool {
    if pattern.range().len() > MAX_PATTERN_BYTES {
        return true;
    }
    pattern.dfs().any(|n| {
        matches!(
            n.kind().as_ref(),
            "identifier" | "shorthand_field_identifier"
        ) && n.text() == name
    })
}

/// Longest pattern text read as a plain name (`ref mut name`).
const MAX_NAME_PATTERN_BYTES: usize = 256;

fn pattern_name(pattern: Option<&RustNode<'_>>) -> Option<String> {
    let pattern = pattern?;
    if pattern.range().len() > MAX_NAME_PATTERN_BYTES {
        return None;
    }
    let text = pattern.text().to_string();
    let t = text.trim();
    let t = t.strip_prefix("ref ").unwrap_or(t).trim();
    let t = t.strip_prefix("mut ").unwrap_or(t).trim();
    if t.chars().all(|c| c.is_alphanumeric() || c == '_') {
        Some(t.to_string())
    } else {
        None
    }
}

/// `Some(binding)` when the `parameter` node `p` binds `name` ([`Binding::Opaque`] when
/// the parameter has no type to follow).
fn param_binding(p: &RustNode<'_>, name: &str) -> Option<Binding> {
    let pattern = p.field("pattern")?;
    let ty = p.field("type");
    if pattern_name(Some(&pattern)).as_deref() == Some(name) {
        return Some(ty.map_or(Binding::Opaque, |t| typed_or_generic(&t)));
    }
    let ty_text = ty.map(|t| t.text().to_string());
    pattern_binding(&pattern, name, ty_text.as_deref())
        .or_else(|| pattern_mentions(&pattern, name).then_some(Binding::Opaque))
}

/// Destructuring patterns with a declared type: `State(s): State<AppState>` binds `s` to
/// `AppState` (the wrapper's type argument); `AppState { s3, .. }: AppState` binds `s3` to
/// field `s3` of `AppState`.
fn pattern_binding(pattern: &RustNode<'_>, name: &str, ty: Option<&str>) -> Option<Binding> {
    // Callers fall back to `pattern_mentions`, which treats a large pattern as binding
    // the name to an unknown value.
    if pattern.range().len() > MAX_PATTERN_BYTES {
        return None;
    }
    match pattern.kind().as_ref() {
        "tuple_struct_pattern" => {
            let type_node = pattern.field("type");
            let inner: Vec<RustNode<'_>> = pattern
                .children()
                .filter(|c| {
                    c.is_named()
                        && !type_node.as_ref().is_some_and(|t| same_node(t, c))
                        && !matches!(c.kind().as_ref(), LINE_COMMENT | BLOCK_COMMENT)
                })
                .collect();
            if inner.len() == 1 && pattern_name(inner.first()).as_deref() == Some(name) {
                return Some(
                    ty.and_then(|t| generic_args(t).into_iter().next())
                        .map_or(Binding::Opaque, Binding::Typed),
                );
            }
            None
        }
        "struct_pattern" => {
            for fp in pattern
                .children()
                .filter(|c| c.kind().as_ref() == FIELD_PATTERN)
            {
                let Some(field) = fp.field("name") else {
                    continue;
                };
                let binds = match fp.field("pattern") {
                    Some(inner) => pattern_name(Some(&inner)).as_deref() == Some(name),
                    None => field.text() == name,
                };
                if binds {
                    let base_type = ty
                        .map(str::to_string)
                        .or_else(|| pattern.field("type").map(|t| t.text().to_string()));
                    return Some(base_type.map_or(Binding::Opaque, |t| {
                        Binding::Init(Box::new(Receiver::Field {
                            base: Box::new(Receiver::Ident {
                                name: String::new(),
                                binding: Some(Binding::Typed(t)),
                            }),
                            field: field.text().to_string(),
                        }))
                    }));
                }
            }
            None
        }
        _ => None,
    }
}

/// The binding for a declared type: [`Binding::Generic`] when the type is a generic type
/// parameter of an enclosing function, `impl` or trait, otherwise [`Binding::Typed`].
fn typed_or_generic(ty: &RustNode<'_>) -> Binding {
    let text = ty.text().to_string();
    let head = type_head(&text);
    if !head.contains("::") {
        for anc in ty.ancestors() {
            if matches!(
                anc.kind().as_ref(),
                "function_item" | "function_signature_item" | "impl_item" | "trait_item"
            ) {
                if let Some(generic) = generic_param_bound(&anc, &head) {
                    return generic;
                }
            }
        }
    }
    Binding::Typed(text)
}

/// `Some(Binding::Generic(bound))` when `name` is a type parameter of `item`, with its
/// first trait bound, inline (`<S: Storage>`) or in a `where` clause (`None` when
/// unbounded).
pub(crate) fn generic_param_bound(item: &RustNode<'_>, name: &str) -> Option<Binding> {
    let params = item.field("type_parameters")?;
    let declared = params.children().find(|p| {
        p.kind().as_ref() == TYPE_PARAMETER && p.field("name").is_some_and(|n| n.text() == name)
    })?;
    let first_bound = |text: &str| {
        text.trim()
            .trim_start_matches(':')
            .split('+')
            .map(str::trim)
            .find(|b| !b.is_empty() && !b.starts_with('\'') && !b.starts_with('?'))
            .map(str::to_string)
    };
    let inline = declared
        .field("bounds")
        .and_then(|b| first_bound(&b.text()));
    let bound = inline.or_else(|| {
        item.children()
            .filter(|c| c.kind().as_ref() == WHERE_CLAUSE)
            .flat_map(|w| w.children().collect::<Vec<_>>())
            .filter(|w| {
                w.kind().as_ref() == WHERE_PREDICATE
                    && w.field("left").is_some_and(|l| l.text() == name)
            })
            .find_map(|w| w.field("bounds").and_then(|b| first_bound(&b.text())))
    });
    Some(Binding::Generic(bound))
}

/// `true` when `stmt` (a `let_declaration`) binds `name`: exactly when [`let_binding`]
/// returns `Some`, without following the initializer.
fn let_binds(stmt: &RustNode<'_>, name: &str) -> bool {
    stmt.field("pattern").is_some_and(|p| {
        pattern_name(Some(&p)).as_deref() == Some(name) || pattern_mentions(&p, name)
    })
}

/// `Some(binding)` when `stmt` (a `let_declaration`) binds `name`, [`Binding::Opaque`]
/// when it has neither a type nor an initializer to follow.
fn let_binding(
    stmt: &RustNode<'_>,
    name: &str,
    depth: usize,
    outer: Option<&RustNode<'_>>,
) -> Option<Binding> {
    let pattern = stmt.field("pattern")?;
    if pattern_name(Some(&pattern)).as_deref() != Some(name) {
        let ty = stmt.field("type").map(|t| t.text().to_string());
        // `let Some(c) = <expr> else { .. };`
        if ty.is_none() {
            if let Some(b) =
                unwrap_pattern_binding(&pattern, name, stmt.field("value"), depth, outer)
            {
                return Some(b);
            }
        }
        return pattern_binding(&pattern, name, ty.as_deref())
            .or_else(|| pattern_mentions(&pattern, name).then_some(Binding::Opaque));
    }
    if let Some(t) = stmt.field("type") {
        return Some(typed_or_generic(&t));
    }
    Some(stmt.field("value").map_or(Binding::Opaque, |v| {
        Binding::Init(Box::new(expr_to_receiver(&v, depth + 1, outer)))
    }))
}

// ================================================================================================
// Extractors
// ================================================================================================

/// Extracts `use` declarations as [`UseBinding`]s.
pub(crate) struct RustUseExtractor;

impl SdkExtractor<Rust> for RustUseExtractor {
    type ExtractionResult = ExtractionResult;

    fn rule_yaml(&self) -> &'static str {
        "kind: use_declaration\npattern: $RS_USE"
    }

    fn discriminator_label(&self) -> &'static str {
        "RS_USE"
    }

    fn process(
        &self,
        node_match: &RustNodeMatch<'_>,
        source_file: &SourceFile,
        result: &mut ExtractionResult,
    ) {
        let node = node_match.get_node();
        if too_deep(node, &source_file.path, result) {
            return;
        }
        if is_test_code(node, &source_file.path, result) {
            return;
        }
        if node.range().len() > MAX_USE_BYTES {
            return;
        }
        if let Some(arg) = node.field("argument") {
            let (scope, module) = use_scope(node);
            let ctx = UseCtx {
                file: &source_file.path,
                offset: node.range().start,
                scope,
                module,
                copy_budget: Cell::new(node.range().len() * USE_COPY_FACTOR + USE_COPY_FLOOR),
                over_budget: Cell::new(false),
            };
            let before = result.uses.len();
            flatten_use_tree(&arg, &[], 0, &ctx, &mut result.uses);
            if ctx.spent() {
                result.uses.truncate(before);
            }
        }
    }
}

/// Where a `use` declaration sits: the byte range it is visible in, and the inline module
/// body it belongs to (`None` at file level).
fn use_scope(node: &RustNode<'_>) -> ((usize, usize), Option<(usize, usize)>) {
    let mut scope = None;
    for anc in node.ancestors() {
        let kind = anc.kind();
        if scope.is_none() && matches!(kind.as_ref(), "block" | "declaration_list") {
            let r = anc.range();
            scope = Some((r.start, r.end));
        }
        if let Some(module) = module_body_range(&anc) {
            return (scope.unwrap_or(module), Some(module));
        }
    }
    (scope.unwrap_or((0, usize::MAX)), None)
}

/// The byte range of `node` when it is the body of an inline `mod`.
fn module_body_range(node: &RustNode<'_>) -> Option<(usize, usize)> {
    (node.kind().as_ref() == DECLARATION_LIST
        && node.parent().is_some_and(|p| p.kind().as_ref() == MOD_ITEM))
    .then(|| {
        let r = node.range();
        (r.start, r.end)
    })
}

struct UseCtx<'f> {
    file: &'f Path,
    offset: usize,
    scope: (usize, usize),
    module: Option<(usize, usize)>,
    /// Bytes the bindings may still copy (see [`USE_COPY_FACTOR`]).
    copy_budget: Cell<usize>,
    /// Set once a copy did not fit the budget.
    over_budget: Cell<bool>,
}

impl UseCtx<'_> {
    /// Charges a copy of `prefix`; `false` once the budget is spent.
    fn charge(&self, prefix: &[String]) -> bool {
        let cost = prefix
            .iter()
            .map(|s| s.len() + std::mem::size_of::<String>())
            .sum::<usize>();
        match self.copy_budget.get().checked_sub(cost) {
            Some(left) if !self.over_budget.get() => {
                self.copy_budget.set(left);
                true
            }
            _ => {
                self.over_budget.set(true);
                false
            }
        }
    }

    fn spent(&self) -> bool {
        self.over_budget.get()
    }

    fn binding(&self, local: String, path: Vec<String>, glob: bool) -> UseBinding {
        UseBinding {
            file: self.file.to_path_buf(),
            local,
            path,
            glob,
            offset: self.offset,
            scope: self.scope,
            module: self.module,
        }
    }
}

/// Record the bindings of use tree `node` under `prefix`; `depth` is the number of `use`
/// lists `node` sits in (at most [`MAX_USE_LIST_DEPTH`] are followed).
fn flatten_use_tree(
    node: &RustNode<'_>,
    prefix: &[String],
    depth: usize,
    ctx: &UseCtx<'_>,
    out: &mut Vec<UseBinding>,
) {
    // A list hands `prefix` down without copying it; every other node copies it once.
    if node.kind().as_ref() != "use_list" && !ctx.charge(prefix) {
        return;
    }
    let join = |rest: &str| {
        let mut p = prefix.to_vec();
        p.extend(split_path(rest));
        p
    };
    match node.kind().as_ref() {
        "identifier" | "scoped_identifier" | "crate" | "self" | "super" => {
            let mut path = join(&node.text());
            if path.last().map(String::as_str) == Some("self") {
                path.pop();
            }
            if let Some(local) = path.last().cloned() {
                out.push(ctx.binding(local, path, false));
            }
        }
        "use_as_clause" => {
            if let (Some(path), Some(alias)) = (node.field("path"), node.field("alias")) {
                let mut path = join(&path.text());
                if path.last().map(String::as_str) == Some("self") {
                    path.pop();
                }
                let local = alias.text().to_string();
                if local != "_" {
                    out.push(ctx.binding(local, path, false));
                }
            }
        }
        "scoped_use_list" => {
            let new_prefix = node
                .field("path")
                .map(|p| join(&p.text()))
                .unwrap_or_else(|| prefix.to_vec());
            if let Some(list) = node.field("list") {
                flatten_use_tree(&list, &new_prefix, depth, ctx, out);
            }
        }
        "use_list" if depth < MAX_USE_LIST_DEPTH => {
            for child in node.children().filter(Node::is_named) {
                flatten_use_tree(&child, prefix, depth + 1, ctx, out);
            }
        }
        "use_wildcard" => {
            let text = node.text().to_string();
            let base = text.trim().trim_end_matches('*').trim_end_matches("::");
            out.push(ctx.binding("*".to_string(), join(base), true));
        }
        _ => {}
    }
}

/// Extracts struct field types, function return types, type aliases, the names of
/// locally declared types, inline module bodies, `#[cfg(test)] mod x;` declarations and
/// `Deref` targets.
pub(crate) struct RustItemExtractor;

impl SdkExtractor<Rust> for RustItemExtractor {
    type ExtractionResult = ExtractionResult;

    fn rule_yaml(&self) -> &'static str {
        r"any:
  - kind: struct_item
  - kind: enum_item
  - kind: union_item
  - kind: trait_item
  - kind: type_item
  - kind: function_item
  - kind: mod_item
  - kind: impl_item
pattern: $RS_ITEM"
    }

    fn discriminator_label(&self) -> &'static str {
        "RS_ITEM"
    }

    fn process(
        &self,
        node_match: &RustNodeMatch<'_>,
        source_file: &SourceFile,
        result: &mut ExtractionResult,
    ) {
        let node = node_match.get_node();
        if too_deep(node, &source_file.path, result) {
            return;
        }
        let file = source_file.path.clone();
        if node.kind().as_ref() == MOD_ITEM && node.field("body").is_none() {
            // `#[cfg(test)] mod tests;`: the module's own file is test code. Checked before
            // the test-code filter below, which matches this very declaration.
            let attributes = preceding_attributes(node);
            if attributes.iter().any(|a| is_test_attribute(a)) {
                if let Some(name) = node.field("name") {
                    result.test_mods.push(TestModDecl {
                        file,
                        name: name.text().to_string(),
                        path_attr: attributes.iter().find_map(|a| path_attribute(a)),
                    });
                }
            }
            return;
        }
        if is_test_code(node, &source_file.path, result) {
            return;
        }
        if node.kind().as_ref() == IMPL_ITEM {
            record_deref(node, &file, result);
            return;
        }
        let Some(name) = node.field("name").map(|n| n.text().to_string()) else {
            return;
        };
        let offset = node.range().start;
        match node.kind().as_ref() {
            "mod_item" => {
                if let Some(range) = node.field("body").and_then(|b| module_body_range(&b)) {
                    result.mods.push(ModRange { file, name, range });
                }
            }
            "struct_item" => {
                result.local_types.push(LocalType {
                    file: file.clone(),
                    name: name.clone(),
                });
                let Some(body) = node.field("body") else {
                    return;
                };
                match body.kind().as_ref() {
                    "field_declaration_list" => {
                        for f in body
                            .children()
                            .filter(|c| c.kind().as_ref() == FIELD_DECLARATION)
                        {
                            if let (Some(fname), Some(ftype)) = (f.field("name"), f.field("type")) {
                                result.fields.push(StructField {
                                    file: file.clone(),
                                    struct_name: name.clone(),
                                    field_name: fname.text().to_string(),
                                    type_text: field_type_text(node, &ftype.text()),
                                    offset: f.range().start,
                                });
                            }
                        }
                    }
                    "ordered_field_declaration_list" => {
                        let types = body.children().filter(|c| {
                            c.is_named()
                                && !matches!(
                                    c.kind().as_ref(),
                                    "visibility_modifier"
                                        | "attribute_item"
                                        | "line_comment"
                                        | "block_comment"
                                )
                        });
                        for (i, t) in types.enumerate() {
                            result.fields.push(StructField {
                                file: file.clone(),
                                struct_name: name.clone(),
                                field_name: i.to_string(),
                                type_text: field_type_text(node, &t.text()),
                                offset: t.range().start,
                            });
                        }
                    }
                    _ => {}
                }
            }
            "enum_item" | "union_item" | "trait_item" => {
                result.local_types.push(LocalType { file, name });
            }
            "type_item" => {
                // Associated types (`type Target = ..;` in an impl or trait) are not aliases.
                let associated = node.parent().is_some_and(|p| {
                    p.kind().as_ref() == DECLARATION_LIST
                        && p.parent()
                            .is_some_and(|g| matches!(g.kind().as_ref(), IMPL_ITEM | TRAIT_ITEM))
                });
                if let (false, Some(t)) = (associated, node.field("type")) {
                    result.aliases.push(TypeAlias {
                        file,
                        name,
                        type_text: t.text().to_string(),
                        offset,
                        module: use_scope(node).1,
                    });
                }
            }
            "function_item" => {
                let Some(ret) = node.field("return_type") else {
                    return;
                };
                let owner_type = node
                    .ancestors()
                    .take_while(|a| a.kind().as_ref() != FUNCTION_ITEM)
                    .find(|a| matches!(a.kind().as_ref(), IMPL_ITEM | TRAIT_ITEM))
                    .and_then(|i| i.field("type").or_else(|| i.field("name")))
                    .map(|t| type_head(&t.text()));
                let mut return_type = ret.text().to_string();
                if let Some(owner) = &owner_type {
                    return_type = replace_self(&return_type, owner);
                }
                result.fns.push(FnSig {
                    file,
                    name,
                    owner: owner_type.map(|o| split_path(&o).pop().unwrap_or(o)),
                    return_type,
                    offset,
                });
            }
            _ => {}
        }
    }
}

/// Texts of the attributes directly above `node`.
fn preceding_attributes(node: &RustNode<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let mut prev = node.prev();
    while let Some(p) = prev {
        match p.kind().as_ref() {
            "attribute_item" => out.push(p.text().to_string()),
            "line_comment" | "block_comment" => {}
            _ => break,
        }
        prev = p.prev();
    }
    out
}

/// `#[path = "x.rs"]` -> `x.rs`.
fn path_attribute(attr: &str) -> Option<String> {
    let compact: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
    let rest = compact.strip_prefix("#[path=\"")?;
    rest.strip_suffix("\"]").map(str::to_string)
}

/// A field's type text; a bare generic type parameter of the struct is replaced by its
/// first trait bound (`impl Bound`). An unbounded parameter is kept as written, so it
/// stays unresolved: an `impl Repo<aws_sdk_x::Client>` can make it a client.
fn field_type_text(item: &RustNode<'_>, type_text: &str) -> String {
    let head = type_head(type_text);
    if head == type_text.trim() && !head.contains("::") {
        if let Some(Binding::Generic(Some(bound))) = generic_param_bound(item, &head) {
            return format!("impl {bound}");
        }
    }
    type_text.to_string()
}

/// `impl Deref for Name { type Target = T; }` -> a [`DerefTarget`].
fn record_deref(node: &RustNode<'_>, file: &Path, result: &mut ExtractionResult) {
    let is_deref = node.field("trait").is_some_and(|t| {
        split_path(&type_head(&t.text())).last().map(String::as_str) == Some("Deref")
    });
    let (true, Some(self_type), Some(body)) = (is_deref, node.field("type"), node.field("body"))
    else {
        return;
    };
    let target = body
        .children()
        .filter(|c| c.kind().as_ref() == TYPE_ITEM)
        .find(|c| c.field("name").is_some_and(|n| n.text() == "Target"))
        .and_then(|c| c.field("type"));
    if let Some(target) = target {
        let head = type_head(&self_type.text());
        result.derefs.push(DerefTarget {
            file: file.to_path_buf(),
            type_name: split_path(&head).pop().unwrap_or(head),
            target: target.text().to_string(),
            offset: node.range().start,
        });
    }
}

/// Replace the `Self` keyword (whole word) in a type with `owner`. Linear in
/// the length of `type_text`.
fn replace_self(type_text: &str, owner: &str) -> String {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut out = String::with_capacity(type_text.len());
    let mut prev: Option<char> = None;
    let mut rest = type_text;
    while let Some(c) = rest.chars().next() {
        if rest.starts_with("Self")
            && prev.is_none_or(|p| !is_word(p))
            && rest[4..].chars().next().is_none_or(|n| !is_word(n))
        {
            out.push_str(owner);
            rest = &rest[4..];
            prev = Some('f');
        } else {
            out.push(c);
            rest = &rest[c.len_utf8()..];
            prev = Some(c);
        }
    }
    out
}

/// Extracts every `aws_sdk_<module>` identifier in a file.
pub(crate) struct RustCrateRefExtractor;

impl SdkExtractor<Rust> for RustCrateRefExtractor {
    type ExtractionResult = ExtractionResult;

    fn rule_yaml(&self) -> &'static str {
        "kind: identifier\nregex: ^aws_sdk_[a-z0-9_]+$\npattern: $RS_CRATE"
    }

    fn discriminator_label(&self) -> &'static str {
        "RS_CRATE"
    }

    fn process(
        &self,
        node_match: &RustNodeMatch<'_>,
        source_file: &SourceFile,
        result: &mut ExtractionResult,
    ) {
        let node = node_match.get_node();
        if too_deep(node, &source_file.path, result) {
            return;
        }
        if is_test_code(node, &source_file.path, result) {
            return;
        }
        if let Some(module) = node.text().strip_prefix("aws_sdk_") {
            let module = module.to_string();
            let file = &source_file.path;
            let client = names_client(node);
            // Only recent entries are checked, so many distinct names stay linear;
            // a duplicate further back is harmless (consumers merge them).
            match result
                .crate_refs
                .iter_mut()
                .rev()
                .take(CRATE_REF_DEDUP_WINDOW)
                .find(|r| &r.file == file && r.module == module)
            {
                Some(existing) => existing.client |= client,
                None => result.crate_refs.push(CrateRef {
                    file: file.clone(),
                    module,
                    client,
                }),
            }
        }
    }
}

/// `true` when the `aws_sdk_<m>` identifier `node` names the crate's service client:
/// `aws_sdk_m::Client`, `aws_sdk_m::client::..`, `use aws_sdk_m::{Client, ..}`, or the crate
/// itself brought into scope (`use aws_sdk_m;`, `use aws_sdk_m as m;`).
fn names_client(node: &RustNode<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let is_path_of_parent = parent.field("path").is_some_and(|p| same_node(&p, node));
    match parent.kind().as_ref() {
        "scoped_identifier" | "scoped_type_identifier" if is_path_of_parent => parent
            .field("name")
            .is_some_and(|n| matches!(n.text().as_ref(), "Client" | "client")),
        // Only the first segment of each item of the list is read (`{Client as S3}`,
        // `{client::Waiters}`, `{self, types::Object}`), so a long or deeply nested list
        // costs its item count for each crate name in it, not its whole text.
        "scoped_use_list" if is_path_of_parent => parent.field("list").is_some_and(|l| {
            l.children().filter(Node::is_named).any(|item| {
                let head = match item.kind().as_ref() {
                    "use_as_clause" | "scoped_identifier" | "scoped_use_list" => item.field("path"),
                    _ => Some(item),
                };
                head.is_some_and(|h| {
                    let text = h.text();
                    let first = text
                        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                        .next()
                        .unwrap_or("");
                    matches!(first, "Client" | "client" | "self")
                })
            })
        }),
        "use_declaration" | "use_as_clause" => true,
        _ => false,
    }
}

/// Extracts zero-argument method calls with their receiver and the rest of the builder
/// chain.
pub(crate) struct RustMethodCallExtractor;

impl SdkExtractor<Rust> for RustMethodCallExtractor {
    type ExtractionResult = ExtractionResult;

    fn rule_yaml(&self) -> &'static str {
        r"kind: call_expression
pattern: $RS_CALL
has:
  field: function
  kind: field_expression"
    }

    fn discriminator_label(&self) -> &'static str {
        "RS_CALL"
    }

    fn process(
        &self,
        node_match: &RustNodeMatch<'_>,
        source_file: &SourceFile,
        result: &mut ExtractionResult,
    ) {
        let node = node_match.get_node();
        if too_deep(node, &source_file.path, result) {
            return;
        }
        record_call(node, &source_file.path, None, None, result);
    }
}

/// Maps positions in a re-parsed macro body back to the source file.
struct SnippetMap {
    /// 0-based line and column, in the file, of the first character of the macro body.
    line0: usize,
    col0: usize,
    /// Length of the wrapper text that precedes the body on the snippet's first line.
    prefix_cols: usize,
}

impl SnippetMap {
    /// 0-based snippet `(line, column)` -> 0-based file `(line, column)`.
    const fn map(&self, line: usize, col: usize) -> (usize, usize) {
        if line == 0 {
            (self.line0, self.col0 + col.saturating_sub(self.prefix_cols))
        } else {
            (self.line0 + line, col)
        }
    }
}

fn location_of(node: &RustNode<'_>, file: &Path, map: Option<&SnippetMap>) -> Location {
    let Some(map) = map else {
        return Location::from_node(file.to_path_buf(), node);
    };
    let (start, end) = (node.start_pos(), node.end_pos());
    let s = map.map(start.line(), start.column(node));
    let e = map.map(end.line(), end.column(node));
    Location::new(file.to_path_buf(), (s.0 + 1, s.1 + 1), (e.0 + 1, e.1 + 1))
}

/// Number of method calls (with or without arguments, through `.await` and `?`) below
/// `value` in its receiver chain, counted up to `limit + 1`.
fn receiver_call_links(value: &RustNode<'_>, limit: usize) -> usize {
    let mut count = 0;
    let mut cur = value.clone();
    while count <= limit {
        let next = match cur.kind().as_ref() {
            "call_expression" => {
                let Some(next) = cur
                    .field("function")
                    .filter(|f| f.kind().as_ref() == FIELD_EXPRESSION)
                    .and_then(|f| f.field("value"))
                else {
                    break;
                };
                count += 1;
                next
            }
            "await_expression" | "try_expression" => {
                let Some(next) = cur.children().find(Node::is_named) else {
                    break;
                };
                next
            }
            _ => break,
        };
        cur = next;
    }
    count
}

/// Record `node` when it is a zero-argument method call. `outer` and `map` are set for
/// nodes of a re-parsed macro body: the macro invocation, and the position mapping.
fn record_call(
    node: &RustNode<'_>,
    file: &Path,
    outer: Option<&RustNode<'_>>,
    map: Option<&SnippetMap>,
    result: &mut ExtractionResult,
) {
    if node.kind().as_ref() != CALL_EXPRESSION || !named_args(node).is_empty() {
        return;
    }
    let Some(function) = node.field("function") else {
        return;
    };
    if function.kind().as_ref() != FIELD_EXPRESSION {
        return;
    }
    let (Some(value), Some(field)) = (function.field("value"), function.field("field")) else {
        return;
    };
    if field.kind().as_ref() != FIELD_IDENTIFIER {
        return;
    }
    let method = field.text().to_string();
    if NON_OPERATION_METHODS.contains(&method.as_str())
        || receiver_call_links(&value, MAX_RECEIVER_CALL_LINKS) > MAX_RECEIVER_CALL_LINKS
        || (outer.is_none() && is_test_code(node, file, result))
    {
        return;
    }

    // Walk up the method chain this call heads: `<node>.bucket(b).key(k).send()`.
    let mut chain: Vec<(String, RustNode<'_>)> = Vec::new();
    let mut top = node.clone();
    while chain.len() < MAX_CHAIN_LINKS {
        let Some(parent) = top.parent() else { break };
        if parent.kind().as_ref() != FIELD_EXPRESSION
            || !parent.field("value").is_some_and(|v| same_node(&v, &top))
        {
            break;
        }
        let Some(call) = parent.parent() else { break };
        if call.kind().as_ref() != CALL_EXPRESSION
            || !call
                .field("function")
                .is_some_and(|f| same_node(&f, &parent))
        {
            break;
        }
        let name = parent
            .field("field")
            .map(|f| f.text().to_string())
            .unwrap_or_default();
        chain.push((name, call.clone()));
        top = call;
    }

    let names: Vec<&str> = chain.iter().map(|(n, _)| n.as_str()).collect();
    // `.presigned(config)` builds a presigned request for the same operation.
    let terminal = if names.contains(&"send") || names.contains(&"presigned") {
        Terminal::Send
    } else if names.contains(&"wait") {
        Terminal::Wait
    } else {
        Terminal::None
    };

    let setters = chain
        .iter()
        .filter(|(n, _)| !NON_OPERATION_METHODS.contains(&n.as_str()))
        .enumerate()
        .filter_map(|(position, (name, call))| {
            let first = named_args(call).into_iter().next()?;
            Some(Parameter::Keyword {
                name: name.clone(),
                value: literal_value(&first),
                position,
                type_annotation: None,
            })
        })
        .collect();

    result.calls.push(Call {
        expr: top.text().to_string(),
        method,
        receiver: {
            RECEIVER_STEPS.with(|steps| steps.set(RECEIVER_BUDGET));
            expr_to_receiver(&value, 0, outer)
        },
        receiver_text: value.text().to_string(),
        terminal,
        setters,
        location: location_of(node, file, map),
        offset: outer.map_or(node.range().start, |o| o.range().start),
    });
}

/// Re-parses macro bodies (token trees to tree-sitter) and records the method calls in
/// them: `tokio::try_join!(a.get_object()..send(), ..)`, `println!("{:?}", c.list_buckets()..)`.
pub(crate) struct RustMacroExtractor;

impl SdkExtractor<Rust> for RustMacroExtractor {
    type ExtractionResult = ExtractionResult;

    fn rule_yaml(&self) -> &'static str {
        "kind: macro_invocation\npattern: $RS_MACRO"
    }

    fn discriminator_label(&self) -> &'static str {
        "RS_MACRO"
    }

    fn process(
        &self,
        node_match: &RustNodeMatch<'_>,
        source_file: &SourceFile,
        result: &mut ExtractionResult,
    ) {
        let node = node_match.get_node();
        if too_deep(node, &source_file.path, result) {
            return;
        }
        if is_test_code(node, &source_file.path, result) {
            return;
        }
        extract_macro_calls(node, node, &source_file.path, None, 0, result);
    }
}

/// Parse the body of macro invocation `mac` as expressions (wrapped in a function, as
/// call arguments for `(..)`/`[..]` bodies, as a block for `{..}` bodies) and record the
/// calls in it. `outer` is the invocation in the real file; nested macros recurse.
fn extract_macro_calls(
    mac: &RustNode<'_>,
    outer: &RustNode<'_>,
    file: &Path,
    parent_map: Option<&SnippetMap>,
    level: usize,
    result: &mut ExtractionResult,
) {
    if level >= MAX_MACRO_DEPTH {
        return;
    }
    let evaluates = mac.field("macro").is_none_or(|m| {
        let path = split_path(&m.text());
        !path
            .last()
            .is_some_and(|n| NON_EVALUATING_MACROS.contains(&n.as_str()))
    });
    if !evaluates {
        return;
    }
    let Some(tree) = mac.children().find(|c| c.kind().as_ref() == TOKEN_TREE) else {
        return;
    };
    let text = tree.text();
    if text.len() > MAX_MACRO_BYTES {
        return;
    }
    // A body is re-parsed only when it is properly delimited; an unterminated macro
    // (tree-sitter error recovery) is skipped. Slicing by characters keeps multi-byte
    // text safe.
    let mut chars = text.chars();
    let (Some(open), Some(close)) = (chars.next(), chars.next_back()) else {
        return;
    };
    if !matches!((open, close), ('(', ')') | ('[', ']') | ('{', '}')) {
        return;
    }
    let body = chars.as_str();
    let (prefix, suffix) = if open == '{' {
        (format!("fn {MACRO_FN}() {{ "), " }")
    } else {
        (format!("fn {MACRO_FN}() {{ {MACRO_FN}("), "); }")
    };
    let start = tree.start_pos();
    let (line, col) = (start.line(), start.column(&tree) + 1);
    let (line0, col0) = parent_map.map_or((line, col), |m| m.map(line, col));
    let map = SnippetMap {
        line0,
        col0,
        prefix_cols: prefix.chars().count(),
    };
    let snippet = Rust.ast_grep(format!("{prefix}{body}{suffix}"));
    // Test-only items in the body are skipped like the file's own (and are not walked
    // for depth, so skipping them also keeps deep nesting inside them cheap).
    let scan = FileScan::of(&snippet.root());
    for n in snippet.root().dfs() {
        if scan.too_deep.contains(&n) || scan.test_code.contains(&n) {
            continue;
        }
        match n.kind().as_ref() {
            "call_expression" => record_call(&n, file, Some(outer), Some(&map), result),
            "macro_invocation" => {
                extract_macro_calls(&n, outer, file, Some(&map), level + 1, result);
            }
            _ => {}
        }
    }
}

/// Extracts `Type::builder(..)` and `Type::new(..)` calls; the matcher keeps those whose
/// type resolves (through `use` bindings, so aliases count) to a credential provider that
/// calls an IAM-authorized API with the caller's credentials (see [`CREDENTIAL_HELPERS`]).
///
/// [`CREDENTIAL_HELPERS`]: super::CREDENTIAL_HELPERS
pub(crate) struct RustCredentialHelperExtractor;

impl SdkExtractor<Rust> for RustCredentialHelperExtractor {
    type ExtractionResult = ExtractionResult;

    fn rule_yaml(&self) -> &'static str {
        r"kind: call_expression
pattern: $RS_HELPER
has:
  field: function
  kind: scoped_identifier
  regex: '::\s*(builder|new)$'"
    }

    fn discriminator_label(&self) -> &'static str {
        "RS_HELPER"
    }

    fn process(
        &self,
        node_match: &RustNodeMatch<'_>,
        source_file: &SourceFile,
        result: &mut ExtractionResult,
    ) {
        let node = node_match.get_node();
        if too_deep(node, &source_file.path, result) {
            return;
        }
        if is_test_code(node, &source_file.path, result) {
            return;
        }
        let Some(function) = node.field("function") else {
            return;
        };
        result.helpers.push(CredentialHelper {
            expr: node.text().to_string(),
            path: split_path(&function.text()),
            location: Location::from_node(source_file.path.clone(), node),
            offset: node.range().start,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case("aws_sdk_s3::Client", vec!["aws_sdk_s3", "Client"])]
    #[case("::aws_sdk_s3 :: Client", vec!["aws_sdk_s3", "Client"])]
    #[case("Vec::<u8>::new", vec!["Vec", "new"])]
    fn test_split_path(#[case] input: &str, #[case] expected: Vec<&str>) {
        assert_eq!(split_path(input), expected);
    }

    #[rstest]
    #[case("#[cfg(test)]", true)]
    #[case("#![cfg(test)]", true)]
    #[case("#[cfg(all(test, feature = \"x\"))]", true)]
    #[case("#[test]", true)]
    #[case("#[tokio::test]", true)]
    #[case("#[tokio::test(flavor = \"multi_thread\")]", true)]
    #[case("#[cfg(not(test))]", false)]
    #[case("#[cfg(all(test_utils, feature = \"x\"))]", false)]
    #[case("#[cfg(all(feature = \"x\", test))]", true)]
    #[case("#[cfg(any(test, feature = \"x\"))]", false)]
    #[case("#[cfg(testing)]", false)]
    #[case("#[derive(Debug)]", false)]
    #[case("#[async_trait::async_trait]", false)]
    fn test_is_test_attribute(#[case] attr: &str, #[case] expected: bool) {
        assert_eq!(is_test_attribute(attr), expected, "{attr}");
    }

    #[rstest]
    #[case("&'a mut Foo<T>", "Foo")]
    #[case("crate::m::Foo<T>", "crate::m::Foo")]
    #[case("dyn Trait", "Trait")]
    #[case("&dyn Trait", "Trait")]
    fn test_type_head(#[case] input: &str, #[case] expected: &str) {
        assert_eq!(type_head(input), expected);
    }

    #[rstest]
    #[case(r#""a\"""#, r#"a\""#)]
    #[case(r#"b"k""#, "k")]
    #[case(r##"r#"x"y"#"##, r#"x"y"#)]
    #[case(r#""""#, "")]
    fn test_string_body(#[case] literal: &str, #[case] expected: &str) {
        assert_eq!(string_body(literal), Some(expected), "{literal}");
    }

    #[test]
    fn test_replace_self() {
        assert_eq!(replace_self("Result<Self, E>", "Foo"), "Result<Foo, E>");
        assert_eq!(replace_self("SelfRef", "Foo"), "SelfRef");
        assert_eq!(replace_self("&Self", "Foo"), "&Foo");
    }

    #[test]
    fn test_a_spent_receiver_budget_gives_an_unknown_receiver() {
        let root = Rust.ast_grep("fn f(c: &aws_sdk_s3::Client) { c.list_buckets(); }");
        let receiver = root
            .root()
            .dfs()
            .find(|n| {
                n.kind().as_ref() == "identifier"
                    && n.text() == "c"
                    && n.parent()
                        .is_some_and(|p| p.kind().as_ref() == FIELD_EXPRESSION)
            })
            .expect("receiver identifier");
        RECEIVER_STEPS.with(|steps| steps.set(RECEIVER_BUDGET));
        assert!(matches!(
            expr_to_receiver(&receiver, 0, None),
            Receiver::Ident {
                binding: Some(Binding::Typed(_)),
                ..
            }
        ));
        RECEIVER_STEPS.with(|steps| steps.set(1));
        assert!(matches!(
            expr_to_receiver(&receiver, 0, None),
            Receiver::Ident {
                binding: Some(Binding::Opaque),
                ..
            }
        ));
        RECEIVER_STEPS.with(|steps| steps.set(0));
        assert!(matches!(
            expr_to_receiver(&receiver, 0, None),
            Receiver::Unknown { .. }
        ));
    }
}
