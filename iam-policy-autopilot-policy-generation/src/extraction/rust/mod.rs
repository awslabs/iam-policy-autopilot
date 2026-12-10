//! Rust extraction module: AWS SDK for Rust method call extraction.
//!
//! Provides [`RustLanguageExtractor`], which implements the framework's
//! [`LanguageExtractor`] trait (the same two-phase extract-then-match pipeline the Java
//! extractor uses).
//!
//! # What is recognised
//!
//! - Fluent operations: `client.get_object().bucket(b).send().await`, including the
//!   paginator form `client.list_objects_v2().into_paginator().send()`.
//! - Waiters: `client.wait_until_bucket_exists().bucket(b).wait(d).await`, mapped to the
//!   polled operation.
//! - `aws_config::sts::AssumeRoleProvider` construction (also through a `use .. as`
//!   alias), mapped to `sts:AssumeRole`.
//! - Calls inside macro bodies (`tokio::try_join!(..)`, `println!(..)`).
//!
//! # How a call is matched to a service
//!
//! 1. **Receiver resolved** (struct field, local binding, parameter, helper function or
//!    getter return type, `use` alias, `type` alias, generic bound, destructured
//!    parameter, `Deref` target): an `aws_sdk_<module>::Client` pins the call to that
//!    service; any other type drops it, which keeps wrapper traits that mirror SDK method
//!    names out (also `self` in a trait's default method, and generics bounded by a local
//!    trait).
//! 2. **Receiver unresolved**: the call is kept only when the chain ends in `.send()`
//!    (operations) or `.wait(..)` (waiters) and the method names an operation of an
//!    `aws_sdk_*` crate whose **client** the same file names (`aws_sdk_s3::Client`,
//!    `use aws_sdk_s3 as s3;`); naming only its data types (`aws_sdk_s3::types::Object`)
//!    is not enough.
//!
//! Code in test-only modules is skipped, both inline (`#[cfg(test)] mod tests { .. }`)
//! and out of line (`#[cfg(test)] mod tests;` makes `tests.rs` / `tests/mod.rs` test code).
//!
//! Operation names are matched case- and underscore-insensitively (see [`naming`]).
//!
//! [`LanguageExtractor`]: crate::extraction::framework::LanguageExtractor

pub(crate) mod extractors;
pub(crate) mod naming;
pub(crate) mod node_kinds;
pub(crate) mod resolve;
pub(crate) mod types;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use ast_grep_language::Rust;

use crate::extraction::framework::{
    LanguageExtractor, LanguageExtractorSet, SdkExtractor, UtilitiesModel,
};
use crate::extraction::rust::extractors::{
    RustCrateRefExtractor, RustCredentialHelperExtractor, RustItemExtractor, RustMacroExtractor,
    RustMethodCallExtractor, RustUseExtractor,
};
use crate::extraction::rust::naming::{crate_module_for_service_id, normalize_method_name};
use crate::extraction::rust::resolve::{Resolved, Resolver, Site};
use crate::extraction::rust::types::{Call, ExtractionResult, Terminal, TestModDecl};
use crate::extraction::{SdkMethodCall, SdkMethodCallMetadata, ServiceModelIndex};
use std::cell::RefCell;

/// Credential providers that sign an IAM-authorized call with the caller's credentials.
/// `(canonical type path, service, operation)`.
pub(crate) const CREDENTIAL_HELPERS: &[(&[&str], &str, &str)] = &[
    (
        &["aws_config", "sts", "AssumeRoleProvider"],
        "sts",
        "AssumeRole",
    ),
    (
        &["aws_config", "sts", "assume_role", "AssumeRoleProvider"],
        "sts",
        "AssumeRole",
    ),
    (
        &["aws_config", "sts", "AssumeRoleProviderBuilder"],
        "sts",
        "AssumeRole",
    ),
    (
        &[
            "aws_config",
            "sts",
            "assume_role",
            "AssumeRoleProviderBuilder",
        ],
        "sts",
        "AssumeRole",
    ),
];

/// The Rust language extractor. Stateless, like [`JavaLanguageExtractor`].
///
/// [`JavaLanguageExtractor`]: crate::extraction::java::JavaLanguageExtractor
pub(crate) struct RustLanguageExtractor;

impl LanguageExtractor for RustLanguageExtractor {
    type Language = Rust;
    type ExtractionResult = ExtractionResult;

    fn extractor_set(&self) -> LanguageExtractorSet<Rust, ExtractionResult> {
        LanguageExtractorSet::new(
            Rust,
            vec![
                Box::new(RustUseExtractor)
                    as Box<dyn SdkExtractor<Rust, ExtractionResult = ExtractionResult>>,
                Box::new(RustItemExtractor),
                Box::new(RustCrateRefExtractor),
                Box::new(RustCredentialHelperExtractor),
                Box::new(RustMethodCallExtractor),
                Box::new(RustMacroExtractor),
            ],
        )
        .expect("rust extractor labels must be unique")
    }

    fn utilities_model(&self) -> Option<&'static UtilitiesModel> {
        None
    }

    fn match_calls(
        &self,
        ir: &ExtractionResult,
        service_index: &ServiceModelIndex,
        _utilities_model: Option<&UtilitiesModel>,
    ) -> Vec<SdkMethodCall> {
        // Items of out-of-line test modules (mocks named `Client`, helpers) must not
        // shape how production receivers resolve, so they are left out of the indexes.
        let test_files = TestFiles::new(&ir.test_mods);
        let production = production_ir(ir, &test_files);
        let resolver = Resolver::new(&production);

        // aws_sdk_<module> -> botocore service names
        let mut module_to_services: HashMap<String, Vec<String>> = HashMap::new();
        for (name, def) in &service_index.services {
            module_to_services
                .entry(crate_module_for_service_id(&def.metadata.service_id))
                .or_default()
                .push(name.clone());
        }

        // aws_sdk_<module> crates whose client a file names (evidence for tier 2)
        let mut named: HashMap<(&Path, &str), bool> = HashMap::new();
        for r in &production.crate_refs {
            *named
                .entry((r.file.as_path(), r.module.as_str()))
                .or_default() |= r.client;
        }
        let mut client_refs_by_file: HashMap<&Path, HashSet<&str>> = HashMap::new();
        for ((file, module), client) in named {
            if client || resolver.file_uses_client(file, module) {
                client_refs_by_file.entry(file).or_default().insert(module);
            }
        }

        let mut output = Vec::new();
        for call in ir
            .calls
            .iter()
            .filter(|c| !test_files.contains(&c.location.file_path))
        {
            output.extend(match_call(
                call,
                service_index,
                &resolver,
                &module_to_services,
                &client_refs_by_file,
            ));
        }

        for helper in ir
            .helpers
            .iter()
            .filter(|h| !test_files.contains(&h.location.file_path))
        {
            let Some((fn_name, type_path)) = helper.path.split_last() else {
                continue;
            };
            if !matches!(fn_name.as_str(), "builder" | "new") {
                continue;
            }
            let canonical = resolver.canonical_path(
                type_path,
                Site::at(&helper.location.file_path, helper.offset),
            );
            for (path, service, operation) in CREDENTIAL_HELPERS {
                if canonical
                    .iter()
                    .map(String::as_str)
                    .eq(path.iter().copied())
                    && service_index.services.contains_key(*service)
                {
                    output.push(SdkMethodCall {
                        name: (*operation).to_string(),
                        possible_services: vec![(*service).to_string()],
                        metadata: Some(SdkMethodCallMetadata::new(
                            helper.expr.clone(),
                            helper.location.clone(),
                        )),
                    });
                }
            }
        }

        output
    }
}

/// Files that hold test-only modules declared out of line (`#[cfg(test)] mod tests;`):
/// `tests.rs` or `tests/mod.rs` beside the declaring crate root or `mod.rs`, or in the
/// declaring file's own directory (`foo.rs` -> `foo/tests.rs`); everything below the
/// module's directory is part of it. A `#[path = ".."]` module is only the `.rs` file it
/// names. Crate roots are `lib.rs` and `main.rs`, files directly in `src/bin/`, and
/// `build.rs` or files directly in `examples/`, `benches/` or `tests/` beside a
/// `Cargo.toml`. Paths are compared in canonical form (or lexically normalized when the
/// file cannot be found).
struct TestFiles {
    files: HashSet<PathBuf>,
    dirs: Vec<PathBuf>,
    /// Per-file answers, so file-system checks run once per file.
    decided: RefCell<HashMap<PathBuf, bool>>,
}

/// `true` when `file` is a crate root or a `mod.rs`, whose child modules sit beside it.
fn is_root_or_mod_rs(file: &Path) -> bool {
    let dir = file.parent().unwrap_or_else(|| Path::new(""));
    let dir_name = dir.file_name().and_then(|n| n.to_str());
    let beside_manifest = |d: &Path| d.join("Cargo.toml").is_file();
    match file.file_stem().and_then(|s| s.to_str()) {
        Some("lib" | "main" | "mod") => true,
        Some("build") if beside_manifest(dir) => true,
        _ => match dir_name {
            Some("bin") => dir
                .parent()
                .and_then(|p| p.file_name())
                .is_some_and(|n| n == "src"),
            Some("examples" | "benches" | "tests") => dir.parent().is_some_and(beside_manifest),
            _ => false,
        },
    }
}

/// `true` for a file under a crate's integration-test directory (`tests/` beside the
/// file's nearest `Cargo.toml`), which only `cargo test` builds.
fn is_integration_test(file: &Path) -> bool {
    // Judged by the file's nearest Cargo.toml: `tests/` must be that crate's own.
    for dir in file.ancestors().skip(1) {
        if dir.join("Cargo.toml").is_file() {
            return file
                .strip_prefix(dir)
                .ok()
                .and_then(|rel| rel.components().next())
                .is_some_and(|c| c.as_os_str() == "tests");
        }
    }
    false
}

impl TestFiles {
    fn new(decls: &[TestModDecl]) -> Self {
        let mut files = HashSet::new();
        let mut dirs = Vec::new();
        for d in decls {
            let dir = d.file.parent().unwrap_or_else(|| Path::new(""));
            if let Some(path) = &d.path_attr {
                let target = dir.join(path);
                if target.extension().is_some_and(|e| e == "rs") {
                    files.insert(normalize(&target));
                }
                continue;
            }
            let base = if is_root_or_mod_rs(&d.file) {
                dir.to_path_buf()
            } else {
                let stem = d.file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                dir.join(stem)
            };
            files.insert(normalize(&base.join(format!("{}.rs", d.name))));
            dirs.push(normalize(&base.join(&d.name)));
        }
        Self {
            files,
            dirs,
            decided: RefCell::new(HashMap::new()),
        }
    }

    fn contains(&self, file: &Path) -> bool {
        if let Some(known) = self.decided.borrow().get(file) {
            return *known;
        }
        let test = is_integration_test(file) || {
            !self.files.is_empty() && {
                let file = normalize(file);
                self.files.contains(file.as_path()) || self.dirs.iter().any(|d| file.starts_with(d))
            }
        };
        self.decided.borrow_mut().insert(file.to_path_buf(), test);
        test
    }
}

/// The canonical form of `path` when it exists, else `path` with `.` and `..` resolved
/// lexically.
fn normalize(path: &Path) -> PathBuf {
    if let Ok(p) = std::fs::canonicalize(path) {
        return p;
    }
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// `ir` without the declarations found in test-module files.
fn production_ir(ir: &ExtractionResult, test_files: &TestFiles) -> ExtractionResult {
    let keep = |f: &Path| !test_files.contains(f);
    ExtractionResult {
        uses: ir.uses.iter().filter(|u| keep(&u.file)).cloned().collect(),
        aliases: ir
            .aliases
            .iter()
            .filter(|a| keep(&a.file))
            .cloned()
            .collect(),
        fields: ir
            .fields
            .iter()
            .filter(|f| keep(&f.file))
            .cloned()
            .collect(),
        fns: ir.fns.iter().filter(|f| keep(&f.file)).cloned().collect(),
        local_types: ir
            .local_types
            .iter()
            .filter(|t| keep(&t.file))
            .cloned()
            .collect(),
        crate_refs: ir
            .crate_refs
            .iter()
            .filter(|r| keep(&r.file))
            .cloned()
            .collect(),
        calls: Vec::new(),
        helpers: Vec::new(),
        mods: ir.mods.iter().filter(|m| keep(&m.file)).cloned().collect(),
        test_mods: Vec::new(),
        derefs: ir
            .derefs
            .iter()
            .filter(|d| keep(&d.file))
            .cloned()
            .collect(),
    }
}

fn match_call(
    call: &Call,
    service_index: &ServiceModelIndex,
    resolver: &Resolver<'_>,
    module_to_services: &HashMap<String, Vec<String>>,
    client_refs_by_file: &HashMap<&Path, HashSet<&str>>,
) -> Vec<SdkMethodCall> {
    let (refs, is_waiter) = match call.method.strip_prefix("wait_until_") {
        Some(waiter) => (
            service_index
                .waiter_lookup
                .get(&normalize_method_name(waiter)),
            true,
        ),
        None => (
            service_index
                .method_lookup
                .get(&normalize_method_name(&call.method)),
            false,
        ),
    };
    let Some(refs) = refs else {
        return Vec::new();
    };

    let file = call.location.file_path.as_path();
    let mut receiver_type =
        resolver.resolve_call_receiver(&call.receiver, Site::at(file, call.offset));
    if let Resolved::Local(ty) = &receiver_type {
        // A local newtype that derefs to a client (`impl Deref for S3 { type Target = Client; }`).
        if let Resolved::Sdk(m) = resolver.resolve_deref(ty) {
            receiver_type = Resolved::Sdk(m);
        }
    }
    let allowed: HashSet<&str> = match receiver_type {
        Resolved::Sdk(module) => module_to_services
            .get(&module)
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect(),
        Resolved::Unknown => {
            let terminal_ok = if is_waiter {
                call.terminal == Terminal::Wait
            } else {
                call.terminal == Terminal::Send
            };
            if !terminal_ok {
                return Vec::new();
            }
            client_refs_by_file
                .get(file)
                .into_iter()
                .flatten()
                .filter_map(|m| module_to_services.get(*m))
                .flatten()
                .map(String::as_str)
                .collect()
        }
        Resolved::Local(_) | Resolved::Other => return Vec::new(),
    };

    // operation name -> services (an operation name can exist in several services)
    let mut by_operation: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for r in refs {
        if allowed.contains(r.service_name.as_str()) {
            by_operation
                .entry(r.operation_name.as_str())
                .or_default()
                .insert(r.service_name.as_str());
        }
    }

    by_operation
        .into_iter()
        .map(|(operation, services)| SdkMethodCall {
            name: operation.to_string(),
            possible_services: services.into_iter().map(str::to_string).collect(),
            metadata: Some(
                SdkMethodCallMetadata::new(call.expr.clone(), call.location.clone())
                    .with_parameters(call.setters.clone())
                    .with_receiver(call.receiver_text.clone()),
            ),
        })
        .collect()
}

#[cfg(test)]
mod tests;
