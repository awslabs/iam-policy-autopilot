//! Receiver-type resolution for the Rust matcher.
//!
//! Resolves a [`Receiver`] tree (captured during extraction) to the type it denotes,
//! using the bindings, struct fields, function signatures and type aliases of **every**
//! analyzed file, so that a client stored in a struct declared in one file and used in
//! another still resolves.
//!
//! Names are looked up at a [`Site`]: a file and, when known, a byte position. A `use`
//! binding is visible at a position when the position lies in the block or module body
//! the `use` sits in and in the same inline module (Rust modules do not inherit their
//! parent's imports). Each top-level resolution has a work budget, so that hostile input
//! (thousands of same-named aliases that refer to each other) cannot make it explode.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::extraction::rust::extractors::{split_path, type_head};
use crate::extraction::rust::types::{
    Binding, DerefTarget, ExtractionResult, FnSig, ModRange, Receiver, StructField, TypeAlias,
    UseBinding,
};

/// Guards recursion through bindings, aliases and return types.
const MAX_RESOLVE_DEPTH: usize = 12;

/// Resolution steps allowed per top-level resolution; when spent, the answer is `Unknown`.
const RESOLVE_BUDGET: usize = 4096;

/// Same-named type aliases a lookup across modules or files considers. Real code has a
/// handful; with more, the name is `Unknown` instead of resolving each of them.
const MAX_SAME_NAME_ALIASES: usize = 64;

/// Getters that, on an SDK client's container (`OnceLock<Client>`, `OnceCell<Client>`,
/// `LazyLock<Client>`), return the client. A local type's own method of that name is
/// looked up like any getter first.
const CONTAINER_GETTERS: &[&str] = &["get", "get_mut", "force"];

/// Containers whose first type argument is the type that matters for method calls.
const TRANSPARENT_GENERICS: &[&str] = &[
    "Arc", "Rc", "Box", "Option", "Mutex", "RwLock", "RefCell", "Cell", "OnceCell", "OnceLock",
    "LazyLock", "Lazy", "Result", "Pin", "Cow",
];

/// Crates known not to contain AWS SDK service clients.
const NON_SDK_CRATES: &[&str] = &[
    "std",
    "core",
    "alloc",
    "tokio",
    "futures",
    "serde",
    "serde_json",
    "aws_config",
    "aws_types",
    "aws_credential_types",
    "aws_runtime",
    "aws_sigv4",
    "async_trait",
    "anyhow",
    "thiserror",
    "log",
    "tracing",
];

/// What a receiver denotes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resolved {
    /// An AWS SDK for Rust service client, `aws_sdk_<module>::Client`.
    Sdk(String),
    /// A type declared in the analyzed sources (by name).
    Local(String),
    /// Some other known type that is not an SDK service client.
    Other,
    /// Not determinable statically.
    Unknown,
}

/// Where a name is looked up: a file and, when known, a byte position in it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Site<'p> {
    pub(crate) file: &'p Path,
    pub(crate) pos: Option<usize>,
}

impl<'p> Site<'p> {
    pub(crate) const fn at(file: &'p Path, pos: usize) -> Self {
        Self {
            file,
            pos: Some(pos),
        }
    }
}

/// Indexes over the whole-project IR, built once per `match_calls`.
pub(crate) struct Resolver<'a> {
    uses_by_file: HashMap<&'a Path, Vec<&'a UseBinding>>,
    uses_by_local: HashMap<&'a str, Vec<&'a UseBinding>>,
    aliases_by_name: HashMap<&'a str, Vec<&'a TypeAlias>>,
    fields_by_struct: HashMap<&'a str, Vec<&'a StructField>>,
    fns_by_name: HashMap<&'a str, Vec<&'a FnSig>>,
    /// Free functions by name.
    free_fns_by_name: HashMap<&'a str, Vec<&'a FnSig>>,
    local_types: HashSet<&'a str>,
    local_types_by_file: HashMap<&'a Path, HashSet<&'a str>>,
    mods_by_file: HashMap<&'a Path, FileMods<'a>>,
    /// The crate location of each file that has functions, `use` declarations or inline
    /// modules.
    locs_by_file: HashMap<&'a Path, CrateLoc>,
    /// Directories holding an analyzed `main.rs` (see [`crate_location`]).
    main_dirs: HashSet<&'a Path>,
    derefs_by_type: HashMap<&'a str, Vec<&'a DerefTarget>>,
    /// Analyzed files that may declare each file's module (its parent module), for
    /// `use super::*`.
    parents_by_file: HashMap<&'a Path, Vec<PathBuf>>,
    budget: Cell<usize>,
}

impl<'a> Resolver<'a> {
    pub(crate) fn new(ir: &'a ExtractionResult) -> Self {
        let mut uses_by_file: HashMap<&Path, Vec<&UseBinding>> = HashMap::new();
        let mut uses_by_local: HashMap<&str, Vec<&UseBinding>> = HashMap::new();
        for u in &ir.uses {
            uses_by_file.entry(u.file.as_path()).or_default().push(u);
            if !u.glob {
                uses_by_local.entry(u.local.as_str()).or_default().push(u);
            }
        }
        let mut aliases_by_name: HashMap<&str, Vec<&TypeAlias>> = HashMap::new();
        for a in &ir.aliases {
            aliases_by_name.entry(a.name.as_str()).or_default().push(a);
        }
        let mut fields_by_struct: HashMap<&str, Vec<&StructField>> = HashMap::new();
        for f in &ir.fields {
            fields_by_struct
                .entry(f.struct_name.as_str())
                .or_default()
                .push(f);
        }
        let mut fns_by_name: HashMap<&str, Vec<&FnSig>> = HashMap::new();
        for f in &ir.fns {
            fns_by_name.entry(f.name.as_str()).or_default().push(f);
        }
        let mut local_types_by_file: HashMap<&Path, HashSet<&str>> = HashMap::new();
        for t in &ir.local_types {
            local_types_by_file
                .entry(t.file.as_path())
                .or_default()
                .insert(t.name.as_str());
        }
        let mut mods_in_file: HashMap<&Path, Vec<&ModRange>> = HashMap::new();
        for m in &ir.mods {
            mods_in_file.entry(m.file.as_path()).or_default().push(m);
        }
        let mods_by_file = mods_in_file
            .into_iter()
            .map(|(f, mods)| (f, FileMods::new(mods)))
            .collect();
        let mut free_fns_by_name: HashMap<&str, Vec<&FnSig>> = HashMap::new();
        for f in ir.fns.iter().filter(|f| f.owner.is_none()) {
            free_fns_by_name.entry(f.name.as_str()).or_default().push(f);
        }
        let files: HashSet<&Path> = ir
            .fns
            .iter()
            .map(|f| f.file.as_path())
            .chain(ir.uses.iter().map(|u| u.file.as_path()))
            .chain(ir.mods.iter().map(|m| m.file.as_path()))
            .collect();
        let main_dirs: HashSet<&Path> = files
            .iter()
            .filter(|f| f.file_name().is_some_and(|n| n == "main.rs"))
            .filter_map(|f| f.parent())
            .collect();
        let locs_by_file: HashMap<&Path, CrateLoc> = files
            .iter()
            .map(|f| (*f, crate_location(f, &main_dirs)))
            .collect();
        let mut derefs_by_type: HashMap<&str, Vec<&DerefTarget>> = HashMap::new();
        for d in &ir.derefs {
            derefs_by_type
                .entry(d.type_name.as_str())
                .or_default()
                .push(d);
        }
        let files: HashSet<&Path> = ir
            .uses
            .iter()
            .map(|u| u.file.as_path())
            .chain(ir.local_types.iter().map(|t| t.file.as_path()))
            .chain(ir.fns.iter().map(|f| f.file.as_path()))
            .chain(ir.aliases.iter().map(|a| a.file.as_path()))
            .collect();
        let parents_by_file = files
            .iter()
            .map(|f| {
                let found: Vec<PathBuf> = parent_module_candidates(f)
                    .into_iter()
                    .filter(|c| files.contains(c.as_path()))
                    .collect();
                (*f, found)
            })
            .collect();
        Self {
            uses_by_file,
            uses_by_local,
            aliases_by_name,
            fields_by_struct,
            fns_by_name,
            free_fns_by_name,
            local_types: ir.local_types.iter().map(|t| t.name.as_str()).collect(),
            local_types_by_file,
            mods_by_file,
            locs_by_file,
            main_dirs,
            derefs_by_type,
            parents_by_file,
            budget: Cell::new(RESOLVE_BUDGET),
        }
    }

    /// Resolve the receiver of a call at `site` (a fresh work budget).
    pub(crate) fn resolve_call_receiver(&self, r: &Receiver, site: Site<'_>) -> Resolved {
        self.budget.set(RESOLVE_BUDGET);
        self.resolve_receiver(r, site, 0)
    }

    /// What a local type dereferences to (`impl Deref for T { type Target = X; }`), if
    /// every such impl agrees (a fresh work budget).
    pub(crate) fn resolve_deref(&self, type_name: &str) -> Resolved {
        self.budget.set(RESOLVE_BUDGET);
        agree(
            self.derefs_by_type
                .get(type_name)
                .into_iter()
                .flatten()
                .map(|d| self.resolve_type_text(&d.target, Site::at(&d.file, d.offset), 1))
                .collect(),
        )
    }

    /// Take one step of the work budget; `false` when it is spent.
    fn spend(&self) -> bool {
        let left = self.budget.get();
        if left == 0 {
            return false;
        }
        self.budget.set(left - 1);
        true
    }

    fn resolve_receiver(&self, r: &Receiver, site: Site<'_>, depth: usize) -> Resolved {
        if depth > MAX_RESOLVE_DEPTH || !self.spend() {
            return Resolved::Unknown;
        }
        match r {
            Receiver::SelfValue { impl_type } => {
                impl_type.as_deref().map_or(Resolved::Unknown, |t| {
                    self.resolve_type_text(t, site, depth + 1)
                })
            }
            Receiver::Ident { binding, .. } => match binding {
                Some(Binding::Typed(t)) => self.resolve_type_text(t, site, depth + 1),
                Some(Binding::Init(init)) => self.resolve_receiver(init, site, depth + 1),
                Some(Binding::Generic(Some(bound))) => {
                    self.resolve_type_text(bound, site, depth + 1)
                }
                Some(Binding::Generic(None)) => Resolved::Other,
                Some(Binding::Opaque) | None => Resolved::Unknown,
            },
            Receiver::Field { base, field } => match self.resolve_receiver(base, site, depth + 1) {
                Resolved::Local(ty) => self.field_type(&ty, field, depth + 1),
                Resolved::Sdk(_) | Resolved::Other => Resolved::Other,
                Resolved::Unknown => Resolved::Unknown,
            },
            Receiver::Getter { base, method } => {
                match self.resolve_receiver(base, site, depth + 1) {
                    Resolved::Local(ty) => self.fn_return(method, Some(&ty), site, depth + 1),
                    Resolved::Sdk(s) if CONTAINER_GETTERS.contains(&method.as_str()) => {
                        Resolved::Sdk(s)
                    }
                    Resolved::Sdk(_) | Resolved::Other => Resolved::Other,
                    // The owner is unknown, so a same-named method elsewhere says nothing:
                    // the unresolved-receiver rule decides.
                    Resolved::Unknown => Resolved::Unknown,
                }
            }
            Receiver::PathCall { path } => self.resolve_path_call(path, site, depth + 1),
            Receiver::Unknown { .. } => Resolved::Unknown,
        }
    }

    /// Resolve a type as written at `site`.
    fn resolve_type_text(&self, text: &str, site: Site<'_>, depth: usize) -> Resolved {
        if depth > MAX_RESOLVE_DEPTH || !self.spend() {
            return Resolved::Unknown;
        }
        let mut t = text.trim();
        t = t.strip_prefix("impl ").unwrap_or(t).trim();
        // `dyn Trait + Send + 'a` -> `Trait`
        let t = split_top_level(t, '+')
            .into_iter()
            .next()
            .unwrap_or_default();
        let head = type_head(&t);
        let head = head
            .strip_prefix("impl ")
            .unwrap_or(&head)
            .trim()
            .to_string();
        if head.is_empty()
            || head.starts_with('(')
            || head.starts_with('[')
            || head.starts_with("fn")
        {
            return Resolved::Unknown;
        }
        let segs = split_path(&head);
        if let Some(last) = segs.last() {
            if TRANSPARENT_GENERICS.contains(&last.as_str()) {
                if let Some(arg) = generic_args(&t).into_iter().next() {
                    return self.resolve_type_text(&arg, site, depth + 1);
                }
            }
        }
        self.resolve_path(&segs, site, depth + 1)
    }

    /// Resolve a type path as written at `site`.
    fn resolve_path(&self, segs: &[String], site: Site<'_>, depth: usize) -> Resolved {
        if depth > MAX_RESOLVE_DEPTH || segs.is_empty() || !self.spend() {
            return Resolved::Unknown;
        }
        let first = segs[0].as_str();
        if let Some(module) = first.strip_prefix("aws_sdk_") {
            let rest: Vec<&str> = segs[1..].iter().map(String::as_str).collect();
            return if rest == ["Client"] || rest == ["client", "Client"] {
                Resolved::Sdk(module.to_string())
            } else {
                Resolved::Other
            };
        }
        if matches!(first, "crate" | "self" | "super") {
            let module = (first == "crate" && segs.len() > 2).then(|| &segs[1..segs.len() - 1]);
            return segs.last().map_or(Resolved::Unknown, |last| {
                self.resolve_crate_item(last, module, depth + 1)
            });
        }
        if let Some(b) = self.binding_at(site, first) {
            if b.path.as_slice() != segs {
                let mut expanded = b.path.clone();
                expanded.extend(segs[1..].iter().cloned());
                return self.resolve_path(&expanded, Site::at(&b.file, b.offset), depth + 1);
            }
        }
        if segs.len() == 1 {
            if let Some(r) = self.resolve_alias(first, site, depth + 1) {
                return r;
            }
            // A type declared in this file shadows glob imports; one declared elsewhere
            // is only a fallback when no glob import supplies the name.
            if self
                .local_types_by_file
                .get(site.file)
                .is_some_and(|t| t.contains(first))
            {
                return Resolved::Local(first.to_string());
            }
            // `use super::*` at file level: the parent module's file-level names, imports
            // included. (Inside an inline `mod`, `super` is the enclosing module of the
            // same file, which the glob rule below handles.)
            let super_glob = self
                .uses_by_file
                .get(site.file)
                .into_iter()
                .flatten()
                .any(|u| {
                    u.glob
                        && u.module.is_none()
                        && u.path.len() == 1
                        && u.path[0] == "super"
                        && site.pos.is_none_or(|p| {
                            self.module_of(site.file, p).is_none() && self.visible(u, site.file, p)
                        })
                });
            if super_glob {
                let mut via_parent: Vec<Resolved> = Vec::new();
                for p in self.parents_by_file.get(site.file).into_iter().flatten() {
                    for u in self.uses_by_file.get(p.as_path()).into_iter().flatten() {
                        // File level only: a `use` inside a function is not visible.
                        if !u.glob
                            && u.module.is_none()
                            && u.scope == (0, usize::MAX)
                            && u.local == first
                        {
                            let mut path = u.path.clone();
                            path.extend(segs[1..].iter().cloned());
                            via_parent.push(self.resolve_path(
                                &path,
                                Site::at(&u.file, u.offset),
                                depth + 1,
                            ));
                        }
                    }
                    if segs.len() == 1
                        && self
                            .local_types_by_file
                            .get(p.as_path())
                            .is_some_and(|t| t.contains(first))
                    {
                        via_parent.push(Resolved::Local(first.to_string()));
                    }
                }
                if !via_parent.is_empty() {
                    return agree(via_parent);
                }
            }
            let via_glob: Vec<Resolved> = self
                .uses_by_file
                .get(site.file)
                .into_iter()
                .flatten()
                .filter(|u| u.glob && site.pos.is_none_or(|p| self.visible(u, site.file, p)))
                .map(|u| {
                    let mut p = u.path.clone();
                    p.push(first.to_string());
                    self.resolve_path(&p, Site::at(&u.file, u.offset), depth + 1)
                })
                .filter(|r| matches!(r, Resolved::Sdk(_)))
                .collect();
            if !via_glob.is_empty() {
                return agree(via_glob);
            }
            if self.local_types.contains(first) {
                return Resolved::Local(first.to_string());
            }
            return Resolved::Unknown;
        }
        if NON_SDK_CRATES.contains(&first) || first.starts_with("aws_smithy_") {
            Resolved::Other
        } else {
            Resolved::Unknown
        }
    }

    /// A `crate::`/`self::`/`super::` item: a local type, or a re-export (`pub use`) found
    /// in any analyzed file. For `crate::a::b::Name`, items of the files of module `a::b`
    /// (`b.rs`, `b/mod.rs`) are tried first.
    fn resolve_crate_item(&self, name: &str, module: Option<&[String]>, depth: usize) -> Resolved {
        if let Some(module) = module {
            let in_module = |f: &Path| file_is_module(f, module);
            let mut found: Vec<Resolved> = Vec::new();
            if self
                .local_types_by_file
                .iter()
                .any(|(f, types)| in_module(f) && types.contains(name))
            {
                found.push(Resolved::Local(name.to_string()));
            }
            let same_name = self.aliases_by_name.get(name).map_or(0, Vec::len);
            if same_name > MAX_SAME_NAME_ALIASES {
                return Resolved::Unknown;
            }
            for a in self.aliases_by_name.get(name).into_iter().flatten() {
                if in_module(&a.file) {
                    found.push(self.resolve_type_text(
                        &a.type_text,
                        Site::at(&a.file, a.offset),
                        depth + 1,
                    ));
                }
            }
            for u in self.uses_by_local.get(name).into_iter().flatten() {
                if in_module(&u.file) {
                    found.push(self.resolve_path(&u.path, Site::at(&u.file, u.offset), depth + 1));
                }
            }
            if !found.is_empty() {
                return agree(found);
            }
        }
        if self.local_types.contains(name) {
            return Resolved::Local(name.to_string());
        }
        if let Some(r) = self.resolve_alias_any_file(name, depth + 1) {
            return r;
        }
        let candidates: Vec<Resolved> = self
            .uses_by_local
            .get(name)
            .into_iter()
            .flatten()
            .filter(|u| {
                !matches!(
                    u.path.first().map(String::as_str),
                    Some("crate" | "self" | "super")
                )
            })
            .map(|u| self.resolve_path(&u.path, Site::at(&u.file, u.offset), depth + 1))
            .collect();
        agree(candidates)
    }

    /// The innermost inline module body of `file` that contains `pos`.
    fn module_of(&self, file: &Path, pos: usize) -> Option<(usize, usize)> {
        let mods = self.mods_by_file.get(file)?;
        mods.innermost(pos).map(|i| mods.0[i].0.range)
    }

    /// The module that byte `pos` of `file` sits in: the file's crate location followed
    /// by the inline `mod`s around `pos`.
    fn location_at(&self, file: &Path, pos: usize) -> (PathBuf, Vec<String>) {
        let loc = self
            .locs_by_file
            .get(file)
            .cloned()
            .unwrap_or_else(|| crate_location(file, &self.main_dirs));
        let mut path = loc.path;
        if let Some(mods) = self.mods_by_file.get(file) {
            path.extend(mods.names_around(pos).into_iter().map(str::to_string));
        }
        (loc.root, path)
    }

    /// `true` when byte `pos` of `file` is in module `target`, as named from file `from`.
    /// Items of a crate root that shares its directory with other crate roots (a file
    /// directly under `tests/` or `src/bin/`) are only that crate's, so from another file
    /// they are only reached as a module named after the file (`mod common;`).
    fn fn_in(&self, file: &Path, pos: usize, target: &ModTarget, from: &Path) -> bool {
        let Some(loc) = self.locs_by_file.get(file) else {
            return false;
        };
        let (root_ok, path) = match target {
            ModTarget::At(root, path) => (loc.root == *root, path),
            ModTarget::Crate(krate, path) => {
                (!loc.is_main && loc.krate.as_ref() == Some(krate), path)
            }
        };
        let base = match &loc.own_file {
            Some(stem) if file != from => std::slice::from_ref(stem),
            _ => loc.path.as_slice(),
        };
        if !root_ok || !path.starts_with(base) {
            return false;
        }
        let inner = self
            .mods_by_file
            .get(file)
            .map(|m| m.names_around(pos))
            .unwrap_or_default();
        path[base.len()..].iter().map(String::as_str).eq(inner)
    }

    /// `true` when binding `u` of `file` is in scope at byte `pos`.
    fn visible(&self, u: &UseBinding, file: &Path, pos: usize) -> bool {
        u.scope.0 <= pos && pos < u.scope.1 && u.module == self.module_of(file, pos)
    }

    /// The `use` binding of `local` in scope at `site`: the innermost visible one when the
    /// position is known, otherwise the file's binding when all of them agree.
    fn binding_at(&self, site: Site<'_>, local: &str) -> Option<&'a UseBinding> {
        let candidates = self
            .uses_by_file
            .get(site.file)?
            .iter()
            .copied()
            .filter(|u| !u.glob && u.local == local);
        if let Some(pos) = site.pos {
            return candidates
                .filter(|u| self.visible(u, site.file, pos))
                .min_by_key(|u| u.scope.1 - u.scope.0);
        }
        let all: Vec<&UseBinding> = candidates.collect();
        let first = *all.first()?;
        all.iter().all(|u| u.path == first.path).then_some(first)
    }

    fn resolve_alias(&self, name: &str, site: Site<'_>, depth: usize) -> Option<Resolved> {
        let aliases = self.aliases_by_name.get(name)?;
        let module = site.pos.map(|p| self.module_of(site.file, p));
        let a = aliases
            .iter()
            .find(|a| a.file == site.file && module.is_none_or(|m| a.module == m))?;
        Some(self.resolve_type_text(&a.type_text, Site::at(&a.file, a.offset), depth + 1))
    }

    fn resolve_alias_any_file(&self, name: &str, depth: usize) -> Option<Resolved> {
        let aliases = self.aliases_by_name.get(name)?;
        if aliases.len() > MAX_SAME_NAME_ALIASES {
            return Some(Resolved::Unknown);
        }
        Some(agree(
            aliases
                .iter()
                .map(|a| {
                    self.resolve_type_text(&a.type_text, Site::at(&a.file, a.offset), depth + 1)
                })
                .collect(),
        ))
    }

    fn field_type(&self, struct_name: &str, field: &str, depth: usize) -> Resolved {
        agree(
            self.fields_by_struct
                .get(struct_name)
                .into_iter()
                .flatten()
                .filter(|f| f.field_name == field)
                .map(|f| {
                    self.resolve_type_text(&f.type_text, Site::at(&f.file, f.offset), depth + 1)
                })
                .collect(),
        )
    }

    fn fn_return(&self, name: &str, owner: Option<&str>, site: Site<'_>, depth: usize) -> Resolved {
        let sigs: Vec<&&FnSig> = self
            .fns_by_name
            .get(name)
            .into_iter()
            .flatten()
            .filter(|f| f.owner.as_deref() == owner)
            .collect();
        // A free function: prefer the one in the calling file.
        let preferred: Vec<&&FnSig> = if owner.is_none() {
            let same: Vec<&&FnSig> = sigs
                .iter()
                .copied()
                .filter(|f| f.file == site.file)
                .collect();
            if same.is_empty() {
                sigs
            } else {
                same
            }
        } else {
            sigs
        };
        agree(
            preferred
                .into_iter()
                .map(|f| {
                    self.resolve_type_text(&f.return_type, Site::at(&f.file, f.offset), depth + 1)
                })
                .collect(),
        )
    }

    fn resolve_path_call(&self, path: &[String], site: Site<'_>, depth: usize) -> Resolved {
        let Some((fn_name, type_path)) = path.split_last() else {
            return Resolved::Unknown;
        };
        if type_path.is_empty() {
            // Imported (`use crate::clients::make_client;`): a function of that module.
            if let Some(b) = self.binding_at(site, fn_name) {
                // A path that starts with another import (`use cloud::s3::make;`) is
                // expanded at the `use` first.
                let at = Site::at(&b.file, b.offset);
                let path = self.canonical_path(&b.path, at);
                if let Some((name, module)) = path.split_last() {
                    if !module.is_empty() {
                        return self.module_fn_return(name, module, at, depth + 1);
                    }
                }
            }
            // A free function of the analyzed sources.
            return self.fn_return(fn_name, None, site, depth + 1);
        }
        let canonical = self.canonical_path(type_path, site);
        if canonical
            .first()
            .is_some_and(|f| NON_SDK_CRATES.contains(&f.as_str()) || f.starts_with("aws_smithy_"))
        {
            return Resolved::Other;
        }
        match self.resolve_path(type_path, site, depth + 1) {
            Resolved::Sdk(m) => {
                if matches!(fn_name.as_str(), "new" | "from_conf" | "from") {
                    Resolved::Sdk(m)
                } else {
                    Resolved::Other
                }
            }
            Resolved::Local(ty) => {
                let r = self.fn_return(fn_name, Some(&ty), site, depth + 1);
                if r == Resolved::Unknown && fn_name == "new" {
                    Resolved::Local(ty)
                } else {
                    r
                }
            }
            Resolved::Other => Resolved::Other,
            // `module::make_client(..)`: a function in a local module.
            Resolved::Unknown => self.module_fn_return(fn_name, &canonical, site, depth + 1),
        }
    }

    /// The return type of free function `name` of module path `module` (as written at
    /// `site`, `use` expanded). Only functions of that module count: `crate::` paths start
    /// at the caller's crate root, `self::`/`super::` paths at its module, and any other
    /// path names a child module or an analyzed crate (by directory name, `-` read as `_`).
    /// A function the module re-exports with `pub use` is followed to its own module. A
    /// path that names no analyzed module, such as another crate's, is `Unknown`, so a
    /// same-named function elsewhere cannot pin the call to its service.
    fn module_fn_return(
        &self,
        name: &str,
        module: &[String],
        site: Site<'_>,
        depth: usize,
    ) -> Resolved {
        if depth > MAX_RESOLVE_DEPTH || !self.spend() {
            return Resolved::Unknown;
        }
        let segs: Vec<String> = module
            .iter()
            .map(|s| s.strip_prefix("r#").unwrap_or(s).to_string())
            .collect();
        let (root, mut here) = self.location_at(site.file, site.pos.unwrap_or(0));
        let targets = match segs.split_first() {
            None => return Resolved::Unknown,
            Some((first, rest)) if first == "crate" => vec![ModTarget::At(root, rest.to_vec())],
            Some((first, _)) if first == "self" || first == "super" => {
                let mut rest = segs.as_slice();
                while let Some((first, tail)) = rest.split_first() {
                    match first.as_str() {
                        "self" => {}
                        "super" => {
                            here.pop();
                        }
                        _ => break,
                    }
                    rest = tail;
                }
                here.extend(rest.iter().cloned());
                vec![ModTarget::At(root, here)]
            }
            Some((first, rest)) => {
                here.extend(segs.iter().cloned());
                vec![
                    ModTarget::At(root, here),
                    ModTarget::Crate(first.clone(), rest.to_vec()),
                ]
            }
        };
        let defined: Vec<Resolved> = self
            .free_fns_by_name
            .get(name)
            .into_iter()
            .flatten()
            .filter(|f| {
                targets
                    .iter()
                    .any(|t| self.fn_in(&f.file, f.offset, t, site.file))
            })
            .map(|f| self.resolve_type_text(&f.return_type, Site::at(&f.file, f.offset), depth + 1))
            .collect();
        if !defined.is_empty() {
            return agree(defined);
        }
        // `pub use other::name;` among the target module's own items (not a `use` inside a
        // function body). Each one looked at costs a step, so duplicates cannot fan out;
        // running out part way is `Unknown`, not the answer of the ones looked at.
        let out_of_steps = Cell::new(false);
        let found: Vec<Resolved> = self
            .uses_by_local
            .get(name)
            .into_iter()
            .flatten()
            .take_while(|_| {
                let ok = self.spend();
                out_of_steps.set(!ok);
                ok
            })
            .filter(|u| u.scope == u.module.unwrap_or((0, usize::MAX)))
            .filter(|u| {
                targets
                    .iter()
                    .any(|t| self.fn_in(&u.file, u.offset, t, site.file))
            })
            .filter_map(|u| {
                let at = Site::at(&u.file, u.offset);
                let path = self.canonical_path(&u.path, at);
                let (target, module) = path.split_last()?;
                (!module.is_empty()).then(|| self.module_fn_return(target, module, at, depth + 1))
            })
            .collect();
        if out_of_steps.get() {
            return Resolved::Unknown;
        }
        agree(found)
    }

    /// Expand the first segment of `segs` through the `use` binding in scope at `site`
    /// (once).
    pub(crate) fn canonical_path(&self, segs: &[String], site: Site<'_>) -> Vec<String> {
        let Some(first) = segs.first() else {
            return Vec::new();
        };
        // No `use` can bind these, so there is nothing to look up.
        if matches!(first.as_str(), "crate" | "self" | "super") {
            return segs.to_vec();
        }
        match self.binding_at(site, first) {
            // A `use` is in scope at itself; `use m::m;` must not expand through itself.
            Some(b) if b.path.as_slice() != segs => {
                let mut p = b.path.clone();
                p.extend(segs[1..].iter().cloned());
                p
            }
            _ => segs.to_vec(),
        }
    }

    /// `true` when `file` brings `aws_sdk_<module>`'s client (or the crate itself) into
    /// scope through a `use` declaration.
    pub(crate) fn file_uses_client(&self, file: &Path, module: &str) -> bool {
        let krate = format!("aws_sdk_{module}");
        self.uses_by_file.get(file).into_iter().flatten().any(|u| {
            u.path.first() == Some(&krate)
                && match u.path.get(1).map(String::as_str) {
                    None => true,
                    Some("Client" | "client") => true,
                    Some(_) => false,
                }
        })
    }
}

/// `true` when `file` holds module `module` (`crate::a::b` -> `b.rs` or `b/mod.rs`).
fn file_is_module(file: &Path, module: &[String]) -> bool {
    let Some(last) = module.last() else {
        return false;
    };
    let stem = file.file_stem().and_then(|s| s.to_str());
    let parent = file
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str());
    stem == Some(last.as_str()) || (stem == Some("mod") && parent == Some(last.as_str()))
}

/// The module a path call may name.
enum ModTarget {
    /// The module at this path below crate root directory `.0`.
    At(PathBuf, Vec<String>),
    /// The module at this path of the analyzed crate named `.0`.
    Crate(String, Vec<String>),
}

/// Where a file's module sits (see [`crate_location`]).
#[derive(Debug, Clone)]
struct CrateLoc {
    /// The directory of the file's crate root.
    root: PathBuf,
    /// The crate's name when the root is a package's `src` (its directory, `-` as `_`).
    krate: Option<String>,
    /// The module path of the file below the root.
    path: Vec<String>,
    /// For a crate root directly in `src/bin`, `tests`, `examples` or `benches`: its stem.
    own_file: Option<String>,
    /// `src/main.rs` of a package: a binary, not part of the crate named `krate`.
    is_main: bool,
}

/// The crate location of `file`. The crate root directory is the last `src` above the
/// file (`src/bin` for binaries), or a later `tests`, `examples` or `benches` that is not
/// directly in `src` (a module directory there), or else the top of the path. Below it,
/// `mod.rs`, `lib.rs` and `main.rs` stand for their directory. A file directly in
/// `src/bin`, `tests`, `examples` or `benches` is a crate root of its own, and so is a
/// subdirectory there with a `main.rs` (one of `main_dirs`), whose files are its modules.
fn crate_location(file: &Path, main_dirs: &HashSet<&Path>) -> CrateLoc {
    let comps: Vec<String> = file
        .with_extension("")
        .iter()
        .map(|c| c.to_string_lossy().into_owned())
        .collect();
    let dirs = &comps[..comps.len().saturating_sub(1)];
    let src = dirs.iter().rposition(|c| c == "src");
    let other = dirs
        .iter()
        .rposition(|c| matches!(c.as_str(), "tests" | "examples" | "benches"));
    let (mut root_len, own_roots) = match (src, other) {
        (s, Some(t)) if s.is_none_or(|s| t > s + 1) => (t + 1, true),
        (Some(s), _) if dirs.get(s + 1).is_some_and(|c| c == "bin") => (s + 2, true),
        (Some(s), _) => (s + 1, false),
        (None, _) => (0, false),
    };
    let mut own_file = None;
    if own_roots {
        let sub: PathBuf = file.iter().take(root_len + 1).collect();
        if comps.len() == root_len + 1 {
            own_file = comps.last().cloned();
        } else if main_dirs.contains(sub.as_path()) {
            root_len += 1;
        }
    }
    let root: PathBuf = file.iter().take(root_len).collect();
    let krate = (!own_roots && root_len > 0)
        .then(|| {
            root.parent()?
                .file_name()?
                .to_str()
                .map(|n| n.replace('-', "_"))
        })
        .flatten();
    let rest = &comps[root_len..];
    let is_main = !own_roots && rest == ["main"];
    let path = if own_file.is_some() {
        Vec::new()
    } else {
        let mut path = rest.to_vec();
        if path
            .last()
            .is_some_and(|l| matches!(l.as_str(), "mod" | "lib" | "main"))
        {
            path.pop();
        }
        path
    };
    CrateLoc {
        root,
        krate,
        path,
        own_file,
        is_main,
    }
}

/// The inline `mod`s of one file in source order, each with the index of the `mod` it sits
/// in, so the modules around a position are found without scanning them all.
struct FileMods<'a>(Vec<(&'a ModRange, Option<usize>)>);

impl<'a> FileMods<'a> {
    fn new(mut mods: Vec<&'a ModRange>) -> Self {
        mods.sort_by_key(|m| m.range.0);
        let mut out: Vec<(&ModRange, Option<usize>)> = Vec::with_capacity(mods.len());
        let mut open: Vec<usize> = Vec::new();
        for m in mods {
            while open.last().is_some_and(|&i| out[i].0.range.1 <= m.range.0) {
                open.pop();
            }
            out.push((m, open.last().copied()));
            open.push(out.len() - 1);
        }
        Self(out)
    }

    /// The innermost `mod` around `pos`: the last one to start at or before it, or the
    /// nearest `mod` around that one that also contains `pos`.
    fn innermost(&self, pos: usize) -> Option<usize> {
        let mut at = self
            .0
            .partition_point(|(m, _)| m.range.0 <= pos)
            .checked_sub(1);
        while let Some(i) = at {
            let (m, parent) = self.0[i];
            if pos < m.range.1 {
                return Some(i);
            }
            at = parent;
        }
        None
    }

    /// The names of the `mod`s around `pos`, outermost first (`r#` stripped).
    fn names_around(&self, pos: usize) -> Vec<&'a str> {
        let mut names = Vec::new();
        let mut at = self.innermost(pos);
        while let Some(i) = at {
            let (m, parent) = self.0[i];
            names.push(m.name.strip_prefix("r#").unwrap_or(&m.name));
            at = parent;
        }
        names.reverse();
        names
    }
}

/// Files that may declare the module of `file`: for `src/a/b.rs` (or `src/a/b/mod.rs`)
/// these are `src/a/mod.rs`, `src/a/lib.rs`, `src/a/main.rs` and `src/a.rs`.
fn parent_module_candidates(file: &Path) -> Vec<PathBuf> {
    let is_mod_rs = file.file_name().is_some_and(|n| n == "mod.rs");
    let dir = if is_mod_rs {
        file.parent().and_then(Path::parent)
    } else {
        file.parent()
    };
    let Some(dir) = dir else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = ["mod.rs", "lib.rs", "main.rs"]
        .iter()
        .map(|n| dir.join(n))
        .collect();
    if let (Some(up), Some(name)) = (dir.parent(), dir.file_name()) {
        let mut sibling = name.to_os_string();
        sibling.push(".rs");
        out.push(up.join(sibling));
    }
    out.retain(|c| c != file);
    out
}

/// All results agree on one value, or `Unknown`.
fn agree(results: Vec<Resolved>) -> Resolved {
    let mut it = results.into_iter();
    let Some(first) = it.next() else {
        return Resolved::Unknown;
    };
    if it.all(|r| r == first) {
        first
    } else {
        Resolved::Unknown
    }
}

/// Split `text` on `sep` at generic/paren depth zero.
fn split_top_level(text: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in text.chars() {
        match c {
            '<' | '(' | '[' => {
                depth += 1;
                cur.push(c);
            }
            '>' | ')' | ']' => {
                depth -= 1;
                cur.push(c);
            }
            c if c == sep && depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            c => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// The top-level generic arguments of a type: `Arc<Mutex<Client>>` -> `["Mutex<Client>"]`.
/// Lifetimes are dropped.
pub(crate) fn generic_args(text: &str) -> Vec<String> {
    let Some(start) = text.find('<') else {
        return Vec::new();
    };
    let Some(end) = text.rfind('>') else {
        return Vec::new();
    };
    if end <= start {
        return Vec::new();
    }
    split_top_level(&text[start + 1..end], ',')
        .into_iter()
        .filter(|a| !a.starts_with('\''))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generic_args() {
        assert_eq!(generic_args("Arc<Mutex<Client>>"), vec!["Mutex<Client>"]);
        assert_eq!(
            generic_args("Result<Client, Box<dyn Error>>"),
            vec!["Client", "Box<dyn Error>"]
        );
        assert_eq!(generic_args("Cow<'a, Client>"), vec!["Client"]);
        assert!(generic_args("Client").is_empty());
    }

    #[test]
    fn test_split_top_level() {
        assert_eq!(
            split_top_level("Trait + Send + 'a", '+'),
            vec!["Trait", "Send", "'a"]
        );
    }
}
