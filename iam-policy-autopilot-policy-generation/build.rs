use aws_lc_rs::digest::{Context, Digest, SHA256};
use convert_case::{Case, Casing};
use git2::{DescribeOptions, Repository};
use relative_path::PathExt;
use relative_path::RelativePathBuf;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

/// Simplified service definition with fields removed
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SimplifiedServiceDefinition {
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    metadata: ServiceMetadata,
    operations: BTreeMap<String, SimplifiedOperation>,
    shapes: BTreeMap<String, SimplifiedShape>,
}

/// Service metadata from AWS service definitions
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServiceMetadata {
    #[serde(rename = "apiVersion")]
    api_version: String,
    #[serde(rename = "serviceId")]
    service_id: String,
}

/// Simplified operation definition (removed fields)
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SimplifiedOperation {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    input: Option<ShapeReference>,
}

/// Simplified shape definition (removed fields)
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SimplifiedShape {
    #[serde(rename = "type")]
    type_name: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    members: BTreeMap<String, ShapeReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required: Option<Vec<String>>,
}

/// Shape reference (removed fields)
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ShapeReference {
    shape: String,
}

/// Simplified partitions definition. Map of partition ids to region regex.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SimplifiedPartitionsDefinition {
    partitions: BTreeMap<String, String>,
}

include!("src/shared_submodule_model.rs");

/// An upstream data source the build embeds (botocore models, boto3 resources, ...).
///
/// Resolution order:
/// 1. `IAM_POLICY_AUTOPILOT_<NAME>_ROOT` environment variable, pointing at a checkout or
///    installed copy of the upstream project. Used by offline and distro builds that supply
///    the data from a package manager instead of a git submodule.
/// 2. The in-tree git submodule, initialized on demand (requires `git` and network access).
struct ExternalData {
    /// Root of the upstream project (e.g. contains `botocore/__init__.py`).
    root: PathBuf,
    /// Where the metadata should be read from. `None` when the root is not a git checkout.
    git_dir: Option<PathBuf>,
    /// Version label to record when there is no git metadata (from
    /// `IAM_POLICY_AUTOPILOT_<NAME>_VERSION`, if set).
    version_override: Option<String>,
}

impl ExternalData {
    fn resolve(
        name: &str,
        env_name: &str,
        submodule_dir: &Path,
        data_rel: &str,
        sparse_pattern: Option<&str>,
    ) -> Self {
        let root_var = format!("IAM_POLICY_AUTOPILOT_{env_name}_ROOT");
        let version_var = format!("IAM_POLICY_AUTOPILOT_{env_name}_VERSION");
        println!("cargo:rerun-if-env-changed={root_var}");
        println!("cargo:rerun-if-env-changed={version_var}");

        if let Some(root) = env::var_os(&root_var) {
            let root = PathBuf::from(root);
            let data = root.join(data_rel);
            assert!(
                data.exists(),
                "{root_var}={} but required data not found at {}",
                root.display(),
                data.display()
            );
            let git_dir = root.join(".git").exists().then(|| root.clone());
            return Self {
                root,
                git_dir,
                version_override: env::var(&version_var).ok(),
            };
        }

        ensure_submodule_initialized(
            name,
            submodule_dir,
            &submodule_dir.join(data_rel),
            sparse_pattern,
        );
        Self {
            root: submodule_dir.to_path_buf(),
            git_dir: Some(submodule_dir.to_path_buf()),
            version_override: None,
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
}

impl GitSubmoduleMetadata {
    fn new(source: &ExternalData, data_path: &PathBuf) -> Self {
        let (git_commit_hash, git_tag) = Self::describe(source);
        Self {
            git_commit_hash,
            git_tag,
            data_hash: format!(
                "{:?}",
                Self::sha2sum_recursive(data_path, data_path).unwrap_or_else(|_| panic!(
                    "Failed to compute checksum over data at path {data_path:?}"
                ))
            ),
        }
    }

    /// Commit and tag for a data source. Reads git metadata when the source is a checkout;
    /// otherwise records `external` with the caller-supplied version label, so builds that take
    /// data from a package manager still produce meaningful `--version --verbose` output.
    fn describe(source: &ExternalData) -> (String, Option<String>) {
        match &source.git_dir {
            Some(git_path) => {
                let repository = Repository::open(git_path)
                    .unwrap_or_else(|_| panic!("Failed to open repository at path {git_path:?}"));
                (
                    get_repository_commit(&repository).unwrap_or_else(|_| {
                        panic!("Failed to get repository commit at path {git_path:?}")
                    }),
                    get_repository_tag(&repository).unwrap_or_else(|_| {
                        panic!("Failed to get repository tag at path {git_path:?}")
                    }),
                )
            }
            None => ("external".to_string(), source.version_override.clone()),
        }
    }

    /// Recursively computes a deterministic SHA-256 hash of a directory tree. Hashes each file's contents
    /// and subdirectory recursively, then combines all hashes with their relative paths in sorted order
    /// to produce a single hash representing the entire directory structure and contents.
    fn sha2sum_recursive(cwd: &Path, root: &Path) -> Result<Digest, Box<dyn std::error::Error>> {
        let mut hash_table: BTreeMap<RelativePathBuf, Digest> = BTreeMap::new();

        let mut dir_entry_list = fs::read_dir(cwd)?
            .map(|res| res.map(|e| e.path()))
            .collect::<Result<Vec<_>, io::Error>>()?;
        dir_entry_list.sort();

        for entry_path in dir_entry_list {
            let relt_path = entry_path.clone().relative_to(root)?;
            if entry_path.is_dir() {
                hash_table.insert(relt_path, Self::sha2sum_recursive(&entry_path, root)?);
            } else {
                let mut sha2_context = Context::new(&SHA256);
                sha2_context.update(&fs::read(entry_path)?);
                hash_table.insert(relt_path, sha2_context.finish());
            }
        }

        let mut sha2_context = Context::new(&SHA256);
        for (path, digest) in hash_table {
            sha2_context.update(path.into_string().as_bytes());
            sha2_context.update(digest.as_ref());
        }

        Ok(sha2_context.finish())
    }

    /// Build metadata for the Terraform provider. Commit and tag are read the
    /// same way as boto3/botocore; the data hash covers every artifact we
    /// embed and consume: the CRUD map, the model, and names_data.hcl.
    fn new_terraform(source: &ExternalData, data_files: &[&Path]) -> Self {
        let (git_commit_hash, git_tag) = Self::describe(source);
        Self {
            git_commit_hash,
            git_tag,
            data_hash: format!(
                "{:?}",
                Self::sha2sum_files(data_files)
                    .unwrap_or_else(|e| panic!("Failed to compute Terraform data hash: {e}"))
            ),
        }
    }

    /// Deterministic SHA-256 over a fixed set of files, keyed by file name so
    /// the result is stable regardless of the input order.
    fn sha2sum_files(paths: &[&Path]) -> Result<Digest, Box<dyn std::error::Error>> {
        let mut hash_table: BTreeMap<String, Digest> = BTreeMap::new();
        for path in paths {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or("path has no file name")?
                .to_string();
            let mut ctx = Context::new(&SHA256);
            ctx.update(&fs::read(path)?);
            hash_table.insert(name, ctx.finish());
        }
        let mut ctx = Context::new(&SHA256);
        for (name, digest) in hash_table {
            ctx.update(name.as_bytes());
            ctx.update(digest.as_ref());
        }
        Ok(ctx.finish())
    }
}

/// Expected SHA-256 of CodegenNamingUtils.java with CRLF normalized to LF:
///   resources/config/sdks/aws-sdk-java-v2/utils/src/main/java/
///   software/amazon/awssdk/utils/internal/CodegenNamingUtils.java
/// (or the file named by IAM_POLICY_AUTOPILOT_CODEGEN_NAMING_UTILS_PATH)
///
/// The hash is computed after stripping all `\r` bytes so it is identical on
/// Windows and Linux/macOS regardless of how git checks out the submodule.
///
/// If the build fails here, review the Java source for algorithm changes,
/// update the Rust port in iam-policy-autopilot-policy-generation/src/extraction/java/matchers/naming.rs
/// (split_on_word_boundaries / pascal_case / remove_redundant_prefixes_and_suffixes),
/// then update this constant.
///
/// To recompute (on Linux/macOS where the file already has LF line endings):
///   sha256sum resources/config/sdks/aws-sdk-java-v2/utils/src/main/java/\
///             software/amazon/awssdk/utils/internal/CodegenNamingUtils.java
const CODEGEN_NAMING_UTILS_EXPECTED_SHA256: &str =
    "SHA256:929717c6fbb5a8ad07964447a5e52c23cef4cd4f702fab7b28b09ee57ceea739";

/// Path of CodegenNamingUtils.java: `IAM_POLICY_AUTOPILOT_CODEGEN_NAMING_UTILS_PATH` if set,
/// else the file in the aws-sdk-java-v2 submodule (sparse-checked-out on demand).
fn resolve_codegen_naming_utils() -> PathBuf {
    const PATH_VAR: &str = "IAM_POLICY_AUTOPILOT_CODEGEN_NAMING_UTILS_PATH";
    const REL_PATH: &str =
        "utils/src/main/java/software/amazon/awssdk/utils/internal/CodegenNamingUtils.java";
    println!("cargo:rerun-if-env-changed={PATH_VAR}");

    if let Some(path) = env::var_os(PATH_VAR) {
        let path = PathBuf::from(path);
        assert!(
            path.is_file(),
            "{PATH_VAR}={} but the file does not exist",
            path.display()
        );
        println!("cargo:rerun-if-changed={}", path.display());
        return path;
    }

    let java_sdk_root = Path::new("resources/config/sdks/aws-sdk-java-v2");
    let path = java_sdk_root.join(REL_PATH);
    ensure_submodule_initialized(
        "aws-sdk-java-v2",
        java_sdk_root,
        &path,
        Some(&format!("/{REL_PATH}")), // sparse-checkout pattern
    );
    path
}

fn verify_codegen_naming_utils_hash(file_path: &Path) {
    let raw =
        fs::read(file_path).unwrap_or_else(|e| panic!("Cannot read CodegenNamingUtils.java: {e}"));
    // Normalize CRLF → LF so the hash is identical on Windows and Linux/macOS.
    let contents: Vec<u8> = raw.iter().copied().filter(|&b| b != b'\r').collect();
    let mut ctx = Context::new(&SHA256);
    ctx.update(&contents);
    let actual = format!("{:?}", ctx.finish());
    assert_eq!(
        actual, CODEGEN_NAMING_UTILS_EXPECTED_SHA256,
        "\n\nCodegenNamingUtils.java has changed (hash mismatch).\n\
         Expected: {CODEGEN_NAMING_UTILS_EXPECTED_SHA256}\n\
         Actual:   {actual}\n\n\
         Review the Java source for algorithm changes, update the Rust port in\
         iam-policy-autopilot-policy-generation/src/extraction/java/matchers/naming.rs\
         (split_on_word_boundaries / pascal_case / remove_redundant_prefixes_and_suffixes), \
         then update CODEGEN_NAMING_UTILS_EXPECTED_SHA256.\n\
         Regenerate test cases using cargo xtask regenerate-test-cases.\n"
    );
}

fn main() {
    println!("cargo:rerun-if-changed=resources/config/sdks/botocore-data");
    println!("cargo:rerun-if-changed=resources/config/sdks/boto3");
    println!("cargo:rerun-if-changed=scripts/generate_python_name_map.py");
    println!(
        "cargo:rerun-if-changed=resources/config/sdks/aws-sdk-java-v2/\
         utils/src/main/java/software/amazon/awssdk/utils/internal/CodegenNamingUtils.java"
    );
    println!("cargo:rerun-if-changed=resources/config/terraform/terraform-provider-aws/names/data/names_data.hcl");
    println!("cargo:rerun-if-changed=resources/config/terraform/terraform-crud-map.json");
    println!("cargo:rerun-if-changed=resources/config/terraform/terraform-model.json");

    // Rstest's `#[files(...)]` macro evaluates its glob at compile time, so a
    // freshly added test fixture is invisible until cargo decides to rebuild
    // the test crate. Without explicit rerun-if-changed entries on the
    // fixture roots, dropping a new fixture in does NOT trigger a rebuild —
    // you have to also touch a `.rs` file (or run `cargo clean`). See
    // https://github.com/awslabs/iam-policy-autopilot/issues/171 and the
    // upstream rstest issue at https://github.com/la10736/rstest/issues/220.
    //
    // Watch the directory roots that contain fixture trees consumed by
    // `#[files(...)]` invocations in this crate. Cargo dedupes inputs, so
    // listing each root individually rather than the parent `tests/` keeps
    // the watcher tight (avoids re-running this build script for unrelated
    // test source changes).
    println!("cargo:rerun-if-changed=tests/java/extractors");
    println!("cargo:rerun-if-changed=tests/java/entry_point");
    println!("cargo:rerun-if-changed=tests/java/matchers");
    println!("cargo:rerun-if-changed=tests/resources/terraform");

    // --- Resolve upstream data sources: env var override, else in-tree submodule ---
    let botocore = ExternalData::resolve(
        "botocore",
        "BOTOCORE",
        Path::new("resources/config/sdks/botocore-data"),
        "botocore/data",
        None, // no sparse-checkout needed
    );
    let boto3 = ExternalData::resolve(
        "boto3",
        "BOTO3",
        Path::new("resources/config/sdks/boto3"),
        "boto3/data",
        None, // no sparse-checkout needed
    );
    let terraform_provider = ExternalData::resolve(
        "terraform-provider-aws",
        "TERRAFORM_PROVIDER_AWS",
        Path::new("resources/config/terraform/terraform-provider-aws"),
        "names/data/names_data.hcl",
        Some("/names/data/names_data.hcl"), // sparse-checkout pattern
    );
    let names_data_hcl = terraform_provider.path("names/data/names_data.hcl");

    verify_codegen_naming_utils_hash(&resolve_codegen_naming_utils());

    #[allow(clippy::unwrap_used)]
    let out_dir = env::var("OUT_DIR").unwrap();
    let simplified_dir = Path::new(&out_dir).join("botocore-data-simplified");
    let boto3_dir = Path::new(&out_dir).join("boto3-data-simplified");

    // Create the simplified directories
    if let Err(e) = fs::create_dir_all(&simplified_dir) {
        panic!("Failed to create botocore simplified directory: {e}");
    }
    if let Err(e) = fs::create_dir_all(&boto3_dir) {
        panic!("Failed to create boto3 simplified directory: {e}");
    }

    // Process botocore data
    let botocore_data_path = botocore.path("botocore/data");

    match process_botocore_data(&botocore_data_path, &simplified_dir) {
        Ok(_processed_count) => {
            // Success
        }
        Err(e) => {
            panic!("Failed to process botocore data: {e}");
        }
    }

    // Copy the simplified botocore directory to workspace-level target for rust-embed
    let workspace_embed_dir = Path::new("target/botocore-data-simplified");

    // Remove existing directory if it exists
    if workspace_embed_dir.exists() {
        fs::remove_dir_all(workspace_embed_dir)
            .expect("Failed to remove existing botocore embed directory");
    }

    // Copy the simplified directory to the workspace location
    copy_dir_recursive(&simplified_dir, workspace_embed_dir)
        .expect("Failed to copy botocore simplified data");

    // Process boto3 data
    let boto3_data_path = boto3.path("boto3/data");
    assert!(
        boto3_data_path.exists(), // Should always pass — ExternalData::resolve checked it
        "Required boto3 data directory not found at: {}. Set IAM_POLICY_AUTOPILOT_BOTO3_ROOT or run \
         `git submodule init && git submodule update`.",
        boto3_data_path.display()
    );

    if let Err(e) = process_boto3_data(&boto3_data_path, &boto3_dir) {
        panic!("Failed to process boto3 data: {e}");
    }

    // Generate Python operation name map using botocore's xform_name
    let python_name_map_dir = Path::new("target/python-name-map");
    if let Err(e) = generate_python_name_map(&botocore, python_name_map_dir) {
        panic!("Failed to generate Python operation name map: {e}");
    }

    // Copy the boto3 directory to workspace-level target for rust-embed
    let workspace_boto3_embed_dir = Path::new("target/boto3-data-simplified");

    // Remove existing directory if it exists
    if workspace_boto3_embed_dir.exists() {
        fs::remove_dir_all(workspace_boto3_embed_dir)
            .expect("Failed to remove existing boto3 embed directory");
    }

    // Copy the boto3 directory to the workspace location
    copy_dir_recursive(&boto3_dir, workspace_boto3_embed_dir)
        .expect("Failed to copy boto3 simplified data");

    let workspace_submodule_version_embed_dir = PathBuf::from("target/submodule-version-info");

    // Remove existing directory if it exists
    if workspace_submodule_version_embed_dir.exists() {
        fs::remove_dir_all(&workspace_submodule_version_embed_dir)
            .expect("Failed to remove existing submodule version directory");
    }
    fs::create_dir_all(&workspace_submodule_version_embed_dir)
        .expect("Failed to create submodule version directory");

    let boto3_info = GitSubmoduleMetadata::new(&boto3, &boto3_dir);

    let boto3_info_json =
        serde_json::to_string(&boto3_info).expect("Failed to serialize boto3 version metadata");
    fs::write(
        workspace_submodule_version_embed_dir.join("boto3_version.json"),
        boto3_info_json,
    )
    .expect("Failed to write boto3 version metadata");

    let botocore_info = GitSubmoduleMetadata::new(&botocore, &simplified_dir);

    let botocore_info_json = serde_json::to_string(&botocore_info)
        .expect("Failed to serialize botocore version metadata");
    fs::write(
        workspace_submodule_version_embed_dir.join("botocore_version.json"),
        botocore_info_json,
    )
    .expect("Failed to write botocore version metadata");

    let terraform_root = Path::new("resources/config/terraform");
    let terraform_info = GitSubmoduleMetadata::new_terraform(
        &terraform_provider,
        &[
            &terraform_root.join("terraform-crud-map.json"),
            &terraform_root.join("terraform-model.json"),
            &names_data_hcl,
        ],
    );

    // Embedded by src/enrichment/terraform/service_resolver.rs. Not fs::copy: it keeps a
    // read-only source's permissions, so the next build script run could not overwrite the copy.
    let names_data = fs::read(&names_data_hcl).expect("Failed to read names_data.hcl");
    fs::write(Path::new(&out_dir).join("names_data.hcl"), names_data)
        .expect("Failed to write names_data.hcl");

    let terraform_info_json = serde_json::to_string(&terraform_info)
        .expect("Failed to serialize terraform version metadata");
    fs::write(
        workspace_submodule_version_embed_dir.join("terraform_version.json"),
        terraform_info_json,
    )
    .expect("Failed to write terraform version metadata");
}

fn process_botocore_data(
    botocore_path: &Path,
    output_dir: &Path,
) -> Result<usize, Box<dyn std::error::Error>> {
    let mut processed_count = 0;

    // Process partitions.json
    let partitions_src = botocore_path.join("partitions.json");
    if partitions_src.is_file() {
        let partitions_dst = output_dir.join("partitions.json");
        process_partitions(&partitions_src, &partitions_dst)?;
    }

    // Iterate through service directories
    for entry in fs::read_dir(botocore_path)? {
        let entry = entry?;
        let service_path = entry.path();

        if !service_path.is_dir() {
            continue;
        }

        let service_name = match service_path.file_name().and_then(|n| n.to_str()) {
            Some(name) => name,
            None => continue,
        };

        // Find the latest API version for this service
        let latest_version = find_latest_api_version(&service_path)?;

        if let Some((api_version, version_path)) = latest_version {
            // Create output directory for this service/version
            let service_output_dir = output_dir.join(service_name).join(&api_version);
            fs::create_dir_all(&service_output_dir)?;

            // Process files in this version directory
            if process_service_version(&version_path, &service_output_dir)? {
                processed_count += 1;
            }
        }
    }

    Ok(processed_count)
}

fn process_partitions(
    input_path: &Path,
    output_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    // Read the original partitions definition
    let content = fs::read_to_string(input_path)?;
    let original: Value = serde_json::from_str(&content)?;

    // Extract partitions (required)
    let simplified_partitions = if let Some(Value::Array(partitions)) = original.get("partitions") {
        partitions
            .iter()
            .map(|partition| {
                let id = partition
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(std::string::ToString::to_string)
                    .ok_or("expected id in partition")?;
                let region_regex = partition
                    .get("regionRegex")
                    .and_then(|v| v.as_str())
                    .map(std::string::ToString::to_string)
                    .ok_or("expected regionRegex in partition")?;
                Ok((id, region_regex))
            })
            .collect::<Result<BTreeMap<_, _>, Box<dyn std::error::Error>>>()?
    } else {
        return Err("expected partitions array in partitions.json".into());
    };

    // Convert to simplified structure
    let simplified = SimplifiedPartitionsDefinition {
        partitions: simplified_partitions,
    };

    // Write the simplified version as uncompressed JSON
    let simplified_json = serde_json::to_string(&simplified)?;

    // Write uncompressed JSON file (rust-embed will handle compression)
    fs::write(output_path, simplified_json)?;

    Ok(())
}

fn find_latest_api_version(
    service_path: &Path,
) -> Result<Option<(String, std::path::PathBuf)>, Box<dyn std::error::Error>> {
    let mut versions = Vec::new();

    // Collect all API versions for this service
    for version_entry in fs::read_dir(service_path)? {
        let version_entry = version_entry?;
        let version_path = version_entry.path();

        if !version_path.is_dir() {
            continue;
        }

        let api_version = match version_path.file_name().and_then(|n| n.to_str()) {
            Some(version) => version,
            None => continue,
        };

        versions.push((api_version.to_string(), version_path));
    }

    if versions.is_empty() {
        return Ok(None);
    }

    // Sort versions by version string (assuming YYYY-MM-DD format)
    // This works because lexicographic sorting of YYYY-MM-DD gives chronological order
    versions.sort_by(|a, b| b.0.cmp(&a.0)); // Sort in descending order (latest first)

    Ok(versions.into_iter().next())
}

fn process_service_version(
    version_path: &Path,
    output_dir: &Path,
) -> Result<bool, Box<dyn std::error::Error>> {
    let mut has_service_file = false;

    // Process each file in the version directory
    for entry in fs::read_dir(version_path)? {
        let entry = entry?;
        let file_path = entry.path();

        if !file_path.is_file() {
            continue;
        }

        let file_name = match file_path.file_name().and_then(|n| n.to_str()) {
            Some(name) => name,
            None => continue,
        };

        match file_name {
            "service-2.json" => {
                // Process and simplify the main service definition
                process_service_definition(&file_path, &output_dir.join(file_name))?;
                has_service_file = true;
            }
            "waiters-2.json" | "paginators-1.json" => {
                // Copy these files as-is (they're already compact)
                fs::copy(&file_path, output_dir.join(file_name))?;
            }
            _ => {
                // Skip other files
                continue;
            }
        }
    }

    Ok(has_service_file)
}

fn process_service_definition(
    input_path: &Path,
    output_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    // Read the original service definition
    let content = fs::read_to_string(input_path)?;
    let original: Value = serde_json::from_str(&content)?;

    // Extract version (optional)
    let version = original
        .get("version")
        .and_then(|v| v.as_str())
        .map(std::string::ToString::to_string);

    // Extract metadata (required)
    let metadata = extract_metadata(original.get("metadata"))?;

    // Convert to simplified structure
    let simplified = SimplifiedServiceDefinition {
        version,
        metadata,
        operations: simplify_operations(original.get("operations"))?,
        shapes: simplify_shapes(original.get("shapes"))?,
    };

    // Write the simplified version as uncompressed JSON
    let simplified_json = serde_json::to_string(&simplified)?;

    // Write uncompressed JSON file (rust-embed will handle compression)
    fs::write(output_path, simplified_json)?;

    Ok(())
}

fn extract_metadata(
    metadata_value: Option<&Value>,
) -> Result<ServiceMetadata, Box<dyn std::error::Error>> {
    if let Some(Value::Object(metadata)) = metadata_value {
        let api_version = metadata
            .get("apiVersion")
            .and_then(|v| v.as_str())
            .ok_or("Missing apiVersion in metadata")?
            .to_string();

        let service_id = metadata
            .get("serviceId")
            .and_then(|v| v.as_str())
            .ok_or("Missing serviceId in metadata")?
            .to_string();

        Ok(ServiceMetadata {
            api_version,
            service_id,
        })
    } else {
        Err("Missing or invalid metadata".into())
    }
}

fn simplify_operations(
    operations_value: Option<&Value>,
) -> Result<BTreeMap<String, SimplifiedOperation>, Box<dyn std::error::Error>> {
    let mut simplified_operations = BTreeMap::new();

    if let Some(Value::Object(operations)) = operations_value {
        for (op_name, op_value) in operations {
            let mut simplified_op: SimplifiedOperation = serde_json::from_value(op_value.clone())?;
            simplified_op.name.clone_from(op_name);
            simplified_operations.insert(op_name.clone(), simplified_op);
        }
    }

    Ok(simplified_operations)
}

fn simplify_shapes(
    shapes_value: Option<&Value>,
) -> Result<BTreeMap<String, SimplifiedShape>, Box<dyn std::error::Error>> {
    let mut simplified_shapes = BTreeMap::new();

    if let Some(Value::Object(shapes)) = shapes_value {
        for (shape_name, shape_value) in shapes {
            let simplified_shape: SimplifiedShape = serde_json::from_value(shape_value.clone())?;
            simplified_shapes.insert(shape_name.clone(), simplified_shape);
        }
    }

    Ok(simplified_shapes)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(dst)?;

    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());

        if src_path.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
        }
    }

    Ok(())
}

fn process_boto3_data(
    boto3_path: &Path,
    output_dir: &Path,
) -> Result<usize, Box<dyn std::error::Error>> {
    let mut processed_count = 0;

    // Iterate through service directories
    for entry in fs::read_dir(boto3_path)? {
        let entry = entry?;
        let service_path = entry.path();

        if !service_path.is_dir() {
            continue;
        }

        let service_name = match service_path.file_name().and_then(|n| n.to_str()) {
            Some(name) => name,
            None => continue,
        };

        // Find the latest API version for this service (reuse existing function)
        let latest_version = find_latest_api_version(&service_path)?;

        if let Some((api_version, version_path)) = latest_version {
            // Create output directory for this service/version
            let service_output_dir = output_dir.join(service_name).join(&api_version);
            fs::create_dir_all(&service_output_dir)?;

            // Process boto3 resources file
            if process_boto3_service_version(&version_path, &service_output_dir)? {
                processed_count += 1;
            }
        }
    }

    Ok(processed_count)
}

fn process_boto3_service_version(
    version_path: &Path,
    output_dir: &Path,
) -> Result<bool, Box<dyn std::error::Error>> {
    let mut has_resources_file = false;

    // Process each file in the version directory
    for entry in fs::read_dir(version_path)? {
        let entry = entry?;
        let file_path = entry.path();

        if !file_path.is_file() {
            continue;
        }

        let file_name = match file_path.file_name().and_then(|n| n.to_str()) {
            Some(name) => name,
            None => continue,
        };

        match file_name {
            "resources-1.json" => {
                // Copy boto3 resources file as-is (no simplification needed)
                fs::copy(&file_path, output_dir.join(file_name))?;
                has_resources_file = true;
            }
            _ => {
                // Skip other files (boto3 typically only has resources-1.json)
                continue;
            }
        }
    }

    Ok(has_resources_file)
}

/// Performs git describe --exact-match --tags
fn get_repository_tag(repo: &Repository) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let mut describe_options = DescribeOptions::new();
    describe_options.max_candidates_tags(0);
    describe_options.describe_tags();

    Ok(repo
        .describe(&describe_options)
        .map(|desc| {
            Option::Some(
                desc.format(Option::None)
                    .expect("Failed to format describe result"),
            )
        })
        .unwrap_or_default())
}

/// Generate the Python operation name map by running the Python script and then
/// filtering out entries that convert_case already handles correctly.
///
/// The Python script produces a full map of {PascalCase → snake_case} for all operations
/// using botocore's authoritative xform_name(). We then keep only the entries where
/// botocore's result differs from what convert_case::Case::Snake produces, so the
/// embedded lookup table stays small.
fn generate_python_name_map(
    botocore: &ExternalData,
    output_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let botocore_root = &botocore.root;
    let botocore_data_dir = botocore.path("botocore/data");
    let script_path = Path::new("scripts/generate_python_name_map.py");

    assert!(
        botocore_root.exists(),
        "Required botocore root not found at: {}. Set IAM_POLICY_AUTOPILOT_BOTOCORE_ROOT or run \
         `git submodule init && git submodule update`.",
        botocore_root.display()
    );
    assert!(
        script_path.exists(),
        "Python name map script not found at: {}",
        script_path.display()
    );

    // Create output directory
    fs::create_dir_all(output_dir)?;

    let tmp_full_map = output_dir.join("python_operation_name_map_full.json");
    let final_map = output_dir.join("python_operation_name_map.json");

    // Run the Python script to generate the full xform_name map
    let output = Command::new("python3")
        .arg(script_path)
        .arg(botocore_root)
        .arg(&botocore_data_dir)
        .arg(&tmp_full_map)
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "Python script failed with status {}: {}",
            output.status, stderr
        )
        .into());
    }

    // Read the full map produced by the Python script
    let full_map_json = fs::read_to_string(&tmp_full_map)?;
    let full_map: BTreeMap<String, String> = serde_json::from_str(&full_map_json)?;

    // Filter: keep only entries where convert_case produces a different result than botocore in
    // either direction. We need to cover both:
    //
    // 1. Forward (PascalCase → snake_case): botocore's xform_name() differs from
    //    convert_case::Case::Snake. Example: "AssignIpv6Addresses" →
    //    botocore: "assign_ipv6_addresses", convert_case: "assign_ipv_6_addresses"
    //    (convert_case splits on digit boundaries: LOWER_DIGIT at "v6" and DIGIT_UPPER at "6A").
    //
    // 2. Reverse (snake_case → PascalCase): convert_case::Case::Pascal applied to the botocore
    //    snake_case name does not round-trip back to the original PascalCase. Example:
    //    "ModifyDBCluster" → botocore snake: "modify_db_cluster" (forward matches convert_case,
    //    so it would be filtered out by a forward-only check), but
    //    "modify_db_cluster".to_case(Case::Pascal) = "ModifyDbCluster" ≠ "ModifyDBCluster",
    //    so the reverse lookup in Operation::from_call would produce the wrong PascalCase name.
    #[allow(unknown_lints, convert_case_pascal)]
    let special_cases: BTreeMap<String, String> = full_map
        .into_iter()
        .filter(|(pascal_name, botocore_snake)| {
            // Keep if forward conversion differs (convert_case snake is wrong)
            let convert_case_snake = pascal_name.to_case(Case::Snake);
            if &convert_case_snake != botocore_snake {
                return true;
            }
            // Also keep if reverse conversion differs (convert_case Pascal can't round-trip
            // back to the original PascalCase from the botocore snake_case name)
            let convert_case_pascal = botocore_snake.to_case(Case::Pascal);
            &convert_case_pascal != pascal_name
        })
        .collect();

    // Write the filtered map as the final embedded JSON
    let final_json = serde_json::to_string(&special_cases)?;
    fs::write(&final_map, final_json)?;

    // Clean up the temporary full map
    let _ = fs::remove_file(&tmp_full_map);

    Ok(())
}

fn get_repository_commit(repo: &Repository) -> Result<String, Box<dyn std::error::Error>> {
    Ok(repo
        .revparse_single("HEAD")?
        .into_commit()
        .expect("Failed to get HEAD commit hash")
        .id()
        .to_string())
}

/// Ensure a git submodule is initialized, and optionally configure sparse-checkout.
///
/// - `name`: human-readable name for error messages
/// - `submodule_dir`: path to the submodule root (relative to crate root)
/// - `data_path`: a file or directory that must exist after initialization
/// - `sparse_pattern`: if `Some`, configure sparse-checkout with this pattern
///
/// If `data_path` already exists, this is a no-op.
/// Otherwise, runs `git submodule update --init --depth 1` and optionally
/// `git sparse-checkout set --no-cone <pattern>`.
fn ensure_submodule_initialized(
    name: &str,
    submodule_dir: &Path,
    data_path: &Path,
    sparse_pattern: Option<&str>,
) {
    if data_path.exists() {
        return; // Already initialized
    }

    let git_marker = submodule_dir.join(".git");
    if git_marker.exists() {
        // Submodule dir exists but data missing — needs sparse-checkout or is broken
        if let Some(pattern) = sparse_pattern {
            eprintln!("cargo:warning=Configuring sparse-checkout for {name} submodule...");
            run_sparse_checkout(name, submodule_dir, pattern);
        } else {
            panic!(
                "Submodule '{name}' appears initialized at {} but required data not found at {}. \
                 Try: git submodule update --init",
                submodule_dir.display(),
                data_path.display()
            );
        }
    } else {
        // Submodule not initialized — run git submodule update
        eprintln!("cargo:warning=Initializing {name} submodule...");

        let status = std::process::Command::new("git")
            .args(["submodule", "update", "--init", "--depth", "1", "--"])
            .arg(submodule_dir)
            .status();

        match status {
            Ok(s) if s.success() => {
                if let Some(pattern) = sparse_pattern {
                    run_sparse_checkout(name, submodule_dir, pattern);
                }
            }
            Ok(s) => {
                panic!(
                    "Failed to initialize '{name}' submodule (exit code: {s}). \
                     Try: git submodule update --init"
                );
            }
            Err(e) => {
                panic!(
                    "Failed to run git submodule update for '{name}': {e}. \
                     Try: git submodule update --init"
                );
            }
        }
    }

    // Final check
    assert!(
        data_path.exists(),
        "Required data for '{name}' not found at {} after submodule initialization. \
         Try: git submodule update --init",
        data_path.display()
    );
}

/// Run `git sparse-checkout set` inside a submodule directory.
fn run_sparse_checkout(name: &str, submodule_dir: &Path, pattern: &str) {
    let status = std::process::Command::new("git")
        .args(["sparse-checkout", "set", "--no-cone", pattern])
        .current_dir(submodule_dir)
        .status();

    match status {
        Ok(s) if s.success() => {
            eprintln!("cargo:warning=Sparse-checkout configured for {name}");
        }
        Ok(s) => {
            panic!(
                "git sparse-checkout failed for '{name}' (exit code: {s}). \
                 Try: cd {dir} && git sparse-checkout set --no-cone '{pattern}'",
                dir = submodule_dir.display()
            );
        }
        Err(e) => {
            panic!(
                "Failed to run git sparse-checkout for '{name}': {e}. \
                 Try: cd {dir} && git sparse-checkout set --no-cone '{pattern}'",
                dir = submodule_dir.display()
            );
        }
    }
}
