//! SDK Model - Consolidated SDK service discovery, parsing, and type definitions.
//!
//! This module provides comprehensive functionality for AWS SDK services including:
//! - Service discovery and management
//! - SDK service definitions and type structures
//! - Method name conversion between languages
//!
//! All SDK-related functionality is consolidated here for better cohesion and maintainability.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use tokio::sync::RwLock;

use convert_case::{Case, Casing};
use serde::{Deserialize, Serialize};

use crate::embedded_data::{BotocoreData, PythonNameMap};
use crate::errors::{ExtractorError, Result};
use crate::Language;

// ================================================================================================
// SDK MODEL TYPES (from services/mod.rs)
// ================================================================================================

/// Information about an available AWS service
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SdkModel {
    /// Service name (e.g., "s3", "ec2", "lambda")
    pub(crate) name: String,
    /// API version (e.g., "2006-03-01", "2016-11-15")
    pub(crate) api_version: String,
}

impl SdkModel {
    /// Create a new `SdkModel` instance
    #[must_use]
    pub(crate) const fn new(name: String, api_version: String) -> Self {
        Self { name, api_version }
    }
}

// ================================================================================================
// SDK SERVICE DEFINITIONS (from models/mod.rs sdk module)
// ================================================================================================

/// Complete SDK service definition
///
/// Represents a complete AWS service definition including all operations,
/// data shapes, waiters, and metadata. This is typically loaded from AWS SDK
/// service definition files.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct SdkServiceDefinition {
    /// Service definition version (e.g., "2.0") - optional for compatibility
    pub(crate) version: Option<String>,
    /// Service metadata containing API version, service ID, etc.
    pub(crate) metadata: ServiceMetadata,
    /// Map of operation name to operation definition
    pub(crate) operations: HashMap<String, Operation>,
    /// Map of shape name to shape definition
    pub(crate) shapes: HashMap<String, Shape>,
}

/// Service metadata from AWS service definitions
///
/// Contains metadata about the AWS service including API version,
/// service identifier, protocol information, and other service-level details.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ServiceMetadata {
    /// API version string (e.g., "2006-03-01")
    #[serde(rename = "apiVersion")]
    pub(crate) api_version: String,
    /// Service identifier (e.g., "S3", "EC2", "Lambda")
    #[serde(rename = "serviceId")]
    pub(crate) service_id: String,
}

impl ServiceMetadata {
    /// Returns the Java SDK client class prefix for this service.
    ///
    /// Computed at runtime via the ported Java SDK naming algorithm in
    /// [`crate::extraction::java::matchers::naming::java_service_name`].
    ///
    /// Examples:
    /// - `"EC2"` → `"Ec2"` (→ `Ec2Client`)
    /// - `"DynamoDB"` → `"DynamoDb"` (→ `DynamoDbClient`)
    /// - `"IAM"` → `"Iam"` (→ `IamClient`)
    pub(crate) fn java_service_name(&self) -> String {
        crate::extraction::java::matchers::naming::java_service_name(&self.service_id)
    }
}

/// SDK operation definition
///
/// Represents a single API operation with its HTTP configuration,
/// input/output shapes, error conditions, and documentation.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct Operation {
    /// Operation name (e.g., "`CreateBucket`", "`ListObjects`")
    pub(crate) name: String,
    /// Input shape reference if the operation accepts input
    pub(crate) input: Option<ShapeReference>,
}

/// Data shape definition
///
/// Represents a data structure used in SDK operations including
/// its type, members, and documentation. Shapes define the structure
/// of request/response payloads.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Shape {
    /// Shape type (structure, string, integer, list, map, etc.)
    #[serde(rename = "type")]
    pub(crate) type_name: String,
    /// Lowercase member names for matching SDKs that use different casing.
    #[serde(default, deserialize_with = "deserialize_members")]
    pub(crate) members: HashMap<String, ShapeReference>,
    /// Required parameters
    pub(crate) required: Option<Vec<String>>,
}

fn deserialize_members<'de, D>(
    deserializer: D,
) -> std::result::Result<HashMap<String, ShapeReference>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let members = HashMap::<String, ShapeReference>::deserialize(deserializer)?;
    Ok(members
        .into_iter()
        .map(|(name, reference)| (name.to_lowercase(), reference))
        .collect())
}

impl Shape {
    /// Check lowercase argument names against the input shape. Waiter extraction
    /// needs the original spelling of required names, so fold those only here.
    pub(crate) fn matches_parameters(
        &self,
        provided: &HashSet<String>,
        allow_missing_required: bool,
    ) -> bool {
        provided.iter().all(|name| self.members.contains_key(name))
            && (allow_missing_required
                || self
                    .required
                    .iter()
                    .flatten()
                    .all(|name| provided.contains(&name.to_lowercase())))
    }
}

/// Reference to a shape with location information
///
/// Used to reference shapes in operation inputs/outputs and shape members.
/// Includes location metadata for protocol binding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ShapeReference {
    /// Name of the referenced shape
    pub(crate) shape: String,
}

/// Service model index for comprehensive service lookup
///
/// Contains all loaded service models for a specific language and provides
/// efficient lookup capabilities for method validation.
#[derive(Debug, Clone)]
pub(crate) struct ServiceModelIndex {
    /// Map of service name to service definition
    pub(crate) services: HashMap<String, SdkServiceDefinition>,
    /// Map of method name to possible service method references
    pub(crate) method_lookup: HashMap<String, Vec<ServiceMethodRef>>,
    /// Reverse index: waiter name to list of services that provide it
    /// Example: "InstanceTerminated" -> ["ec2"], "BucketExists" -> ["s3"]
    pub(crate) waiter_lookup: HashMap<String, Vec<ServiceMethodRef>>,
}

/// Reference to a service method for lookup purposes
///
/// Links a language-specific method name to its corresponding AWS service
/// operation, enabling validation of extracted method calls.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ServiceMethodRef {
    /// AWS service name (e.g., "s3", "ec2", "lambda")
    pub(crate) service_name: String,
    /// AWS operation name (e.g., "`GetObject`", "`RunInstances`")
    pub(crate) operation_name: String,
}

// ================================================================================================
// SERVICE DISCOVERY (from services/discovery.rs)
// ================================================================================================

/// Service discovery engine for AWS SDK services
///
/// Provides functionality to discover available services, load service definitions,
/// and build comprehensive service indexes for method validation.
// Not part of the stable public API. Exposed only so that integration tests in tests/
// can call operation_to_method_name without duplicating the conversion logic.
#[doc(hidden)]
pub struct ServiceDiscovery;

/// Global cache for service model indexes by language
/// Uses OnceLock for thread-safe lazy initialization
static SERVICE_INDEX_CACHE: OnceLock<RwLock<HashMap<String, Arc<ServiceModelIndex>>>> =
    OnceLock::new();

impl ServiceDiscovery {
    /// Discover all available services from embedded data
    ///
    /// Gets all available AWS services from the embedded service definitions.
    /// Each service includes its name and API version. Since build.rs only processes
    /// the latest version for each service, there's exactly one version per service.
    fn discover_services() -> Result<Vec<SdkModel>> {
        let start_time = std::time::Instant::now();
        log::debug!("Starting optimized service discovery...");

        // Use the optimized single-iteration approach
        let service_versions_map = BotocoreData::build_service_versions_map();

        let mut services = Vec::new();
        for (service_name, api_versions) in service_versions_map {
            // Since build.rs only processes the latest version, there should be exactly one version
            if let Some(api_version) = api_versions.first() {
                services.push(SdkModel::new(service_name, api_version.clone()));
            }
        }

        // Sort services by name for consistent ordering
        services.sort_by(|a, b| a.name.cmp(&b.name).then(a.api_version.cmp(&b.api_version)));

        log::debug!(
            "Optimized service discovery completed in {:?} - found {} services",
            start_time.elapsed(),
            services.len()
        );
        Ok(services)
    }

    /// Load all services into a comprehensive service model index
    ///
    /// Discovers all available services and builds a comprehensive index that includes
    /// method lookup tables for efficient validation of extracted method calls.
    ///
    /// This function uses a cache to avoid reloading the same service index multiple times
    /// for the same language. The cache is thread-safe and shared across all calls.
    pub(crate) async fn load_service_index(language: Language) -> Result<Arc<ServiceModelIndex>> {
        let language_key = language.to_string();

        // Initialize cache if needed
        let cache = SERVICE_INDEX_CACHE.get_or_init(|| RwLock::new(HashMap::new()));

        // Check if we already have this index cached
        {
            let read_guard = cache.read().await;
            if let Some(cached_index) = read_guard.get(&language_key) {
                log::debug!("Using cached service index for language '{language}'");
                return Ok(Arc::clone(cached_index));
            }
        }

        // Not in cache, need to load it
        log::debug!("Loading service index for language '{language}' (not cached)");

        // Discover all available services
        let services = Self::discover_services()?;
        let mut service_models = HashMap::new();
        let mut method_lookup = HashMap::new();
        let mut waiter_lookup = HashMap::new();
        let mut load_errors = Vec::new();

        log::debug!(
            "Attempting to load {} services in parallel for language '{}'",
            services.len(),
            language
        );
        Self::load_services(
            services,
            &mut service_models,
            &mut method_lookup,
            &mut waiter_lookup,
            &mut load_errors,
            language,
        )
        .await?;

        log::debug!("Successfully loaded {} services", service_models.len());
        log::debug!("Failed to load {} services", load_errors.len());

        // If we couldn't load any services, return an error
        if service_models.is_empty() && !load_errors.is_empty() {
            return Err(ExtractorError::validation(format!(
                "Failed to load any services. Errors: {}",
                load_errors.join("; ")
            )));
        }

        // Return an error if we have failed services to make the issue visible
        if !load_errors.is_empty() {
            return Err(ExtractorError::validation(format!(
                "Failed to load {} services. First error: {}",
                load_errors.len(),
                load_errors[0]
            )));
        }

        let index = Arc::new(ServiceModelIndex {
            services: service_models,
            method_lookup,
            waiter_lookup,
        });

        // Cache the index for future use
        {
            let mut write_guard = cache.write().await;
            write_guard.insert(language_key, Arc::clone(&index));
        }

        Ok(index)
    }

    /// Load services in parallel using embedded data
    async fn load_services(
        services: Vec<SdkModel>,
        service_models: &mut HashMap<String, SdkServiceDefinition>,
        method_lookup: &mut HashMap<String, Vec<ServiceMethodRef>>,
        waiter_lookup: &mut HashMap<String, Vec<ServiceMethodRef>>,
        load_errors: &mut Vec<String>,
        language: Language,
    ) -> Result<()> {
        // Import waiter types for inline loading
        use crate::extraction::waiter_model::WaiterEntry;

        // Helper: process a single loaded service result
        fn process_result(
            service_info: SdkModel,
            service_model: SdkServiceDefinition,
            waiters: Option<HashMap<String, WaiterEntry>>,
            service_models: &mut HashMap<String, SdkServiceDefinition>,
            method_lookup: &mut HashMap<String, Vec<ServiceMethodRef>>,
            waiter_lookup: &mut HashMap<String, Vec<ServiceMethodRef>>,
            language: Language,
        ) {
            let service_name = service_info.name;
            for operation_name in service_model.operations.keys() {
                let method_name =
                    ServiceDiscovery::operation_to_method_name(operation_name, language);
                method_lookup
                    .entry(method_name.clone())
                    .or_default()
                    .push(ServiceMethodRef {
                        service_name: service_name.clone(),
                        operation_name: operation_name.clone(),
                    });
            }
            if let Some(waiters) = waiters {
                for (waiter_name, waiter_entry) in waiters {
                    // Java SDK v2 generates waiter methods as `waitUntil` followed by the
                    // modeled waiter key verbatim. The Java extractor strips only that prefix.
                    let method_name = if language == Language::Java {
                        waiter_name
                    } else {
                        ServiceDiscovery::operation_to_method_name(&waiter_name, language)
                    };
                    waiter_lookup
                        .entry(method_name.clone())
                        .or_default()
                        .push(ServiceMethodRef {
                            service_name: service_name.clone(),
                            operation_name: waiter_entry.operation.clone(),
                        });
                }
            }
            service_models.insert(service_name.clone(), service_model);
        }

        // Load all service definitions using the concurrency provider
        // (parallel on native, sequential on WASM)
        let load_results =
            crate::providers::concurrency::run_all(services.into_iter().map(|service_info| {
                move || async move {
                    let service_definition = BotocoreData::get_service_definition(
                        &service_info.name,
                        &service_info.api_version,
                    );
                    let waiters =
                        BotocoreData::get_waiters(&service_info.name, &service_info.api_version);
                    (service_info, service_definition, waiters)
                }
            }))
            .await;

        // Process results into lookup tables
        for (service_info, service_def_result, waiters) in load_results {
            match service_def_result {
                Ok(service_definition) => {
                    process_result(
                        service_info,
                        service_definition,
                        waiters,
                        service_models,
                        method_lookup,
                        waiter_lookup,
                        language,
                    );
                }
                Err(e) => {
                    load_errors.push(format!("Failed to load service: {e}"));
                }
            }
        }

        Ok(())
    }

    /// Convert AWS operation name to language-specific method name
    ///
    /// Maps AWS API operation names (e.g., "`GetObject`") to the corresponding
    /// method names used in specific programming language SDKs.
    ///
    /// # Arguments
    ///
    /// * `operation_name` - AWS operation name (e.g., "`GetObject`", "`ListBuckets`")
    /// * `language` - Programming language identifier
    ///
    /// # Returns
    ///
    /// Language-specific method name (e.g., "`get_object`", "`createDBCluster`")
    ///
    /// # Language Mappings
    ///
    /// - **Python (boto3)**: `PascalCase` → `snake_case` (`GetObject` → `get_object`)
    /// - **Java**: SDK codegen method name (`CreateDBCluster` → `createDBCluster`)
    /// - **TypeScript/JavaScript**: modeled `PascalCase` command name
    /// - **Go**: `PascalCase` unchanged (`GetObject` → `GetObject`)
    /// - **Rust**: lowercased lookup key (`GetObject` → `getobject`), matched against the
    ///   snake_case method with `_` removed
    /// - **Shell (AWS CLI)**: `PascalCase` → `kebab-case` (`GetObject` → `get-object`)
    // Not part of the stable public API. Exposed only so that integration tests in tests/
    // can call this without duplicating the conversion logic (including the PythonNameMap
    // lookup table built from botocore's xform_name at build time).
    #[doc(hidden)]
    #[must_use]
    pub fn operation_to_method_name(operation_name: &str, language: Language) -> String {
        match language {
            Language::Python => {
                // Convert PascalCase to snake_case for Python (boto3)
                // Handle special AWS version suffixes like V2, V3, etc.
                Self::aws_python_case_conversion(operation_name)
            }
            Language::JavaScript | Language::TypeScript => {
                // Keep PascalCase for TypeScript/JavaScript to match operation-action maps
                operation_name.to_string()
            }
            Language::Go => {
                // Go uses PascalCase unchanged (GetObject -> GetObject)
                operation_name.to_string()
            }
            Language::Java => Self::java_uncapitalize(operation_name),
            // Rust (smithy-rs) methods are snake_case; the Rust matcher normalizes them by
            // removing `_` and lowercasing, so the lookup key is the lowercased name.
            Language::Rust => crate::extraction::rust::naming::operation_key(operation_name),
            // The AWS CLI derives command names with the same botocore `xform_name`
            // as boto3, using `-` as the separator.
            Language::Shell => Self::aws_python_case_conversion(operation_name).replace('_', "-"),
        }
    }

    /// Convert a Java SDK v2 method name back to its modeled operation name.
    ///
    /// The pinned SDK models currently make this the inverse of
    /// [`Self::java_uncapitalize`]. The Java codegen conformance check verifies
    /// that this remains true for every generated operation.
    #[doc(hidden)]
    #[must_use]
    pub fn java_method_to_operation_name(method_name: &str) -> String {
        let mut chars = method_name.chars();
        chars
            .next()
            .map(|first| first.to_uppercase().chain(chars).collect())
            .unwrap_or_default()
    }

    /// Mirrors `Utils.unCapitalize`, which `OperationModel.getMethodName` calls:
    /// <https://github.com/aws/aws-sdk-java-v2/blob/master/codegen/src/main/java/software/amazon/awssdk/codegen/internal/Utils.java#L108-L124>
    fn java_uncapitalize(name: &str) -> String {
        assert!(
            !name.trim().is_empty(),
            "Java operation name cannot be empty"
        );

        let chars: Vec<char> = name.chars().collect();
        let mut result = String::with_capacity(name.len());
        let mut index = 0;

        loop {
            result.extend(chars[index].to_lowercase());
            index += 1;

            let next_is_part_of_initialism = index < chars.len()
                && chars[index].is_uppercase()
                && !(index + 1 < chars.len() && chars[index + 1].is_lowercase());
            if !next_is_part_of_initialism {
                break;
            }
        }

        result.extend(chars[index..].iter());
        result
    }

    /// Convert AWS operation names to Python method names.
    ///
    /// First consults the pre-built lookup table (generated from botocore's xform_name at
    /// build time) to handle special cases like WhatsApp, iSCSI, HITs, PartiQL operations
    /// that the standard snake_case algorithm gets wrong. Falls back to the standard
    /// convert_case algorithm with a fix for AWS version suffixes (V2, V3, etc.).
    ///
    /// Examples:
    /// - "AssociateWhatsAppBusinessAccount" → "associate_whatsapp_business_account" (lookup table)
    /// - "CreateCachediSCSIVolume" → "create_cached_iscsi_volume" (lookup table)
    /// - "ListObjectsV2" → "list_objects_v2" (version suffix fix)
    /// - "CreateBucket" → "create_bucket" (standard conversion)
    fn aws_python_case_conversion(operation_name: &str) -> String {
        // First, consult the lookup table built from botocore's xform_name at build time.
        // This covers all special cases that the standard algorithm gets wrong.
        if let Some(python_name) = PythonNameMap::lookup(operation_name) {
            return python_name.to_string();
        }

        // Standard snake_case conversion for names not in the lookup table
        operation_name.to_case(Case::Snake)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[test]
    fn test_service_info_creation() {
        let service_info = SdkModel::new("s3".to_string(), "2006-03-01".to_string());

        assert_eq!(service_info.name, "s3");
        assert_eq!(service_info.api_version, "2006-03-01");
    }

    #[test]
    fn test_sdk_service_definition() {
        let service = SdkServiceDefinition {
            version: Some("2.0".to_string()),
            metadata: ServiceMetadata {
                api_version: "2006-03-01".to_string(),
                service_id: "S3".to_string(),
            },
            operations: HashMap::new(),
            shapes: HashMap::new(),
        };

        assert_eq!(service.version, Some("2.0".to_string()));
    }

    #[tokio::test]
    async fn test_service_discovery_with_real_data() {
        match ServiceDiscovery::discover_services() {
            Ok(services) => {
                println!("✓ Discovered {} embedded services", services.len());

                // Look for some well-known services
                let service_names: Vec<&str> = services.iter().map(|s| s.name.as_str()).collect();

                if service_names.contains(&"s3") {
                    println!("✓ Found S3 service");
                }
                if service_names.contains(&"ec2") {
                    println!("✓ Found EC2 service");
                }
                if service_names.contains(&"lambda") {
                    println!("✓ Found Lambda service");
                }

                // Print first few services for debugging
                for (i, service) in services.iter().take(5).enumerate() {
                    println!(
                        "Service {}: {} ({})",
                        i + 1,
                        service.name,
                        service.api_version
                    );
                }

                // We should have found at least some services
                assert!(
                    !services.is_empty(),
                    "Should discover at least some embedded services"
                );
            }
            Err(e) => {
                panic!("Service discovery failed: {}", e);
            }
        }
    }

    #[tokio::test]
    async fn test_service_index_building() {
        match ServiceDiscovery::load_service_index(Language::Python).await {
            Ok(index) => {
                println!("✓ Successfully built service index");
                println!("Services loaded: {}", index.services.len());
                println!("Method lookup entries: {}", index.method_lookup.len());

                // Print some method lookup examples
                for (method_name, refs) in index.method_lookup.iter().take(5) {
                    println!(
                        "Method '{}' found in {} service(s)",
                        method_name,
                        refs.len()
                    );
                    for service_ref in refs {
                        println!(
                            "  - {}.{}",
                            service_ref.service_name, service_ref.operation_name,
                        );
                    }
                }
            }
            Err(e) => {
                panic!("Failed to build service index: {}", e);
            }
        }
    }

    // Standard Python (boto3) snake_case conversions
    #[rstest]
    #[case("GetObject", Language::Python, "get_object")]
    #[case("ListBuckets", Language::Python, "list_buckets")]
    #[case("CreateBucket", Language::Python, "create_bucket")]
    #[case("PutBucketAcl", Language::Python, "put_bucket_acl")]
    // Version suffix: handled by fallback logic
    #[case("ListObjectsV2", Language::Python, "list_objects_v2")]
    // WhatsApp: must stay as one word "whatsapp", not "whats_app"
    #[case(
        "AssociateWhatsAppBusinessAccount",
        Language::Python,
        "associate_whatsapp_business_account"
    )]
    #[case(
        "GetLinkedWhatsAppBusinessAccount",
        Language::Python,
        "get_linked_whatsapp_business_account"
    )]
    #[case("SendWhatsAppMessage", Language::Python, "send_whatsapp_message")]
    // iSCSI: mixed-case acronym must become "iscsi", not "i_scsi"
    #[case(
        "CreateCachediSCSIVolume",
        Language::Python,
        "create_cached_iscsi_volume"
    )]
    #[case(
        "DescribeCachediSCSIVolumes",
        Language::Python,
        "describe_cached_iscsi_volumes"
    )]
    // HITs: must become "hits", not "hi_ts"
    #[case(
        "ListHITsForQualificationType",
        Language::Python,
        "list_hits_for_qualification_type"
    )]
    // JavaScript/TypeScript/Go: PascalCase passthrough
    #[case("GetObject", Language::JavaScript, "GetObject")]
    #[case("GetObject", Language::TypeScript, "GetObject")]
    #[case("GetObject", Language::Go, "GetObject")]
    #[case("CreateDBCluster", Language::JavaScript, "CreateDBCluster")]
    #[case("CreateDBCluster", Language::TypeScript, "CreateDBCluster")]
    #[case("CreateDBCluster", Language::Go, "CreateDBCluster")]
    // Java SDK v2 preserves the initial acronym from the modeled operation name.
    #[case("CreateDBCluster", Language::Java, "createDBCluster")]
    #[case("CreateDBInstance", Language::Java, "createDBInstance")]
    #[case("CreateDBSnapshot", Language::Java, "createDBSnapshot")]
    #[case("DeleteDBSnapshot", Language::Java, "deleteDBSnapshot")]
    #[case("DescribeDBClusters", Language::Java, "describeDBClusters")]
    #[case("CreateACL", Language::Java, "createACL")]
    #[case("GetBackendAPI", Language::Java, "getBackendAPI")]
    #[case("CreateEnvironmentEC2", Language::Java, "createEnvironmentEC2")]
    #[case("A", Language::Java, "a")]
    #[case("AB", Language::Java, "ab")]
    #[case("ABC", Language::Java, "abc")]
    #[case("AToken", Language::Java, "aToken")]
    #[case("MFAToken", Language::Java, "mfaToken")]
    #[case("AWSRequest", Language::Java, "awsRequest")]
    #[case("MfaToken", Language::Java, "mfaToken")]
    #[case("AwsRequest", Language::Java, "awsRequest")]
    fn test_method_name_conversion(
        #[case] operation: &str,
        #[case] language: Language,
        #[case] expected: &str,
    ) {
        assert_eq!(
            ServiceDiscovery::operation_to_method_name(operation, language),
            expected
        );
    }

    #[rstest]
    #[case("createDBCluster", "CreateDBCluster")]
    #[case("getBackendAPI", "GetBackendAPI")]
    fn test_java_method_to_operation_name(#[case] method: &str, #[case] expected: &str) {
        assert_eq!(
            ServiceDiscovery::java_method_to_operation_name(method),
            expected
        );
    }

    #[tokio::test]
    async fn test_service_index_caching() {
        let index1 = ServiceDiscovery::load_service_index(Language::Python)
            .await
            .expect("Failed to load service index");

        let index2 = ServiceDiscovery::load_service_index(Language::Python)
            .await
            .expect("Failed to load service index from cache");

        // Verify all indexes have the same content
        assert_eq!(index1.services.len(), index2.services.len());
        assert_eq!(index1.method_lookup.len(), index2.method_lookup.len());
    }
}
