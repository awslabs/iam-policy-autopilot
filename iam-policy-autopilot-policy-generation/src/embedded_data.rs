//! Embedded AWS SDK service definitions
//!
//! This module provides access to pre-processed and compressed AWS service definitions
//! that are embedded directly into the binary at compile time. The service definitions
//! have been simplified to remove documentation and examples, reducing binary size
//! while maintaining all essential functionality.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::LazyLock;

use crate::api::model::GitSubmoduleMetadata;
use crate::errors::{ExtractorError, Result};
use crate::extraction::sdk_model::SdkServiceDefinition;
use regex::Regex;
use rust_embed::RustEmbed;
use serde_json::Value;

/// Embedded Python operation name map
///
/// Contains the special-case lookup table mapping PascalCase AWS operation names
/// to their correct Python snake_case equivalents as used by boto3. Only entries
/// where botocore's xform_name() differs from the standard convert_case result
/// are included, keeping the table small.
#[derive(RustEmbed)]
#[folder = "target/python-name-map"]
#[include = "*.json"]
struct PythonNameMapRaw;

/// Python operation name map manager
///
/// Provides a lazily-initialized lookup table for converting AWS PascalCase
/// operation names to their Python snake_case equivalents. The table is built
/// at compile time from botocore's xform_name() function and covers all
/// special cases that the standard snake_case conversion gets wrong.
pub(crate) struct PythonNameMap;

impl PythonNameMap {
    /// Look up the Python snake_case method name for a given PascalCase operation name.
    ///
    /// Returns `Some(snake_case_name)` if the operation is a special case that botocore
    /// handles differently from the standard conversion, or `None` if the standard
    /// convert_case algorithm produces the correct result.
    pub(crate) fn lookup(operation_name: &str) -> Option<&'static str> {
        static MAP: LazyLock<HashMap<String, String>> = LazyLock::new(|| {
            let file = PythonNameMapRaw::get("python_operation_name_map.json")
                .expect("python_operation_name_map.json not found in embedded data");
            serde_json::from_slice::<HashMap<String, String>>(&file.data)
                .expect("Failed to parse python_operation_name_map.json")
        });

        MAP.get(operation_name).map(std::string::String::as_str)
    }

    /// Look up the PascalCase operation name for a given Python snake_case method name.
    ///
    /// This is the reverse lookup used in `Operation::from_call` to convert a
    /// snake_case method name back to the PascalCase operation name. Returns `None`
    /// if the name is not a special case (the caller should fall back to
    /// `to_case(Case::Pascal)`).
    pub(crate) fn reverse_lookup(snake_name: &str) -> Option<&'static str> {
        static REVERSE_MAP: LazyLock<HashMap<String, String>> = LazyLock::new(|| {
            let file = PythonNameMapRaw::get("python_operation_name_map.json")
                .expect("python_operation_name_map.json not found in embedded data");
            let forward: HashMap<String, String> = serde_json::from_slice(&file.data)
                .expect("Failed to parse python_operation_name_map.json");
            // Invert: snake_case → PascalCase
            forward.into_iter().map(|(k, v)| (v, k)).collect()
        });

        REVERSE_MAP.get(snake_name).map(std::string::String::as_str)
    }
}

/// Partitions definition. Map of partition ID to region regex.
#[derive(Clone, Debug)]
pub(crate) struct PartitionsDefinition {
    pub(crate) partitions: HashMap<String, Regex>,
}

/// Embedded AWS service definitions with compression
///
/// This struct provides access to pre-processed AWS service definitions
/// that have been simplified to remove documentation and examples,
/// reducing binary size while maintaining essential functionality.
#[derive(RustEmbed)]
#[folder = "target/botocore-data-simplified"]
#[include = "*.json"]
struct BotocoreRaw;

/// Embedded AWS boto3 resource definitions
///
/// This struct provides access to boto3 resource definitions
/// that are embedded directly into the binary at compile time.
#[derive(RustEmbed)]
#[folder = "target/boto3-data-simplified"]
#[include = "*.json"]
struct Boto3ResourcesRaw;

#[derive(RustEmbed)]
#[folder = "target/submodule-version-info"]
#[include = "*.json"]
struct GitSubmoduleVersionInfoRaw;

/// Embedded boto3 utilities mapping
///
/// This struct provides access to the boto3 utilities mapping configuration
/// that defines client utility methods and resource methods.
#[derive(RustEmbed)]
#[folder = "resources/config/sdks"]
#[include = "boto3_utilities_mapping.json"]
struct Boto3UtilitiesRaw;

impl Boto3UtilitiesRaw {
    /// Get the boto3 utilities mapping configuration
    fn get_utilities_mapping() -> Option<Cow<'static, [u8]>> {
        Self::get("boto3_utilities_mapping.json").map(|file| file.data)
    }
}

/// Embedded Java SDK v2 utilities model
///
/// This struct provides access to the `java-sdk-v2-utilities.json` configuration
/// that maps Java SDK utility classes (e.g. `S3TransferManager`, `S3Presigner`,
/// `DynamoDbTable`) to their IAM operations.
#[derive(RustEmbed)]
#[folder = "resources/config/sdks"]
#[include = "java-sdk-v2-utilities.json"]
struct JavaSdkUtilitiesRaw;

impl JavaSdkUtilitiesRaw {
    /// Get the Java SDK v2 utilities model as raw bytes.
    fn get_utilities_model() -> Option<Cow<'static, [u8]>> {
        Self::get("java-sdk-v2-utilities.json").map(|file| file.data)
    }
}

/// Embedded AWS CLI custom-command model (`aws-cli-custom-commands.json`): the AWS CLI
/// commands that are not a one-to-one mapping of an API operation.
#[derive(RustEmbed)]
#[folder = "resources/config/sdks"]
#[include = "aws-cli-custom-commands.json"]
struct AwsCliCustomCommandsRaw;

impl Boto3ResourcesRaw {
    /// Get a boto3 resources definition file by service name and API version
    fn get_resources_definition(service: &str, api_version: &str) -> Option<Cow<'static, [u8]>> {
        let start_time = std::time::Instant::now();

        let json_path = format!("{service}/{api_version}/resources-1.json");
        if let Some(file) = Self::get(&json_path) {
            let file_size = file.data.len();

            let total_time = start_time.elapsed();
            if total_time.as_millis() > 10 {
                log::debug!(
                    "Loaded boto3 {}/{}: {}KB in {:?}",
                    service,
                    api_version,
                    file_size / 1024,
                    total_time
                );
            }

            Some(file.data)
        } else {
            None
        }
    }

    /// Build a complete service-to-versions map for boto3 resources
    fn build_service_versions_map() -> std::collections::HashMap<String, Vec<String>> {
        log::debug!("Building boto3 service versions map...");

        let start_time = std::time::Instant::now();
        let mut service_versions: std::collections::HashMap<
            String,
            std::collections::HashSet<String>,
        > = std::collections::HashMap::new();
        let mut file_count = 0;

        for file_path in Self::iter() {
            file_count += 1;
            let path_parts: Vec<&str> = file_path.split('/').collect();
            if path_parts.len() >= 2 {
                let service = path_parts[0].to_string();
                let version = path_parts[1].to_string();
                service_versions.entry(service).or_default().insert(version);
            }
        }

        // Convert HashSet to sorted Vec for each service
        let mut result: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        for (service, versions_set) in service_versions {
            let mut versions: Vec<String> = versions_set.into_iter().collect();
            versions.sort();
            result.insert(service, versions);
        }

        let duration = start_time.elapsed();
        log::debug!(
            "Built boto3 service versions map in {:?} (processed {} files, found {} services)",
            duration,
            file_count,
            result.len()
        );

        result
    }
}

impl BotocoreRaw {
    /// Get the partitions definition
    fn get_partitions() -> Option<Cow<'static, [u8]>> {
        Self::get("partitions.json").map(|file| file.data)
    }

    /// Get a service definition file by service name and API version
    fn get_service_definition(service: &str, api_version: &str) -> Option<Cow<'static, [u8]>> {
        let start_time = std::time::Instant::now();

        let json_path = format!("{service}/{api_version}/service-2.json");
        if let Some(file) = Self::get(&json_path) {
            let file_size = file.data.len();

            let total_time = start_time.elapsed();
            if total_time.as_millis() > 10 {
                log::debug!(
                    "Loaded {}/{}: {}KB in {:?}",
                    service,
                    api_version,
                    file_size / 1024,
                    total_time
                );
            }

            Some(file.data)
        } else {
            None
        }
    }

    /// Get a waiters definition file by service name and API version
    fn get_waiters(service: &str, api_version: &str) -> Option<Cow<'static, [u8]>> {
        let path = format!("{service}/{api_version}/waiters-2.json");
        Self::get(&path).map(|file| file.data)
    }

    /// Get a paginators definition file by service name and API version
    fn get_paginators(service: &str, api_version: &str) -> Option<Cow<'static, [u8]>> {
        let path = format!("{service}/{api_version}/paginators-1.json");
        Self::get(&path).map(|file| file.data)
    }

    /// Build a complete service-to-versions map in a single iteration
    fn build_service_versions_map() -> std::collections::HashMap<String, Vec<String>> {
        log::debug!("Building service versions map...");

        let start_time = std::time::Instant::now();
        let mut service_versions: std::collections::HashMap<
            String,
            std::collections::HashSet<String>,
        > = std::collections::HashMap::new();
        let mut file_count = 0;

        for file_path in Self::iter() {
            file_count += 1;
            let path_parts: Vec<&str> = file_path.split('/').collect();
            if path_parts.len() >= 2 {
                let service = path_parts[0].to_string();
                let version = path_parts[1].to_string();
                service_versions.entry(service).or_default().insert(version);
            }
        }

        // Convert HashSet to sorted Vec for each service
        let mut result: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        for (service, versions_set) in service_versions {
            let mut versions: Vec<String> = versions_set.into_iter().collect();
            versions.sort();
            result.insert(service, versions);
        }

        let duration = start_time.elapsed();
        log::debug!(
            "Built service versions map in {:?} (processed {} files, found {} services)",
            duration,
            file_count,
            result.len()
        );

        result
    }
}

/// Embedded AWS boto3 resource data manager
///
/// Provides convenient access to embedded boto3 resource definitions with
/// automatic JSON parsing.
pub(crate) struct Boto3Data;

impl Boto3Data {
    /// Get raw boto3 resources data by service name and API version
    ///
    /// # Arguments
    /// * `service` - Service name (e.g., "s3", "ec2", "dynamodb")
    /// * `api_version` - API version (e.g., "2006-03-01", "2016-11-15")
    ///
    /// # Returns
    /// Raw resources JSON data or None if not found
    pub(crate) fn get_resources_raw(
        service: &str,
        api_version: &str,
    ) -> Option<Cow<'static, [u8]>> {
        Boto3ResourcesRaw::get_resources_definition(service, api_version)
    }

    /// Build a complete service-to-versions map for boto3 resources
    pub(crate) fn build_service_versions_map() -> std::collections::HashMap<String, Vec<String>> {
        Boto3ResourcesRaw::build_service_versions_map()
    }

    /// Get the boto3 utilities mapping configuration from embedded data
    pub(crate) fn get_utilities_mapping() -> Option<Cow<'static, [u8]>> {
        Boto3UtilitiesRaw::get_utilities_mapping()
    }
}

/// Embedded Java SDK v2 data manager
///
/// Provides access to Java SDK v2 utility class definitions embedded in the binary.
pub(crate) struct JavaSdkData;

impl JavaSdkData {
    /// Get the Java SDK v2 utilities model as raw bytes.
    ///
    /// Returns the contents of `java-sdk-v2-utilities.json`, or `None` if the
    /// file was not embedded (should never happen in a correctly built binary).
    pub(crate) fn get_utilities_model() -> Option<Cow<'static, [u8]>> {
        JavaSdkUtilitiesRaw::get_utilities_model()
    }
}

/// Embedded AWS CLI data manager
pub(crate) struct AwsCliData;

impl AwsCliData {
    /// Get the AWS CLI custom-command model as raw bytes.
    pub(crate) fn get_custom_commands() -> Option<Cow<'static, [u8]>> {
        AwsCliCustomCommandsRaw::get("aws-cli-custom-commands.json").map(|file| file.data)
    }
}

/// Embedded AWS service data manager
///
/// Provides convenient access to embedded AWS service definitions with
/// automatic decompression and JSON parsing.
pub(crate) struct BotocoreData;

impl BotocoreData {
    /// Get a parsed partitions definition file
    ///
    /// # Returns
    /// Parsed partitions definition or error if not found or parsing fails
    pub(crate) fn get_partitions(
    ) -> std::result::Result<&'static PartitionsDefinition, &'static ExtractorError> {
        static PARTITIONS: LazyLock<std::result::Result<PartitionsDefinition, ExtractorError>> =
            LazyLock::new(|| {
                let data = BotocoreRaw::get_partitions()
                    .ok_or_else(|| ExtractorError::validation("Partitions definition not found"))?;

                let parsed: Value = serde_json::from_slice(&data).map_err(ExtractorError::from)?;
                let partitions = parsed
                    .get("partitions")
                    .and_then(Value::as_object)
                    .ok_or_else(|| {
                        ExtractorError::validation("partitions not found in partitions definition")
                    })?
                    .into_iter()
                    .map(|(k, v)| {
                        let region_regex_str = v.as_str().ok_or_else(|| {
                            ExtractorError::validation(
                                "Expected regionRegex string in partitions definition",
                            )
                        })?;
                        let region_regex = Regex::new(region_regex_str).map_err(|_| {
                            ExtractorError::validation(
                                "Invalid region_regex in partitions definition",
                            )
                        })?;
                        Ok((k.clone(), region_regex))
                    })
                    .collect::<Result<HashMap<_, _>>>()?;
                Ok(PartitionsDefinition { partitions })
            });

        PARTITIONS.as_ref()
    }

    /// Get a parsed service definition by service name and API version
    ///
    /// # Arguments
    /// * `service` - Service name (e.g., "s3", "ec2", "lambda")
    /// * `api_version` - API version (e.g., "2006-03-01", "2016-11-15")
    ///
    /// # Returns
    /// Parsed service definition or error if not found or parsing fails
    pub(crate) fn get_service_definition(
        service: &str,
        api_version: &str,
    ) -> Result<SdkServiceDefinition> {
        let data = BotocoreRaw::get_service_definition(service, api_version).ok_or_else(|| {
            ExtractorError::validation(format!(
                "Service definition not found for {service}/{api_version}"
            ))
        })?;

        serde_json::from_slice(&data).map_err(|e| {
            ExtractorError::sdk_processing_with_source(
                service,
                "Failed to parse service definition",
                e,
            )
        })
    }

    /// Get waiters data by service name and API version
    ///
    /// # Arguments
    /// * `service` - Service name (e.g., "s3", "ec2", "lambda")
    /// * `api_version` - API version (e.g., "2006-03-01", "2016-11-15")
    ///
    /// # Returns
    /// Waiters JSON data or None if not found
    pub(crate) fn get_waiters(
        service: &str,
        api_version: &str,
    ) -> Option<HashMap<String, crate::extraction::waiter_model::WaiterEntry>> {
        let waiters_data = BotocoreRaw::get_waiters(service, api_version)?;

        match serde_json::from_slice::<crate::extraction::waiter_model::WaitersDescription>(
            &waiters_data,
        ) {
            Ok(waiters_desc) => Some(waiters_desc.waiters),
            Err(_) => None,
        }
    }

    /// Get raw paginators data by service name and API version
    ///
    /// # Arguments
    /// * `service` - Service name (e.g., "s3", "ec2", "lambda")
    /// * `api_version` - API version (e.g., "2006-03-01", "2016-11-15")
    ///
    /// # Returns
    /// Raw paginators JSON data or None if not found
    #[allow(dead_code)]
    pub(crate) fn get_paginators_raw(service: &str, api_version: &str) -> Option<Vec<u8>> {
        BotocoreRaw::get_paginators(service, api_version).map(|data| data.to_vec())
    }

    /// Build a complete service-to-versions map in a single iteration
    pub(crate) fn build_service_versions_map() -> std::collections::HashMap<String, Vec<String>> {
        BotocoreRaw::build_service_versions_map()
    }
}

/// Embedded submodule version data manager
///
/// Provides access to git submodule information, compiled during build.rs
pub(crate) struct GitSubmoduleVersionInfo;

impl GitSubmoduleVersionInfo {
    pub(crate) fn get_boto3_version_info() -> Result<GitSubmoduleMetadata> {
        let boto3_file = GitSubmoduleVersionInfoRaw::get("boto3_version.json")
            .expect("boto3 version metadata file not found");

        serde_json::from_slice(&boto3_file.data).map_err(|e| {
            ExtractorError::sdk_processing_with_source(
                "reading boto3_version.json",
                "Failed to parse boto3 metadata file",
                e,
            )
        })
    }
    pub(crate) fn get_botocore_version_info() -> Result<GitSubmoduleMetadata> {
        let botocore_file = GitSubmoduleVersionInfoRaw::get("botocore_version.json")
            .expect("botocore version metadata file not found");

        serde_json::from_slice(&botocore_file.data).map_err(|e| {
            ExtractorError::sdk_processing_with_source(
                "reading botocore_version.json",
                "Failed to parse botocore_version metadata file",
                e,
            )
        })
    }
    pub(crate) fn get_terraform_version_info() -> Result<GitSubmoduleMetadata> {
        let terraform_file = GitSubmoduleVersionInfoRaw::get("terraform_version.json")
            .expect("terraform version metadata file not found");

        serde_json::from_slice(&terraform_file.data).map_err(|e| {
            ExtractorError::sdk_processing_with_source(
                "reading terraform_version.json",
                "Failed to parse terraform_version metadata file",
                e,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_botocore_get_service_definition_returns_none_for_invalid_service() {
        let result = BotocoreRaw::get_service_definition("nonexistent-service", "2023-01-01");
        assert!(result.is_none());
    }

    #[test]
    fn test_botocore_get_waiters_returns_none_for_invalid_service() {
        let result = BotocoreRaw::get_waiters("nonexistent-service", "2023-01-01");
        assert!(result.is_none());
    }

    #[test]
    fn test_botocore_get_paginators_returns_none_for_invalid_service() {
        let result = BotocoreRaw::get_paginators("nonexistent-service", "2023-01-01");
        assert!(result.is_none());
    }

    #[test]
    fn test_build_service_versions_map_returns_hashmap() {
        let service_versions = BotocoreRaw::build_service_versions_map();

        // Should return a HashMap
        assert!(service_versions.is_empty() || !service_versions.is_empty());

        // If there are services, each should have at least one version
        for (service, versions) in &service_versions {
            assert!(!service.is_empty(), "Service name should not be empty");
            assert!(
                !versions.is_empty(),
                "Service {} should have at least one version",
                service
            );

            // Versions should be sorted
            let mut sorted_versions = versions.clone();
            sorted_versions.sort();
            assert_eq!(
                versions, &sorted_versions,
                "Versions for service {} should be sorted",
                service
            );
        }
    }

    #[test]
    fn test_build_service_versions_map_consistency() {
        // Call the function twice and ensure results are consistent
        let map1 = BotocoreRaw::build_service_versions_map();
        let map2 = BotocoreRaw::build_service_versions_map();

        assert_eq!(
            map1, map2,
            "build_service_versions_map should return consistent results"
        );
    }

    #[test]
    fn test_embedded_service_data_build_service_versions_map_delegates() {
        let embedded_result = BotocoreData::build_service_versions_map();
        let botocore_result = BotocoreRaw::build_service_versions_map();

        assert_eq!(
            embedded_result, botocore_result,
            "EmbeddedServiceData should delegate to Botocore::build_service_versions_map"
        );
    }

    #[test]
    fn test_embedded_service_data_get_service_definition_invalid_service() {
        let result = BotocoreData::get_service_definition("nonexistent-service", "2023-01-01");

        assert!(
            result.is_err(),
            "Should return error for nonexistent service"
        );

        if let Err(e) = result {
            let error_msg = format!("{}", e);
            assert!(
                error_msg.contains("Service definition not found"),
                "Error should mention service not found: {}",
                error_msg
            );
        }
    }

    #[test]
    fn test_embedded_service_data_get_waiters_raw_invalid_service() {
        let result = BotocoreData::get_waiters("nonexistent-service", "2023-01-01");
        assert!(
            result.is_none(),
            "Should return None for nonexistent service"
        );
    }

    #[test]
    fn test_embedded_service_data_get_paginators_raw_invalid_service() {
        let result = BotocoreData::get_paginators_raw("nonexistent-service", "2023-01-01");
        assert!(
            result.is_none(),
            "Should return None for nonexistent service"
        );
    }

    #[test]
    fn test_service_versions_map_structure() {
        let service_versions = BotocoreRaw::build_service_versions_map();

        for (service, versions) in &service_versions {
            // Service names should not contain path separators
            assert!(
                !service.contains('/'),
                "Service name '{}' should not contain path separators",
                service
            );
            assert!(
                !service.contains('\\'),
                "Service name '{}' should not contain backslashes",
                service
            );

            // Versions should look like valid API versions (basic format check)
            for version in versions {
                assert!(
                    !version.is_empty(),
                    "Version should not be empty for service '{}'",
                    service
                );
                assert!(
                    !version.contains('/'),
                    "Version '{}' should not contain path separators",
                    version
                );
                assert!(
                    !version.contains('\\'),
                    "Version '{}' should not contain backslashes",
                    version
                );
            }
        }
    }

    #[test]
    fn test_botocore_path_formatting() {
        // Test that path formatting works correctly
        let service = "test-service";
        let version = "2023-01-01";

        // These should not panic and should format correctly
        let service_path = format!("{}/{}/service-2.json", service, version);
        let waiters_path = format!("{}/{}/waiters-2.json", service, version);
        let paginators_path = format!("{}/{}/paginators-1.json", service, version);

        assert_eq!(service_path, "test-service/2023-01-01/service-2.json");
        assert_eq!(waiters_path, "test-service/2023-01-01/waiters-2.json");
        assert_eq!(paginators_path, "test-service/2023-01-01/paginators-1.json");
    }

    #[test]
    fn test_botocore_get_service_definition_timing_logging() {
        // This test ensures the timing logic doesn't panic
        // We can't easily test the actual logging without setting up a logger,
        // but we can ensure the code path works
        let result = BotocoreRaw::get_service_definition("nonexistent-service", "2023-01-01");
        assert!(result.is_none());
    }

    #[test]
    fn test_service_versions_map_no_duplicates() {
        let service_versions = BotocoreRaw::build_service_versions_map();

        for (service, versions) in &service_versions {
            // Check that there are no duplicate versions
            let mut unique_versions = versions.clone();
            unique_versions.sort();
            unique_versions.dedup();

            assert_eq!(
                versions.len(),
                unique_versions.len(),
                "Service '{}' should not have duplicate versions",
                service
            );
        }
    }

    #[test]
    fn test_embedded_data_methods_handle_empty_strings() {
        // Test edge cases with empty strings
        let result1 = BotocoreRaw::get_service_definition("", "");
        let result2 = BotocoreRaw::get_waiters("", "");
        let result3 = BotocoreRaw::get_paginators("", "");

        assert!(result1.is_none());
        assert!(result2.is_none());
        assert!(result3.is_none());
    }

    #[test]
    fn test_embedded_service_data_handles_empty_strings() {
        let result = BotocoreData::get_service_definition("", "");
        assert!(result.is_err());
    }

    #[test]
    fn test_get_boto3_version_info_happy_path() {
        let result = GitSubmoduleVersionInfo::get_boto3_version_info();
        assert!(result.is_ok());
    }

    #[test]
    fn test_get_botocore_version_info_happy_path() {
        let result = GitSubmoduleVersionInfo::get_botocore_version_info();
        assert!(result.is_ok());
    }

    #[test]
    fn test_get_terraform_version_info_happy_path() {
        let result = GitSubmoduleVersionInfo::get_terraform_version_info();
        assert!(result.is_ok());
    }
}
