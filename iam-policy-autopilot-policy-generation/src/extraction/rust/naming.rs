//! AWS SDK for Rust naming rules.
//!
//! Both rules come from the smithy-rs code generator, which generates the SDK:
//!
//! - **Crate module.** `buildSrc/src/main/kotlin/aws/sdk/ServiceLoader.kt` names each
//!   crate `aws-sdk-<module>`, where `<module>` is the service's `sdkId` lowercased with
//!   spaces removed, then with a trailing `"service"` and then a trailing `"api"`
//!   removed. A model's `sdkId` is botocore's `metadata.serviceId`, so the module of every
//!   embedded botocore service can be derived ([`crate_module_for_service_id`]).
//! - **Operation method.** The fluent client method is `toSnakeCase(operationName)`
//!   (`codegen-core/.../util/Strings.kt`), which only lowercases and inserts `_` at word
//!   boundaries. So removing `_` and lowercasing the method gives back the lowercased
//!   operation name exactly, whatever boundaries the algorithm chose
//!   ([`normalize_method_name`]). Waiters are `wait_until_<toSnakeCase(waiterName)>`.

/// Lookup key for an operation or waiter name: the name lowercased.
///
/// Used by `ServiceDiscovery::operation_to_method_name` for [`crate::Language::Rust`] when
/// building the method and waiter lookup tables.
#[must_use]
pub(crate) fn operation_key(operation_name: &str) -> String {
    operation_name.to_ascii_lowercase()
}

/// Lookup key for a Rust SDK method name: raw-identifier prefix and `_` removed, then
/// lowercased. `get_object` -> `getobject`, `list_objects_v2` -> `listobjectsv2`.
#[must_use]
pub(crate) fn normalize_method_name(method: &str) -> String {
    method
        .trim_start_matches("r#")
        .chars()
        .filter(|c| *c != '_')
        .collect::<String>()
        .to_ascii_lowercase()
}

/// The `aws_sdk_<module>` module part for a botocore `serviceId`, as smithy-rs derives it.
///
/// `"S3"` -> `"s3"`, `"SFN"` -> `"sfn"`, `"CloudWatch Logs"` -> `"cloudwatchlogs"`,
/// `"Database Migration Service"` -> `"databasemigration"`,
/// `"ApiGatewayManagementApi"` -> `"apigatewaymanagement"`.
#[must_use]
pub(crate) fn crate_module_for_service_id(service_id: &str) -> String {
    let lowered = service_id.to_lowercase().replace(' ', "");
    let without_service = lowered.strip_suffix("service").unwrap_or(&lowered);
    let without_api = without_service
        .strip_suffix("api")
        .unwrap_or(without_service);
    // A crate name `aws-sdk-foo-bar` is imported as `aws_sdk_foo_bar`.
    without_api.replace('-', "_")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case("get_object", "getobject")]
    #[case("list_objects_v2", "listobjectsv2")]
    #[case("start_execution", "startexecution")]
    #[case("describe_db_clusters", "describedbclusters")]
    #[case("r#match", "match")]
    fn test_normalize_method_name(#[case] method: &str, #[case] expected: &str) {
        assert_eq!(normalize_method_name(method), expected);
    }

    #[rstest]
    #[case("S3", "s3")]
    #[case("SFN", "sfn")]
    #[case("Kinesis", "kinesis")]
    #[case("Lambda", "lambda")]
    #[case("CloudWatch Logs", "cloudwatchlogs")]
    #[case("DynamoDB", "dynamodb")]
    #[case("Elastic Load Balancing v2", "elasticloadbalancingv2")]
    #[case("Database Migration Service", "databasemigration")]
    #[case("ApiGatewayManagementApi", "apigatewaymanagement")]
    #[case("Marketplace Entitlement Service", "marketplaceentitlement")]
    #[case("SSO OIDC", "ssooidc")]
    fn test_crate_module_for_service_id(#[case] service_id: &str, #[case] expected: &str) {
        assert_eq!(crate_module_for_service_id(service_id), expected);
    }

    #[test]
    fn test_operation_key_matches_normalized_snake_case() {
        // smithy-rs toSnakeCase outputs for these operations (from the published crates).
        for (operation, method) in [
            ("GetObject", "get_object"),
            ("ListObjectsV2", "list_objects_v2"),
            ("DescribeDBClusters", "describe_db_clusters"),
            ("PutMetricData", "put_metric_data"),
            ("AssociateIpv6CidrBlock", "associate_ipv6_cidr_block"),
        ] {
            assert_eq!(operation_key(operation), normalize_method_name(method));
        }
    }
}
