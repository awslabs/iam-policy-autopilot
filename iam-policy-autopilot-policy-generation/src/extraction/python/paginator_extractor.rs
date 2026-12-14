//! Paginator method extraction for Python AWS SDK using ast-grep
//!
//! This module handles extraction of boto3 paginate patterns, which involve
//! two-phase operations: creating a paginator from a client, then executing
//! the paginator with operation arguments.

use std::path::Path;

use crate::extraction::python::common::{ArgumentExtractor, ParameterFilter};
use crate::extraction::python::node_kinds;
use crate::extraction::python::variable_type_tracker::VariableTypeTracker;
use crate::extraction::shared::{
    ChainedPaginatorCallInfo, PaginatorCallInfo, PaginatorCallPattern, PaginatorCreationInfo,
};
use crate::extraction::{AstWithSourceFile, Parameter, SdkMethodCall};
use crate::Location;
use crate::ServiceModelIndex;
use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::Node;
use ast_grep_language::Python;

/// Extractor for boto3 paginate method patterns
///
/// This extractor discovers paginate patterns in Python code and creates synthetic
/// SdkMethodCall objects that represent the actual AWS operations being paginated.
///
/// Paginate patterns involve two calls:
/// 1. `paginator = client.get_paginator('operation_name')`
/// 2. `page_iterator = paginator.paginate(Bucket='...', PaginationConfig=...)`
///
/// The extractor matches these patterns and creates synthetic method calls using:
/// - Method name from get_paginator argument
/// - Arguments from paginate call (filtered to remove pagination-specific params)
/// - Position information from the paginate call (most specific)
/// - Client receiver from get_paginator call
pub(crate) struct PaginatorExtractor<'a> {
    service_index: &'a ServiceModelIndex,
}

impl<'a> PaginatorExtractor<'a> {
    /// Create a new paginator extractor with a service model index
    pub(crate) fn new(service_index: &'a ServiceModelIndex) -> Self {
        Self { service_index }
    }

    /// Extract paginate method calls from the AST
    ///
    /// This method discovers paginate patterns in boto3 code and creates synthetic
    /// SdkMethodCall objects that represent the actual AWS operations being paginated.
    ///
    /// Supports multiple paginate calls on the same paginator - each creates a separate
    /// synthetic method call with its own arguments and position information.
    ///
    /// Also handles unmatched get_paginator calls by creating synthetic calls with
    /// empty parameters, since paginators are often created but used elsewhere.
    pub(crate) fn extract_paginate_method_calls(
        &self,
        ast: &AstWithSourceFile<Python>,
    ) -> Vec<SdkMethodCall> {
        // Client and session assignments, used to resolve the service of the client that
        // creates each paginator.
        let mut tracker = VariableTypeTracker::new();
        tracker.track_boto3_assignments(ast);

        // Step 1: Find all get_paginator calls
        let (paginators, paginator_services): (Vec<_>, Vec<_>) = self
            .find_get_paginator_calls(ast, &tracker)
            .into_iter()
            .unzip();

        // Step 2: Find all paginate calls
        let paginate_calls = self.find_paginate_calls(ast);

        // Step 3: Find all chained paginator calls (client.get_paginator().paginate())
        let chained_calls = self.find_chained_paginator_calls(ast, &tracker);

        // Step 4: Match paginate calls to their paginators and create synthetic method calls
        let mut synthetic_calls = Vec::new();
        let mut matched_paginator_indices = std::collections::HashSet::new();

        for paginate_call in &paginate_calls {
            if let Some((paginator, paginator_idx)) =
                self.match_paginate_to_paginator_with_index(paginate_call, &paginators)
            {
                let pattern = PaginatorCallPattern::Matched {
                    creation: paginator,
                    paginate: paginate_call,
                };
                synthetic_calls.push(with_resolved_service(
                    pattern.create_synthetic_call(self.service_index),
                    paginator_services[paginator_idx].as_deref(),
                ));
                matched_paginator_indices.insert(paginator_idx);
            }
        }

        // Step 5: Handle chained paginator calls
        for (chained_call, service) in &chained_calls {
            let pattern = PaginatorCallPattern::Chained(chained_call);
            synthetic_calls.push(with_resolved_service(
                pattern.create_synthetic_call(self.service_index),
                service.as_deref(),
            ));
        }

        // Step 6: Handle unmatched get_paginator calls by creating synthetic calls with empty parameters
        for (idx, paginator) in paginators.iter().enumerate() {
            if !matched_paginator_indices.contains(&idx) {
                let pattern = PaginatorCallPattern::CreationOnly(paginator);
                synthetic_calls.push(with_resolved_service(
                    pattern.create_synthetic_call(self.service_index),
                    paginator_services[idx].as_deref(),
                ));
            }
        }

        synthetic_calls
    }

    /// Find all get_paginator calls in the AST, each with the service of its client when the
    /// client can be resolved
    fn find_get_paginator_calls(
        &self,
        ast: &AstWithSourceFile<Python>,
        tracker: &VariableTypeTracker,
    ) -> Vec<(PaginatorCreationInfo, Option<String>)> {
        let root = ast.ast.root();
        let mut paginators = Vec::new();

        // Pattern: $PAGINATOR = $CLIENT.get_paginator($OPERATION $$$ARGS)
        let get_paginator_pattern = "$PAGINATOR = $CLIENT.get_paginator($OPERATION $$$ARGS)";

        for node_match in root.find_all(get_paginator_pattern) {
            if let Some(paginator_info) =
                self.parse_get_paginator_call(&node_match, &ast.source_file.path)
            {
                let service = node_match
                    .get_env()
                    .get_match("CLIENT")
                    .and_then(|client| receiver_service(tracker, client));
                paginators.push((paginator_info, service));
            }
        }

        paginators
    }

    /// Find all paginate calls in the AST
    fn find_paginate_calls(&self, ast: &AstWithSourceFile<Python>) -> Vec<PaginatorCallInfo> {
        let root = ast.ast.root();
        let mut paginate_calls = Vec::new();

        // Pattern: $PAGINATOR.paginate($$$ARGS) - flexible pattern without assignment requirement
        let paginate_pattern = "$PAGINATOR.paginate($$$ARGS)";

        for node_match in root.find_all(paginate_pattern) {
            if let Some(paginate_info) =
                self.parse_paginate_call(&node_match, &ast.source_file.path)
            {
                paginate_calls.push(paginate_info);
            }
        }

        paginate_calls
    }

    /// Find all chained paginator calls in the AST, each with the service of its client when
    /// the client can be resolved
    fn find_chained_paginator_calls(
        &self,
        ast: &AstWithSourceFile<Python>,
        tracker: &VariableTypeTracker,
    ) -> Vec<(ChainedPaginatorCallInfo, Option<String>)> {
        let root = ast.ast.root();
        let mut chained_calls = Vec::new();

        // Pattern: $CLIENT.get_paginator($OPERATION $$$GET_ARGS).paginate($$$PAGINATE_ARGS)
        let chained_pattern =
            "$CLIENT.get_paginator($OPERATION $$$GET_ARGS).paginate($$$PAGINATE_ARGS)";

        for node_match in root.find_all(chained_pattern) {
            if let Some(chained_info) =
                self.parse_chained_paginator_call(&node_match, &ast.source_file.path)
            {
                let service = node_match
                    .get_env()
                    .get_match("CLIENT")
                    .and_then(|client| receiver_service(tracker, client));
                chained_calls.push((chained_info, service));
            }
        }

        chained_calls
    }

    /// Parse a get_paginator call into PaginatorCreationInfo
    fn parse_get_paginator_call(
        &self,
        node_match: &ast_grep_core::NodeMatch<ast_grep_core::tree_sitter::StrDoc<Python>>,
        file_path: &Path,
    ) -> Option<PaginatorCreationInfo> {
        let env = node_match.get_env();

        // Extract paginator variable name
        let variable_name = env.get_match("PAGINATOR")?.text().to_string();

        // Extract client receiver name
        let client_receiver = env.get_match("CLIENT")?.text().to_string();

        // Extract operation name (remove quotes)
        let operation_node = env.get_match("OPERATION")?;
        let operation_text = operation_node.text();
        let operation_name = self.extract_quoted_string(&operation_text)?;

        let node = node_match.get_node();
        let location = Location::from_node(file_path.to_path_buf(), node);
        let expr = node_match.text().to_string();

        Some(PaginatorCreationInfo {
            variable_name,
            operation_name,
            client_receiver,
            location,
            creation_arguments: Vec::new(), // Python doesn't have creation arguments
            expr,
        })
    }

    /// Parse a paginate call into PaginatorCallInfo
    fn parse_paginate_call(
        &self,
        node_match: &ast_grep_core::NodeMatch<ast_grep_core::tree_sitter::StrDoc<Python>>,
        file_path: &Path,
    ) -> Option<PaginatorCallInfo> {
        let env = node_match.get_env();

        // Extract paginator variable name
        let paginator_var = env.get_match("PAGINATOR")?.text().to_string();

        // Extract arguments and filter out pagination-specific ones
        let args_nodes = env.get_multiple_matches("ARGS");
        let all_arguments = self.extract_arguments(&args_nodes);
        let filtered_arguments = self.filter_pagination_parameters(all_arguments);

        Some(PaginatorCallInfo {
            paginator_var,
            arguments: filtered_arguments,
            expr: node_match.text().to_string(),
            location: Location::from_node(file_path.to_path_buf(), node_match.get_node()),
        })
    }

    /// Parse a chained paginator call into ChainedPaginatorCallInfo
    fn parse_chained_paginator_call(
        &self,
        node_match: &ast_grep_core::NodeMatch<ast_grep_core::tree_sitter::StrDoc<Python>>,
        file_path: &Path,
    ) -> Option<ChainedPaginatorCallInfo> {
        let env = node_match.get_env();

        // Extract client receiver name
        let client_receiver = env.get_match("CLIENT")?.text().to_string();

        // Extract operation name (remove quotes)
        let operation_node = env.get_match("OPERATION")?;
        let operation_text = operation_node.text();
        let operation_name = self.extract_quoted_string(&operation_text)?;

        // Extract paginate arguments and filter out pagination-specific ones
        let paginate_args_nodes = env.get_multiple_matches("PAGINATE_ARGS");
        let all_arguments = self.extract_arguments(&paginate_args_nodes);
        let filtered_arguments = self.filter_pagination_parameters(all_arguments);

        Some(ChainedPaginatorCallInfo {
            client_receiver,
            operation_name,
            arguments: filtered_arguments,
            expr: node_match.text().to_string(),
            location: Location::from_node(file_path.to_path_buf(), node_match.get_node()),
        })
    }

    /// Extract arguments from argument nodes
    fn extract_arguments(
        &self,
        args_nodes: &[ast_grep_core::Node<ast_grep_core::tree_sitter::StrDoc<Python>>],
    ) -> Vec<Parameter> {
        ArgumentExtractor::extract_arguments(args_nodes)
    }

    /// Match a paginate call to its corresponding get_paginator call, returning both paginator and index
    fn match_paginate_to_paginator_with_index<'b>(
        &self,
        paginate_call: &PaginatorCallInfo,
        paginators: &'b [PaginatorCreationInfo],
    ) -> Option<(&'b PaginatorCreationInfo, usize)> {
        // Find paginator with matching variable name
        // Conservative approach: use the closest preceding paginator with the same name
        let mut best_match = None;
        let mut best_distance = usize::MAX;
        let mut best_idx = 0;

        for (idx, paginator) in paginators.iter().enumerate() {
            if paginator.variable_name == paginate_call.paginator_var {
                // Only consider paginators that come before the paginate call
                if paginator.location.start_line() < paginate_call.location.start_line() {
                    let distance =
                        paginate_call.location.start_line() - paginator.location.start_line();
                    if distance < best_distance {
                        best_distance = distance;
                        best_match = Some(paginator);
                        best_idx = idx;
                    }
                }
            }
        }

        best_match.map(|p| (p, best_idx))
    }

    /// Filter out pagination-specific parameters
    fn filter_pagination_parameters(&self, parameters: Vec<Parameter>) -> Vec<Parameter> {
        ParameterFilter::filter_pagination_parameters(parameters)
    }

    /// Extract a quoted string, handling both single and double quotes
    fn extract_quoted_string(&self, text: &str) -> Option<String> {
        ArgumentExtractor::extract_quoted_string(text)
    }
}

/// The service of the client that `client` evaluates to: a tracked client variable, or a
/// client constructed inline such as `boto3.client("sqs")`.
fn receiver_service(
    tracker: &VariableTypeTracker,
    client: &Node<StrDoc<Python>>,
) -> Option<String> {
    let function = enclosing_function_name(client);
    if client.kind() == node_kinds::IDENTIFIER {
        return tracker
            .get_service_for_variable_in_context(&client.text(), function.as_deref())
            .cloned();
    }
    tracker.get_service_for_inline_factory(client, function.as_deref())
}

/// Name of the innermost function definition that contains `node`, if any.
fn enclosing_function_name(node: &Node<StrDoc<Python>>) -> Option<String> {
    node.ancestors()
        .find(|ancestor| ancestor.kind() == node_kinds::FUNCTION_DEFINITION)
        .and_then(|function| function.field("name"))
        .map(|name| name.text().to_string())
}

/// Narrow a paginator call to the service of its client, when that service is known.
fn with_resolved_service(mut call: SdkMethodCall, service: Option<&str>) -> SdkMethodCall {
    if let Some(service) = service {
        call.possible_services = vec![service.to_string()];
    }
    call
}

#[cfg(test)]
mod tests {
    use crate::{extraction::ParameterValue, SourceFile};

    use super::*;
    use ast_grep_core::tree_sitter::LanguageExt;
    use ast_grep_language::Python;
    use rstest::rstest;
    use std::{collections::HashMap, path::PathBuf};

    fn create_test_ast(source_code: &str) -> AstWithSourceFile<Python> {
        let source_file = SourceFile::with_language(
            PathBuf::new(),
            source_code.to_string(),
            crate::Language::Python,
        );
        let ast_grep = Python.ast_grep(&source_file.content);
        AstWithSourceFile::new(ast_grep, source_file.clone())
    }

    fn create_test_service_index() -> ServiceModelIndex {
        use crate::extraction::sdk_model::{
            Operation, SdkServiceDefinition, ServiceMetadata, ServiceMethodRef, Shape,
        };

        let mut services = HashMap::new();
        let mut method_lookup = HashMap::new();

        // Create S3 service with ListObjectsV2 operation
        let mut s3_operations = HashMap::new();
        let mut s3_shapes = HashMap::new();

        // Create ListObjectsV2 operation
        s3_operations.insert(
            "ListObjectsV2".to_string(),
            Operation {
                name: "ListObjectsV2".to_string(),
                input: Some(crate::extraction::sdk_model::ShapeReference {
                    shape: "ListObjectsV2Request".to_string(),
                }),
            },
        );

        // Create input shape for ListObjectsV2
        let mut list_objects_members = HashMap::new();
        list_objects_members.insert(
            "Bucket".to_string(),
            crate::extraction::sdk_model::ShapeReference {
                shape: "String".to_string(),
            },
        );
        list_objects_members.insert(
            "Prefix".to_string(),
            crate::extraction::sdk_model::ShapeReference {
                shape: "String".to_string(),
            },
        );

        s3_shapes.insert(
            "ListObjectsV2Request".to_string(),
            Shape {
                type_name: "structure".to_string(),
                members: list_objects_members,
                required: Some(vec!["Bucket".to_string()]),
            },
        );

        services.insert(
            "s3".to_string(),
            SdkServiceDefinition {
                version: Some("2.0".to_string()),
                metadata: ServiceMetadata {
                    api_version: "2006-03-01".to_string(),
                    service_id: "S3".to_string(),
                },
                operations: s3_operations,
                shapes: s3_shapes,
            },
        );

        // Add method lookup entry for list_objects_v2
        method_lookup.insert(
            "list_objects_v2".to_string(),
            vec![ServiceMethodRef {
                service_name: "s3".to_string(),
                operation_name: "ListObjectsV2".to_string(),
            }],
        );

        ServiceModelIndex {
            services,
            method_lookup,
            waiter_lookup: HashMap::new(),
        }
    }

    #[test]
    fn test_extract_paginate_multiple_calls_same_paginator() {
        let service_index = create_test_service_index();
        let extractor = PaginatorExtractor::new(&service_index);

        // Test source with multiple paginate calls on same paginator
        let source_code = r#"
import boto3
client = boto3.client('s3')
paginator = client.get_paginator('list_objects_v2')

page_iterator1 = paginator.paginate(Bucket='bucket1')
page_iterator2 = paginator.paginate(Bucket='bucket2') 
page_iterator3 = paginator.paginate(Bucket='bucket3', Prefix='test/')
"#;

        let ast = create_test_ast(source_code);
        let paginate_calls = extractor.extract_paginate_method_calls(&ast);

        // Should extract all 3 paginate calls as separate synthetic method calls
        assert_eq!(paginate_calls.len(), 3);

        // All should have the same method name from get_paginator
        for call in &paginate_calls {
            assert_eq!(call.name, "list_objects_v2");
            assert_eq!(
                call.metadata.as_ref().unwrap().receiver,
                Some("client".to_string())
            );
        }

        // Should have different arguments
        let bucket_values: Vec<String> = paginate_calls
            .iter()
            .filter_map(|call| {
                call.metadata.as_ref().and_then(|meta| {
                    meta.parameters.iter().find_map(|param| {
                        if let Parameter::Keyword { name, value, .. } = param {
                            if name == "Bucket" {
                                Some(value.as_string().to_string())
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    })
                })
            })
            .collect();

        assert_eq!(bucket_values.len(), 3);
        assert!(bucket_values.contains(&"bucket1".to_string()));
        assert!(bucket_values.contains(&"bucket2".to_string()));
        assert!(bucket_values.contains(&"bucket3".to_string()));
    }

    #[test]
    fn test_filter_pagination_parameters() {
        let service_index = create_test_service_index();
        let extractor = PaginatorExtractor::new(&service_index);

        let parameters = vec![
            Parameter::Keyword {
                name: "Bucket".to_string(),
                value: ParameterValue::Resolved("my-bucket".to_string()),
                position: 0,
                type_annotation: None,
            },
            Parameter::Keyword {
                name: "PaginationConfig".to_string(),
                value: ParameterValue::Unresolved("{'MaxItems': 10}".to_string()),
                position: 1,
                type_annotation: None,
            },
            Parameter::Keyword {
                name: "Prefix".to_string(),
                value: ParameterValue::Resolved("test/".to_string()),
                position: 2,
                type_annotation: None,
            },
            Parameter::Keyword {
                name: "StartingToken".to_string(),
                value: ParameterValue::Unresolved("token".to_string()),
                position: 3,
                type_annotation: None,
            },
        ];

        let filtered = extractor.filter_pagination_parameters(parameters);

        // Should keep Bucket and Prefix, filter out PaginationConfig and StartingToken
        assert_eq!(filtered.len(), 2);

        let param_names: Vec<String> = filtered
            .iter()
            .filter_map(|param| {
                if let Parameter::Keyword { name, .. } = param {
                    Some(name.clone())
                } else {
                    None
                }
            })
            .collect();

        assert!(param_names.contains(&"Bucket".to_string()));
        assert!(param_names.contains(&"Prefix".to_string()));
        assert!(!param_names.contains(&"PaginationConfig".to_string()));
        assert!(!param_names.contains(&"StartingToken".to_string()));
    }

    #[test]
    fn test_extract_quoted_string() {
        let service_index = create_test_service_index();
        let extractor = PaginatorExtractor::new(&service_index);

        // Test different quote styles
        assert_eq!(
            extractor.extract_quoted_string("'list_objects_v2'"),
            Some("list_objects_v2".to_string())
        );
        assert_eq!(
            extractor.extract_quoted_string("\"list_objects_v2\""),
            Some("list_objects_v2".to_string())
        );
        assert_eq!(
            extractor.extract_quoted_string(" 'list_objects_v2' "),
            Some("list_objects_v2".to_string())
        );

        // Test unquoted (edge case)
        assert_eq!(
            extractor.extract_quoted_string("operation_name"),
            Some("operation_name".to_string())
        );
    }

    #[test]
    fn test_paginate_call_position_tracking() {
        let service_index = create_test_service_index();
        let extractor = PaginatorExtractor::new(&service_index);

        // Test that position information is correctly extracted from paginate calls
        let source_code = r#"
import boto3
client = boto3.client('s3')
paginator = client.get_paginator('list_objects_v2')
page_iterator = paginator.paginate(Bucket='test-bucket')
"#;

        let ast = create_test_ast(source_code);
        let paginate_calls = extractor.extract_paginate_method_calls(&ast);

        assert_eq!(paginate_calls.len(), 1);

        let call = &paginate_calls[0];
        assert_eq!(call.name, "list_objects_v2");

        // Position should be from the paginate call (line 5), not get_paginator call (line 4)
        assert_eq!(call.metadata.as_ref().unwrap().location.start_line(), 5);
        assert_eq!(
            call.metadata.as_ref().unwrap().receiver,
            Some("client".to_string())
        );
    }

    #[test]
    fn test_no_paginate_calls_without_paginator() {
        let service_index = create_test_service_index();
        let extractor = PaginatorExtractor::new(&service_index);

        // Test source with paginate call but no matching get_paginator
        let source_code = r#"
# No get_paginator call
page_iterator = some_paginator.paginate(Bucket='test-bucket')
"#;

        let ast = create_test_ast(source_code);
        let paginate_calls = extractor.extract_paginate_method_calls(&ast);

        // Should not extract any calls since there's no matching get_paginator
        assert_eq!(paginate_calls.len(), 0);
    }

    #[test]
    fn test_paginate_with_pagination_config_filtered() {
        let service_index = create_test_service_index();
        let extractor = PaginatorExtractor::new(&service_index);

        // Test source with PaginationConfig that should be filtered out
        let source_code = r#"
import boto3
client = boto3.client('s3')
paginator = client.get_paginator('list_objects_v2')
page_iterator = paginator.paginate(
    Bucket='test-bucket',
    Prefix='logs/',
    PaginationConfig={'MaxItems': 10, 'PageSize': 5}
)
"#;

        let ast = create_test_ast(source_code);
        let paginate_calls = extractor.extract_paginate_method_calls(&ast);

        assert_eq!(paginate_calls.len(), 1);

        let call = &paginate_calls[0];
        let param_names: Vec<String> = call
            .metadata
            .as_ref()
            .unwrap()
            .parameters
            .iter()
            .filter_map(|param| {
                if let Parameter::Keyword { name, .. } = param {
                    Some(name.clone())
                } else {
                    None
                }
            })
            .collect();

        // Should include Bucket and Prefix, but not PaginationConfig
        assert!(param_names.contains(&"Bucket".to_string()));
        assert!(param_names.contains(&"Prefix".to_string()));
        assert!(!param_names.contains(&"PaginationConfig".to_string()));
    }

    /// A service index in which two services have an operation named `list_queues`.
    fn create_shared_method_service_index() -> ServiceModelIndex {
        use crate::extraction::sdk_model::ServiceMethodRef;

        let mut index = create_test_service_index();
        index.method_lookup.insert(
            "list_queues".to_string(),
            ["sqs", "mediaconvert"]
                .iter()
                .map(|service| ServiceMethodRef {
                    service_name: (*service).to_string(),
                    operation_name: "ListQueues".to_string(),
                })
                .collect(),
        );
        index
    }

    #[rstest]
    #[case::bound_client(
        "c = boto3.client('sqs')\np = c.get_paginator('list_queues')\np.paginate()"
    )]
    #[case::bound_client_creation_only(
        "c = boto3.client('sqs')\np = c.get_paginator('list_queues')"
    )]
    #[case::bound_client_chained(
        "c = boto3.client('sqs')\nc.get_paginator('list_queues').paginate()"
    )]
    #[case::inline_client("boto3.client('sqs').get_paginator('list_queues').paginate()")]
    #[case::inline_client_keyword(
        "boto3.client(service_name='sqs').get_paginator('list_queues').paginate()"
    )]
    #[case::session_client_in_function(
        "session = boto3.Session()\ndef handler():\n    c = session.client('sqs')\n    c.get_paginator('list_queues').paginate()"
    )]
    fn test_paginator_on_known_client_resolves_its_service(#[case] code: &str) {
        let service_index = create_shared_method_service_index();
        let extractor = PaginatorExtractor::new(&service_index);
        let ast = create_test_ast(&format!("import boto3\n{code}\n"));

        let calls = extractor.extract_paginate_method_calls(&ast);

        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].name, "list_queues");
        assert_eq!(calls[0].possible_services, vec!["sqs".to_string()]);
    }

    #[test]
    fn test_paginator_on_unknown_client_keeps_every_service() {
        let service_index = create_shared_method_service_index();
        let extractor = PaginatorExtractor::new(&service_index);
        let ast = create_test_ast(
            "import boto3\nfor page in make_client().get_paginator('list_queues').paginate():\n    pass\n",
        );

        let calls = extractor.extract_paginate_method_calls(&ast);

        assert_eq!(calls.len(), 1, "{calls:?}");
        let mut services = calls[0].possible_services.clone();
        services.sort();
        assert_eq!(
            services,
            vec!["mediaconvert".to_string(), "sqs".to_string()]
        );
    }
}
