//! SDK method extraction for Python using ast-grep

use crate::extraction::external_library_models::LibraryModelRegistry;
use crate::extraction::extractor::{Extractor, ExtractorResult};
use crate::extraction::python::common::ArgumentExtractor;
use crate::extraction::python::disambiguation::MethodDisambiguator;
use crate::extraction::python::library_call_extractor::LibraryCallExtractor;
use crate::extraction::python::paginator_extractor::PaginatorExtractor;
use crate::extraction::python::resource_direct_calls_extractor::ResourceDirectCallsExtractor;
use crate::extraction::python::variable_type_tracker::VariableTypeTracker;
use crate::extraction::python::waiters_extractor::WaitersExtractor;
use crate::extraction::{AstWithSourceFile, SdkMethodCall, SdkMethodCallMetadata};
use crate::{Language, Location, ServiceModelIndex, SourceFile};
use ast_grep_core::tree_sitter::LanguageExt;
use ast_grep_language::Python;
use async_trait::async_trait;

pub(crate) struct PythonExtractor {
    library_model_registry: Option<LibraryModelRegistry>,
}

impl PythonExtractor {
    /// Create a new Python extractor, loading built-in external library models.
    pub(crate) fn new() -> Self {
        let library_model_registry = match LibraryModelRegistry::load(Language::Python) {
            Ok(registry) => Some(registry),
            Err(e) => {
                log::warn!("Failed to load external library model registry: {e:#}");
                None
            }
        };
        Self {
            library_model_registry,
        }
    }

    /// Parse a single method call match into a SdkMethodCall
    ///
    /// Uses the VariableTypeTracker to resolve unknown receivers when possible.
    fn parse_method_call(
        &self,
        node_match: &ast_grep_core::NodeMatch<ast_grep_core::tree_sitter::StrDoc<Python>>,
        source_file: &SourceFile,
        tracker: &VariableTypeTracker,
        current_function: Option<&str>,
    ) -> Option<SdkMethodCall> {
        let env = node_match.get_env();

        // Extract the receiver (object before the dot)
        let receiver_node = env.get_match("OBJ");
        let receiver = receiver_node.map(|obj_node| obj_node.text().to_string());

        // Extract the method name
        let method_name = env.get_match("METHOD")?.text();

        // Extract arguments - get_multiple_matches returns Vec<Node> directly
        let args_nodes = env.get_multiple_matches("ARGS");
        let arguments = ArgumentExtractor::extract_arguments(&args_nodes);

        // Try to resolve the receiver's service type using the tracker
        let inline_service = receiver_node
            .and_then(|node| tracker.get_service_for_inline_factory(node, current_function));
        let possible_services = if let Some(service) = inline_service {
            // The receiver constructs the client itself, e.g. `boto3.client("sqs").list_queues()`
            log::debug!(
                "Resolved inline receiver to service '{service}' for method '{method_name}'"
            );
            vec![service]
        } else if let Some(ref receiver_name) = receiver {
            // Use get_service_for_variable_in_context to respect Python's scoping rules (LEGB)
            // This checks: 1) function-local variables, 2) parameters (first match), 3) module scope
            if let Some(service) =
                tracker.get_service_for_variable_in_context(receiver_name, current_function)
            {
                // Found a single service type (from variable assignment or first parameter match)
                log::debug!(
                    "Resolved receiver '{receiver_name}' to service '{service}' for method '{method_name}'"
                );
                vec![service.clone()]
            } else if let Some(func_name) = current_function {
                // Not found as a variable. Check if it's a parameter with multiple possible types.
                // get_services_for_parameter returns ALL possible types, not just the first.
                if let Some(services) = tracker.get_services_for_parameter(func_name, receiver_name)
                {
                    let service_vec: Vec<String> = services.iter().cloned().collect();
                    log::debug!(
                        "Resolved parameter '{receiver_name}' in function '{func_name}' to multiple services {service_vec:?} for method '{method_name}'"
                    );
                    service_vec
                } else {
                    log::debug!(
                        "Could not resolve receiver '{receiver_name}' for method '{method_name}' - will use disambiguation"
                    );
                    Vec::new() // Will be determined later during service validation
                }
            } else {
                log::debug!(
                    "Could not resolve receiver '{receiver_name}' for method '{method_name}' - will use disambiguation"
                );
                Vec::new() // Will be determined later during service validation
            }
        } else {
            Vec::new()
        };

        let metadata = SdkMethodCallMetadata::new(
            node_match.text().to_string(),
            Location::from_node(source_file.path.clone(), node_match.get_node()),
        )
        .with_parameters(arguments);
        let metadata = if let Some(r) = receiver {
            metadata.with_receiver(r)
        } else {
            metadata
        };

        let method_call = SdkMethodCall {
            name: method_name.to_string(),
            possible_services,
            metadata: Some(metadata),
        };

        log::debug!("Found method call: {method_call:?}");
        Some(method_call)
    }
}

impl Default for PythonExtractor {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Extractor for PythonExtractor {
    async fn parse(
        &self,
        source_file: &SourceFile,
    ) -> crate::extraction::extractor::ExtractorResult {
        let ast_grep = Python.ast_grep(&source_file.content);
        let ast = AstWithSourceFile::new(ast_grep, source_file.clone());
        let root = ast.ast.root();

        // Step 1: Track boto3 variable assignments
        let mut tracker = VariableTypeTracker::new();
        tracker.track_boto3_assignments(&ast);
        log::debug!("Variable tracking complete");

        // Step 2: Build a map of line ranges to function names for context tracking
        // This allows us to determine which function a method call is in
        let mut function_ranges: Vec<(String, std::ops::Range<usize>)> = Vec::new();

        // Find all function definitions
        let function_pattern = "def $FUNC_NAME($$$PARAMS): $$$BODY";
        for func_match in root.find_all(function_pattern) {
            if let Some(func_name_node) = func_match.get_env().get_match("FUNC_NAME") {
                let func_name = func_name_node.text().to_string();
                let node = func_match.get_node();
                let start_line = node.start_pos().line();
                let end_line = node.end_pos().line();
                function_ranges.push((func_name.clone(), start_line..end_line + 1));
                log::debug!("Found function '{func_name}' at lines {start_line}-{end_line}");
            }
        }

        let mut method_calls = Vec::new();

        let pattern = "$OBJ.$METHOD($$$ARGS)";

        // Find all method calls with attribute access: obj.method(args)
        for node_match in root.find_all(pattern) {
            // Determine which function this method call is in (if any)
            // Linear scan is fine for typical Python files. If this becomes a bottleneck,
            // sort function_ranges by start line and use binary search (partition_point).
            let call_line = node_match.get_node().start_pos().line();
            let current_function = function_ranges
                .iter()
                .filter(|(_, range)| range.contains(&call_line))
                .min_by_key(|(_, range)| range.end - range.start)
                .map(|(name, _)| name.as_str());

            if let Some(func) = current_function {
                log::debug!("Method call at line {call_line} is in function '{func}'");
            }

            if let Some(call) =
                self.parse_method_call(&node_match, source_file, &tracker, current_function)
            {
                method_calls.push(call);
            }
        }

        ExtractorResult::Python(ast, method_calls)
    }

    fn filter_map(
        &self,
        extractor_results: &mut [ExtractorResult],
        service_index: &ServiceModelIndex,
    ) {
        let method_disambiguator = MethodDisambiguator::new(service_index);
        let resource_extractor = ResourceDirectCallsExtractor::new(service_index);
        let waiters_extractor = WaitersExtractor::new(service_index);
        let paginator_extractor = PaginatorExtractor::new(service_index);

        for extractor_result in extractor_results.iter_mut() {
            match extractor_result {
                ExtractorResult::Python(ast, method_calls) => {
                    // Extract resource direct calls (with ServiceModelIndex access)
                    let resource_calls = resource_extractor.extract_resource_method_calls(ast);
                    method_calls.extend(resource_calls);

                    // Add waiters to extracted methods using the service model index directly
                    let waiter_calls = waiters_extractor.extract_waiter_method_calls(ast);
                    method_calls.extend(waiter_calls);

                    // Add paginators to extracted methods using the service model index directly
                    let paginator_calls = paginator_extractor.extract_paginate_method_calls(ast);
                    method_calls.extend(paginator_calls);

                    // Extract external library calls separately. They already
                    // have known `possible_services` from the model and must NOT
                    // go through the disambiguator. The disambiguator's parameter-shape
                    // validation would reject them because library call arguments
                    // differ from the underlying SDK operation's input shape.
                    let library_calls = if let Some(registry) = &self.library_model_registry {
                        let library_extractor = LibraryCallExtractor::new(registry);
                        library_extractor.extract_library_method_calls(ast)
                    } else {
                        Vec::new()
                    };

                    // Disambiguate only the direct SDK calls (not library-derived ones)
                    let filtered_and_mapped =
                        method_disambiguator.disambiguate_method_calls(method_calls.clone());

                    // Merge: disambiguated direct calls + library-derived calls
                    *method_calls = filtered_and_mapped;
                    method_calls.extend(library_calls);
                }
                ExtractorResult::Go(_, _, _) => {
                    // This shouldn't happen in Python extractor, but handle gracefully
                    panic!("Received Go result during Python method extraction.")
                }
                ExtractorResult::JavaScript(_, _) => {
                    // This shouldn't happen in Python extractor, but handle gracefully
                    panic!("Received JavaScript result during Python method extraction.")
                }
                ExtractorResult::TypeScript(_, _) => {
                    // This shouldn't happen in Python extractor, but handle gracefully
                    panic!("Received TypeScript result during Python method extraction.")
                }
            }
        }
    }

    fn disambiguate(
        &self,
        _extractor_result: &mut [ExtractorResult],
        _service_index: &ServiceModelIndex,
    ) {
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::{
        extraction::{Parameter, ParameterValue},
        Language,
    };
    use rstest::rstest;

    /// Parse `source_code` and return the services resolved for the call to `method`.
    async fn possible_services_for(source_code: &str, method: &str) -> Vec<String> {
        let extractor = PythonExtractor::new();
        let source_file =
            SourceFile::with_language(PathBuf::new(), source_code.to_string(), Language::Python);
        let result = extractor.parse(&source_file).await;
        let call = result
            .method_calls_ref()
            .iter()
            .find(|call| call.name == method)
            .unwrap_or_else(|| panic!("no call to {method} extracted"));
        call.possible_services.clone()
    }

    #[rstest]
    #[case::client(r#"boto3.client("sqs").list_queues()"#, "sqs")]
    #[case::single_quotes("boto3.client('sqs').list_queues()", "sqs")]
    #[case::extra_arguments(r#"boto3.client("sqs", region_name="us-east-1").list_queues()"#, "sqs")]
    #[case::resource(r#"boto3.resource("sqs").list_queues()"#, "sqs")]
    #[case::service_name_keyword(r#"boto3.client(service_name="sqs").list_queues()"#, "sqs")]
    #[case::service_name_keyword_after_others(
        r#"boto3.client(region_name="us-east-1", service_name="sqs").list_queues()"#,
        "sqs"
    )]
    #[case::session_variable(
        "session = boto3.Session()\nsession.client('sqs').list_queues()",
        "sqs"
    )]
    #[case::inline_session(
        r#"boto3.Session(region_name="us-east-1").client("sqs").list_queues()"#,
        "sqs"
    )]
    #[case::session_in_function(
        "def handler():\n    session = boto3.Session()\n    session.client('sqs').list_queues()",
        "sqs"
    )]
    #[case::module_session_in_function(
        "session = boto3.Session()\ndef handler():\n    session.client('sqs').list_queues()",
        "sqs"
    )]
    #[tokio::test]
    async fn test_inline_client_receiver_resolves_service(
        #[case] code: &str,
        #[case] expected_service: &str,
    ) {
        let source_code = format!("import boto3\n{code}\n");
        assert_eq!(
            possible_services_for(&source_code, "list_queues").await,
            vec![expected_service.to_string()]
        );
    }

    #[rstest]
    #[case::variable_service_name("boto3.client(name).list_queues()")]
    #[case::formatted_service_name(r#"boto3.client(f"{name}").list_queues()"#)]
    #[case::unknown_receiver(r#"factory.client("sqs").list_queues()"#)]
    #[case::other_boto3_function(r#"boto3.setup("sqs").list_queues()"#)]
    #[case::variable_service_name_keyword("boto3.client(service_name=name).list_queues()")]
    #[case::other_keyword_only(r#"boto3.client(region_name="sqs").list_queues()"#)]
    #[case::shadowed_session(
        "session = boto3.Session()\ndef handler():\n    session = make_session()\n    session.client('sqs').list_queues()"
    )]
    #[tokio::test]
    async fn test_unrecognized_inline_receiver_is_left_to_disambiguation(#[case] code: &str) {
        let source_code = format!("import boto3\n{code}\n");
        assert!(possible_services_for(&source_code, "list_queues")
            .await
            .is_empty());
    }

    #[tokio::test]
    async fn test_basic_method_call_extraction() {
        let extractor = PythonExtractor::new();
        let source_code = "s3_client.get_object(Bucket='my-bucket', Key='my-key')";

        let source_file = SourceFile::with_language(
            std::path::PathBuf::new(),
            source_code.to_string(),
            crate::Language::Python,
        );
        let result = extractor.parse(&source_file).await;
        assert_eq!(result.method_calls_ref().len(), 1);
        assert_eq!(result.method_calls_ref()[0].name, "get_object");
    }

    #[tokio::test]
    async fn test_method_call_with_comments() {
        let extractor = PythonExtractor::new();
        // Test case with inline comments in arguments
        let source_code = r#"
cloudwatch_client.put_metric_alarm(
    AlarmName='test-alarm',
    # This is a comment that should be ignored
    ComparisonOperator='GreaterThanThreshold',
    EvaluationPeriods=1 # This comment should be ignored too
    ,
    # Another comment
    MetricName='Errors',
    Threshold=0.0
)
"#;
        let source_file =
            SourceFile::with_language(PathBuf::new(), source_code.to_string(), Language::Python);
        let result = extractor.parse(&source_file).await;

        // Verify exactly one method call is extracted
        assert_eq!(result.method_calls_ref().len(), 1);

        let method_call = &result.method_calls_ref()[0];
        assert_eq!(method_call.name, "put_metric_alarm");

        // Verify the metadata contains the correct number of parameters
        // Comments should NOT be counted as parameters
        if let Some(metadata) = &method_call.metadata {
            let param_count = metadata.parameters.len();
            // Should have 5 parameters (i.e., the 2 line comments and the comment
            // appended after the argument EvaluationPeriods should not affect extraction)
            assert_eq!(
                param_count, 5,
                "Expected 5 parameters (excluding comments), but got {}",
                param_count
            );

            // Verify all parameters are keyword arguments (not comments)
            for param in &metadata.parameters {
                match param {
                    Parameter::Keyword { name, .. } => {
                        // Ensure parameter names are actual parameter names, not comments
                        assert!(
                            !name.starts_with('#'),
                            "Parameter name should not start with #: {}",
                            name
                        );
                    }
                    _ => {
                        // All parameters in this test should be keyword arguments
                        panic!("Expected all parameters to be Keyword arguments");
                    }
                }
            }

            // Specifically verify that EvaluationPeriods doesn't include the trailing comment
            let eval_periods_param = metadata.parameters.iter().find(
                |p| matches!(p, Parameter::Keyword { name, .. } if name == "EvaluationPeriods"),
            );

            assert!(
                eval_periods_param.is_some(),
                "Expected to find EvaluationPeriods parameter"
            );

            if let Some(Parameter::Keyword { name: _, value, .. }) = eval_periods_param {
                match value {
                    ParameterValue::Unresolved(val) => {
                        assert_eq!(
                            val, "1",
                            "EvaluationPeriods value should be '1', not '{}'",
                            val
                        );
                        assert!(
                            !val.contains('#'),
                            "Parameter value '{}' should not contain comment character",
                            val
                        );
                    }
                    _ => panic!("Expected EvaluationPeriods to have an Unresolved value"),
                }
            }
        } else {
            panic!("Expected metadata to be present");
        }
    }
}
