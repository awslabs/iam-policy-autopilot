use super::types::{VariableTypeInfo, VariableTypeTracker};
use crate::extraction::python::node_kinds;
use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::Node;
use ast_grep_language::Python;
use std::collections::HashSet;

impl VariableTypeTracker {
    /// Look up the service type for a variable name
    ///
    /// Returns the service name if the variable is a tracked boto3 client/resource
    ///
    /// Checks in Python scoping order (LEGB - Local, Enclosing, Global, Built-in):
    /// 1. Function scope (local variables and parameters)
    /// 2. Module scope (global variables)
    ///
    /// # Note on Parameter Types
    /// When a parameter has multiple inferred types (e.g., both `s3` and `ec2`),
    /// this returns `None` to avoid guessing. Use `get_services_for_parameter()` to
    /// get all possible types and handle ambiguity explicitly.
    pub(crate) fn get_service_for_variable_in_context(
        &self,
        var_name: &str,
        function_name: Option<&str>,
    ) -> Option<&String> {
        if let Some(func_name) = function_name {
            if self.conflicted_functions.contains(func_name) {
                return None;
            }

            if let Some(func_scope) = self.function_scopes.get(func_name) {
                if let Some(type_info) = func_scope.get(var_name) {
                    return Some(&type_info.service_name);
                }
            }

            if let Some(type_infos) = self
                .parameter_types
                .get(&(func_name.to_string(), var_name.to_string()))
            {
                // Only return a single type if unambiguous
                if type_infos.len() == 1 {
                    return type_infos.iter().next().map(|info| &info.service_name);
                }
                return None;
            }
        }

        if let Some(type_info) = self.module_scope.get(var_name) {
            return Some(&type_info.service_name);
        }

        None
    }

    /// Get the full type information for a variable (not just service name)
    ///
    /// This is useful when you need access to the kind or qualified_type fields.
    /// Returns `None` for parameters with multiple inferred types.
    ///
    /// Checks in Python scoping order (LEGB - Local, Enclosing, Global, Built-in):
    /// 1. Function scope (local variables and parameters)
    /// 2. Module scope (global variables)
    pub(crate) fn get_type_info_for_variable_in_context(
        &self,
        var_name: &str,
        function_name: Option<&str>,
    ) -> Option<&VariableTypeInfo> {
        if let Some(func_name) = function_name {
            if self.conflicted_functions.contains(func_name) {
                return None;
            }

            if let Some(func_scope) = self.function_scopes.get(func_name) {
                if let Some(type_info) = func_scope.get(var_name) {
                    return Some(type_info);
                }
            }

            if let Some(type_infos) = self
                .parameter_types
                .get(&(func_name.to_string(), var_name.to_string()))
            {
                // Only return a single type if unambiguous
                if type_infos.len() == 1 {
                    return type_infos.iter().next();
                }
                return None;
            }
        }

        if let Some(type_info) = self.module_scope.get(var_name) {
            return Some(type_info);
        }

        None
    }

    /// Look up the service types for a function parameter
    ///
    /// Returns a set of possible service names if the parameter has been inferred from call sites.
    /// Multiple services are possible because Python allows the same function to be called
    /// with different argument types.
    pub(crate) fn get_services_for_parameter(
        &self,
        func_name: &str,
        param_name: &str,
    ) -> Option<HashSet<String>> {
        if self.conflicted_functions.contains(func_name) {
            return None;
        }

        self.parameter_types
            .get(&(func_name.to_string(), param_name.to_string()))
            .map(|type_infos| {
                type_infos
                    .iter()
                    .map(|info| info.service_name.clone())
                    .collect()
            })
    }

    /// Resolve the service of a client or resource that is constructed inline, such as the
    /// receiver in `boto3.client("sqs").list_queues()`.
    ///
    /// Recognizes the constructors that assignment tracking recognizes, `boto3.client(...)` and
    /// `boto3.resource(...)`, the same two methods on a tracked `boto3.Session()` variable, and
    /// on an inline `boto3.Session(...)`. The service must be a plain string literal, passed
    /// as the first argument or as `service_name=`.
    pub(crate) fn get_service_for_inline_factory(
        &self,
        node: &Node<StrDoc<Python>>,
        function_name: Option<&str>,
    ) -> Option<String> {
        if node.kind() != node_kinds::CALL {
            return None;
        }
        let function = node.field("function")?;
        if function.kind() != node_kinds::ATTRIBUTE {
            return None;
        }
        let factory = function.field("attribute")?;
        if !matches!(factory.text().as_ref(), "client" | "resource") {
            return None;
        }
        if !self.is_boto3_or_session(&function.field("object")?, function_name) {
            return None;
        }

        let arguments = node.field("arguments")?;
        let mut keyword_value = None;
        for argument in arguments
            .children()
            .filter(|child| child.is_named() && child.kind() != node_kinds::COMMENT)
        {
            if argument.kind() != node_kinds::KEYWORD_ARGUMENT {
                return Self::plain_string_literal(&argument);
            }
            let is_service_name = argument
                .field("name")
                .is_some_and(|name| name.text() == "service_name");
            if is_service_name && keyword_value.is_none() {
                keyword_value = argument
                    .field("value")
                    .and_then(|value| Self::plain_string_literal(&value));
            }
        }
        keyword_value
    }

    /// Whether `node` is the `boto3` module, a tracked `boto3.Session()` variable that is
    /// visible in `function_name`, or an inline `boto3.Session(...)`.
    fn is_boto3_or_session(
        &self,
        node: &Node<StrDoc<Python>>,
        function_name: Option<&str>,
    ) -> bool {
        if node.kind() == node_kinds::IDENTIFIER {
            let name = node.text();
            return name == "boto3" || self.is_session_variable(&name, function_name);
        }
        node.kind() == node_kinds::CALL
            && node
                .field("function")
                .is_some_and(|function| function.text() == "boto3.Session")
    }

    /// Whether `name` is a tracked `boto3.Session()` variable visible in `function_name`.
    ///
    /// Follows the scoping that session assignment tracking uses: the function's own sessions
    /// first, then module-level sessions unless the function assigns the name itself.
    fn is_session_variable(&self, name: &str, function_name: Option<&str>) -> bool {
        let is_session_in = |scope: Option<&str>| {
            self.session_variables
                .get(&scope.map(str::to_string))
                .is_some_and(|variables| variables.contains(name))
        };

        if let Some(func_name) = function_name {
            if self.conflicted_functions.contains(func_name) {
                return false;
            }
            if is_session_in(Some(func_name)) {
                return true;
            }
            let locally_shadowed = self
                .local_assignments
                .get(func_name)
                .is_some_and(|variables| variables.contains(name));
            if locally_shadowed {
                return false;
            }
        }
        is_session_in(None)
    }

    /// The content of a string literal that has no prefix and no interpolation.
    fn plain_string_literal(node: &Node<StrDoc<Python>>) -> Option<String> {
        if node.kind() != node_kinds::STRING {
            return None;
        }
        let text = node.text();
        if !text.starts_with(['\'', '"']) {
            return None;
        }
        if node
            .children()
            .any(|child| child.kind() == node_kinds::INTERPOLATION)
        {
            return None;
        }
        Some(Self::extract_string_literal(&text))
    }
}
