//! Extraction module - Complete SDK method extraction functionality.
//!
//! This module provides comprehensive functionality for extracting AWS SDK method calls
//! from source code, including service discovery, SDK model parsing, extraction orchestration,
//! and all core data structures for representing source files, parsed methods, and extraction results.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub(crate) mod engine;
pub(crate) mod external_library_models;
pub(crate) mod extractor;
pub(crate) mod framework;
pub(crate) mod go;
pub(crate) mod java;
pub(crate) mod javascript;
pub(crate) mod python;
pub(crate) mod rust;
pub(crate) mod sdk_model;
pub(crate) mod service_hints;
pub(crate) mod shared;
pub(crate) mod shell;
pub(crate) mod typescript;
pub(crate) mod waiter_model;

pub(crate) mod terraform;

#[cfg(feature = "model-generation")]
pub(crate) mod call_graph;

// Re-export main types for convenience
pub use engine::Engine;
// Not part of the stable public API — exposed only for integration tests in tests/.
#[doc(hidden)]
pub use sdk_model::ServiceDiscovery;
pub(crate) use sdk_model::ServiceModelIndex;
pub(crate) use service_hints::ServiceHintsProcessor;

// Re-export all core and output types for convenience
pub use self::{core::*, output::*};

/// Core data structures for source file parsing and method extraction
pub mod core {
    use std::sync::Arc;

    use schemars::JsonSchema;

    use crate::Language;
    use crate::Location;

    use super::{Deserialize, Path, PathBuf, Serialize};

    #[derive(Clone)]
    pub(crate) struct AstWithSourceFile<T: ast_grep_language::LanguageExt> {
        pub(crate) ast: Arc<ast_grep_core::AstGrep<ast_grep_core::tree_sitter::StrDoc<T>>>,
        pub(crate) source_file: Arc<SourceFile>,
    }

    impl<T: ast_grep_language::LanguageExt> AstWithSourceFile<T> {
        pub(crate) fn new(
            ast: ast_grep_core::AstGrep<ast_grep_core::tree_sitter::StrDoc<T>>,
            source_file: SourceFile,
        ) -> Self {
            Self {
                ast: Arc::new(ast),
                source_file: Arc::new(source_file),
            }
        }
    }

    /// Represents a source file being analyzed
    ///
    /// Contains the file path, content, and detected programming language.
    /// This is the primary input structure for the extraction process.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "PascalCase")]
    #[non_exhaustive]
    pub struct SourceFile {
        /// File system path to the source file
        pub(crate) path: PathBuf,
        /// Complete content of the source file
        #[serde(skip)]
        pub content: String,
        /// Programming language identifier (e.g., "python", "typescript", "go")
        pub language: Language,
        /// File size in bytes
        #[serde(skip)]
        pub(crate) size: usize,
    }

    impl SourceFile {
        /// Create a `SourceFile` with explicit language specification.
        ///
        /// # Arguments
        /// * `path` - The file path
        /// * `content` - The file content
        /// * `language` - The programming language
        #[must_use]
        pub fn with_language(path: PathBuf, content: String, language: Language) -> Self {
            let size = content.len();

            Self {
                path,
                content,
                language,
                size,
            }
        }

        /// Detect programming language from file extension.
        #[must_use]
        pub fn detect_language(path: &Path) -> Option<Language> {
            let ext = path.extension()?.to_str()?.to_lowercase();
            Language::try_from_str(&ext).ok()
        }
    }

    /// Metadata for a parsed method call
    ///
    /// Contains detailed information about a method call including parameters,
    /// position information, and parsing context.
    ///
    /// # Construction
    ///
    /// Use [`SdkMethodCallMetadata::new()`] to create an instance with required fields,
    /// then chain `with_*` methods to set optional fields:
    ///
    /// ```ignore
    /// let metadata = SdkMethodCallMetadata::new(expr, location)
    ///     .with_receiver("s3Client".to_string())
    ///     .with_parameters(params)
    /// ```
    #[derive(Debug, Clone, Hash, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
    #[serde(rename_all = "PascalCase")]
    #[non_exhaustive]
    pub struct SdkMethodCallMetadata {
        // === Required fields (set via constructor) ===
        /// The matched expression (the full method call expression)
        pub(crate) expr: String,

        /// Position information (file path, line, column)
        pub(crate) location: Location,

        // === Optional fields (set via with_* methods) ===
        /// List of method parameters with their metadata
        #[serde(default)]
        pub(crate) parameters: Vec<Parameter>,

        /// Receiver variable name (e.g., "s3_client", "ec2Client")
        #[serde(skip_serializing_if = "Option::is_none")]
        pub(crate) receiver: Option<String>,
    }

    impl SdkMethodCallMetadata {
        /// Create a new `SdkMethodCallMetadata` with required fields.
        ///
        /// Use `with_*` methods to set optional fields.
        ///
        /// # Arguments
        /// * `expr` - The full method call expression as it appears in source code
        /// * `location` - Position information (file path, line, column)
        #[must_use]
        pub(crate) fn new(expr: String, location: Location) -> Self {
            Self {
                expr,
                location,
                parameters: Vec::new(),
                receiver: None,
            }
        }

        /// Set the method parameters
        #[must_use]
        pub(crate) fn with_parameters(mut self, parameters: Vec<Parameter>) -> Self {
            self.parameters = parameters;
            self
        }

        /// Set the receiver variable name (e.g., "s3Client", "ec2")
        #[must_use]
        pub(crate) fn with_receiver(mut self, receiver: String) -> Self {
            self.receiver = Some(receiver);
            self
        }

        /// Returns whether this method call uses dictionary unpacking
        /// If true, parameter validation should be skipped
        pub(crate) fn has_dictionary_unpacking(&self) -> bool {
            self.parameters
                .iter()
                .any(|p| matches!(p, Parameter::DictionarySplat { .. }))
        }
    }

    /// Represents a parsed method from source code
    ///
    /// Contains the essential method identification information with optional
    /// detailed metadata. This is the core output of the parsing process.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "PascalCase")]
    #[non_exhaustive]
    pub struct SdkMethodCall {
        /// Method name as it appears in source code
        pub name: String,
        /// Matched AWS service names (e.g., ["s3"], ["ec2", "lambda"])
        /// Methods can exist in multiple services, hence Vec<String>
        pub possible_services: Vec<String>,
        /// Optional detailed metadata about the method call
        #[serde(default)]
        pub metadata: Option<SdkMethodCallMetadata>,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct SimpleView<'a> {
        name: &'a str,
        possible_services: &'a Vec<String>,
    }

    impl SdkMethodCall {
        /// Serialize a list
        pub fn serialize_list(
            calls: &[Self],
            include_metadata: bool,
            pretty: bool,
        ) -> serde_json::Result<String> {
            if include_metadata {
                if pretty {
                    serde_json::to_string_pretty(calls)
                } else {
                    serde_json::to_string(calls)
                }
            } else {
                let simple: Vec<SimpleView> = calls
                    .iter()
                    .map(|call| SimpleView {
                        name: &call.name,
                        possible_services: &call.possible_services,
                    })
                    .collect();
                if pretty {
                    serde_json::to_string_pretty(&simple)
                } else {
                    serde_json::to_string(&simple)
                }
            }
        }
    }

    /// Parameter value that distinguishes between resolved literals and unresolved expressions
    #[derive(Debug, Clone, Hash, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
    pub(crate) enum ParameterValue {
        /// Resolved string literal with quotes stripped (e.g., "my-bucket", "42", "true")
        Resolved(String),
        /// Unresolved identifier/expression (e.g., bucket_name, get_bucket(), config["key"])
        Unresolved(String),
    }

    impl ParameterValue {
        /// Get the raw string value regardless of resolved/unresolved status
        pub fn as_string(&self) -> &str {
            match self {
                Self::Resolved(s) | Self::Unresolved(s) => s,
            }
        }
    }

    /// Represents a method parameter with type-safe variants
    ///
    /// This enum eliminates the conceptual confusion of the previous struct design
    /// where unpacked parameters had a "name" field containing expressions.
    /// Each variant contains only the fields that make sense for that parameter type.
    ///
    /// TODO: Refactor enum variant fields into separate structs to enable Default trait
    /// implementation and improve ergonomics. See: https://github.com/awslabs/iam-policy-autopilot/issues/61
    #[derive(Debug, Clone, Hash, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
    pub(crate) enum Parameter {
        /// Positional argument (e.g., first, second argument in call)
        Positional {
            /// Actual value in method call with resolution status
            value: ParameterValue,
            /// Positional index in method call (0-based)
            position: usize,
            /// Type annotation if available (e.g., "str", "int")
            type_annotation: Option<String>,
            /// For Go struct literals: extracted top-level field names (not nested)
            #[serde(skip_serializing_if = "Option::is_none")]
            struct_fields: Option<Vec<String>>,
        },
        /// Named keyword argument (e.g., Bucket='my-bucket')
        Keyword {
            /// Parameter name
            name: String,
            /// Actual value in method call with resolution status
            value: ParameterValue,
            /// Positional index in method call (0-based)
            position: usize,
            /// Type annotation if available (e.g., "str", "int", "Optional[str]")
            type_annotation: Option<String>,
        },
        /// Unpacked dictionary argument (e.g., **kwargs, **params)
        DictionarySplat {
            /// The unpacking expression (e.g., "**params", "**kwargs")
            expression: String,
            /// Positional index in method call (0-based)
            position: usize,
        },
    }

    impl Parameter {
        /// Get this parameter's value, regardless of variant. A [`Parameter::DictionarySplat`]
        /// has no resolved value, so its unpacking expression is returned as unresolved.
        pub(crate) fn value(&self) -> ParameterValue {
            match self {
                Self::Positional { value, .. } | Self::Keyword { value, .. } => value.clone(),
                Self::DictionarySplat { expression, .. } => {
                    ParameterValue::Unresolved(expression.clone())
                }
            }
        }
    }
}

/// Output data structures for extraction results and metadata
pub mod output {
    use schemars::JsonSchema;

    use super::{Deserialize, SdkMethodCall, Serialize, SourceFile};
    use crate::Location;

    /// Complete extraction results
    ///
    /// Contains all extracted methods for a service along with metadata
    /// about the extraction process. This is the primary output structure
    /// of the extraction system.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "PascalCase")]
    #[non_exhaustive]
    pub struct ExtractedMethods {
        /// List of all extracted methods
        pub methods: Vec<SdkMethodCall>,
        /// Metadata about the extraction process
        /// INVARIANT: all source_files must have the same language
        pub metadata: ExtractionMetadata,
        /// The SDK dialect the methods belong to, used to drive enrichment.
        ///
        /// Carried explicitly because it cannot always be inferred from
        /// `metadata.source_files` — the Terraform plan path resolves to SDK
        /// calls with no backing source files.
        pub sdk: crate::SdkType,
    }

    /// Why a piece of source could not be analyzed.
    #[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, JsonSchema)]
    #[non_exhaustive]
    pub enum UnanalyzedReason {
        /// The service or operation is not a literal, for example `aws "$SERVICE" ...`.
        DynamicCall,
        /// Inline code in a language the extractor does not read, for example `python -c ...`.
        ForeignCode,
        /// Inline scripts are nested deeper, or are larger in total, than the extractor follows.
        InlineScriptLimit,
        /// A command that may run the AWS CLI through a command or variable the
        /// extractor does not recognize, for example `retry 3 aws s3 ls`.
        IndirectCommand,
        /// A known command whose API operations are not modeled.
        UnmodeledCommand,
        /// A command that matches no known service, operation or waiter.
        UnknownCommand,
    }

    impl UnanalyzedReason {
        /// Human-readable description.
        #[must_use]
        pub fn description(&self) -> &'static str {
            match self {
                Self::DynamicCall => "the service or operation is not a literal value",
                Self::ForeignCode => "inline code in a language that is not analyzed here",
                Self::InlineScriptLimit => "inline scripts are nested too deeply or are too large",
                Self::IndirectCommand => {
                    "may run the AWS CLI through a command or variable that is not recognized"
                }
                Self::UnmodeledCommand => "the API operations of this command are not modeled",
                Self::UnknownCommand => "unknown service, operation or waiter",
            }
        }
    }

    /// Source that may call AWS but that the extractor could not analyze.
    /// A policy generated from input with unanalyzed source may be incomplete.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, JsonSchema)]
    #[serde(rename_all = "PascalCase")]
    #[non_exhaustive]
    pub struct UnanalyzedSource {
        /// Why it was not analyzed
        pub reason: UnanalyzedReason,
        /// The source text
        pub expr: String,
        /// Where it is
        pub location: Location,
    }

    impl UnanalyzedSource {
        /// Longest source text kept, in characters.
        const MAX_EXPR_CHARS: usize = 200;

        /// Keeps the first line of `expr`, shortened to [`Self::MAX_EXPR_CHARS`].
        pub(crate) fn new(reason: UnanalyzedReason, expr: &str, location: Location) -> Self {
            let line = expr.lines().next().unwrap_or_default();
            let mut expr: String = line.chars().take(Self::MAX_EXPR_CHARS).collect();
            if expr.len() < line.len() {
                expr.push_str("...");
            }
            Self {
                reason,
                expr,
                location,
            }
        }
    }

    /// Metadata about the extraction process
    ///
    /// Provides information about when the extraction was performed,
    /// what files were processed, and any warnings or issues encountered.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "PascalCase")]
    #[non_exhaustive]
    pub struct ExtractionMetadata {
        /// ISO 8601 timestamp of when extraction was performed
        pub extraction_time: String,
        /// List of source files that were processed
        pub source_files: Vec<SourceFile>,
        /// Total number of methods extracted
        pub total_methods: usize,
        /// List of warnings or non-fatal issues encountered
        pub warnings: Vec<String>,
        /// Source that may call AWS but could not be analyzed
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub unanalyzed: Vec<UnanalyzedSource>,
    }

    impl ExtractionMetadata {
        /// Create new extraction metadata with current timestamp
        #[must_use]
        pub(crate) fn new(source_files: Vec<SourceFile>, warnings: Vec<String>) -> Self {
            let extraction_time = Self::current_timestamp();
            let total_methods = 0; // Will be updated when methods are added

            Self {
                extraction_time,
                source_files,
                total_methods,
                warnings,
                unanalyzed: Vec::new(),
            }
        }

        /// Update the total methods count
        pub(crate) fn update_method_count(&mut self, count: usize) {
            self.total_methods = count;
        }

        /// Get current timestamp as ISO 8601 string
        fn current_timestamp() -> String {
            use std::time::{SystemTime, UNIX_EPOCH};
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| {
                    let secs = duration.as_secs();
                    format!("{secs}")
                })
                .unwrap_or_else(|_| "0".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{Language, Location};

    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_source_file_creation() {
        let source_file = SourceFile {
            path: PathBuf::from("test.py"),
            content: "def test(): pass".to_string(),
            language: Language::Python,
            size: "def test(): pass".len(),
        };

        assert_eq!(source_file.path, PathBuf::from("test.py"));
        assert_eq!(source_file.language, Language::Python);
    }

    #[test]
    fn test_location_construction() {
        let location = Location::new(PathBuf::new(), (10, 1), (10, 25));
        assert_eq!(location.start_position, (10, 1));
        assert_eq!(location.end_position, (10, 25));
    }

    #[test]
    fn test_extraction_metadata_creation() {
        let metadata = ExtractionMetadata::new(vec![], vec![]);
        assert!(!metadata.extraction_time.is_empty());
        assert_eq!(metadata.total_methods, 0);
        assert_eq!(metadata.warnings.len(), 0);
    }

    #[test]
    fn test_source_file_serialization() {
        let source_file = SourceFile {
            path: PathBuf::from("test.py"),
            content: "def test(): pass".to_string(),
            language: Language::Python,
            size: 16,
        };

        let json = serde_json::to_string(&source_file).unwrap();

        // Verify PascalCase field names
        assert!(json.contains("\"Path\""));
        assert!(json.contains("\"Language\""));
    }

    #[test]
    fn test_sdk_method_call_serialization() {
        let method = SdkMethodCall {
            name: "get_object".to_string(),
            possible_services: vec!["s3".to_string()],
            metadata: None,
        };

        let json = serde_json::to_string(&method).unwrap();

        // Verify PascalCase field names
        assert!(json.contains("\"Name\""));
        assert!(json.contains("\"PossibleServices\""));
    }

    #[test]
    fn test_sdk_method_call_metadata_serialization() {
        let metadata = SdkMethodCallMetadata::new(
            "s3_client.foo_bar".to_string(),
            Location::new(PathBuf::new(), (10, 5), (10, 30)),
        )
        .with_receiver("s3_client".to_string());

        let json = serde_json::to_string(&metadata).unwrap();

        // Verify PascalCase field names
        assert!(json.contains("\"Parameters\""));
        assert!(json.contains("\"Location\""));
        assert!(json.contains("\"Receiver\""));
    }
}

#[test]
fn test_extracted_methods_serialization() {
    let extracted = ExtractedMethods {
        methods: vec![],
        metadata: ExtractionMetadata::new(vec![], vec![]),
        sdk: crate::SdkType::Other,
    };

    let json = serde_json::to_string(&extracted).unwrap();

    // Verify PascalCase field names
    assert!(json.contains("\"Methods\""));
    assert!(json.contains("\"Metadata\""));
    assert!(json.contains("\"Sdk\""));
}

#[test]
fn test_extraction_metadata_serialization() {
    let metadata = ExtractionMetadata::new(vec![], vec!["warning1".to_string()]);

    let json = serde_json::to_string(&metadata).unwrap();

    // Verify PascalCase field names
    assert!(json.contains("\"ExtractionTime\""));
    assert!(json.contains("\"SourceFiles\""));
    assert!(json.contains("\"TotalMethods\""));
    assert!(json.contains("\"Warnings\""));
}
