//! AWS CLI extraction from shell scripts and command lines.
//!
//! ```text
//! aws s3api get-object --bucket b --key k out      (shell source)
//!      ↓  rules/*.yml (ast-grep, tree-sitter-bash)
//! Invocation { service: "s3api", operation: "get-object", .. }
//!      ↓  matcher (botocore model + aws-cli-custom-commands.json)
//! SdkMethodCall { name: "GetObject", possible_services: ["s3"] }
//! ```
//!
//! The rules in `rules/` find AWS CLI commands and pick out the service, operation and
//! subcommand words. Almost every command maps to the operation of the same name; the
//! exceptions (`aws s3 cp`, `aws logs tail`, ...) are listed in `aws-cli-custom-commands.json`.

pub(crate) mod extractors;
pub(crate) mod matcher;
pub(crate) mod model;
pub(crate) mod node_kinds;
pub(crate) mod types;

#[cfg(test)]
mod tests;

use std::sync::LazyLock;

use ast_grep_language::Bash;

use crate::extraction::framework::{
    LanguageExtractor, LanguageExtractorSet, MatchOutput, SdkExtractor, UtilitiesModel,
};
use crate::extraction::shell::extractors::{
    AwsCommandExtractor, HeredocScriptExtractor, IndirectCommandExtractor, InlineScriptExtractor,
    OpaqueInterpreterExtractor, UnresolvedCommandExtractor, VariableAssignmentExtractor,
    VariableCommandExtractor,
};
use crate::extraction::shell::model::CLI_MODEL;
use crate::extraction::shell::types::ExtractionResult;
use crate::extraction::{SdkMethodCall, ServiceModelIndex};

/// How deep inline scripts (`bash -c "bash -c '...'"`) are followed.
pub(crate) const MAX_INLINE_DEPTH: usize = 3;

/// How many bytes of inline script are re-parsed for one file, over all nesting depths.
/// Nested command substitutions make the same text reachable from many inline scripts,
/// so the depth cap alone does not bound the work.
pub(crate) const MAX_INLINE_BYTES: usize = 1024 * 1024;

/// The longest variable value substituted into a command run through that variable.
pub(crate) const MAX_VARIABLE_VALUE_BYTES: usize = 4 * 1024;

/// How many bytes of commands run through variables are re-parsed for one extraction.
pub(crate) const MAX_EXPANDED_BYTES: usize = 1024 * 1024;

/// The rule set for a script nested `depth` levels inside inline scripts.
/// Rule order matters: the first rule that matches a node wins.
fn build_extractor_set(depth: usize) -> LanguageExtractorSet<Bash, ExtractionResult> {
    LanguageExtractorSet::new(
        Bash,
        vec![
            Box::new(AwsCommandExtractor)
                as Box<dyn SdkExtractor<Bash, ExtractionResult = ExtractionResult>>,
            Box::new(UnresolvedCommandExtractor),
            Box::new(VariableAssignmentExtractor),
            Box::new(VariableCommandExtractor),
            Box::new(InlineScriptExtractor { depth }),
            Box::new(HeredocScriptExtractor { depth }),
            Box::new(OpaqueInterpreterExtractor),
            Box::new(IndirectCommandExtractor),
        ],
    )
    .expect("shell extractor labels must be unique")
    .with_utils(include_str!("rules/utils.yml"))
}

/// One rule set per nesting depth, so the rules are compiled once per process.
static EXTRACTOR_SETS: LazyLock<Vec<LanguageExtractorSet<Bash, ExtractionResult>>> =
    LazyLock::new(|| (0..=MAX_INLINE_DEPTH).map(build_extractor_set).collect());

/// # Panics
///
/// Panics if `depth` is greater than [`MAX_INLINE_DEPTH`].
pub(crate) fn extractor_set(depth: usize) -> &'static LanguageExtractorSet<Bash, ExtractionResult> {
    &EXTRACTOR_SETS[depth]
}

pub(crate) struct ShellLanguageExtractor;

impl LanguageExtractor for ShellLanguageExtractor {
    type Language = Bash;
    type ExtractionResult = ExtractionResult;

    fn extractor_set(&self) -> LanguageExtractorSet<Bash, ExtractionResult> {
        build_extractor_set(0)
    }

    fn utilities_model(&self) -> Option<&'static UtilitiesModel> {
        Some(&CLI_MODEL.custom_commands)
    }

    fn match_calls(
        &self,
        ir: &ExtractionResult,
        service_index: &ServiceModelIndex,
        utilities_model: Option<&UtilitiesModel>,
    ) -> Vec<SdkMethodCall> {
        self.match_all(ir, service_index, utilities_model).calls
    }

    fn match_all(
        &self,
        ir: &ExtractionResult,
        service_index: &ServiceModelIndex,
        utilities_model: Option<&UtilitiesModel>,
    ) -> MatchOutput {
        let custom_commands = utilities_model.unwrap_or(&CLI_MODEL.custom_commands);
        matcher::match_invocations(ir, service_index, &CLI_MODEL, custom_commands)
    }
}
