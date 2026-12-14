//! One [`SdkExtractor`] per rule file in `rules/`.
//!
//! The rules do the structural work, including finding the service, operation and
//! subcommand words. The code here copies captures into the IR.

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{Node, NodeMatch};
use ast_grep_language::Bash;

use super::node_kinds::{NUMBER, RAW_STRING, STRING, STRING_CONTENT, WORD};
use super::types::{Assignment, ExtractionResult, Invocation, VariableCommand};
use super::{extractor_set, MAX_INLINE_BYTES, MAX_INLINE_DEPTH};
use crate::extraction::framework::{IrExtend, SdkExtractor};
use crate::extraction::{Parameter, ParameterValue, UnanalyzedReason, UnanalyzedSource};
use crate::{Language, Location, SourceFile};

type BashMatch<'a> = NodeMatch<'a, StrDoc<Bash>>;
type BashNode<'a> = Node<'a, StrDoc<Bash>>;

fn capture<'a>(node_match: &BashMatch<'a>, label: &str) -> Option<BashNode<'a>> {
    node_match.get_env().get_match(label).cloned()
}

fn unanalyzed(
    reason: UnanalyzedReason,
    node_match: &BashMatch<'_>,
    source_file: &SourceFile,
) -> UnanalyzedSource {
    let node = node_match.get_node();
    UnanalyzedSource::new(
        reason,
        &node.text(),
        Location::from_node(source_file.path.clone(), node),
    )
}

// ── aws_command.yml ──────────────────────────────────────────────────────────

pub(crate) struct AwsCommandExtractor;

impl SdkExtractor<Bash> for AwsCommandExtractor {
    type ExtractionResult = ExtractionResult;

    fn rule_yaml(&self) -> &'static str {
        include_str!("rules/aws_command.yml")
    }

    fn discriminator_label(&self) -> &'static str {
        "AWS"
    }

    fn process(
        &self,
        node_match: &BashMatch<'_>,
        source_file: &SourceFile,
        result: &mut ExtractionResult,
    ) {
        result
            .invocations
            .extend(invocation(node_match, source_file));
    }
}

/// Build an [`Invocation`] from the `$SERVICE`, `$OP` and `$SUB` captures.
fn invocation(node_match: &BashMatch<'_>, source_file: &SourceFile) -> Option<Invocation> {
    let service = capture(node_match, "SERVICE")?;
    let operation = capture(node_match, "OP");
    let text = |n: BashNode<'_>| n.text().to_string();
    let node = node_match.get_node();

    Some(Invocation {
        expr: node.text().to_string(),
        location: Location::from_node(source_file.path.clone(), node),
        parameters: parameters_after(operation.as_ref().unwrap_or(&service)),
        service: text(service),
        operation: operation.map(text),
        subcommand: capture(node_match, "SUB").map(text),
    })
}

// ── indirect_command.yml ─────────────────────────────────────────────────────

pub(crate) struct IndirectCommandExtractor;

impl SdkExtractor<Bash> for IndirectCommandExtractor {
    type ExtractionResult = ExtractionResult;

    fn rule_yaml(&self) -> &'static str {
        include_str!("rules/indirect_command.yml")
    }

    fn discriminator_label(&self) -> &'static str {
        "INDIRECT"
    }

    fn process(
        &self,
        node_match: &BashMatch<'_>,
        source_file: &SourceFile,
        result: &mut ExtractionResult,
    ) {
        result
            .indirect_commands
            .extend(invocation(node_match, source_file));
    }
}

/// Collect `--name value`, `--name=value`, `--flag` and positional arguments that follow
/// the operation word. A flat pass over sibling nodes.
fn parameters_after(operation: &BashNode<'_>) -> Vec<Parameter> {
    let mut parameters = Vec::new();
    let mut pending_flag: Option<String> = None;

    let keyword = |name: String, value: ParameterValue, position: usize| Parameter::Keyword {
        name,
        value,
        position,
        type_annotation: None,
    };

    for argument in operation.next_all() {
        let text = argument.text();
        let flag = (argument.kind() == WORD)
            .then(|| text.strip_prefix("--"))
            .flatten();

        if let Some(name) = pending_flag.take() {
            if flag.is_none() {
                parameters.push(keyword(name, argument_value(&argument), parameters.len()));
                continue;
            }
            let value = ParameterValue::Resolved("true".to_string());
            parameters.push(keyword(name, value, parameters.len()));
        }

        match flag.map(|f| f.split_once('=')) {
            Some(Some((name, value))) => parameters.push(keyword(
                name.to_string(),
                ParameterValue::Resolved(value.to_string()),
                parameters.len(),
            )),
            Some(None) => pending_flag = flag.map(str::to_string),
            None => parameters.push(Parameter::Positional {
                value: argument_value(&argument),
                position: parameters.len(),
                type_annotation: None,
                struct_fields: None,
            }),
        }
    }

    if let Some(name) = pending_flag {
        let value = ParameterValue::Resolved("true".to_string());
        parameters.push(keyword(name, value, parameters.len()));
    }
    parameters
}

/// A word or a quoted string without expansions is a known value. Anything else
/// (`$VAR`, `"$(cmd)"`, `prefix-$X`) is left unresolved.
fn argument_value(argument: &BashNode<'_>) -> ParameterValue {
    let text = argument.text();
    match argument.kind().as_ref() {
        WORD | NUMBER => ParameterValue::Resolved(text.to_string()),
        RAW_STRING => ParameterValue::Resolved(text.trim_matches('\'').to_string()),
        STRING
            if argument
                .children()
                .all(|c| !c.is_named() || c.kind() == STRING_CONTENT) =>
        {
            ParameterValue::Resolved(unquote(&text))
        }
        _ => ParameterValue::Unresolved(text.to_string()),
    }
}

// ── unresolved_command.yml ───────────────────────────────────────────────────

pub(crate) struct UnresolvedCommandExtractor;

impl SdkExtractor<Bash> for UnresolvedCommandExtractor {
    type ExtractionResult = ExtractionResult;

    fn rule_yaml(&self) -> &'static str {
        include_str!("rules/unresolved_command.yml")
    }

    fn discriminator_label(&self) -> &'static str {
        "UNRESOLVED"
    }

    fn process(
        &self,
        node_match: &BashMatch<'_>,
        source_file: &SourceFile,
        result: &mut ExtractionResult,
    ) {
        result.unanalyzed.push(unanalyzed(
            UnanalyzedReason::DynamicCall,
            node_match,
            source_file,
        ));
    }
}

// ── variable_assignment.yml ──────────────────────────────────────────────────

pub(crate) struct VariableAssignmentExtractor;

impl SdkExtractor<Bash> for VariableAssignmentExtractor {
    type ExtractionResult = ExtractionResult;

    fn rule_yaml(&self) -> &'static str {
        include_str!("rules/variable_assignment.yml")
    }

    fn discriminator_label(&self) -> &'static str {
        "ASSIGNED"
    }

    fn process(
        &self,
        node_match: &BashMatch<'_>,
        source_file: &SourceFile,
        result: &mut ExtractionResult,
    ) {
        let Some(name) = capture(node_match, "ASSIGNED") else {
            return;
        };
        let aws_value = capture(node_match, "AWS_VALUE").map(|value| {
            let value = value.text();
            // An array `(aws s3 ls)` is already shell source once the parentheses are gone.
            let value = match value.strip_prefix('(').and_then(|v| v.strip_suffix(')')) {
                Some(elements) => elements.to_string(),
                None => unquote(&value),
            };
            // `${AWS:-aws}` and `$(which aws)` stand for the plain executable.
            if value.starts_with('$') {
                "aws".to_string()
            } else {
                value
            }
        });
        result.assignments.push(Assignment {
            name: name.text().to_string(),
            aws_value,
            location: Location::from_node(source_file.path.clone(), node_match.get_node()),
        });
    }
}

// ── variable_command.yml ─────────────────────────────────────────────────────

pub(crate) struct VariableCommandExtractor;

impl SdkExtractor<Bash> for VariableCommandExtractor {
    type ExtractionResult = ExtractionResult;

    fn rule_yaml(&self) -> &'static str {
        include_str!("rules/variable_command.yml")
    }

    fn discriminator_label(&self) -> &'static str {
        "VAR_CMD"
    }

    fn process(
        &self,
        node_match: &BashMatch<'_>,
        source_file: &SourceFile,
        result: &mut ExtractionResult,
    ) {
        let node = node_match.get_node();
        let (Some(variable), Some(name)) = (
            capture(node_match, "VAR_CMD"),
            capture(node_match, "VAR_NODE"),
        ) else {
            return;
        };
        let arguments = source_file
            .content
            .get(name.range().end..node.range().end)
            .unwrap_or_default();
        result.variable_commands.push(VariableCommand {
            variable: variable.text().to_string(),
            arguments: arguments.to_string(),
            location: Location::from_node(source_file.path.clone(), node),
        });
    }
}

// ── inline_script.yml, heredoc_script.yml ────────────────────────────────────

/// Re-runs the whole rule set on a script embedded in the file.
fn extract_embedded(
    script: &BashNode<'_>,
    content: String,
    depth: usize,
    node_match: &BashMatch<'_>,
    source_file: &SourceFile,
    result: &mut ExtractionResult,
) {
    result.inline_bytes += content.len() + 1;
    if depth >= MAX_INLINE_DEPTH || result.inline_bytes > MAX_INLINE_BYTES {
        if !result.inline_limit_reported {
            result.inline_limit_reported = true;
            result.unanalyzed.push(unanalyzed(
                UnanalyzedReason::InlineScriptLimit,
                node_match,
                source_file,
            ));
        }
        return;
    }

    let origin = Location::from_node(source_file.path.clone(), script).start_position;
    let snippet = SourceFile::with_language(source_file.path.clone(), content, Language::Shell);
    match extractor_set(depth + 1).extract_from_source(&snippet) {
        Ok(mut embedded) => {
            embedded.rebase(origin);
            result.extend_from(embedded);
        }
        Err(e) => log::warn!(
            "Could not analyze the inline script at {}: {e}",
            Location::from_node(source_file.path.clone(), script).to_gnu_format()
        ),
    }
}

/// Strip the quotes of a `'raw'` or `"double-quoted"` string and undo double-quote escapes.
fn unquote(text: &str) -> String {
    if let Some(raw) = text.strip_prefix('\'').and_then(|t| t.strip_suffix('\'')) {
        return raw.to_string();
    }
    let inner = text
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .unwrap_or(text);
    let mut unescaped = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('\\', Some('"' | '\\' | '$' | '`')) => unescaped.extend(chars.next()),
            _ => unescaped.push(c),
        }
    }
    unescaped
}

pub(crate) struct InlineScriptExtractor {
    pub(crate) depth: usize,
}

impl SdkExtractor<Bash> for InlineScriptExtractor {
    type ExtractionResult = ExtractionResult;

    fn rule_yaml(&self) -> &'static str {
        include_str!("rules/inline_script.yml")
    }

    fn discriminator_label(&self) -> &'static str {
        "INLINE"
    }

    fn process(
        &self,
        node_match: &BashMatch<'_>,
        source_file: &SourceFile,
        result: &mut ExtractionResult,
    ) {
        if let Some(script) = capture(node_match, "INLINE") {
            let content = unquote(&script.text());
            extract_embedded(
                &script,
                content,
                self.depth,
                node_match,
                source_file,
                result,
            );
        }
    }
}

pub(crate) struct HeredocScriptExtractor {
    pub(crate) depth: usize,
}

impl SdkExtractor<Bash> for HeredocScriptExtractor {
    type ExtractionResult = ExtractionResult;

    fn rule_yaml(&self) -> &'static str {
        include_str!("rules/heredoc_script.yml")
    }

    fn discriminator_label(&self) -> &'static str {
        "HEREDOC"
    }

    fn process(
        &self,
        node_match: &BashMatch<'_>,
        source_file: &SourceFile,
        result: &mut ExtractionResult,
    ) {
        if let Some(script) = capture(node_match, "HEREDOC") {
            let content = script.text().to_string();
            extract_embedded(
                &script,
                content,
                self.depth,
                node_match,
                source_file,
                result,
            );
        }
    }
}

// ── opaque_interpreter.yml ───────────────────────────────────────────────────

pub(crate) struct OpaqueInterpreterExtractor;

impl SdkExtractor<Bash> for OpaqueInterpreterExtractor {
    type ExtractionResult = ExtractionResult;

    fn rule_yaml(&self) -> &'static str {
        include_str!("rules/opaque_interpreter.yml")
    }

    fn discriminator_label(&self) -> &'static str {
        "OPAQUE"
    }

    fn process(
        &self,
        node_match: &BashMatch<'_>,
        source_file: &SourceFile,
        result: &mut ExtractionResult,
    ) {
        result.unanalyzed.push(unanalyzed(
            UnanalyzedReason::ForeignCode,
            node_match,
            source_file,
        ));
    }
}
