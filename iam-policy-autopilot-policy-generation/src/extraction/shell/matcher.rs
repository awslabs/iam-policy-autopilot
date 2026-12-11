//! Phase 2: turn AWS CLI invocations into API operations.

use std::collections::HashMap;
use std::path::Path;

use super::extractor_set;
use super::model::CliModel;
use super::types::{AwsVariable, ExtractionResult, Invocation, VariableCommand};
use crate::extraction::framework::{MatchOutput, UtilitiesModel};
use crate::extraction::{
    SdkMethodCall, SdkMethodCallMetadata, ServiceModelIndex, UnanalyzedReason, UnanalyzedSource,
};
use crate::{Language, SourceFile};

/// What an invocation resolves to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// `(botocore service, operation name)` pairs. Empty when the command calls no API.
    Operations(Vec<(String, String)>),
    /// The command may call AWS, but which operations is unknown.
    Unknown(UnanalyzedReason),
}

pub(crate) fn resolve(
    invocation: &Invocation,
    index: &ServiceModelIndex,
    cli: &CliModel,
    custom_commands: &UtilitiesModel,
) -> Resolution {
    let command = invocation.service.as_str();
    if cli.local_commands.contains(command) {
        return Resolution::Operations(Vec::new());
    }
    let Some(operation) = invocation.operation.as_deref() else {
        return Resolution::Unknown(UnanalyzedReason::DynamicCall);
    };
    if operation == "help" {
        return Resolution::Operations(Vec::new());
    }
    if cli
        .unmodeled_commands
        .contains(&(command.to_string(), operation.to_string()))
    {
        return Resolution::Unknown(UnanalyzedReason::UnmodeledCommand);
    }
    if let Some(custom) = custom_commands
        .services
        .get(command)
        .and_then(|commands| commands.get(operation))
    {
        return Resolution::Operations(
            custom
                .operations
                .iter()
                .map(|op| (op.service.clone(), op.name.clone()))
                .collect(),
        );
    }

    let service = cli
        .service_aliases
        .get(command)
        .map_or(command, String::as_str);
    let (lookup, name) = if operation == "wait" {
        let Some(waiter) = invocation.subcommand.as_deref() else {
            return Resolution::Unknown(UnanalyzedReason::DynamicCall);
        };
        (&index.waiter_lookup, waiter)
    } else {
        (&index.method_lookup, operation)
    };

    lookup
        .get(name)
        .and_then(|refs| refs.iter().find(|r| r.service_name == service))
        .map_or(Resolution::Unknown(UnanalyzedReason::UnknownCommand), |r| {
            Resolution::Operations(vec![(r.service_name.clone(), r.operation_name.clone())])
        })
}

/// The assignment in effect where `command` runs: the last one before it in the same
/// file, or the first one in the file when none comes before (a function defined early).
fn assignment_for<'a>(
    command: &VariableCommand,
    assignments: &HashMap<(&Path, &str), Vec<&'a AwsVariable>>,
) -> Option<&'a AwsVariable> {
    let candidates = assignments.get(&(
        command.location.file_path.as_path(),
        command.variable.as_str(),
    ))?;
    candidates
        .iter()
        .rev()
        .find(|v| v.location.start_position <= command.location.start_position)
        .or(candidates.first())
        .copied()
}

/// Substitute the variable's value the way the shell does and analyze the result:
/// `CMD="aws s3"` and `$CMD ls` become `aws s3 ls`.
fn expand(command: &VariableCommand, variable: &AwsVariable) -> ExtractionResult {
    let snippet = SourceFile::with_language(
        command.location.file_path.clone(),
        format!("{} {}", variable.value, command.arguments),
        Language::Shell,
    );
    let mut expanded = extractor_set(1)
        .extract_from_source(&snippet)
        .unwrap_or_default();
    for invocation in &mut expanded.invocations {
        invocation.location = command.location.clone();
    }
    for item in &mut expanded.unanalyzed {
        item.location = command.location.clone();
    }
    expanded
}

pub(crate) fn match_invocations(
    ir: &ExtractionResult,
    index: &ServiceModelIndex,
    cli: &CliModel,
    custom_commands: &UtilitiesModel,
) -> MatchOutput {
    let mut assignments: HashMap<(&Path, &str), Vec<&AwsVariable>> = HashMap::new();
    for variable in &ir.aws_variables {
        assignments
            .entry((
                variable.location.file_path.as_path(),
                variable.name.as_str(),
            ))
            .or_default()
            .push(variable);
    }

    // A command run through a variable counts only if the file assigns the AWS CLI to it.
    let expanded: Vec<ExtractionResult> = ir
        .variable_commands
        .iter()
        .filter_map(|command| Some(expand(command, assignment_for(command, &assignments)?)))
        .collect();

    let mut output = MatchOutput {
        calls: Vec::new(),
        unanalyzed: ir.unanalyzed.clone(),
    };
    for result in &expanded {
        output.unanalyzed.extend(result.unanalyzed.iter().cloned());
    }

    let invocations = ir
        .invocations
        .iter()
        .chain(expanded.iter().flat_map(|result| &result.invocations));
    for invocation in invocations {
        match resolve(invocation, index, cli, custom_commands) {
            Resolution::Operations(operations) => {
                let metadata = SdkMethodCallMetadata::new(
                    invocation.expr.clone(),
                    invocation.location.clone(),
                )
                .with_parameters(invocation.parameters.clone());
                output
                    .calls
                    .extend(operations.into_iter().map(|(service, name)| SdkMethodCall {
                        name,
                        possible_services: vec![service],
                        metadata: Some(metadata.clone()),
                    }));
            }
            Resolution::Unknown(reason) => output.unanalyzed.push(UnanalyzedSource::new(
                reason,
                invocation.expr.clone(),
                invocation.location.clone(),
            )),
        }
    }

    for item in &output.unanalyzed {
        log::warn!(
            "{}: not analyzed ({}): {}",
            item.location.to_gnu_format(),
            item.reason.description(),
            item.expr.lines().next().unwrap_or_default()
        );
    }
    output
}
