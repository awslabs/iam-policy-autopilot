//! Phase 2: turn AWS CLI invocations into API operations.

use std::collections::HashMap;
use std::path::Path;

use super::model::CliModel;
use super::types::{Assignment, ExtractionResult, Invocation, VariableCommand};
use super::{extractor_set, MAX_EXPANDED_BYTES, MAX_VARIABLE_VALUE_BYTES};
use crate::extraction::framework::{MatchOutput, UtilitiesModel};
use crate::extraction::{
    SdkMethodCall, SdkMethodCallMetadata, ServiceModelIndex, UnanalyzedReason, UnanalyzedSource,
};
use crate::{Language, Location, SourceFile};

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
/// file. When none comes before (a function defined ahead of the assignment), the first
/// assignment of the AWS CLI in the file.
fn assignment_for<'a>(
    command: &VariableCommand,
    assignments: &HashMap<(&Path, &str), Vec<&'a Assignment>>,
) -> Option<&'a Assignment> {
    let candidates = assignments.get(&(
        command.location.file_path.as_path(),
        command.variable.as_str(),
    ))?;
    candidates
        .iter()
        .rev()
        .find(|a| a.location.start_position <= command.location.start_position)
        .or_else(|| candidates.iter().find(|a| a.aws_value.is_some()))
        .copied()
}

/// Substitute `value` for the variable the way the shell does and analyze the command
/// that results: `CMD="aws s3"` and `$CMD ls` become `aws s3 ls`.
///
/// Only the command at the start of the substituted text is taken. Commands nested in
/// its arguments are found by the scan of the file itself.
fn expand(command: &VariableCommand, value: &str) -> ExtractionResult {
    let snippet = SourceFile::with_language(
        command.location.file_path.clone(),
        format!("{value} {}", command.arguments),
        Language::Shell,
    );
    let mut expanded = extractor_set(1)
        .extract_first_from_source(&snippet)
        .unwrap_or_default();
    let at_start = |location: &Location| location.start_position == (1, 1);
    expanded.invocations.retain(|i| at_start(&i.location));
    expanded.unanalyzed.retain(|u| at_start(&u.location));
    for invocation in &mut expanded.invocations {
        invocation.location = command.location.clone();
    }
    for item in &mut expanded.unanalyzed {
        item.location = command.location.clone();
    }
    expanded
}

fn operations(
    invocation: &Invocation,
    index: &ServiceModelIndex,
    cli: &CliModel,
    custom_commands: &UtilitiesModel,
) -> Vec<(String, String)> {
    match resolve(invocation, index, cli, custom_commands) {
        Resolution::Operations(operations) => operations,
        Resolution::Unknown(_) => Vec::new(),
    }
}

pub(crate) fn match_invocations(
    ir: &ExtractionResult,
    index: &ServiceModelIndex,
    cli: &CliModel,
    custom_commands: &UtilitiesModel,
) -> MatchOutput {
    let mut assignments: HashMap<(&Path, &str), Vec<&Assignment>> = HashMap::new();
    for assignment in &ir.assignments {
        assignments
            .entry((
                assignment.location.file_path.as_path(),
                assignment.name.as_str(),
            ))
            .or_default()
            .push(assignment);
    }

    let mut output = MatchOutput {
        calls: Vec::new(),
        unanalyzed: ir.unanalyzed.clone(),
    };
    let report = |output: &mut MatchOutput, reason, expr: &str, location: &Location| {
        output
            .unanalyzed
            .push(UnanalyzedSource::new(reason, expr, location.clone()));
    };

    // Commands run through a variable.
    let mut expanded: Vec<ExtractionResult> = Vec::new();
    let mut expanded_bytes = 0;
    for command in &ir.variable_commands {
        let expr = format!("${} {}", command.variable, command.arguments.trim_start());
        let assignment = assignment_for(command, &assignments);
        let value = match assignment {
            // Assigned something that is not the AWS CLI.
            Some(Assignment {
                aws_value: None, ..
            }) => continue,
            Some(Assignment {
                aws_value: Some(value),
                ..
            }) => value.as_str(),
            // Never assigned in this file. It may come from the environment or a
            // sourced file, so see what the command would be if it held the AWS CLI.
            None => "aws",
        };

        expanded_bytes += value.len() + command.arguments.len();
        if value.len() > MAX_VARIABLE_VALUE_BYTES || expanded_bytes > MAX_EXPANDED_BYTES {
            if assignment.is_some() {
                report(
                    &mut output,
                    UnanalyzedReason::InlineScriptLimit,
                    &expr,
                    &command.location,
                );
            }
            continue;
        }

        let result = expand(command, value);
        if assignment.is_some() {
            output.unanalyzed.extend(result.unanalyzed.iter().cloned());
            expanded.push(result);
        } else if result
            .invocations
            .iter()
            .any(|i| !operations(i, index, cli, custom_commands).is_empty())
        {
            report(
                &mut output,
                UnanalyzedReason::IndirectCommand,
                &expr,
                &command.location,
            );
        }
    }

    // Commands with a literal `aws` word behind a command that is not recognized.
    for invocation in &ir.indirect_commands {
        if !operations(invocation, index, cli, custom_commands).is_empty() {
            report(
                &mut output,
                UnanalyzedReason::IndirectCommand,
                &invocation.expr,
                &invocation.location,
            );
        }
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
            Resolution::Unknown(reason) => {
                report(&mut output, reason, &invocation.expr, &invocation.location);
            }
        }
    }

    for item in &output.unanalyzed {
        log::warn!(
            "{}: not analyzed ({}): {}",
            item.location.to_gnu_format(),
            item.reason.description(),
            item.expr
        );
    }
    output
}
