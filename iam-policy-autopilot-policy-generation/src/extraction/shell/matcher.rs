//! Phase 2: turn AWS CLI invocations into API operations.

use std::collections::HashSet;

use super::model::CliModel;
use super::types::{ExtractionResult, Invocation};
use crate::extraction::framework::UtilitiesModel;
use crate::extraction::{SdkMethodCall, SdkMethodCallMetadata, ServiceModelIndex};

/// What an invocation resolves to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// `(botocore service, operation name)` pairs. Empty when the command calls no API.
    Operations(Vec<(String, String)>),
    /// The command may call AWS, but which operations is unknown. Carries the reason.
    Unknown(&'static str),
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
        return Resolution::Unknown("no literal operation");
    };
    if operation == "help" {
        return Resolution::Operations(Vec::new());
    }
    if cli
        .unmodeled_commands
        .contains(&(command.to_string(), operation.to_string()))
    {
        return Resolution::Unknown("custom command is not modeled");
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
            return Resolution::Unknown("no literal waiter name");
        };
        (&index.waiter_lookup, waiter)
    } else {
        (&index.method_lookup, operation)
    };

    lookup
        .get(name)
        .and_then(|refs| refs.iter().find(|r| r.service_name == service))
        .map_or(Resolution::Unknown("unknown command"), |r| {
            Resolution::Operations(vec![(r.service_name.clone(), r.operation_name.clone())])
        })
}

pub(crate) fn match_invocations(
    ir: &ExtractionResult,
    index: &ServiceModelIndex,
    cli: &CliModel,
    custom_commands: &UtilitiesModel,
) -> Vec<SdkMethodCall> {
    let aws_variables: HashSet<_> = ir
        .aws_variables
        .iter()
        .map(|v| (&v.location.file_path, v.name.as_str()))
        .collect();

    for item in &ir.unanalyzed {
        log::warn!(
            "{}: not analyzed ({:?}): {}",
            item.location.to_gnu_format(),
            item.reason,
            first_line(&item.expr)
        );
    }

    let mut calls = Vec::new();
    for invocation in &ir.invocations {
        // `$VAR service operation` counts only if the file assigns the AWS CLI to VAR.
        if let Some(variable) = &invocation.variable {
            if !aws_variables.contains(&(&invocation.location.file_path, variable.as_str())) {
                continue;
            }
        }

        match resolve(invocation, index, cli, custom_commands) {
            Resolution::Operations(operations) => {
                let metadata = SdkMethodCallMetadata::new(
                    invocation.expr.clone(),
                    invocation.location.clone(),
                )
                .with_parameters(invocation.parameters.clone());
                calls.extend(operations.into_iter().map(|(service, name)| SdkMethodCall {
                    name,
                    possible_services: vec![service],
                    metadata: Some(metadata.clone()),
                }));
            }
            Resolution::Unknown(reason) => log::warn!(
                "{}: not analyzed ({reason}): {}",
                invocation.location.to_gnu_format(),
                first_line(&invocation.expr)
            ),
        }
    }
    calls
}

fn first_line(expr: &str) -> &str {
    expr.lines().next().unwrap_or_default()
}
