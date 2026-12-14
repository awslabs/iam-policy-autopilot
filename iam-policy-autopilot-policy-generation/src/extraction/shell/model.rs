//! The AWS CLI commands that are not a one-to-one mapping of an API operation,
//! loaded from `aws-cli-custom-commands.json`.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use crate::embedded_data::AwsCliData;
use crate::extraction::framework::{UtilitiesModel, UtilityMethod, UtilityOperation};

pub(crate) struct CliModel {
    /// CLI command → botocore service, e.g. `s3api` → `s3`.
    pub(crate) service_aliases: HashMap<String, String>,
    /// Top-level commands that make no IAM-authorized call, e.g. `configure`.
    pub(crate) local_commands: HashSet<String>,
    /// Custom commands with a known set of operations (possibly empty), keyed by the
    /// command words as typed: `s3` → `cp` → operations.
    pub(crate) custom_commands: UtilitiesModel,
    /// Custom commands whose operations are not modeled yet.
    pub(crate) unmodeled_commands: HashSet<(String, String)>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct OperationRaw {
    service: String,
    name: String,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CommandRaw {
    #[serde(default)]
    operations: Vec<OperationRaw>,
    #[serde(default)]
    unmodeled: bool,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CliModelRaw {
    service_aliases: HashMap<String, String>,
    local_commands: HashSet<String>,
    commands: HashMap<String, HashMap<String, CommandRaw>>,
}

/// # Panics
///
/// Panics on first access if the embedded JSON is missing or malformed, which
/// indicates a corrupt binary.
pub(crate) static CLI_MODEL: LazyLock<CliModel> = LazyLock::new(|| {
    let data = AwsCliData::get_custom_commands()
        .expect("aws-cli-custom-commands.json must be present in embedded data");
    let raw: CliModelRaw =
        serde_json::from_slice(&data).expect("aws-cli-custom-commands.json must be valid JSON");

    let mut services: HashMap<String, HashMap<String, UtilityMethod>> = HashMap::new();
    let mut unmodeled_commands = HashSet::new();
    for (service, commands) in raw.commands {
        for (command, definition) in commands {
            if definition.unmodeled {
                unmodeled_commands.insert((service.clone(), command));
                continue;
            }
            let method = UtilityMethod {
                operations: definition
                    .operations
                    .into_iter()
                    .map(|op| UtilityOperation {
                        service: op.service,
                        name: op.name,
                    })
                    .collect(),
                receiver_class: None,
                import_prefix: None,
            };
            services
                .entry(service.clone())
                .or_default()
                .insert(command, method);
        }
    }

    CliModel {
        service_aliases: raw.service_aliases,
        local_commands: raw.local_commands,
        custom_commands: UtilitiesModel { services },
        unmodeled_commands,
    }
});
