## Unreleased

### Added

### Fixed

- JavaScript and TypeScript calls are no longer missed when the import list contains comments (`PutObjectCommand, // uploads`) or when a `require` renames a name (`const { GetObjectCommand: Get } = require(...)`). Previously the affected operation was left out of the policy, and some comments, such as a commented-out import, stopped the analysis of the whole file.

## [0.5.0] - 2026-12-15

### Added

- Shell scripts (`.sh`, `.bash`) that call the AWS CLI v2 are now analyzed (`--language shell`). `aws <service> <operation>` maps to the API operation of the same name and `aws <service> wait <waiter>` to the operation the waiter polls; commands that are not a single operation (`aws s3 cp`, `aws logs tail`, ...) are mapped through `aws-cli-custom-commands.json`. Commands are found behind `sudo`/`env`/`xargs`, inside `bash -c`, `eval` and here-documents, and when run through a variable assigned in the same file. The `tree-sitter-bash` grammar is enabled in `ast-grep-language`.
- Policy output can now carry `UnanalyzedSource` warnings: source that may call AWS but could not be mapped to operations, with a reason and a source location. The shell extractor reports commands with a non-literal service or operation, inline code in other languages, custom AWS CLI commands that are not modeled, and commands that may run the AWS CLI through a wrapper or variable it does not recognize.
- `--explain` output now includes `AccessLevelForAction`: the IAM access level (`List`, `Read`, `Write`, `PermissionsManagement` or `Tagging`) of each explained action, taken from the action annotations in the service reference. Actions the service reference does not describe are left out.
- Rust source files (`.rs`) using the AWS SDK for Rust are now analyzed. Fluent operations (`client.get_object().send().await`), paginators, waiters (`wait_until_*`), and `aws_config::sts::AssumeRoleProvider` (as `sts:AssumeRole`) are extracted, including calls inside macro bodies such as `tokio::try_join!`. A call is matched to a service through its receiver's type (`aws_sdk_<service>::Client`, through fields, bindings, parameters, aliases, generic bounds and `Deref`); calls on non-SDK types are dropped, and calls on unresolved receivers are kept only with a `.send()`/`.wait()` terminal in a file that names that service's client. Code under `#[cfg(test)]`, including out-of-line `#[cfg(test)] mod tests;` files, is skipped. The `tree-sitter-rust` grammar is enabled in `ast-grep-language`. (#59)

### Fixed

- Resources for an action that belongs to a different service than the operation authorizing it are now taken from the action's own service reference. Previously they were looked up in the operation's service reference by bare action name, so `iam:PassRole` fell back to `Resource: "*"` and `s3-object-lambda:GetObject` or `s3express:PutLifecycleConfiguration` were scoped to S3 general purpose bucket ARNs that never match those actions.
- Python calls made directly on a client constructor, such as `boto3.client("sqs").list_queues()`, now resolve to the service named in the constructor. Previously the method name was matched against every service that has an operation of that name, so the policy could include actions for unrelated services. The same applies to `boto3.resource(...)`, to `client`/`resource` on a `boto3.Session()` variable, and to an inline `boto3.Session(...)`.
- Python paginators now resolve to the service of the client that creates them, whether the client is a tracked variable (`c.get_paginator("list_queues")`) or constructed inline (`boto3.client("sqs").get_paginator(...)`). Previously the paginated operation was matched against every service with an operation of that name.
- Python clients and resources created with the service passed as a keyword, such as `boto3.client(service_name="sqs")`, now resolve to that service. Previously only a positional service name was recognized.

## [0.4.0] - 2026-10-29

### Added

- Policy split size is configurable through `--max-policy-size`, the `max_policy_size` library setting, the `MaxPolicySize` MCP input, and the `maxPolicySize` WASM option. It accepts non-negative values and defaults to 6,144 non-whitespace characters. Statements that do not fit start a new policy; oversized single-statement policies are emitted with a warning.
- The opt-in `--allow-overpermissive-wildcards-to-limit-total-output-size` target can introduce word-aligned action wildcards when exact policies exceed the requested combined size. Equivalent library, MCP, WASM, TypeScript, and telemetry fields are included. Wildcard statements and unmet targets include structured warnings.

### Changed

- Added file path safety guidance to the MCP server instructions, the `generate_application_policies` tool description, and the Kiro power: agents must resolve input paths to canonical absolute paths, verify they are within the user's workspace, and reject paths containing shell metacharacters. Agent runtimes and hosting environments that invoke the CLI directly must use array-based subprocess execution instead of shell string interpolation.

### Fixed

- Policy statements with identical effects, actions, resources, and a shared condition operator/key now merge their condition values into one sorted, deduplicated list.
- Java SDK v2 calls whose operation names contain consecutive capitals, such as `rds.createDBCluster()` and `rds.describeDBClusters()`, are now included in generated policies.
- AWS profiles configured with `aws login` now work with credential-dependent commands such as `--upload-policies` and `fix-access-denied`. (#276)

## [0.3.0] - 2026-08-18

### Added

- `generate-policies` can now generate an IAM policy directly from a Terraform plan (`terraform show -json`), mapping the plan's resource changes to the AWS SDK operations the Terraform AWS provider performs. Pass the plan JSON in place of source files.
- Support for chained and nested boto3 sub-resource actions, including calls on a variable bound to a chain — e.g. `s3.Bucket("b").put_object(...)`, `s3.Bucket("b").Object("k").put(...)`, and `obj = s3.Bucket("b").Object("k"); obj.put(...)` now resolve to the underlying operation with identifiers injected from the chain
- `Warnings` field in the `generate-policies` output flagging statements whose `Resource` fell back to the `"*"` wildcard (no ARN patterns available, an empty resource list, or the resource list was collapsed by the resource cutoff). Each warning carries a machine-recognizable `WarningType` plus policy and statement indices locating the flagged statement, so callers can construct their own review messages
- New telemetry result metrics for generation runs: `num_statements_generated`, `num_actions_generated`, and `num_wildcard_resource_statements` (counts only, no policy content). See [TELEMETRY.md](TELEMETRY.md)

### Changed

- An unrecognized method on a known boto3 resource no longer expands to every action of that resource. Such calls now contribute no permissions instead of over-approximating
- Generated policy statements are now sorted globally by service before being assigned to policies, so statements for the same service stay together (within size limits), producing deterministic, review-friendly output and stable diffs. Note: when cross-service action merging is enabled (`--minimize-policy-size` / `allow_cross_service_merging = true`), statements are grouped by shared resource rather than by service, so a single service's actions may be merged into a statement keyed on another service and the "same service stays together" grouping does not hold. This is expected for that option, which exists to produce more compact policies; the sort remains deterministic. (#153)
- Changed the MCP tool descriptions to include Terraform plan support. Also removed mentions of "minimal", which was misleading.

### Fixed

- `cloudwatch:PutMetricData` no longer scopes to `dataset/*` resources — the AWS service reference added `dataset` as a resource type, but regular custom metric publishing requires `Resource: "*"`

## [0.2.3] - 2026-06-17

### Added

- Variable type tracking for boto3 clients and resources — improves extraction precision when clients are passed across function boundaries (#128)
- Support for `boto3.Session().client()` / `.resource()` patterns in variable type tracking (#232)
- `--resource-cutoff` CLI flag and `resource_cutoff` MCP input to configure when resource lists collapse to `*` (#217)
- Support for namespace imports in TypeScript/JavaScript (#190)
- Added partial support for permissions needed by [aws-lambda-powertools](https://pypi.org/project/aws-lambda-powertools/) (#186)

### Fixed

- We now respect the system's native certificate store instead of using bundled certificates (#209)
- `--explain` now shows every call site when the same operation appears multiple times (#188)
- Condition values for the same key are now merged instead of overwritten when serializing policies (#199)

### Changed

- `EnrichmentEngine::new` now requires a `resource_cutoff` parameter; use `DEFAULT_RESOURCE_CUTOFF` to preserve existing behavior (#217)

## [0.2.2] - 2026-06-05

### Fixed

- `fix_access_denied` MCP tool now correctly generates the policy from the error message and applies it after confirmation
- `fix_access_denied` MCP tool now fails when the client does not support elicitation
- `fix_access_denied` MCP tool now correctly handles user decline/cancel during elicitation instead of returning an error
- Fixed elicitation schema for `fix_access_denied` to use a valid object schema (`{"confirmed": bool}`) instead of a bare boolean that was rejected by MCP clients

### Changed

- The `fix_access_denied` MCP tool no longer accepts an input policy, but a resource override instead. The tool derives the policy from the error message, and if a resource override is provided, uses it. It then surfaces the policy to the user and after confirmation applies it.

## [0.2.1] - 2026-05-08

### Fixed

- Updated MCP server dependencies (#194)

## [0.2.0] - 2026-05-05

### Added

- IAM Policy Autopilot now supports policy generation for Java applications. (#134)
- When provided with Terraform configurations or plans, IAM Policy Autopilot now generates more precise resource blocks, e.g., narrowing arn:aws:s3:::\* down to the actual bucket/resource referenced. (#157)
- IAM Policy Autopilot now supports overriding the default HTTP bind address of the MCP server. (#159)
- This release adds anonymous usage telemetry. Set IAM_POLICY_AUTOPILOT_TELEMETRY=0 to disable. See TELEMETRY.md for details (#174)

### Fixed

- Added support for EU sovereign cloud partition. Providing `--region eusc-de-east-1` will generate policies for the EU sovereign cloud. (#103)
- Fixed issues where we did not correctly convert casing when analyzing Python applications (#163)

## [0.1.4] - 2026-01-30

### Added

- Added `--explain` feature with action pattern filtering to output the reasons for why actions were added to the policy. Supports wildcards (e.g., `--explain '*'` for all, `--explain 's3:*'` for S3 actions). The explanations allow to review the operations which static analysis extracted from source code, and to correct them using the `--service-hints` flag, if necessary. (#84, #122)
- Added Kiro Power config (#69)
- Added submodule version and data hash info to `--version --verbose` output (#87)

### Changed

- Updated botocore and boto3 submodules (#126)

## [0.1.3] - 2026-01-26

### Fixed

- Add type hints for fix_access_denied for strict schema checks (#117)

## [0.1.2] - 2025-12-15

### Fixed

- Use SDK info to find the operation from a method name. Fixes a bug where `modify_db_cluster` (and similar names) was renamed incorrectly to `ModifyDbCluster` instead of `ModifyDBCluster`. (#70)
- Reduce false positive findings by fixing Go SDK parameter extraction. It now uses required arguments correctly to disambiguate possible services. (#50)

### Added

- Added installation script for MacOS and Linux. (#44)

### Changed

- We now add the policy ID `IamPolicyAutopilot` in the access denied workflow. (#48)
- Updated Cargo.toml description. (#46)

## [0.1.1] - 2025-11-26

### Added

- Initial release
