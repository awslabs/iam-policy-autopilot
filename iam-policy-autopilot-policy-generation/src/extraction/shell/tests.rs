use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use rstest::rstest;

use super::model::CLI_MODEL;
use super::types::ExtractionResult;
use super::{extractor_set, ShellLanguageExtractor};
use crate::extraction::framework::LanguageExtractor;
use crate::extraction::sdk_model::{ServiceDiscovery, ServiceModelIndex};
use crate::extraction::{Parameter, ParameterValue, UnanalyzedReason};
use crate::{Language, SourceFile};

fn extract(script: &str) -> ExtractionResult {
    let source = SourceFile::with_language(
        PathBuf::from("test.sh"),
        script.to_string(),
        Language::Shell,
    );
    extractor_set(0)
        .extract_from_source(&source)
        .expect("extraction should succeed")
}

/// Each invocation as `service operation [waiter]`, in source order.
fn commands(script: &str) -> Vec<String> {
    extract(script)
        .invocations
        .iter()
        .map(|i| {
            [
                Some(i.service.as_str()),
                i.operation.as_deref(),
                i.subcommand.as_deref(),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ")
        })
        .collect()
}

/// The API operations a script resolves to, as sorted, de-duplicated `service:Operation`.
async fn operations(script: &str) -> Vec<String> {
    let index = ServiceDiscovery::load_service_index(Language::Shell)
        .await
        .expect("service index should load");
    let extractor = ShellLanguageExtractor;
    let calls = extractor.match_calls(&extract(script), &index, extractor.utilities_model());
    let mut operations: Vec<String> = calls
        .iter()
        .map(|c| format!("{}:{}", c.possible_services[0], c.name))
        .collect();
    operations.sort();
    operations.dedup();
    operations
}

// ── rules: finding AWS CLI commands and their command words ──────────────────

#[rstest]
#[case::plain("aws s3api get-object --bucket b --key k out", &["s3api get-object"])]
#[case::escaped_name("\\aws sqs list-queues", &["sqs list-queues"])]
#[case::quoted_name("\"aws\" sqs list-queues", &["sqs list-queues"])]
#[case::located_name("$(which aws) sqs list-queues", &["sqs list-queues"])]
#[case::absolute_path("/usr/local/bin/aws lambda invoke --function-name f out", &["lambda invoke"])]
#[case::global_option_first("aws --region us-east-1 logs filter-log-events", &["logs filter-log-events"])]
#[case::global_option_between("aws ec2 --output json describe-instances", &["ec2 describe-instances"])]
#[case::global_option_with_equals("aws --region=us-east-1 sqs list-queues", &["sqs list-queues"])]
#[case::boolean_global_option("aws --debug --no-paginate sqs list-queues", &["sqs list-queues"])]
#[case::quoted_global_option_value("aws --profile \"$P\" sqs list-queues", &["sqs list-queues"])]
#[case::environment_prefix("AWS_PROFILE=dev aws s3 ls \"s3://$BUCKET/\"", &["s3 ls"])]
#[case::line_continuation("aws sts get-caller-identity \\\n  --query Account \\\n  --output text", &["sts get-caller-identity"])]
#[case::pipeline("aws logs filter-log-events --log-group-name g | jq .", &["logs filter-log-events"])]
#[case::command_substitution("ID=$(aws sts get-caller-identity --query Account)", &["sts get-caller-identity"])]
#[case::backticks("ID=`aws sts get-caller-identity`", &["sts get-caller-identity"])]
#[case::condition("if ! aws s3api head-bucket --bucket b 2>/dev/null; then echo no; fi", &["s3api head-bucket"])]
#[case::function_body("f() { aws ssm get-parameter --name \"$1\"; }", &["ssm get-parameter"])]
#[case::loop_and_substitution(
    "for b in $(aws s3api list-buckets); do aws s3 rb \"s3://$b\"; done",
    &["s3api list-buckets", "s3 rb"]
)]
#[case::and_or_list("aws sqs list-queues && aws sns list-topics || true", &["sqs list-queues", "sns list-topics"])]
#[case::subshell_and_background("(aws sqs list-queues) & aws sns list-topics &", &["sqs list-queues", "sns list-topics"])]
#[case::waiter("aws ec2 wait instance-running --instance-ids i-1", &["ec2 wait instance-running"])]
#[case::waiter_after_global_option("aws ec2 wait --region us-west-2 instance-running", &["ec2 wait instance-running"])]
#[case::third_word_only_for_wait("aws s3 cp a b", &["s3 cp"])]
#[case::service_only("aws configure", &["configure"])]
#[case::sudo("sudo -u root aws ec2 describe-instances", &["ec2 describe-instances"])]
#[case::time("time aws iam list-roles", &["iam list-roles"])]
#[case::xargs("xargs -I{} aws s3 rm {}", &["s3 rm"])]
#[case::env("env AWS_PAGER= aws iam list-roles", &["iam list-roles"])]
#[case::eval_words("eval aws sns list-topics", &["sns list-topics"])]
fn finds_command_words(#[case] script: &str, #[case] expected: &[&str]) {
    assert_eq!(commands(script), expected);
}

#[rstest]
#[case::echo("echo aws s3 ls")]
#[case::comment("# aws s3 ls")]
#[case::other_program("awsx s3 ls")]
#[case::argument_of_other_program("grep aws s3 ls")]
#[case::quoted_text("echo \"run aws s3 ls\"")]
#[case::no_command_words("aws --version")]
#[case::bare("aws")]
#[case::remote_command("ssh host aws s3 ls")]
fn ignores_non_commands(#[case] script: &str) {
    let ir = extract(script);
    assert!(ir.invocations.is_empty(), "{:?}", ir.invocations);
    assert!(ir.unanalyzed.is_empty(), "{:?}", ir.unanalyzed);
}

#[test]
fn dynamic_service_is_reported_not_guessed() {
    let ir = extract("aws \"$SERVICE\" list-things");
    assert!(ir.invocations.is_empty(), "{:?}", ir.invocations);
    assert_eq!(ir.unanalyzed.len(), 1);
    assert_eq!(ir.unanalyzed[0].reason, UnanalyzedReason::DynamicCall);
}

#[rstest]
#[case::dynamic_operation("aws s3api \"$OP\" --bucket b", "s3api")]
#[case::dynamic_operation_after_flag("aws --debug s3api $OP list-buckets", "s3api")]
#[case::dynamic_waiter("aws ec2 wait \"$WAITER\" instance-running", "ec2 wait")]
#[case::uppercase_word("aws s3api GetObject list-buckets", "s3api")]
fn words_after_a_dynamic_argument_are_not_used(#[case] script: &str, #[case] expected: &str) {
    assert_eq!(commands(script), [expected]);
}

#[test]
fn records_assignments_and_commands_run_through_variables() {
    let ir = extract(
        "AWS=\"aws --profile x\"\nexport CLI=/usr/bin/aws\nARGS=(aws s3 ls)\nD=${D:-aws}\nW=$(which aws)\nOTHER=awsx\n$AWS s3 ls\n\"${ARGS[@]}\" --recursive\nsudo $CLI s3 ls\nls",
    );
    let assignments: Vec<_> = ir
        .assignments
        .iter()
        .map(|v| (v.name.as_str(), v.aws_value.as_deref()))
        .collect();
    assert_eq!(
        assignments,
        [
            ("AWS", Some("aws --profile x")),
            ("CLI", Some("/usr/bin/aws")),
            ("ARGS", Some("aws s3 ls")),
            ("D", Some("aws")),
            ("W", Some("aws")),
            ("OTHER", None),
        ]
    );
    let commands: Vec<_> = ir
        .variable_commands
        .iter()
        .map(|c| (c.variable.as_str(), c.arguments.as_str()))
        .collect();
    assert_eq!(
        commands,
        [
            ("AWS", " s3 ls"),
            ("ARGS", " --recursive"),
            ("CLI", " s3 ls")
        ]
    );
    assert!(ir.invocations.is_empty());
}

#[test]
fn collects_parameters() {
    let ir = extract(
        "aws s3api get-object --bucket my-bucket --key \"a/b\" --no-paginate --range=bytes=0-9 \"$OUT\" --debug",
    );
    let keyword = |name: &str, value: ParameterValue, position| Parameter::Keyword {
        name: name.to_string(),
        value,
        position,
        type_annotation: None,
    };
    let resolved = |v: &str| ParameterValue::Resolved(v.to_string());
    assert_eq!(
        ir.invocations[0].parameters,
        vec![
            keyword("bucket", resolved("my-bucket"), 0),
            keyword("key", resolved("a/b"), 1),
            keyword("no-paginate", resolved("true"), 2),
            keyword("range", resolved("bytes=0-9"), 3),
            Parameter::Positional {
                value: ParameterValue::Unresolved("\"$OUT\"".to_string()),
                position: 4,
                type_annotation: None,
                struct_fields: None,
            },
            keyword("debug", resolved("true"), 5),
        ]
    );
}

// ── rules: inline scripts ────────────────────────────────────────────────────

#[rstest]
#[case::bash_c("bash -c \"aws sqs list-queues\"")]
#[case::sh_c_raw("sh -c 'aws sqs list-queues'")]
#[case::combined_flags("bash -lc 'aws sqs list-queues'")]
#[case::wrapped_shell("sudo sh -c 'aws sqs list-queues'")]
#[case::eval_string("eval 'aws sqs list-queues'")]
#[case::escaped_quotes("bash -c \"aws sqs list-queues --queue-name-prefix \\\"a b\\\"\"")]
#[case::heredoc("bash <<EOF\naws sqs list-queues\nEOF")]
#[case::quoted_heredoc("sudo bash <<'EOF'\naws sqs list-queues\nEOF")]
#[case::nested("bash -c \"sh -c 'aws sqs list-queues'\"")]
#[case::su_c("su - deploy -c 'aws sqs list-queues'")]
#[case::herestring("bash <<< 'aws sqs list-queues'")]
#[case::heredoc_piped_to_shell("cat <<EOF | bash\naws sqs list-queues\nEOF")]
#[case::trap("trap 'aws sqs list-queues' EXIT")]
#[case::watch("watch \"aws sqs list-queues\"")]
fn follows_inline_scripts(#[case] script: &str) {
    assert_eq!(commands(script), ["sqs list-queues"]);
}

#[test]
fn inline_script_locations_point_into_the_file() {
    let ir =
        extract("true\n  bash -c 'aws sqs list-queues'\nbash <<EOF\n\naws sns list-topics\nEOF");
    let starts: Vec<_> = ir
        .invocations
        .iter()
        .map(|i| i.location.start_position)
        .collect();
    assert_eq!(starts, [(2, 11), (5, 1)]);
}

#[test]
fn inline_nesting_is_bounded() {
    let mut script = "aws sqs list-queues\n".to_string();
    for level in 0..50 {
        script = format!("bash <<EOF{level}\n{script}EOF{level}\n");
    }
    let ir = extract(&script);
    assert!(ir.invocations.is_empty());
    assert_eq!(ir.unanalyzed.len(), 1);
    assert_eq!(ir.unanalyzed[0].reason, UnanalyzedReason::InlineScriptLimit);
}

/// Every nested `bash -c "$(...)"` is visible to the scan of the file and to each
/// re-parse, so without a shared budget the work grows with the cube of the nesting.
#[test]
fn inline_fan_out_is_bounded() {
    let mut script = "aws sqs list-queues".to_string();
    for _ in 0..300 {
        script = format!("bash -c \"$({script})\"");
    }
    let start = Instant::now();
    let ir = extract(&script);
    let elapsed = start.elapsed();
    assert!(
        ir.inline_bytes <= 4 * super::MAX_INLINE_BYTES,
        "{}",
        ir.inline_bytes
    );
    assert!(ir
        .unanalyzed
        .iter()
        .any(|u| u.reason == UnanalyzedReason::InlineScriptLimit));
    assert!(ir.unanalyzed.len() < 10_000, "{}", ir.unanalyzed.len());
    assert!(elapsed < Duration::from_secs(20), "took {elapsed:?}");
}

#[rstest]
#[case("python3 -c 'import boto3; boto3.client(\"s3\").list_buckets()'")]
#[case("node -e 'new S3Client().send(new ListBucketsCommand())'")]
fn foreign_interpreters_are_reported(#[case] script: &str) {
    let ir = extract(script);
    assert_eq!(ir.unanalyzed.len(), 1);
    assert_eq!(ir.unanalyzed[0].reason, UnanalyzedReason::ForeignCode);
    assert!(extract("python3 script.py").unanalyzed.is_empty());
}

// ── matching against the API models ──────────────────────────────────────────

#[rstest]
#[case::direct("aws s3api get-object --bucket b --key k out", &["s3:GetObject"])]
#[case::version_suffix("aws s3api list-objects-v2 --bucket b", &["s3:ListObjectsV2"])]
#[case::acronym("aws rds describe-db-instances", &["rds:DescribeDBInstances"])]
#[case::same_operation_name_in_many_services("aws resourcegroupstaggingapi tag-resources", &["resourcegroupstaggingapi:TagResources"])]
#[case::alias_deploy("aws deploy create-deployment --application-name a", &["codedeploy:CreateDeployment"])]
#[case::alias_configservice("aws configservice describe-config-rules", &["config:DescribeConfigRules"])]
#[case::waiter("aws ec2 wait instance-running --instance-ids i-1", &["ec2:DescribeInstances"])]
#[case::waiter_through_alias("aws s3api wait bucket-exists --bucket b", &["s3:HeadBucket"])]
#[case::custom_single("aws logs tail /aws/lambda/f --follow", &["logs:FilterLogEvents"])]
#[case::custom_other_service("aws ddb select t", &["dynamodb:Query", "dynamodb:Scan"])]
#[case::custom_many("aws s3 rb s3://b --force", &["s3:DeleteBucket", "s3:DeleteObject", "s3:ListObjectsV2"])]
#[case::custom_rename("aws rds add-option-to-option-group --option-group-name g", &["rds:ModifyOptionGroup"])]
#[case::variable_assigned("AWS='aws --profile p'\n$AWS dynamodb scan --table-name t", &["dynamodb:Scan"])]
#[case::variable_braced("AWS=aws\n${AWS} dynamodb scan", &["dynamodb:Scan"])]
#[case::variable_holds_whole_command("CMD=\"aws sqs list-queues\"\n$CMD", &["sqs:ListQueues"])]
#[case::variable_holds_service("S3=\"aws s3api\"\n$S3 list-buckets --output text", &["s3:ListBuckets"])]
#[case::array("ARGS=(aws sns list-topics)\n\"${ARGS[@]}\" --output text", &["sns:ListTopics"])]
#[case::variable_with_default("AWS=${AWS:-aws}\n$AWS sqs list-queues", &["sqs:ListQueues"])]
#[case::variable_located("AWS=$(command -v aws)\n$AWS sqs list-queues", &["sqs:ListQueues"])]
#[case::variable_behind_wrapper("AWS=aws\nsudo $AWS sqs list-queues", &["sqs:ListQueues"])]
#[case::variable_behind_eval("CMD=\"aws sqs list-queues\"\neval $CMD", &["sqs:ListQueues"])]
#[case::variable_reassigned_to_something_else(
    "C=\"aws sqs list-queues\"\n$C\nC=\"ls -la\"\n$C sns list-topics",
    &["sqs:ListQueues"]
)]
#[case::custom_make_bucket(
    "aws s3 mb s3://b",
    &["s3:CreateBucket"]
)]
#[case::custom_command_named_like_an_operation(
    "aws ecs execute-command --cluster c --task t --command sh --interactive",
    &["ecs:DescribeTasks", "ecs:ExecuteCommand"]
)]
#[case::variable_assigned_later("f() { $AWS sqs list-queues; }\nAWS=aws\nf", &["sqs:ListQueues"])]
#[case::variable_reassigned(
    "C=\"aws sqs list-queues\"\n$C\nC=\"aws sns list-topics\"\n$C",
    &["sns:ListTopics", "sqs:ListQueues"]
)]
#[case::inline("bash -c 'aws kms list-keys'", &["kms:ListKeys"])]
#[case::several(
    "set -euo pipefail\nfor q in $(aws sqs list-queues --output text); do\n  aws sqs purge-queue --queue-url \"$q\"\ndone",
    &["sqs:ListQueues", "sqs:PurgeQueue"]
)]
#[tokio::test]
async fn resolves_operations(#[case] script: &str, #[case] expected: &[&str]) {
    assert_eq!(operations(script).await, expected);
}

#[rstest]
#[case::local_command("aws configure set region us-east-1")]
#[case::local_signing("aws s3 presign s3://b/k")]
#[case::local_token("aws rds generate-db-auth-token --hostname h --port 1 --username u")]
#[case::help("aws s3api help")]
#[case::unknown_service("aws nosuchservice list-things")]
#[case::unknown_operation("aws s3api no-such-operation")]
#[case::operation_of_another_service("aws s3api describe-instances")]
#[case::unknown_waiter("aws ec2 wait no-such-waiter")]
#[case::unmodeled_custom("aws emr create-cluster --name c")]
#[case::variable_never_assigned("$AWS dynamodb scan --table-name t")]
#[case::variable_holds_something_else("AWS=echo\n$AWS dynamodb scan")]
#[case::service_without_operation("aws s3api \"$OP\"")]
#[tokio::test]
async fn resolves_nothing(#[case] script: &str) {
    assert_eq!(operations(script).await, Vec::<String>::new());
}

/// Everything that may call AWS and was not turned into operations is reported with a reason.
#[rstest]
#[case::dynamic_service("aws \"$SERVICE\" list-things", UnanalyzedReason::DynamicCall)]
#[case::dynamic_operation("aws s3api \"$OP\" --bucket b", UnanalyzedReason::DynamicCall)]
#[case::dynamic_waiter("aws ec2 wait \"$W\"", UnanalyzedReason::DynamicCall)]
#[case::dynamic_after_variable("AWS=aws\n$AWS \"$SERVICE\" list", UnanalyzedReason::DynamicCall)]
#[case::foreign_code("python3 -c 'import boto3'", UnanalyzedReason::ForeignCode)]
#[case::unmodeled("aws emr create-cluster --name c", UnanalyzedReason::UnmodeledCommand)]
#[case::unknown_service("aws nosuchservice list-things", UnanalyzedReason::UnknownCommand)]
#[case::unknown_operation("aws s3api no-such-operation", UnanalyzedReason::UnknownCommand)]
#[case::unknown_waiter("aws ec2 wait no-such-waiter", UnanalyzedReason::UnknownCommand)]
#[case::unknown_wrapper("retry 3 aws sqs list-queues", UnanalyzedReason::IndirectCommand)]
#[case::find_exec(
    "find . -exec aws s3 cp {} s3://b/ \\;",
    UnanalyzedReason::IndirectCommand
)]
#[case::other_tool(
    "aws-vault exec prod -- aws sqs list-queues",
    UnanalyzedReason::IndirectCommand
)]
#[case::variable_never_assigned("$AWS sqs list-queues", UnanalyzedReason::IndirectCommand)]
#[case::variable_value_too_long(
    &format!("X=\"aws sqs list-queues {}\"\n$X", "a".repeat(5_000)),
    UnanalyzedReason::InlineScriptLimit
)]
#[tokio::test]
async fn reports_what_it_cannot_analyze(#[case] script: &str, #[case] expected: UnanalyzedReason) {
    let index = ServiceDiscovery::load_service_index(Language::Shell)
        .await
        .expect("service index should load");
    let extractor = ShellLanguageExtractor;
    let output = extractor.match_all(&extract(script), &index, extractor.utilities_model());
    let reasons: Vec<_> = output.unanalyzed.iter().map(|u| u.reason).collect();
    assert_eq!(reasons, [expected]);
    assert!(output.calls.is_empty(), "{:?}", output.calls);
}

#[rstest]
#[case::analyzed("aws s3api list-buckets")]
#[case::local("aws configure list")]
#[case::not_aws("$DOCKER run img\nls -la\npython3 script.py\nmake aws")]
#[case::text_only("echo aws sqs list-queues\ngrep aws sqs list-queues")]
#[case::another_host("ssh host aws sqs list-queues")]
#[case::variable_holds_something_else("X=echo\n$X sqs list-queues")]
#[case::variable_without_command_words("AWS=aws\n$AWS --version")]
#[tokio::test]
async fn reports_nothing_when_everything_is_understood(#[case] script: &str) {
    let index = ServiceDiscovery::load_service_index(Language::Shell)
        .await
        .expect("service index should load");
    let extractor = ShellLanguageExtractor;
    let output = extractor.match_all(&extract(script), &index, extractor.utilities_model());
    assert!(output.unanalyzed.is_empty(), "{:?}", output.unanalyzed);
}

#[tokio::test]
async fn custom_command_table_refers_to_real_services_and_operations() {
    let index = ServiceDiscovery::load_service_index(Language::Shell)
        .await
        .expect("service index should load");

    for (alias, service) in &CLI_MODEL.service_aliases {
        assert!(
            index.services.contains_key(service),
            "alias {alias} points at unknown service {service}"
        );
    }
    for (command, subcommands) in &CLI_MODEL.custom_commands.services {
        for (subcommand, method) in subcommands {
            for operation in &method.operations {
                let known = index
                    .services
                    .get(&operation.service)
                    .is_some_and(|s| s.operations.contains_key(&operation.name));
                assert!(
                    known,
                    "aws {command} {subcommand}: unknown operation {}:{}",
                    operation.service, operation.name
                );
            }
        }
    }
}

#[tokio::test]
async fn engine_extracts_shell_files() {
    let source = SourceFile::with_language(
        PathBuf::from("deploy.sh"),
        "aws s3api put-object --bucket b --key k --body f\naws \"$S\" list\n".to_string(),
        Language::Shell,
    );
    let extracted = crate::extraction::engine::Engine::new()
        .extract_sdk_method_calls(Language::Shell, vec![source])
        .await
        .expect("extraction should succeed");
    assert_eq!(extracted.methods.len(), 1);
    assert_eq!(extracted.methods[0].name, "PutObject");
    assert_eq!(extracted.methods[0].possible_services, ["s3"]);
    assert_eq!(extracted.metadata.unanalyzed.len(), 1);
    assert_eq!(extracted.metadata.unanalyzed[0].location.start_line(), 2);
    assert_eq!(
        SourceFile::detect_language(std::path::Path::new("x.sh")),
        Some(Language::Shell)
    );
}

// ── bounded work on hostile input ────────────────────────────────────────────

/// Inputs built to make the positional rules scan as far as they can: one command of
/// 20,000 arguments. A rule that rescans per argument takes minutes at this size.
/// Each case also checks what was extracted: `(invocations, indirect, unanalyzed)`.
#[rstest]
#[case::aws_words_after_echo("echo ", "aws ", "", (0, 0, 0))]
#[case::aws_words_after_wrapper("sudo ", "aws ", "", (1, 0, 0))]
#[case::aws_words_after_other_command("foo ", "aws ", "", (0, 1, 0))]
#[case::flagged_aws_words_after_other_command("foo ", "aws --debug ", "", (0, 1, 0))]
#[case::tokens_after_operation("aws ec2 describe-instances --instance-ids ", "i-1 ", "", (1, 0, 0))]
#[case::dynamic_arguments_first("aws ", "\"$x\" ", "s3 ls", (0, 0, 1))]
#[case::flags_first("aws ", "--debug ", "s3 ls", (1, 0, 0))]
#[case::tokens_after_dynamic_service("aws \"$x\" ", "a ", "", (0, 0, 1))]
#[case::tokens_after_dynamic_operation("aws s3 \"$x\" ", "a ", "", (1, 0, 0))]
#[case::tokens_after_dynamic_waiter("aws ec2 wait \"$x\" ", "a ", "", (1, 0, 0))]
#[case::words_before_wrapped_aws("sudo ", "a ", "aws s3 ls", (1, 0, 0))]
#[case::variables_after_wrapper("sudo ", "$A ", "", (0, 0, 0))]
#[case::words_of_another_program("docker ", "run ", "", (0, 0, 0))]
#[case::words_after_variable("$X ", "foo ", "", (0, 0, 0))]
#[case::words_after_aws_variable("X=aws\n$X ", "foo ", "", (0, 0, 0))]
#[case::strings_after_trap("trap ", "\"x\" ", "", (0, 0, 0))]
fn hostile_commands_finish_quickly(
    #[case] prefix: &str,
    #[case] repeated: &str,
    #[case] suffix: &str,
    #[case] expected: (usize, usize, usize),
) {
    let script = format!("{prefix}{}{suffix}\n", repeated.repeat(20_000));
    let start = Instant::now();
    let ir = extract(&script);
    let elapsed = start.elapsed();
    assert_eq!(
        (
            ir.invocations.len(),
            ir.indirect_commands.len(),
            ir.unanalyzed.len()
        ),
        expected
    );
    assert!(elapsed < Duration::from_secs(20), "took {elapsed:?}");
}

/// One long value used many times, and variable commands nested in each other's
/// arguments, are both bounded by the substitution budget.
#[rstest]
#[case::long_value_used_often(format!("X=\"aws sqs list-queues {}\"\n{}", "a".repeat(4_000), "$X\n".repeat(5_000)))]
#[case::nested_uses({
    let mut script = "$X sqs list-queues".to_string();
    for _ in 0..500 {
        script = format!("$X sqs list-queues $({script})");
    }
    format!("X=aws\n{script}")
})]
#[tokio::test]
async fn variable_substitution_is_bounded(#[case] script: String) {
    let index = ServiceDiscovery::load_service_index(Language::Shell)
        .await
        .expect("service index should load");
    let extractor = ShellLanguageExtractor;
    let start = Instant::now();
    let output = extractor.match_all(&extract(&script), &index, extractor.utilities_model());
    let elapsed = start.elapsed();
    assert!(!output.calls.is_empty());
    assert!(output.calls.iter().all(|c| c.name == "ListQueues"));
    assert!(elapsed < Duration::from_secs(20), "took {elapsed:?}");
}

#[test]
fn many_variable_commands_finish_quickly() {
    let script = format!("X=\"aws s3api list-buckets\"\n{}", "$X\n".repeat(5_000));
    let index = ServiceModelIndex {
        services: HashMap::new(),
        method_lookup: HashMap::new(),
        waiter_lookup: HashMap::new(),
    };
    let extractor = ShellLanguageExtractor;
    let start = Instant::now();
    let output = extractor.match_all(&extract(&script), &index, extractor.utilities_model());
    let elapsed = start.elapsed();
    assert_eq!(output.unanalyzed.len(), 5_000);
    assert!(elapsed < Duration::from_secs(10), "took {elapsed:?}");
}

#[test]
fn unanalyzed_source_becomes_a_policy_warning() {
    let ir = extract("true\naws \"$SERVICE\" list-things");
    let warning = crate::api::model::PolicyWarning::unanalyzed_source(&ir.unanalyzed[0]);
    assert_eq!(
        serde_json::to_value(&warning).expect("warning should serialize"),
        serde_json::json!({
            "WarningType": "UnanalyzedSource",
            "Reason": "DynamicCall",
            "SourceLocation": "test.sh:2.1-2.27",
            "Message": "Not analyzed (the service or operation is not a literal value): aws \"$SERVICE\" list-things",
        })
    );
}
