//! Tests for the Rust extractor. Every fixture is a small synthetic snippet.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use rstest::rstest;

use super::naming::{crate_module_for_service_id, normalize_method_name};
use super::RustLanguageExtractor;
use crate::errors::ExtractorError;
use crate::extraction::framework::{extract, LanguageExtractor};
use crate::extraction::sdk_model::ServiceDiscovery;
use crate::extraction::{Parameter, ParameterValue};
use crate::{Language, SdkMethodCall, SourceFile};

async fn run(files: &[(&str, &str)]) -> Vec<SdkMethodCall> {
    let sources = files
        .iter()
        .map(|(name, code)| {
            SourceFile::with_language(PathBuf::from(name), (*code).to_string(), Language::Rust)
        })
        .collect();
    let index = ServiceDiscovery::load_service_index(Language::Rust)
        .await
        .expect("service index loads");
    let extractor = RustLanguageExtractor;
    let ir = extract(&extractor, sources)
        .await
        .expect("extract succeeds");
    extractor.match_calls(&ir, &index, None)
}

/// `(operation, services, start line)` for compact assertions.
fn summary(calls: &[SdkMethodCall]) -> Vec<(String, Vec<String>, usize)> {
    let mut v: Vec<_> = calls
        .iter()
        .map(|c| {
            (
                c.name.clone(),
                c.possible_services.clone(),
                c.metadata
                    .as_ref()
                    .map_or(0, |m| m.location.start_position.0),
            )
        })
        .collect();
    v.sort();
    v
}

fn one(op: &str, service: &str, line: usize) -> Vec<(String, Vec<String>, usize)> {
    vec![(op.to_string(), vec![service.to_string()], line)]
}

// ── positive cases: one per SDK usage pattern ────────────────────────────────

const STRUCT_FIELD_WITH_USE_ALIAS: &str = r#"
use aws_sdk_s3::{Client as S3Client, Client};

pub struct Store {
    client: S3Client,
}

impl Store {
    pub fn new(config: &aws_config::SdkConfig) -> Self {
        Store { client: Client::new(config) }
    }

    pub async fn fetch(&self) {
        self.client
            .get_object()
            .bucket("my-bucket")
            .key("k")
            .send()
            .await
            .unwrap();
    }
}
"#;

const LOCAL_CONSTRUCTOR_AND_PAGINATOR: &str = r#"
async fn list(config: &aws_config::SdkConfig) {
    let client = aws_sdk_s3::Client::new(config);
    let mut pages = client.list_objects_v2().bucket("b").into_paginator().send();
}
"#;

const TYPED_PARAMETER: &str = r#"
async fn start(client: &aws_sdk_sfn::Client, arn: String) {
    client.start_execution().state_machine_arn(arn).send().await.ok();
}
"#;

const HELPER_FUNCTION_AND_CRATE_ALIAS: &str = r#"
use aws_sdk_dynamodb as ddb;

fn make(config: &aws_config::SdkConfig) -> ddb::Client {
    ddb::Client::new(config)
}

async fn put(config: &aws_config::SdkConfig) -> Result<(), ddb::Error> {
    let db = make(config);
    db.put_item().table_name("t").send().await?;
    Ok(())
}
"#;

const WAITER: &str = r#"
use aws_sdk_ec2::client::Waiters;
use std::time::Duration;

async fn wait_running(client: &aws_sdk_ec2::Client) {
    client
        .wait_until_instance_running()
        .instance_ids("i-123")
        .wait(Duration::from_secs(60))
        .await
        .unwrap();
}
"#;

const GETTER: &str = r#"
pub struct App {
    s3: aws_sdk_s3::Client,
}

impl App {
    fn s3(&self) -> &aws_sdk_s3::Client {
        &self.s3
    }

    async fn clean(&self) {
        self.s3().delete_object().bucket("b").key("k").send().await.unwrap();
    }
}
"#;

const TYPE_ALIAS_TUPLE_STRUCT: &str = r#"
type Kinesis = aws_sdk_kinesis::Client;

struct Reader(Kinesis);

impl Reader {
    async fn block(&self) {
        let _ = self.0.get_records().shard_iterator("it").send().await;
    }
}
"#;

const ARC_FIELD_CLONE: &str = r#"
use std::sync::Arc;

struct Shared {
    client: Arc<aws_sdk_s3::Client>,
}

impl Shared {
    async fn head(&self) {
        let c = self.client.clone();
        c.head_object().bucket("b").key("k").send().await.unwrap();
    }
}
"#;

const GLOB_IMPORT: &str = r#"
use aws_sdk_kms::*;

async fn decrypt(client: &Client) {
    client.decrypt().send().await.unwrap();
}
"#;

const UNRESOLVED_RECEIVER_WITH_SEND: &str = r#"
use aws_sdk_sqs::Client;

async fn push(clients: &shared::Clients, queue: &str) {
    clients.queue().send_message().queue_url(queue).send().await;
}
"#;

const ASSUME_ROLE_PROVIDER: &str = r#"
use aws_config::sts::AssumeRoleProvider;

async fn provider() {
    let p = AssumeRoleProvider::builder("arn:aws:iam::111122223333:role/r")
        .session_name("s")
        .build()
        .await;
}
"#;

const SELF_IS_CLIENT_STRUCT_ELSEWHERE_A: &str = r#"
pub struct Clients {
    pub lambda: aws_sdk_lambda::Client,
}
"#;

const SELF_IS_CLIENT_STRUCT_ELSEWHERE_B: &str = r#"
use crate::a::Clients;

async fn call(clients: &Clients) {
    clients.lambda.invoke().function_name("f").send().await.unwrap();
}
"#;

#[rstest]
#[case::struct_field_with_use_alias(STRUCT_FIELD_WITH_USE_ALIAS, one("GetObject", "s3", 14))]
#[case::local_constructor_and_paginator(
    LOCAL_CONSTRUCTOR_AND_PAGINATOR,
    one("ListObjectsV2", "s3", 4)
)]
#[case::typed_parameter(TYPED_PARAMETER, one("StartExecution", "stepfunctions", 3))]
#[case::helper_function_and_crate_alias(
    HELPER_FUNCTION_AND_CRATE_ALIAS,
    one("PutItem", "dynamodb", 10)
)]
#[case::waiter(WAITER, one("DescribeInstances", "ec2", 6))]
#[case::getter(GETTER, one("DeleteObject", "s3", 12))]
#[case::type_alias_tuple_struct(TYPE_ALIAS_TUPLE_STRUCT, one("GetRecords", "kinesis", 8))]
#[case::arc_field_clone(ARC_FIELD_CLONE, one("HeadObject", "s3", 11))]
#[case::glob_import(GLOB_IMPORT, one("Decrypt", "kms", 5))]
#[case::unresolved_receiver_with_send(UNRESOLVED_RECEIVER_WITH_SEND, one("SendMessage", "sqs", 5))]
#[case::assume_role_provider(ASSUME_ROLE_PROVIDER, one("AssumeRole", "sts", 5))]
#[tokio::test]
async fn test_positive_patterns(
    #[case] code: &str,
    #[case] expected: Vec<(String, Vec<String>, usize)>,
) {
    let calls = run(&[("main.rs", code)]).await;
    assert_eq!(summary(&calls), expected, "{calls:#?}");
}

#[tokio::test]
async fn test_struct_declared_in_another_file() {
    let calls = run(&[
        ("a.rs", SELF_IS_CLIENT_STRUCT_ELSEWHERE_A),
        ("b.rs", SELF_IS_CLIENT_STRUCT_ELSEWHERE_B),
    ])
    .await;
    assert_eq!(summary(&calls), one("Invoke", "lambda", 5));
    assert_eq!(
        calls[0].metadata.as_ref().unwrap().location.file_path,
        PathBuf::from("b.rs")
    );
}

#[tokio::test]
async fn test_setters_become_keyword_parameters() {
    let calls = run(&[("main.rs", STRUCT_FIELD_WITH_USE_ALIAS)]).await;
    let meta = calls[0].metadata.as_ref().expect("metadata");
    assert_eq!(meta.receiver.as_deref(), Some("self.client"));
    assert_eq!(
        meta.parameters[0],
        Parameter::Keyword {
            name: "bucket".to_string(),
            value: ParameterValue::Resolved("my-bucket".to_string()),
            position: 0,
            type_annotation: None,
        }
    );
}

// ── negative cases ───────────────────────────────────────────────────────────

const WRAPPER_TRAIT_WITH_SDK_NAMES: &str = r#"
use aws_sdk_s3::operation::get_object::GetObjectOutput;

#[async_trait::async_trait]
pub trait MyS3: Send + Sync {
    async fn get_object(&self) -> GetObjectOutput;
    fn list_buckets(&self) -> Builder;
}

pub struct Wrapper {
    pub inner: Box<dyn MyS3>,
}

impl Wrapper {
    async fn go(&self) {
        self.inner.get_object().await;
        self.inner.list_buckets().send().await;
    }
}
"#;

const NON_SDK_STRUCT_WITH_OPERATION_NAMES: &str = r#"
use aws_sdk_s3::Client;

struct Cache;

impl Cache {
    fn get_object(&self) -> u8 { 0 }
}

fn f(cache: &Cache) {
    cache.get_object();
    let c = Cache;
    c.get_object();
}
"#;

const COMMENTED_OUT: &str = r#"
async fn f(client: &aws_sdk_s3::Client) {
    // client.get_object().bucket("b").send().await;
    /* client.put_object().bucket("b").send().await; */
    /// client.delete_object().send().await;
    let _ = 1;
}
"#;

const TEST_ONLY_CODE: &str = r#"
pub fn prod() {}

#[cfg(test)]
mod tests {
    use aws_sdk_s3::Client;

    async fn helper(client: &Client) {
        client.get_object().send().await.unwrap();
    }
}

#[tokio::test]
async fn integration(client: &aws_sdk_s3::Client) {
    client.put_object().send().await.unwrap();
}
"#;

// Negative cases for the unresolved-receiver rule use a receiver of a type from outside
// the analyzed sources (`shared::..`), which resolves to unknown, so the rule's own checks
// (terminal, client named in the file) are what drop the call.

const UNRESOLVED_WITHOUT_SEND: &str = r#"
use aws_sdk_s3::Client;

fn f(x: &shared::Store) {
    x.list_buckets();
}
"#;

const UNRESOLVED_CLIENT_NAMED_NO_TERMINAL: &str = r#"
use aws_sdk_s3::Client;

async fn f(clients: &shared::Clients) {
    let req = clients.s3().put_object().bucket("b").key("k");
    clients.s3().wait_until_bucket_exists().bucket("b");
    clients.s3().delete_bucket().bucket("b").build();
}
"#;

const AWS_CONFIG_LOADERS: &str = r#"
use aws_config::BehaviorVersion;

async fn cfg() {
    let config = aws_config::load_defaults(BehaviorVersion::latest()).await;
    let creds = config.credentials_provider();
    let other = aws_config::defaults(BehaviorVersion::latest()).region("us-east-1").load().await;
    let imds = aws_config::imds::Client::builder().build();
}
"#;

const SDK_CLIENT_NON_OPERATION_METHOD: &str = r#"
async fn f(client: &aws_sdk_s3::Client) {
    let conf = client.config();
}
"#;

const SEND_WITHOUT_ANY_SDK_REFERENCE: &str = r#"
async fn f(client: &shared::Store) {
    client.get_object().send().await;
}
"#;

const UNBOUNDED_GENERIC_RECEIVER: &str = r#"
use aws_sdk_s3::Client;

async fn f<C>(client: C) {
    client.get_object().send().await;
}
"#;

const METHOD_OF_ANOTHER_SERVICE: &str = r#"
async fn f(client: &aws_sdk_s3::Client) {
    client.send_message().send().await;
}
"#;

const SHADOWED_BINDING: &str = r#"
struct Local;
impl Local { fn get_object(&self) -> Local { Local } fn send(&self) {} }

async fn f(config: &aws_config::SdkConfig) {
    let client = aws_sdk_s3::Client::new(config);
    let client = Local;
    client.get_object().send();
}
"#;

const STRUCT_LITERAL_VALUE: &str = r#"
struct Local { n: u8 }
impl Local { fn get_object(&self) -> Local { Local { n: 0 } } fn send(&self) {} }

async fn f() {
    let client = Local { n: 1 };
    client.get_object().send();
    let _ = aws_sdk_s3::Client::new;
}
"#;

#[rstest]
#[case::wrapper_trait_with_sdk_names(WRAPPER_TRAIT_WITH_SDK_NAMES)]
#[case::non_sdk_struct_with_operation_names(NON_SDK_STRUCT_WITH_OPERATION_NAMES)]
#[case::commented_out(COMMENTED_OUT)]
#[case::test_only_code(TEST_ONLY_CODE)]
#[case::unresolved_without_send(UNRESOLVED_WITHOUT_SEND)]
#[case::unresolved_client_named_no_terminal(UNRESOLVED_CLIENT_NAMED_NO_TERMINAL)]
#[case::aws_config_loaders(AWS_CONFIG_LOADERS)]
#[case::sdk_client_non_operation_method(SDK_CLIENT_NON_OPERATION_METHOD)]
#[case::send_without_any_sdk_reference(SEND_WITHOUT_ANY_SDK_REFERENCE)]
#[case::unbounded_generic_receiver(UNBOUNDED_GENERIC_RECEIVER)]
#[case::method_of_another_service(METHOD_OF_ANOTHER_SERVICE)]
#[case::shadowed_binding(SHADOWED_BINDING)]
#[case::struct_literal_value(STRUCT_LITERAL_VALUE)]
#[tokio::test]
async fn test_negative_patterns(#[case] code: &str) {
    let calls = run(&[("main.rs", code)]).await;
    assert!(calls.is_empty(), "expected no SDK calls, got {calls:#?}");
}

#[tokio::test]
async fn test_file_level_cfg_test_is_skipped() {
    let code =
        "#![cfg(test)]\nasync fn f(c: &aws_sdk_s3::Client) { c.get_object().send().await; }\n";
    assert!(run(&[("t.rs", code)]).await.is_empty());
}

// ── call shapes and scoping rules ────────────────────────────────────────────

const MACRO_BODIES: &str = r#"
use aws_sdk_s3::Client;

async fn both(s3: &Client) {
    let (a, b) = tokio::try_join!(
        s3.get_object().bucket("b").key("k").send(),
        s3.put_object().bucket("b").key("k").send(),
    )
    .unwrap();
    println!("{:?}", s3.list_buckets().send().await);
}
"#;

const DESTRUCTURED_PARAMETERS_STATE: &str = r#"
pub struct AppState {
    pub s3: aws_sdk_s3::Client,
    pub table: aws_sdk_dynamodb::Client,
}
"#;

const DESTRUCTURED_PARAMETERS_HANDLER: &str = r#"
use axum::extract::State;
use crate::AppState;

async fn put(State(state): State<AppState>) {
    state.s3.put_object().bucket("b").send().await;
}

async fn scan(AppState { table, .. }: AppState) {
    table.scan().table_name("t").send().await;
}
"#;

const ALIASED_ASSUME_ROLE_PROVIDER: &str = r#"
use aws_config::sts::AssumeRoleProvider as RoleProvider;

async fn provider() {
    let p = RoleProvider::builder("arn:aws:iam::111122223333:role/r").build().await;
}
"#;

const DEREF_NEWTYPE: &str = r#"
use std::ops::Deref;

pub struct S3(aws_sdk_s3::Client);

impl Deref for S3 {
    type Target = aws_sdk_s3::Client;
    fn deref(&self) -> &Self::Target { &self.0 }
}

async fn f(s3: &S3) {
    s3.delete_bucket().bucket("b").send().await;
}
"#;

const MODULE_SCOPED_USES: &str = r#"
mod a {
    use aws_sdk_s3::Client;
    pub async fn f(c: &Client) { c.list_buckets().send().await; }
}
mod b {
    use aws_sdk_sqs::Client;
    pub async fn g(c: &Client) { c.send_message().send().await; }
}
"#;

const CFG_ALL_TEST_UTILS_IS_PRODUCTION: &str = r#"
#[cfg(all(test_utils, feature = "x"))]
async fn f(c: &aws_sdk_s3::Client) {
    c.list_objects_v2().send().await;
}
"#;

const UNKNOWN_OWNER_GETTER_DOES_NOT_DROP: &str = r#"
use aws_sdk_s3::Client;

pub struct Foo;
impl Foo { pub fn get(&self) -> Foo { Foo } }

async fn f(x: &external::Thing) {
    x.get().list_buckets().send().await;
}
"#;

#[tokio::test]
async fn test_calls_inside_macro_bodies() {
    assert_eq!(
        summary(&run(&[("m.rs", MACRO_BODIES)]).await),
        vec![
            ("GetObject".to_string(), vec!["s3".to_string()], 6),
            ("ListBuckets".to_string(), vec!["s3".to_string()], 10),
            ("PutObject".to_string(), vec!["s3".to_string()], 7),
        ]
    );
}

#[tokio::test]
async fn test_destructured_parameters() {
    let calls = run(&[
        ("src/lib.rs", DESTRUCTURED_PARAMETERS_STATE),
        ("src/handler.rs", DESTRUCTURED_PARAMETERS_HANDLER),
    ])
    .await;
    assert_eq!(
        summary(&calls),
        vec![
            ("PutObject".to_string(), vec!["s3".to_string()], 6),
            ("Scan".to_string(), vec!["dynamodb".to_string()], 10),
        ]
    );
}

#[tokio::test]
async fn test_module_scoped_uses() {
    assert_eq!(
        summary(&run(&[("m.rs", MODULE_SCOPED_USES)]).await),
        vec![
            ("ListBuckets".to_string(), vec!["s3".to_string()], 4),
            ("SendMessage".to_string(), vec!["sqs".to_string()], 8),
        ]
    );
}

#[tokio::test]
async fn test_glob_import_beats_a_same_named_type_of_another_file() {
    let kms = "\nuse aws_sdk_kms::*;\n\nasync fn d(client: &Client) {\n    client.decrypt().send().await;\n}\n";
    let calls = run(&[("http.rs", "pub struct Client;\n"), ("kms.rs", kms)]).await;
    assert_eq!(summary(&calls), one("Decrypt", "kms", 5));
}

#[rstest]
#[case::aliased_assume_role_provider(ALIASED_ASSUME_ROLE_PROVIDER, one("AssumeRole", "sts", 5))]
#[case::deref_newtype(DEREF_NEWTYPE, one("DeleteBucket", "s3", 12))]
#[case::cfg_all_test_utils_is_production(
    CFG_ALL_TEST_UTILS_IS_PRODUCTION,
    one("ListObjectsV2", "s3", 4)
)]
#[case::unknown_owner_getter_does_not_drop(
    UNKNOWN_OWNER_GETTER_DOES_NOT_DROP,
    one("ListBuckets", "s3", 8)
)]
#[tokio::test]
async fn test_positive_scoping_patterns(
    #[case] code: &str,
    #[case] expected: Vec<(String, Vec<String>, usize)>,
) {
    assert_eq!(summary(&run(&[("main.rs", code)]).await), expected);
}

const TRAIT_DEFAULT_METHOD_SELF: &str = r#"
use aws_sdk_dynamodb::Client;
pub struct Req;
pub trait Repo {
    fn delete_table(&self) -> Req;
    async fn purge(&self) { self.delete_table().send().await; }
}
"#;

const GENERIC_BOUNDED_BY_LOCAL_TRAIT: &str = r#"
use aws_sdk_s3::Client;
pub struct Req;
pub trait Storage { fn get_object(&self) -> Req; }
async fn f<S: Storage>(s: &S) { s.get_object().send().await; }
async fn g<S>(s: &S) where S: Storage { s.get_object().send().await; }
struct Svc<S: Storage> { store: S }
impl<S: Storage> Svc<S> { async fn h(&self) { self.store.get_object().send().await; } }
"#;

const UNRESOLVED_RECEIVER_TYPES_ONLY_IMPORT: &str = r#"
use aws_sdk_sqs::types::Message;

async fn push(client: &shared::Queue, queue: &str) {
    client.send_message().queue_url(queue).send().await;
}
"#;

const UNTYPED_CLOSURE_TYPES_ONLY_IMPORT: &str = r#"
use aws_sdk_s3::types::Object;
pub struct Req;
pub struct Local;
impl Local { pub fn delete_bucket(&self) -> Req { Req } }
fn f(v: Vec<Local>, _o: Object) { v.iter().for_each(|l| { l.delete_bucket().send(); }); }
"#;

const MACRO_IN_TEST_CODE: &str = r#"
#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn t() {
        let c = aws_sdk_s3::Client::new(&cfg);
        println!("{:?}", c.list_buckets().send().await);
    }
}
"#;

#[rstest]
#[case::trait_default_method_self(TRAIT_DEFAULT_METHOD_SELF)]
#[case::generic_bounded_by_local_trait(GENERIC_BOUNDED_BY_LOCAL_TRAIT)]
#[case::unresolved_receiver_types_only_import(UNRESOLVED_RECEIVER_TYPES_ONLY_IMPORT)]
#[case::untyped_closure_types_only_import(UNTYPED_CLOSURE_TYPES_ONLY_IMPORT)]
#[case::macro_in_test_code(MACRO_IN_TEST_CODE)]
#[tokio::test]
async fn test_negative_scoping_patterns(#[case] code: &str) {
    let calls = run(&[("main.rs", code)]).await;
    assert!(calls.is_empty(), "expected no SDK calls, got {calls:#?}");
}

#[tokio::test]
async fn test_out_of_line_test_modules_are_skipped() {
    let client_call = |op: &str| {
        format!("use aws_sdk_s3::Client;\nasync fn t(c: &Client) {{ c.{op}().send().await; }}\n")
    };
    let calls = run(&[
        ("src/lib.rs", "#[cfg(test)]\nmod tests;\npub mod store;\n"),
        ("src/tests.rs", &client_call("create_bucket")),
        ("src/tests/helpers.rs", &client_call("delete_bucket")),
        (
            "src/store.rs",
            "#[cfg(test)]\nmod unit;\nasync fn s(c: &aws_sdk_s3::Client) { c.head_bucket().send().await; }\n",
        ),
        ("src/store/unit.rs", &client_call("put_object")),
    ])
    .await;
    assert_eq!(summary(&calls), one("HeadBucket", "s3", 3));
}

#[tokio::test]
async fn test_hostile_inputs_stay_bounded() {
    let chain = format!(
        "use aws_sdk_s3::Client;\nasync fn f(c: &Client) {{ c{}.send().await; }}\n",
        ".a()".repeat(2000)
    );
    let mut aliases = String::new();
    for i in 0..400 {
        aliases.push_str(&format!("mod m{i} {{ pub type A = crate::A; }}\n"));
    }
    aliases.push_str("async fn g(c: crate::A) {\n");
    for _ in 0..40 {
        aliases.push_str("    c.get_object().send().await;\n");
    }
    aliases.push_str("}\n");
    let started = std::time::Instant::now();
    let calls = run(&[
        ("chain.rs", chain.as_str()),
        ("aliases.rs", aliases.as_str()),
    ])
    .await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "took {elapsed:?}"
    );
    assert!(calls.is_empty(), "{calls:#?}");
}

// ── hostile input, pattern scopes and module paths ───────────────────────────

#[tokio::test]
async fn test_unterminated_macro_with_multibyte_text_does_not_panic() {
    let calls = run(&[
        ("a.rs", "use aws_sdk_s3::Client;\nfoo!(café"),
        (
            "b.rs",
            "async fn f(c: &aws_sdk_s3::Client) { c.list_buckets().send().await; foo!(é }\n",
        ),
    ])
    .await;
    assert!(calls.iter().all(|c| c.name == "ListBuckets"), "{calls:#?}");
}

#[tokio::test]
async fn test_hostile_chains_and_long_blocks_stay_bounded() {
    let chain = format!(
        "use aws_sdk_s3::Client;\nasync fn f(c: &Client) {{ c{}.send().await; }}\n",
        ".a(1).b()".repeat(2000)
    );
    let flat = format!(
        "use aws_sdk_s3::Client;\nasync fn g(c: &Client) {{\n{}}}\n",
        "    c.b();\n".repeat(8000)
    );
    let started = std::time::Instant::now();
    let calls = run(&[("chain.rs", chain.as_str()), ("flat.rs", flat.as_str())]).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "took {elapsed:?}"
    );
    assert!(calls.is_empty(), "{calls:#?}");
}

const LOOP_AND_IF_LET_SHADOWING: &str = r#"
fn f(client: &aws_sdk_s3::Client, ddbs: Vec<aws_sdk_dynamodb::Client>) {
    for client in &ddbs {
        client.get_item().table_name("t").send();
    }
    if let Some(client) = ddbs.first() {
        client.put_item().table_name("t").send();
    }
    let (client, _n) = (ddbs[0].clone(), 1);
    client.delete_item().table_name("t").send();
}
"#;

#[tokio::test]
async fn test_pattern_bindings_shadow_outer_names() {
    assert_eq!(
        summary(&run(&[("m.rs", LOOP_AND_IF_LET_SHADOWING)]).await),
        vec![
            ("DeleteItem".to_string(), vec!["dynamodb".to_string()], 10),
            ("GetItem".to_string(), vec!["dynamodb".to_string()], 4),
            ("PutItem".to_string(), vec!["dynamodb".to_string()], 7),
        ]
    );
}

#[tokio::test]
async fn test_cfg_test_use_is_test_code() {
    let svc = "\n#[cfg(test)]\nuse crate::mocks::MockS3 as Client;\n#[cfg(not(test))]\nuse aws_sdk_s3::Client;\n\nasync fn f(c: &Client) {\n    c.put_object().send().await;\n}\n";
    let calls = run(&[
        ("src/mocks.rs", "pub struct MockS3;\n"),
        ("src/svc.rs", svc),
    ])
    .await;
    assert_eq!(summary(&calls), one("PutObject", "s3", 8));
}

#[tokio::test]
async fn test_crate_path_prefers_the_named_module() {
    let svc = "\nuse crate::aws::Client;\n\nasync fn f(c: &Client) {\n    c.get_object().send().await;\n}\n";
    let calls = run(&[
        ("src/aws.rs", "pub use aws_sdk_s3::Client;\n"),
        ("src/http.rs", "pub struct Client;\n"),
        ("src/svc.rs", svc),
    ])
    .await;
    assert_eq!(summary(&calls), one("GetObject", "s3", 5));
}

const UNBOUNDED_GENERIC_FIELDS: &str = r#"
struct Repo<C> { client: C }
impl Repo<aws_sdk_dynamodb::Client> {
    async fn get(&self) { self.client.get_item().table_name("t").send().await; }
}
struct W<T> { inner: T }
async fn f(w: W<aws_sdk_s3::Client>) { w.inner.get_object().send().await; }
"#;

#[tokio::test]
async fn test_unbounded_generic_fields_stay_unresolved() {
    assert_eq!(
        summary(&run(&[("m.rs", UNBOUNDED_GENERIC_FIELDS)]).await),
        vec![
            ("GetItem".to_string(), vec!["dynamodb".to_string()], 4),
            ("GetObject".to_string(), vec!["s3".to_string()], 7),
        ]
    );
}

#[tokio::test]
async fn test_test_module_paths_are_normalized() {
    let call =
        |op: &str| format!("async fn t(c: &aws_sdk_s3::Client) {{ c.{op}().send().await; }}\n");
    let calls = run(&[
        (
            "./src/lib.rs",
            "#[cfg(test)]\nmod tests;\n#[cfg(test)]\n#[path = \"../testsupport/mock.rs\"]\nmod mock;\n",
        ),
        ("src/tests.rs", &call("delete_bucket")),
        ("testsupport/mock.rs", &call("delete_object")),
        ("examples/upload.rs", "#[cfg(test)]\nmod tests;\n"),
        ("examples/tests.rs", &call("put_object")),
        ("src/prod.rs", &call("head_bucket")),
    ])
    .await;
    assert_eq!(summary(&calls), one("HeadBucket", "s3", 1));
}

const MODULE_SCOPED_ALIASES: &str = r#"
mod a { pub type C = aws_sdk_s3::Client; }
mod b {
    type C = aws_sdk_dynamodb::Client;
    async fn f(c: &C) { c.get_item().table_name("t").send().await; }
}
"#;

#[tokio::test]
async fn test_aliases_are_module_scoped() {
    assert_eq!(
        summary(&run(&[("m.rs", MODULE_SCOPED_ALIASES)]).await),
        one("GetItem", "dynamodb", 5)
    );
}

const UNKNOWN_OWNER_GETTER_NOT_PINNED: &str = r#"
use aws_sdk_dynamodb::Client;
pub struct S3Holder;
impl S3Holder { pub fn client(&self) -> aws_sdk_s3::Client { todo!() } }
async fn f(ctx: &external::Ctx) {
    ctx.client().get_item().table_name("t").send().await;
}
"#;

#[tokio::test]
async fn test_getter_on_unknown_owner_is_not_pinned_elsewhere() {
    assert_eq!(
        summary(&run(&[("m.rs", UNKNOWN_OWNER_GETTER_NOT_PINNED)]).await),
        one("GetItem", "dynamodb", 6)
    );
}

#[tokio::test]
async fn test_test_module_items_do_not_shape_resolution() {
    let calls = run(&[
        (
            "src/lib.rs",
            "pub use aws_sdk_s3::Client;\n#[cfg(test)]\nmod tests;\n",
        ),
        ("src/tests.rs", "pub struct Client;\n"),
        (
            "src/svc.rs",
            "use crate::Client;\nasync fn f(c: &Client) { c.list_buckets().send().await; }\n",
        ),
    ])
    .await;
    assert_eq!(summary(&calls), one("ListBuckets", "s3", 2));
}

#[tokio::test]
async fn test_non_evaluating_macros_are_not_parsed() {
    let code = "async fn f(c: &aws_sdk_s3::Client) {\n    let s = stringify!(c.delete_bucket().bucket(\"x\").send());\n}\n";
    assert!(run(&[("m.rs", code)]).await.is_empty());
}

// ── naming invariants over the embedded service models ───────────────────────

#[tokio::test]
async fn test_normalized_operation_names_are_unique_per_service() {
    let index = ServiceDiscovery::load_service_index(Language::Rust)
        .await
        .expect("index");
    for (service, def) in &index.services {
        let mut seen = HashSet::new();
        for op in def.operations.keys() {
            assert!(
                seen.insert(normalize_method_name(op)),
                "{service}: two operations normalize to {op}"
            );
        }
    }
}

#[tokio::test]
async fn test_crate_modules_map_known_services() {
    let index = ServiceDiscovery::load_service_index(Language::Rust)
        .await
        .expect("index");
    let mut by_module: HashMap<String, Vec<String>> = HashMap::new();
    for (name, def) in &index.services {
        by_module
            .entry(crate_module_for_service_id(&def.metadata.service_id))
            .or_default()
            .push(name.clone());
    }
    for (module, service) in [
        ("s3", "s3"),
        ("sfn", "stepfunctions"),
        ("kinesis", "kinesis"),
        ("lambda", "lambda"),
        ("cloudwatchlogs", "logs"),
        ("elasticloadbalancingv2", "elbv2"),
        ("sts", "sts"),
        ("dynamodb", "dynamodb"),
    ] {
        assert_eq!(
            by_module.get(module).map(Vec::as_slice),
            Some(&[service.to_string()][..]),
            "aws_sdk_{module}"
        );
    }
    // botocore ships two models with serviceId "Pinpoint SMS Voice" (sms-voice and
    // pinpoint-sms-voice); the Rust SDK has one crate for them. Any other collision would
    // be a naming-rule error.
    let mut collisions: Vec<_> = by_module
        .iter()
        .filter(|(_, v)| v.len() > 1)
        .map(|(m, _)| m.as_str())
        .collect();
    collisions.sort_unstable();
    assert_eq!(collisions, vec!["pinpointsmsvoice"], "module collisions");
}

// ── framework contract ───────────────────────────────────────────────────────

#[tokio::test]
async fn test_extract_empty_input() {
    assert!(extract(&RustLanguageExtractor, vec![]).await.is_ok());
}

#[tokio::test]
async fn test_extract_not_rust_file() {
    let source = SourceFile::with_language(
        PathBuf::from("test.py"),
        "s3.get_object()".to_string(),
        Language::Python,
    );
    let result = extract(&RustLanguageExtractor, vec![source]).await;
    assert!(matches!(
        result,
        Err(ExtractorError::MethodExtraction { .. })
    ));
}

#[test]
fn test_combined_rule_builds() {
    let yaml = RustLanguageExtractor.extractor_set().build_combined_rule();
    assert!(yaml.contains("Rust_combined"));
}

// ── regressions: pattern bindings, crate layout and bounded work ─────────────

/// Like `run`, but the files are written under a temporary directory with a
/// `Cargo.toml` at its root, for rules that look at the crate layout on disk.
async fn run_on_disk(files: &[(&str, &str)]) -> Vec<SdkMethodCall> {
    let dir = tempfile::tempdir().expect("temp dir");
    std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"x\"\n").expect("write");
    let owned: Vec<(String, String)> = files
        .iter()
        .map(|(name, code)| {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(&path, code).expect("write");
            (path.to_string_lossy().into_owned(), (*code).to_string())
        })
        .collect();
    let refs: Vec<(&str, &str)> = owned
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();
    run(&refs).await
}

fn ops(calls: &[SdkMethodCall]) -> Vec<String> {
    let mut v: Vec<String> = calls.iter().map(|c| c.name.clone()).collect();
    v.sort();
    v
}

const SELF_IN_RETURN_TYPES: &str = r#"
pub struct Store { s3: aws_sdk_s3::Client }
impl Store {
    pub fn me(&self) -> &Self { self }
    pub fn other(&self) -> SelfService { todo!() }
}
pub struct SelfService;
impl SelfService { pub fn list_buckets(&self) -> u8 { 0 } }
async fn f(st: &Store) {
    st.me().s3.list_buckets().send().await;
    st.other().list_buckets().send().await;
}
"#;

#[tokio::test]
async fn test_self_is_replaced_as_a_whole_word() {
    assert_eq!(
        summary(&run(&[("m.rs", SELF_IN_RETURN_TYPES)]).await),
        one("ListBuckets", "s3", 10)
    );
}

const PATTERN_BOUND_CLIENTS: &str = r#"
struct App { s3: Option<aws_sdk_s3::Client>, ddb: Result<aws_sdk_dynamodb::Client, ()> }
async fn f(app: &App, q: Option<aws_sdk_sqs::Client>) {
    if let Some(c) = &app.s3 { c.list_buckets().send().await; }
    let Ok(d) = &app.ddb else { return };
    d.list_tables().send().await;
    match q {
        Some(c) => { c.list_queues().send().await; }
        None => {}
    }
}
"#;

const PATTERN_BOUND_LOCAL_TYPE: &str = r#"
use aws_sdk_s3::Client;
struct Local;
impl Local { fn delete_bucket(&self) -> Local { Local } fn send(&self) {} }
fn f(c: &Client, l: Option<Local>) {
    if let Some(c) = &l { c.delete_bucket().send(); }
}
"#;

/// `Some(c)` over an `Option<Local>` is a `Local`, not an unknown receiver that the
/// file's S3 import would let through.
#[tokio::test]
async fn test_some_pattern_over_a_local_type_is_not_an_sdk_call() {
    assert!(run(&[("m.rs", PATTERN_BOUND_LOCAL_TYPE)]).await.is_empty());
}

#[tokio::test]
async fn test_some_and_ok_patterns_carry_the_client_type() {
    let calls = run(&[("m.rs", PATTERN_BOUND_CLIENTS)]).await;
    assert_eq!(ops(&calls), ["ListBuckets", "ListQueues", "ListTables"]);
}

const PATTERN_SHADOWS_CLIENT: &str = r#"
use std::collections::HashMap;
fn f(client: &aws_sdk_s3::Client, m: HashMap<String, aws_sdk_dynamodb::Client>) {
    m.iter().for_each(|(_, client)| { client.get_item().send(); });
    if let Some((_, client)) = m.iter().next() { client.list_tables().send(); }
    client.head_bucket().send();
}
"#;

/// A client bound by a tuple pattern shadows the outer `client`, so its calls are not
/// checked against S3 (and dropped); its type is unknown, so the unresolved-receiver rule
/// applies.
#[tokio::test]
async fn test_destructuring_patterns_shadow_the_outer_client() {
    let mut got = summary(&run(&[("m.rs", PATTERN_SHADOWS_CLIENT)]).await);
    got.sort();
    assert_eq!(
        got,
        [
            one("GetItem", "dynamodb", 4),
            one("HeadBucket", "s3", 6),
            one("ListTables", "dynamodb", 5)
        ]
        .concat()
    );
}

const ONCE_LOCK_CLIENT: &str = r#"
use std::sync::OnceLock;
struct App { s3: OnceLock<aws_sdk_s3::Client> }
impl App {
    async fn h(&self) { self.s3.get().unwrap().list_buckets().send().await; }
}
"#;

#[tokio::test]
async fn test_once_lock_get_passes_the_client_through() {
    assert_eq!(
        summary(&run(&[("m.rs", ONCE_LOCK_CLIENT)]).await),
        one("ListBuckets", "s3", 5)
    );
}

#[tokio::test]
async fn test_super_glob_sees_the_parent_modules_imports() {
    let calls = run(&[
        ("src/lib.rs", "use aws_sdk_sqs::Client;\npub mod jobs;\n"),
        (
            "src/jobs.rs",
            "use super::*;\nasync fn f(c: &Client) { c.purge_queue().send().await; }\n",
        ),
    ])
    .await;
    assert_eq!(summary(&calls), one("PurgeQueue", "sqs", 2));
}

#[tokio::test]
async fn test_presigned_requests_are_operations() {
    let code = "use aws_sdk_s3::Client;\nasync fn u(c: &Client, cfg: aws_sdk_s3::presigning::PresigningConfig) {\n    c.get_object().bucket(\"b\").presigned(cfg).await;\n}\n";
    assert_eq!(
        summary(&run(&[("m.rs", code)]).await),
        one("GetObject", "s3", 3)
    );
}

#[tokio::test]
async fn test_assume_role_provider_builder_is_sts_assume_role() {
    let code = "use aws_config::sts::AssumeRoleProviderBuilder;\nfn a() {\n    let _p = AssumeRoleProviderBuilder::new(\"r\").session_name(\"s\").build();\n}\n";
    assert_eq!(
        summary(&run(&[("m.rs", code)]).await),
        one("AssumeRole", "sts", 3)
    );
}

#[tokio::test]
async fn test_quote_macros_are_not_parsed() {
    let code = "async fn f(c: &aws_sdk_s3::Client) {\n    let _t = quote::quote! { c.delete_bucket().send().await };\n    let _u = quote! { c.delete_object().send().await };\n}\n";
    assert!(run(&[("m.rs", code)]).await.is_empty());
}

#[tokio::test]
async fn test_rstest_and_test_case_functions_are_test_code() {
    let code = "#[rstest::rstest]\nasync fn a(c: &aws_sdk_s3::Client) { c.delete_bucket().send().await; }\n#[test_case::test_case(1)]\nasync fn b(c: &aws_sdk_s3::Client) { c.delete_object().send().await; }\nasync fn p(c: &aws_sdk_s3::Client) { c.head_bucket().send().await; }\n";
    assert_eq!(
        summary(&run(&[("m.rs", code)]).await),
        one("HeadBucket", "s3", 5)
    );
}

#[tokio::test]
async fn test_a_trait_default_method_resolves_its_own_getters() {
    let code = "pub trait HasS3 {\n    fn s3(&self) -> &aws_sdk_s3::Client;\n    async fn wipe(&self) { self.s3().delete_bucket().send().await; }\n}\n";
    assert_eq!(
        summary(&run(&[("m.rs", code)]).await),
        one("DeleteBucket", "s3", 3)
    );
}

/// Past the statement cap a later `let` could rebind the name, so the binding is unknown
/// (the unresolved-receiver rule decides), not the parameter's type.
#[tokio::test]
async fn test_a_rebinding_past_the_statement_cap_is_not_missed() {
    let filler: String = (0..300)
        .map(|i| format!("    let _v{i} = {i};\n"))
        .collect();
    let code = format!(
        "struct Local;\nfn f(c: &Local, s3: &aws_sdk_s3::Client) {{\n{filler}    let c = s3;\n    c.delete_bucket().send();\n}}\n"
    );
    assert_eq!(ops(&run(&[("m.rs", &code)]).await), ["DeleteBucket"]);
}

#[tokio::test]
async fn test_a_local_get_method_is_followed_as_a_getter() {
    let code = "pub struct Clients;\nimpl Clients { pub fn get(&self) -> &aws_sdk_s3::Client { todo!() } }\nasync fn f(c: &Clients) { c.get().list_buckets().send().await; }\n";
    assert_eq!(
        summary(&run(&[("m.rs", code)]).await),
        one("ListBuckets", "s3", 3)
    );
}

#[tokio::test]
async fn test_super_glob_in_an_inline_module_is_the_enclosing_module() {
    let calls = run(&[
        ("src/lib.rs", "use aws_sdk_sqs::Client;\npub mod jobs;\n"),
        (
            "src/jobs.rs",
            "use aws_sdk_s3::Client;\nmod inner {\n    use super::*;\n    async fn f(c: &Client) { c.list_buckets().send().await; }\n}\n",
        ),
    ])
    .await;
    assert_eq!(ops(&calls), ["ListBuckets"]);
}

#[tokio::test]
async fn test_large_patterns_bind_to_an_unknown_value() {
    let names: Vec<String> = (0..2000).map(|i| format!("a{i}")).collect();
    let code = format!(
        "use aws_sdk_s3::Client;\nstruct Local;\nfn f(c: &Local, x: Option<u8>) {{\n    let Foo(c, {}) = x;\n    c.head_bucket().send();\n    match x {{ Some(c, {}) => {{ c.list_buckets().send(); }} _ => {{}} }}\n}}\n",
        names.join(", "),
        names.join(", ")
    );
    assert_eq!(
        ops(&run(&[("m.rs", &code)]).await),
        ["HeadBucket", "ListBuckets"]
    );
}

#[tokio::test]
async fn test_crate_roots_and_path_modules_on_disk() {
    let call =
        |op: &str| format!("async fn t(c: &aws_sdk_s3::Client) {{ c.{op}().send().await; }}\n");
    let calls = run_on_disk(&[
        // `build.rs` beside Cargo.toml is a crate root: its `mod tests;` is `tests.rs`.
        ("build.rs", "#[cfg(test)]\nmod tests;\n"),
        ("tests.rs", &call("delete_bucket")),
        // `#[path]` marks only its target file.
        (
            "src/lib.rs",
            "#[cfg(test)]\n#[path = \"mock.rs\"]\nmod mock;\npub mod prod;\n",
        ),
        ("src/mock.rs", &call("delete_objects")),
        ("src/prod.rs", &call("head_bucket")),
    ])
    .await;
    assert_eq!(ops(&calls), ["HeadBucket"]);
}

/// An integration test under `tests/` beside Cargo.toml carries no test attribute; the
/// caller named the file, so it is analyzed.
#[tokio::test]
async fn test_integration_tests_under_tests_dir_are_analyzed() {
    let call =
        |op: &str| format!("async fn t(c: &aws_sdk_s3::Client) {{ c.{op}().send().await; }}\n");
    let calls = run_on_disk(&[
        ("src/lib.rs", &call("head_bucket")),
        ("tests/it.rs", &call("delete_object")),
        ("tests/common/mod.rs", &call("put_object")),
    ])
    .await;
    assert_eq!(ops(&calls), ["DeleteObject", "HeadBucket", "PutObject"]);
}

#[tokio::test]
async fn test_a_crate_inside_a_tests_dir_is_production_code() {
    let call = "async fn t(c: &aws_sdk_s3::Client) { c.head_bucket().send().await; }\n";
    let calls = run_on_disk(&[
        ("tests/canary/Cargo.toml", "[package]\nname = \"canary\"\n"),
        ("tests/canary/src/main.rs", call),
    ])
    .await;
    assert_eq!(ops(&calls), ["HeadBucket"]);
}

#[tokio::test]
async fn test_a_tests_dir_without_a_manifest_is_production_code() {
    let call = "async fn t(c: &aws_sdk_s3::Client) { c.head_bucket().send().await; }\n";
    let calls = run_on_disk(&[("src/tests/helpers.rs", call)]).await;
    assert_eq!(ops(&calls), ["HeadBucket"]);
}

#[tokio::test]
async fn test_many_same_named_aliases_do_not_resolve() {
    let aliases: String = (0..100).map(|_| "type X = crate::X;\n").collect();
    let code = format!("{aliases}async fn g(c: crate::X) {{ c.get_object().send().await; }}\n");
    assert!(run(&[("m.rs", &code)]).await.is_empty());
}

// ── regressions: shadowing, use-tree nesting and module paths ────────────────

/// Only the nearest `let` (or `let` condition) that binds a name is followed; following
/// every earlier one is exponential in the number of rebinding statements.
#[tokio::test]
async fn test_repeated_shadowing_stays_bounded() {
    let lets = "    let c = c;\n".repeat(64);
    let block = format!(
        "use aws_sdk_s3::Client;\nfn f(c: &Client) {{\n{lets}    c.list_buckets().send();\n}}\n"
    );
    let conds = ["let Some(c) = c"; 8].join(" && ");
    let nested = format!(
        "use aws_sdk_s3::Client;\nfn g(c: Option<&Client>) {{\n{}    c.head_bucket().send();\n{}}}\n",
        format!("if {conds} {{\n").repeat(8),
        "}\n".repeat(8)
    );
    let started = std::time::Instant::now();
    // The nearest `let` wins over the parameter it shadows: `c` is the client here, so the
    // call is pinned to S3 without a `.send()`.
    let near = "struct Local;\nfn h(c: &Local, s3: &aws_sdk_s3::Client) {\n    let c = s3;\n    let c = c;\n    c.delete_bucket();\n}\n";
    let calls = run(&[
        ("block.rs", &block),
        ("nested.rs", &nested),
        ("near.rs", near),
    ])
    .await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "took {elapsed:?}"
    );
    assert_eq!(ops(&calls), ["DeleteBucket", "HeadBucket", "ListBuckets"]);
}

/// A `use` tree nested past the depth cap contributes no bindings and does not overflow
/// the stack; shallow trees in the same file still bind.
#[tokio::test]
async fn test_deeply_nested_use_trees_stay_bounded() {
    let depth = 10_000;
    let code = format!(
        "use {}Client{};\nuse aws_sdk_s3::Client;\nuse aws_sdk_sqs::{{client::{{Client as Sqs}}}};\nasync fn f(c: &Client, q: &Sqs) {{\n    c.list_buckets().send().await;\n    q.send_message().send().await;\n}}\n",
        "a::{".repeat(depth),
        "}".repeat(depth)
    );
    let started = std::time::Instant::now();
    let calls = run(&[("m.rs", &code)]).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "took {elapsed:?}"
    );
    assert_eq!(ops(&calls), ["ListBuckets", "SendMessage"]);
}

/// Number of `use` bindings extracted from `code`.
async fn use_bindings(code: String) -> usize {
    let source = SourceFile::with_language(PathBuf::from("m.rs"), code, Language::Rust);
    let ir = extract(&RustLanguageExtractor, vec![source])
        .await
        .expect("extract succeeds");
    ir.uses.len()
}

/// `use` lists are followed 16 deep; a list nested deeper adds no bindings.
#[tokio::test]
async fn test_use_lists_past_the_depth_cap_add_no_bindings() {
    let nested = |k: usize| format!("use {}X{};\n", "a::{".repeat(k), "}".repeat(k));
    assert_eq!(use_bindings(nested(16)).await, 1);
    assert_eq!(use_bindings(nested(17)).await, 0);
}

/// A `use` declaration larger than the size cap adds no bindings: each binding copies the
/// path before its list, so a long path over a long list would cost their product.
#[tokio::test]
async fn test_oversized_use_declarations_add_no_bindings() {
    let items: Vec<String> = (0..1000).map(|i| format!("x{i}")).collect();
    let big = format!("use {}::{{{}}};\n", "a".repeat(20_000), items.join(", "));
    let small = format!("use a::{{{}}};\n", items.join(", "));
    assert_eq!(use_bindings(small).await, 1000);
    assert_eq!(use_bindings(big).await, 0);
}

/// A declaration under the size cap whose bindings would copy far more path than it is
/// long (a long path over a long list) adds no bindings either.
#[tokio::test]
async fn test_use_declarations_copying_a_long_path_add_no_bindings() {
    let items: Vec<String> = (0..1000).map(|i| format!("x{i}")).collect();
    let long = format!("use {}{{{}}};\n", "a::".repeat(1000), items.join(", "));
    assert!(long.len() < 16 * 1024);
    let real = format!("use aws_sdk_s3::types::{{{}}};\n", items.join(", "));
    assert_eq!(use_bindings(real).await, 1000);
    let letters: Vec<String> = (b'A'..=b'Z').map(|c| char::from(c).to_string()).collect();
    let generated = format!(
        "use crate::gen::model::shapes::v2::{{{}, {}}};\n",
        letters.join(", "),
        letters.join(", ").to_lowercase()
    );
    assert_eq!(use_bindings(generated).await, 52);
    assert_eq!(use_bindings(long).await, 0);
}

/// `module::f()` resolves only through a function of that module (its file or an inline
/// `mod` of that name); a path into a module that is not analyzed is unknown instead of
/// borrowing a same-named function from elsewhere.
#[tokio::test]
async fn test_module_path_calls_resolve_only_in_that_module() {
    let calls = run(&[
        ("src/clients.rs", "pub fn make() -> aws_sdk_s3::Client { todo!() }\n"),
        (
            "src/main.rs",
            "mod clients;\nuse crate::clients as store;\nmod inline {\n    pub fn build() -> aws_sdk_sqs::Client { todo!() }\n}\nasync fn f() {\n    clients::make().list_buckets().send().await;\n    crate::clients::make().head_bucket().send().await;\n    store::make().get_object().send().await;\n    inline::build().send_message().send().await;\n    vendor::make().delete_bucket().send().await;\n    vendor::clients::make().delete_objects().send().await;\n}\n",
        ),
    ])
    .await;
    assert_eq!(
        summary(&calls),
        vec![
            ("GetObject".to_string(), vec!["s3".to_string()], 9),
            ("HeadBucket".to_string(), vec!["s3".to_string()], 8),
            ("ListBuckets".to_string(), vec!["s3".to_string()], 7),
            ("SendMessage".to_string(), vec!["sqs".to_string()], 10),
        ]
    );
}

/// `super::`, `crate::` and `use`-imported functions resolve in the module they name, also
/// through nested inline modules; an import from a module that is not analyzed is unknown.
#[tokio::test]
async fn test_relative_and_imported_module_paths_resolve_in_their_module() {
    let calls = run(&[
        (
            "src/lib.rs",
            "pub mod a;\npub mod x;\npub fn root() -> aws_sdk_s3::Client { todo!() }\nmod aws {\n    pub mod s3 {\n        pub fn client() -> aws_sdk_s3::Client { todo!() }\n    }\n}\n",
        ),
        ("src/a.rs", "pub mod b;\npub fn make() -> aws_sdk_s3::Client { todo!() }\n"),
        (
            "src/x.rs",
            "pub fn make() -> aws_sdk_sqs::Client { todo!() }\npub fn root() -> aws_sdk_sqs::Client { todo!() }\npub fn build() -> aws_sdk_sqs::Client { todo!() }\n",
        ),
        (
            "src/a/b.rs",
            "use vendor::build;\nuse crate::a::make as own_make;\nasync fn f() {\n    super::make().list_buckets().send().await;\n    crate::root().head_bucket().send().await;\n    own_make().get_object().send().await;\n    build().purge_queue().send().await;\n    crate::aws::s3::client().put_object().send().await;\n}\n",
        ),
    ])
    .await;
    let s3 = |op: &str, line: usize| (op.to_string(), vec!["s3".to_string()], line);
    assert_eq!(
        summary(&calls),
        vec![
            s3("GetObject", 6),
            s3("HeadBucket", 5),
            s3("ListBuckets", 4),
            s3("PutObject", 8),
        ]
    );
}

/// `true` when analyzing `code` finishes within 30 s (the walk up from each node must not
/// be quadratic in the nesting depth).
async fn finishes_quickly(code: &str) -> Vec<SdkMethodCall> {
    let started = std::time::Instant::now();
    let calls = run(&[("m.rs", code)]).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "took {elapsed:?}"
    );
    calls
}

#[tokio::test]
async fn test_deeply_nested_sdk_use_lists_stay_bounded() {
    let depth = 10_000;
    let code = format!(
        "use {}Client{};\n",
        "aws_sdk_s3::{".repeat(depth),
        "}".repeat(depth)
    );
    assert!(finishes_quickly(&code).await.is_empty());
}

#[tokio::test]
async fn test_deeply_nested_cfg_predicates_stay_bounded() {
    let depth = 10_000;
    let code = format!(
        "#[cfg({}test{}]\nasync fn f(c: &aws_sdk_s3::Client) {{ c.list_buckets().send().await; }}\n",
        "all(".repeat(depth),
        ")".repeat(depth + 1)
    );
    finishes_quickly(&code).await;
}

#[tokio::test]
async fn test_deeply_nested_blocks_stay_bounded() {
    let depth = 10_000;
    let code = format!(
        "fn f(c: &aws_sdk_s3::Client) {{ {}{} }}\n",
        "c.list_buckets(); {".repeat(depth),
        "}".repeat(depth)
    );
    assert!(!finishes_quickly(&code).await.is_empty());
}

/// The nesting cap leaves code below it alone: a builder chain with 200 setters inside 200
/// nested blocks puts its operation call about 800 levels deep, and it is still found.
#[tokio::test]
async fn test_calls_below_the_nesting_cap_are_found() {
    let code = format!(
        "use aws_sdk_s3::Client;\nasync fn f(c: &Client) {{ {}c.put_object(){}.send().await;{} }}\n",
        "{ ".repeat(200),
        ".bucket(\"b\")".repeat(200),
        " }".repeat(200)
    );
    assert_eq!(ops(&run(&[("m.rs", &code)]).await), ["PutObject"]);
}

/// Test-only attributes are read at their own offsets when the file starts with blank lines
/// (the syntax tree then starts after them).
#[tokio::test]
async fn test_test_code_after_leading_blank_lines_is_skipped() {
    let call = "async fn h(c: &aws_sdk_s3::Client) { c.get_object().send().await; }";
    for pad in ["\n", "\n\n", "  \n\t\n "] {
        for code in [
            format!("{pad}#[cfg(test)]\nmod tests {{ {call} }}\n"),
            format!("{pad}#![cfg(test)]\n{call}\n"),
            format!("{pad}#[test]\nfn t() {{}}\n#[cfg(test)]\n{call}\n"),
        ] {
            let calls = run(&[("main.rs", &code)]).await;
            assert!(calls.is_empty(), "{code:?} gave {calls:#?}");
        }
    }
}

/// Test-only items written inside a macro body are skipped like any other test code.
#[tokio::test]
async fn test_test_code_inside_macro_bodies_is_skipped() {
    let code = "async fn f(c: &aws_sdk_s3::Client) {\n    m! {\n        #[cfg(test)]\n        mod t { async fn h(c: &aws_sdk_s3::Client) { c.get_object().send().await; } }\n        c.list_buckets().send().await;\n    }\n}\n";
    assert_eq!(ops(&run(&[("m.rs", code)]).await), ["ListBuckets"]);
}

/// Deep nesting inside a test-only item of a macro body is cheap too.
#[tokio::test]
async fn test_deeply_nested_test_code_inside_macro_bodies_stays_bounded() {
    let depth = 7_000;
    let code = format!(
        "fn f(c: &aws_sdk_s3::Client) {{ m! {{ #[test] fn t() {{ {}{} }} }} }}\n",
        "c.a();{".repeat(depth),
        "}".repeat(depth)
    );
    assert!(finishes_quickly(&code).await.is_empty());
}

/// `crate::` paths are anchored at the caller's crate root, which is also each file under
/// `tests/` or `src/bin/`; a bare `x::f()` names a child module or a crate, not any module
/// called `x`.
#[tokio::test]
async fn test_module_paths_are_anchored_at_the_crate_root() {
    let calls = run(&[
        ("src/lib.rs", "pub mod a;\npub mod c;\npub mod types;\npub mod x;\n"),
        ("src/a.rs", "pub mod b;\n"),
        ("src/a/b.rs", "pub fn make() -> aws_sdk_sqs::Client { todo!() }\n"),
        ("src/x/clients.rs", "pub fn make() -> aws_sdk_dynamodb::Client { todo!() }\n"),
        (
            "src/c.rs",
            "async fn f() {\n    crate::b::make().send_message().send().await;\n    clients::make().get_item().send().await;\n    crate::a::b::make().purge_queue().send().await;\n}\n",
        ),
        ("src/types.rs", "pub type S3 = aws_sdk_s3::Client;\n"),
        (
            "tests/it.rs",
            "fn client() -> crate::types::S3 { todo!() }\nasync fn t() { crate::client().put_object().send().await; }\n",
        ),
        (
            "src/bin/tool.rs",
            "fn client() -> crate::types::S3 { todo!() }\nasync fn t() { crate::client().head_bucket().send().await; }\n",
        ),
    ])
    .await;
    assert_eq!(
        summary(&calls),
        vec![
            ("HeadBucket".to_string(), vec!["s3".to_string()], 2),
            ("PurgeQueue".to_string(), vec!["sqs".to_string()], 4),
            ("PutObject".to_string(), vec!["s3".to_string()], 2),
        ]
    );
}

/// A path naming another analyzed crate of the workspace resolves in that crate (its
/// directory name, `-` read as `_`).
#[tokio::test]
async fn test_module_paths_into_sibling_crates_resolve() {
    let calls = run(&[
        ("common/src/lib.rs", "pub mod aws;\npub fn s3_client() -> aws_sdk_s3::Client { todo!() }\n"),
        ("common/src/aws.rs", "pub fn client() -> aws_sdk_s3::Client { todo!() }\n"),
        ("shared-sqs/src/lib.rs", "pub fn make() -> aws_sdk_sqs::Client { todo!() }\n"),
        (
            "app/src/main.rs",
            "async fn f() {\n    common::s3_client().list_buckets().send().await;\n    common::aws::client().get_object().send().await;\n    shared_sqs::make().purge_queue().send().await;\n}\n",
        ),
    ])
    .await;
    assert_eq!(
        summary(&calls),
        vec![
            ("GetObject".to_string(), vec!["s3".to_string()], 3),
            ("ListBuckets".to_string(), vec!["s3".to_string()], 2),
            ("PurgeQueue".to_string(), vec!["sqs".to_string()], 4),
        ]
    );
}

/// A function re-exported with `pub use` resolves through the module that re-exports it,
/// and a raw-identifier module name matches its path.
#[tokio::test]
async fn test_re_exported_functions_and_raw_module_names_resolve() {
    let calls = run(&[
        (
            "src/lib.rs",
            "mod clients;\npub mod aws;\npub use clients::make_client;\nmod r#async {\n    pub fn client() -> aws_sdk_s3::Client { todo!() }\n}\n",
        ),
        ("src/clients.rs", "pub fn make_client() -> aws_sdk_s3::Client { todo!() }\n"),
        ("src/aws/mod.rs", "mod s3;\npub use self::s3::make;\n"),
        ("src/aws/s3.rs", "pub fn make() -> aws_sdk_s3::Client { todo!() }\n"),
        (
            "src/svc.rs",
            "use crate::make_client;\nasync fn f() {\n    make_client().list_buckets().send().await;\n    crate::make_client().head_bucket().send().await;\n    crate::aws::make().get_object().send().await;\n    crate::r#async::client().put_object().send().await;\n}\n",
        ),
    ])
    .await;
    let s3 = |op: &str, line: usize| (op.to_string(), vec!["s3".to_string()], line);
    assert_eq!(
        summary(&calls),
        vec![
            s3("GetObject", 5),
            s3("HeadBucket", 4),
            s3("ListBuckets", 3),
            s3("PutObject", 6),
        ]
    );
}

/// Module locations are not rebuilt per function: many modules and functions in one file
/// stay linear.
#[tokio::test]
async fn test_many_modules_and_functions_stay_bounded() {
    let n = 45_000;
    let code = format!(
        "{}{}",
        "mod m { }\n".repeat(n),
        "fn f() -> A { todo!() }\n".repeat(n)
    );
    finishes_quickly(&code).await;
}

/// Each file directly under `tests/` or `src/bin/` is a crate of its own: a call in one
/// never takes a function of another, while modules they declare (`tests/common/mod.rs`,
/// `tests/helpers.rs`, `src/bin/tool/clients.rs`) resolve. Clients come through an alias in another file,
/// so only resolution can keep a call (no caller file names a client).
#[tokio::test]
async fn test_separate_test_and_bin_crates_do_not_share_functions() {
    let calls = run(&[
        ("src/types.rs", "pub type S3 = aws_sdk_s3::Client;\npub type Sqs = aws_sdk_sqs::Client;\n"),
        ("src/bin/a.rs", "async fn t() { crate::make().purge_queue().send().await; }\n"),
        ("src/bin/b.rs", "fn make() -> crate::types::Sqs { todo!() }\nasync fn t() { crate::make().send_message().send().await; }\n"),
        ("tests/a.rs", "mod common;\nasync fn t() {\n    aws::make().get_object().send().await;\n    common::make().head_bucket().send().await;\n}\n"),
        ("tests/b.rs", "mod helpers;\nmod aws { pub fn make() -> crate::types::S3 { todo!() } }\nasync fn t() { helpers::make().list_buckets().send().await; }\n"),
        ("tests/common/mod.rs", "pub fn make() -> crate::types::S3 { todo!() }\n"),
        ("tests/helpers.rs", "pub fn make() -> crate::types::S3 { todo!() }\n"),
        ("src/bin/tool/main.rs", "mod clients;\nasync fn t() { clients::make().put_object().send().await; }\n"),
        ("src/bin/tool/clients.rs", "pub fn make() -> crate::types::S3 { todo!() }\n"),
    ])
    .await;
    assert_eq!(
        summary(&calls),
        vec![
            ("HeadBucket".to_string(), vec!["s3".to_string()], 4),
            ("ListBuckets".to_string(), vec!["s3".to_string()], 3),
            ("PutObject".to_string(), vec!["s3".to_string()], 2),
            ("SendMessage".to_string(), vec!["sqs".to_string()], 2),
        ]
    );
}

/// A re-export is followed only from the module's own `use` declarations (not one inside
/// a function body), and a `use` path that starts with another import is expanded first.
#[tokio::test]
async fn test_re_exports_come_from_module_level_uses() {
    let calls = run(&[
        ("src/lib.rs", "pub mod m;\npub mod q;\npub mod aws;\n"),
        ("src/q.rs", "pub fn make() -> aws_sdk_sqs::Client { todo!() }\n"),
        ("src/m.rs", "fn g() { use crate::q::make; }\n"),
        ("src/aws.rs", "pub mod s3;\n"),
        ("src/aws/s3.rs", "pub fn make() -> aws_sdk_s3::Client { todo!() }\n"),
        (
            "src/svc.rs",
            "use crate::aws as cloud;\nuse cloud::s3::make;\nasync fn f() {\n    crate::m::make().purge_queue().send().await;\n    make().get_object().send().await;\n}\n",
        ),
    ])
    .await;
    assert_eq!(summary(&calls), one("GetObject", "s3", 5));
}

/// Many duplicate re-exports of one name cost one budget step each, not a step per
/// duplicate per level.
#[tokio::test]
async fn test_duplicate_re_exports_stay_bounded() {
    let code = format!(
        "{}async fn f() {{\n{}}}\n",
        "pub use crate::f;\n".repeat(4096),
        "    crate::f().get_object().send().await;\n".repeat(50)
    );
    let started = std::time::Instant::now();
    run(&[("src/lib.rs", &code)]).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "took {elapsed:?}"
    );
}

/// A re-export named like its module (`pub use make_client::make_client;`) resolves both
/// through the re-exporting module and where it is in scope.
#[tokio::test]
async fn test_re_exports_named_like_their_module_resolve() {
    let calls = run(&[
        (
            "src/lib.rs",
            "mod make_client;\npub use make_client::make_client;\nasync fn g() { make_client().head_bucket().send().await; }\n",
        ),
        ("src/make_client.rs", "pub fn make_client() -> aws_sdk_s3::Client { todo!() }\n"),
        ("src/svc.rs", "async fn f() { crate::make_client().get_object().send().await; }\n"),
    ])
    .await;
    let s3 = |op: &str, line: usize| (op.to_string(), vec!["s3".to_string()], line);
    assert_eq!(
        summary(&calls),
        vec![s3("GetObject", 1), s3("HeadBucket", 3)]
    );
}
