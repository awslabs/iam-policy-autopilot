# Vendored upstream files

Small files copied verbatim from upstream repositories so the crate builds without git submodules
or network access. Each is a single file from a repository hundreds of megabytes in size; vendoring
them removes two sparse checkouts from every build.

| File | Upstream | Commit | Tag |
| --- | --- | --- | --- |
| `CodegenNamingUtils.java` | https://github.com/aws/aws-sdk-java-v2 `utils/src/main/java/software/amazon/awssdk/utils/internal/CodegenNamingUtils.java` | `ccb85b05e4f512e38f08889499676cc1ece0745f` | `2.59.16` |
| `names_data.hcl` | https://github.com/hashicorp/terraform-provider-aws `names/data/names_data.hcl` | `37a03ed2ae866e067de31f8288c039ab53e132f1` | `v6.74.0` |

`build.rs` verifies the SHA-256 of `CodegenNamingUtils.java` against `CODEGEN_NAMING_UTILS_EXPECTED_SHA256`;
the Rust port in `src/extraction/java/matchers/naming.rs` must be reviewed whenever that file changes.

To refresh: copy the file from the upstream commit, update this table, and (for the Java file) update the
expected hash in `build.rs`.
