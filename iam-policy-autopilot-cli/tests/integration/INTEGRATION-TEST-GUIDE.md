# IAM Policy Autopilot - Integration Test Guide

Guide for running the `fix-access-denied` integration test, which verifies IAM Policy Autopilot against a real AWS account.

## Overview

The integration test (`run-integration-test.sh`):
1. Deploys a CloudFormation stack with a Lambda function and six test resources (S3 bucket, DynamoDB table, KMS key, Secrets Manager secret, SQS queue, SNS topic)
2. Invokes the Lambda, which fails with an AccessDenied error on the first operation its role is not allowed to perform
3. Pipes the Lambda's tail logs (from the invoke response) into `iam-policy-autopilot fix-access-denied --yes`, which adds the missing permission to an inline policy on the Lambda role
4. Repeats steps 2-3 until the Lambda succeeds (14 operations across 6 services, up to 20 iterations)
5. Tests idempotency: re-running Autopilot on the first error must report a duplicate (exit code 1)
6. Cleans up the inline policies and the stack

## Prerequisites

### Required Tools
- AWS CLI v2 (configured with credentials)
- `jq`
- Rust toolchain (to build Autopilot)
- Bash (Linux, macOS, or WSL on Windows)
- The repository cloned with submodules (`git clone --recurse-submodules ...`)

### One-Time Setup: Lambda Execution Role
The stack does not create the Lambda execution role. The role is created once per account and reused across runs, and the test removes Autopilot's inline policies from it during cleanup. It must exist before the first run because both the Lambda function and the KMS key policy reference it.

Create it with an identity that can manage IAM roles:
```bash
aws iam create-role \
  --role-name IamAutopilotTestLambdaRole \
  --assume-role-policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": {"Service": "lambda.amazonaws.com"},
      "Action": "sts:AssumeRole"
    }]
  }'

aws iam attach-role-policy \
  --role-name IamAutopilotTestLambdaRole \
  --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
```

### AWS Permissions for the Test Runner
Run the test in a dedicated test account. The identity that runs `run-integration-test.sh` needs the policy below. Replace `123456789012` with your account ID.

All resources are scoped to the names the test uses (`iam-autopilot-test-*`, `IamAutopilotTestFunction`, `IamAutopilotTestLambdaRole`, stack `iam-autopilot-integration-test`). Actions are per-service wildcards on those resources because CloudFormation's resource handlers call many read and tagging APIs that change over time. `iam:PassRole` is limited to the test role and to Lambda. `kms:CreateKey` and `kms:ListAliases` do not support resource-level permissions, so they use `"Resource": "*"`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudFormationTestStack",
      "Effect": "Allow",
      "Action": [
        "cloudformation:CreateStack",
        "cloudformation:DeleteStack",
        "cloudformation:DescribeStacks",
        "cloudformation:DescribeStackEvents"
      ],
      "Resource": "arn:aws:cloudformation:*:123456789012:stack/iam-autopilot-integration-test/*"
    },
    {
      "Sid": "PassTestRoleToLambda",
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "arn:aws:iam::123456789012:role/IamAutopilotTestLambdaRole",
      "Condition": {
        "StringEquals": {
          "iam:PassedToService": "lambda.amazonaws.com"
        }
      }
    },
    {
      "Sid": "ManageTestRoleInlinePolicies",
      "Effect": "Allow",
      "Action": [
        "iam:ListRolePolicies",
        "iam:GetRolePolicy",
        "iam:PutRolePolicy",
        "iam:DeleteRolePolicy"
      ],
      "Resource": "arn:aws:iam::123456789012:role/IamAutopilotTestLambdaRole"
    },
    {
      "Sid": "TestLambdaFunction",
      "Effect": "Allow",
      "Action": "lambda:*",
      "Resource": "arn:aws:lambda:*:123456789012:function:IamAutopilotTestFunction"
    },
    {
      "Sid": "TestBucket",
      "Effect": "Allow",
      "Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::iam-autopilot-test-123456789012",
        "arn:aws:s3:::iam-autopilot-test-123456789012/*"
      ]
    },
    {
      "Sid": "TestTable",
      "Effect": "Allow",
      "Action": "dynamodb:*",
      "Resource": "arn:aws:dynamodb:*:123456789012:table/iam-autopilot-test-table-123456789012"
    },
    {
      "Sid": "TestSecret",
      "Effect": "Allow",
      "Action": "secretsmanager:*",
      "Resource": "arn:aws:secretsmanager:*:123456789012:secret:iam-autopilot-test-secret-123456789012-*"
    },
    {
      "Sid": "TestQueue",
      "Effect": "Allow",
      "Action": "sqs:*",
      "Resource": "arn:aws:sqs:*:123456789012:iam-autopilot-test-queue-123456789012"
    },
    {
      "Sid": "TestTopic",
      "Effect": "Allow",
      "Action": "sns:*",
      "Resource": "arn:aws:sns:*:123456789012:iam-autopilot-test-topic-123456789012"
    },
    {
      "Sid": "KmsActionsWithoutResourceScope",
      "Effect": "Allow",
      "Action": [
        "kms:CreateKey",
        "kms:ListAliases"
      ],
      "Resource": "*"
    },
    {
      "Sid": "TestKmsKeyAndAlias",
      "Effect": "Allow",
      "Action": [
        "kms:CreateAlias",
        "kms:DeleteAlias",
        "kms:DescribeKey",
        "kms:GetKeyPolicy",
        "kms:GetKeyRotationStatus",
        "kms:ListResourceTags",
        "kms:PutKeyPolicy",
        "kms:ScheduleKeyDeletion",
        "kms:TagResource"
      ],
      "Resource": [
        "arn:aws:kms:*:123456789012:key/*",
        "arn:aws:kms:*:123456789012:alias/iam-autopilot-test-123456789012"
      ]
    },
    {
      "Sid": "CallerIdentity",
      "Effect": "Allow",
      "Action": "sts:GetCallerIdentity",
      "Resource": "*"
    }
  ]
}
```

Notes:
- No CloudWatch Logs permissions are needed. The test reads logs from the `aws lambda invoke --log-type Tail` response, and the Lambda role writes its own logs through `AWSLambdaBasicExecutionRole`.
- KMS key ARNs contain a random key ID, so the key statement covers all keys in the account. Use a dedicated test account.
- Creating the role in the one-time setup needs `iam:CreateRole` and `iam:AttachRolePolicy`. The test runner does not.

### Build Autopilot
From the repository root:
```bash
cargo build -p iam-policy-autopilot-cli --release
```
This produces `target/release/iam-policy-autopilot`, which the test script uses.

## Quick Start

All commands below run from `iam-policy-autopilot-cli/tests/integration`.

### Run Complete Test (with automatic cleanup)
```bash
cd iam-policy-autopilot-cli/tests/integration
./run-integration-test.sh
```

### Run Test and Keep Resources for Inspection
```bash
./run-integration-test.sh --no-cleanup
# or
./run-integration-test.sh --keep
```
Both options skip cleanup after a successful run and differ only in the message they print. A failed run can leave the stack in place; the next run removes it during pre-flight checks, or you can run `--cleanup`.

### Run Only Cleanup
```bash
./run-integration-test.sh --cleanup
# or
./cleanup.sh
```

## Test Workflow

### Step 1: Pre-flight Checks
- Checks that the Autopilot binary exists at `target/release/iam-policy-autopilot` and tries to build it if not
- Checks for the AWS CLI, `jq`, and valid credentials
- If the stack already exists, runs cleanup first

**Expected output:**
```
[INFO] Running pre-flight checks...
[SUCCESS] Pre-flight checks passed
```

### Step 2: Deploy CloudFormation Stack
Deploys `cfn-lambda-test.yaml` as stack `iam-autopilot-integration-test`. The stack contains the test resources and a Python 3.12 Lambda function that uses the existing `IamAutopilotTestLambdaRole`.

**Expected output:**
```
[INFO] Deploying CloudFormation stack: iam-autopilot-integration-test
[INFO] Waiting for stack creation to complete...
[SUCCESS] Stack deployed successfully
[INFO] Retrieving stack outputs...
```

### Step 3: First Invoke and Fix
- Invokes the Lambda with `--log-type Tail` and decodes the logs to `/tmp/lambda-logs.txt`
- Pipes the full logs to `iam-policy-autopilot fix-access-denied --yes`, which finds the AccessDenied message and adds the missing permission

**Expected output (abridged):**
```
[INFO] Invoking Lambda function...
[INFO] Lambda logs preview (first 15 lines):
...
[TEST] Attempting s3:PutObject on iam-autopilot-test-123456789012/test-object.txt
...
[INFO] Running IAM Policy Autopilot (passing complete Lambda logs)...
[SUCCESS] Autopilot successfully applied permission fix
```

### Step 4: Iterative Fix Loop
The Lambda stops at the first AccessDenied error, so each run reveals one missing permission. For each iteration (up to 20), the script:
- Waits 10 seconds for IAM propagation
- Invokes the Lambda
- Stops with success if the response body has `statusCode` 200
- Otherwise checks that the logs contain `is not authorized to perform` and runs Autopilot on the logs

The test fails if the Lambda fails without an AccessDenied message, or if it still fails after 15 iterations.

**Expected output (abridged):**
```
[INFO] Starting iterative permission fix process...
[INFO] === Iteration 1: Testing permissions ===
[INFO] Lambda failed with AccessDenied error
[SUCCESS] Autopilot applied permission fix #1
...
[SUCCESS] ✅ Lambda completed successfully - all permissions granted!
[INFO] Total iterations needed: 14
```
The iteration count depends on IAM propagation. If a new permission has not propagated after 10 seconds, the Lambda hits the same error again and Autopilot reports a duplicate (`[WARN] Duplicate detected`). Each duplicate adds one iteration.

### Step 5: Idempotency
Runs Autopilot again with the logs from Step 3. The permission is already in the policy, so Autopilot must exit with code 1 (duplicate statement).

**Expected output:**
```
[INFO] Testing idempotency (running autopilot again with first error logs)...
[SUCCESS] Idempotency test passed - duplicate statement detected
```

### Step 6: Cleanup
- Deletes every inline policy on `IamAutopilotTestLambdaRole`
- Empties the S3 bucket
- Deletes the stack. The role is not part of the stack and is kept for the next run.

**Expected output:**
```
[INFO] Running automatic cleanup...
[INFO] Starting cleanup...
[SUCCESS] Deleted inline policy: IamPolicyAutopilot-IamAutopilotTestLambdaRole
[SUCCESS] S3 bucket emptied
[INFO] Waiting for stack deletion...
[SUCCESS] Cleanup complete (IAM role retained for reuse)
```

## Command Line Options

### `run-integration-test.sh`

| Option | Description |
|--------|-------------|
| `--cleanup` | Run cleanup only and exit |
| `--no-cleanup` | Skip cleanup after a successful test |
| `--keep` | Same as `--no-cleanup` |
| `--region REGION` | AWS region (default: `$AWS_REGION`, or `us-west-2`) |
| `--help` | Show help message |

### `cleanup.sh`

| Option | Description |
|--------|-------------|
| `--region REGION` | AWS region (default: `$AWS_REGION`, or `us-west-2`) |
| `--stack-name NAME` | CloudFormation stack name (default: `iam-autopilot-integration-test`) |
| `--help` | Show help message |

`cleanup.sh` deletes only the `IamPolicyAutopilot-IamAutopilotTestLambdaRole` inline policy. `run-integration-test.sh --cleanup` deletes every inline policy on the role.

## Troubleshooting

### Issue: Binary not found
**Error:**
```
[ERROR] Autopilot binary not found at: /path/to/target/release/iam-policy-autopilot
```

**Solution:** from the repository root:
```bash
cargo build -p iam-policy-autopilot-cli --release
```

### Issue: AWS credentials not configured
**Error:**
```
[ERROR] AWS credentials not configured or invalid
```

**Solution:**
```bash
aws configure
# or
export AWS_PROFILE=your-profile
```

### Issue: Stack creation fails because the role does not exist
The Lambda function and the KMS key policy both reference `IamAutopilotTestLambdaRole`. Create it with the [one-time setup](#one-time-setup-lambda-execution-role), then run `./run-integration-test.sh --cleanup` and try again.

### Issue: Stack already exists
**Warning:**
```
[WARN] Stack iam-autopilot-integration-test already exists. Running pre-cleanup...
```

**Explanation:** The script cleans up existing stacks automatically. If that fails, run:
```bash
./run-integration-test.sh --cleanup
```

### Issue: Lambda fails without an AccessDenied error
**Error:**
```
[ERROR] Lambda failed but no AccessDenied error found in logs
```

**Solution:** The script prints the Lambda response and logs. Common causes are a timeout or a service error unrelated to permissions. Re-run with `--keep` and inspect the function.

### Issue: Max iterations reached
**Error:**
```
[ERROR] Max iterations (20) reached - Lambda still failing
```

**Solution:** IAM propagation can take longer than 10 seconds, which causes repeated duplicates. Re-run the test. To check by hand, run with `--keep` and then:
```bash
aws lambda invoke \
  --function-name IamAutopilotTestFunction \
  --region us-west-2 \
  --log-type Tail \
  /tmp/lambda-response.json \
  | jq -r '.LogResult' | base64 --decode
```

### Issue: CloudFormation stack deletion timeout
**Warning:**
```
[WARN] Stack deletion wait failed or timed out
```

**Solution:** Check the stack status:
```bash
aws cloudformation describe-stacks \
  --stack-name iam-autopilot-integration-test \
  --region us-west-2
```

If the stack is stuck, delete it again:
```bash
aws cloudformation delete-stack \
  --stack-name iam-autopilot-integration-test \
  --region us-west-2
```

## Test Architecture

### CloudFormation Resources
```
iam-autopilot-integration-test (Stack)
├── TestBucket (S3::Bucket)                  iam-autopilot-test-{AccountId}
├── TestDynamoDBTable (DynamoDB::Table)      iam-autopilot-test-table-{AccountId}
├── TestKMSKey (KMS::Key)
├── TestKMSKeyAlias (KMS::Alias)             alias/iam-autopilot-test-{AccountId}
├── TestSecret (SecretsManager::Secret)      iam-autopilot-test-secret-{AccountId}
├── TestQueue (SQS::Queue)                   iam-autopilot-test-queue-{AccountId}
├── TestTopic (SNS::Topic)                   iam-autopilot-test-topic-{AccountId}
└── TestLambdaFunction (Lambda::Function)    IamAutopilotTestFunction

Outside the stack (one-time setup):
IamAutopilotTestLambdaRole (IAM::Role)
└── ManagedPolicy: AWSLambdaBasicExecutionRole
```

### Lambda Function Logic
The Lambda runs these operations in order and stops at the first failure:

| Service | Operations |
|---------|------------|
| S3 | `s3:PutObject`, `s3:GetObject`, `s3:ListBucket` |
| DynamoDB | `dynamodb:PutItem`, `dynamodb:GetItem`, `dynamodb:Query` |
| KMS | `kms:Encrypt`, `kms:GenerateDataKey` |
| Secrets Manager | `secretsmanager:GetSecretValue`, `secretsmanager:DescribeSecret` |
| SQS | `sqs:SendMessage`, `sqs:ReceiveMessage` |
| SNS | `sns:Publish`, `sns:GetTopicAttributes` |

It returns `statusCode` 200 only when all 14 operations succeed.

### IAM Policy Created by Autopilot
Autopilot writes an inline policy named `IamPolicyAutopilot-IamAutopilotTestLambdaRole` and adds one statement per fix, each with a Sid of the form `IamPolicyAutopilot{Service}{Action}{YYYYMMDD}`. For example:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "IamPolicyAutopilotS3PutObject20260101",
      "Effect": "Allow",
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::iam-autopilot-test-123456789012/test-object.txt"
    }
  ]
}
```

## Running Tests in CI/CD

### GitHub Actions Example
Use OIDC to assume a role that has the [test runner policy](#aws-permissions-for-the-test-runner), rather than long-lived access keys:
```yaml
name: fix-access-denied Integration Test

on:
  workflow_dispatch:

permissions:
  id-token: write
  contents: read

jobs:
  integration-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          submodules: recursive

      - uses: dtolnay/rust-toolchain@stable

      - name: Configure AWS credentials
        uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: ${{ secrets.INTEGRATION_TEST_ROLE_ARN }}
          aws-region: us-west-2

      - name: Build autopilot
        run: cargo build -p iam-policy-autopilot-cli --release

      - name: Run integration test
        run: |
          cd iam-policy-autopilot-cli/tests/integration
          ./run-integration-test.sh
```

## Cost Considerations

A run makes a few dozen API calls and keeps resources for minutes, so the cost is small. The KMS key and the Secrets Manager secret are billed per resource, prorated, and are not covered by the free tier. Deleting the stack schedules the KMS key for deletion (default waiting period: 30 days). See [AWS KMS pricing](https://aws.amazon.com/kms/pricing/) and [AWS Secrets Manager pricing](https://aws.amazon.com/secrets-manager/pricing/).

## Security Best Practices

1. **Use a dedicated test account.** The test creates and deletes resources and changes the inline policies of the test role.
2. **Use the scoped runner policy above** instead of broad service or administrator access.
3. **Use short-lived credentials** (for example, OIDC in CI or an assumed role locally).
4. **Enable CloudTrail** to audit API calls made during tests.
5. **Clean up** after runs that used `--keep` or `--no-cleanup`.

## Advanced Usage

### Testing in Other Regions
```bash
./run-integration-test.sh --region us-east-1
./run-integration-test.sh --region eu-west-1
```
The bucket name includes only the account ID, so only one region can hold the stack at a time. Clean up one region before running in another.

### Debugging Failed Tests
```bash
# Keep resources for manual inspection
./run-integration-test.sh --keep

# Inspect resources
aws cloudformation describe-stacks --stack-name iam-autopilot-integration-test
aws lambda get-function --function-name IamAutopilotTestFunction
aws iam get-role-policy --role-name IamAutopilotTestLambdaRole --policy-name IamPolicyAutopilot-IamAutopilotTestLambdaRole

# Clean up when done
./run-integration-test.sh --cleanup
```
Per-iteration logs and responses are written to `/tmp/lambda-logs-<n>.txt` and `/tmp/lambda-response-<n>.json`.

### Custom Test Scenarios
To test other services, add a resource and a `test_<service>_operations` function to `cfn-lambda-test.yaml`, and call it from `lambda_handler`. If the new resource is a new type, add matching statements to the runner policy and raise `MAX_ITERATIONS` in `run-integration-test.sh` if needed.

## Related Documentation
- [Repository README](../../../README.md)
- [AWS CloudFormation Documentation](https://docs.aws.amazon.com/cloudformation/)
- [AWS Lambda Documentation](https://docs.aws.amazon.com/lambda/)
- [Granting a user permissions to pass a role to an AWS service](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)
