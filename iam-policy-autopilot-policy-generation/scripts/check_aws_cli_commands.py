#!/usr/bin/env python3
"""Check aws-cli-custom-commands.json against an installed AWS CLI v2.

Every `aws <service> <command>` in the CLI's completion index must be one of:
  - an API operation of that service (kebab-cased with botocore's xform_name),
  - `wait` or `help`,
  - listed in aws-cli-custom-commands.json (modeled or marked Unmodeled).

A subcommand that has the name of an API operation but that the CLI implements with
its own code (for example `aws emr describe-cluster`) must be listed too, because it
may call more than that one operation.

Usage: check_aws_cli_commands.py <awscli package dir> <aws-cli-custom-commands.json>
"""

import json
import os
import sqlite3
import sys

awscli_dir, table_path = sys.argv[1], sys.argv[2]
# AWS CLI v2 bundles its own botocore as awscli.botocore.
sys.path.insert(0, os.path.dirname(os.path.abspath(awscli_dir)))
import awscli.botocore.session as botocore_session  # noqa: E402
from awscli.botocore import xform_name  # noqa: E402

table = json.load(open(table_path))
aliases, local, custom = (
    table["ServiceAliases"],
    set(table["LocalCommands"]),
    table["Commands"],
)

session = botocore_session.get_session()
services = set(session.get_available_services())
db = sqlite3.connect(f"{awscli_dir}/data/ac.index")

problems = []
top_level = [
    r[0] for r in db.execute("select command from command_table where parent = 'aws'")
]
for command in sorted(top_level):
    if command in local:
        continue
    service = aliases.get(command, command)
    subcommands = [
        r[0]
        for r in db.execute(
            "select command from command_table where parent = ?", (f"aws.{command}",)
        )
    ]
    if service not in services:
        if command not in custom:
            problems.append(
                f"aws {command}: not a service, an alias or a local command"
            )
        operations = set()
    else:
        model = session.get_service_model(service)
        operations = {xform_name(op, "-") for op in model.operation_names}
    for sub in sorted(subcommands):
        if (
            sub in operations
            or sub in ("wait", "help")
            or sub in custom.get(command, {})
        ):
            continue
        problems.append(
            f"aws {command} {sub}: not an operation and not in the custom-command table"
        )

for command, subs in custom.items():
    known = {
        r[0]
        for r in db.execute(
            "select command from command_table where parent = ?", (f"aws.{command}",)
        )
    }
    for sub in subs:
        if sub not in known:
            problems.append(f"aws {command} {sub}: in the table but not in this CLI")

from awscli.clidriver import ServiceCommand, ServiceOperation, create_clidriver  # noqa: E402

for command, cli_command in sorted(create_clidriver()._get_command_table().items()):
    if command in local or not isinstance(cli_command, ServiceCommand):
        continue
    operations = {
        xform_name(op, "-") for op in cli_command._get_service_model().operation_names
    }
    for sub, implementation in sorted(cli_command._get_command_table().items()):
        if (
            sub in operations
            and not isinstance(implementation, ServiceOperation)
            and sub not in custom.get(command, {})
        ):
            problems.append(
                f"aws {command} {sub}: named like an operation but implemented by the CLI; "
                "list the operations it calls"
            )

print("\n".join(problems) or "OK")
sys.exit(1 if problems else 0)
