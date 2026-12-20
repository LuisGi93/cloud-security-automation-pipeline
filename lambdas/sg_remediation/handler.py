import logging

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

ALLOWED_CIDR = "203.0.113.10/32"

ec2_config = Config(
    connect_timeout=3,
    read_timeout=5,
    retries={"max_attempts": 3, "mode": "standard"},
)
ec2 = boto3.client("ec2", config=ec2_config)


def is_allowed_rule(rule):
    """Check whether the rule allows SSH ingress from the approved CIDR."""
    return (
        rule.get("IsEgress") is False
        and rule.get("IpProtocol") == "tcp"
        and rule.get("FromPort") == 22
        and rule.get("ToPort") == 22
        and rule.get("CidrIpv4") == ALLOWED_CIDR
    )


def select_rule_ids_to_revoke(rules):
    """Return the IDs of ingress rules that violate the policy."""
    rules_to_revoke = []
    for rule in rules:
        if rule.get("IsEgress") is True:
            continue
        if not is_allowed_rule(rule):
            rules_to_revoke.append(rule["SecurityGroupRuleId"])

    return rules_to_revoke


def find_rules_to_revoke(group_id):
    """Read all rule pages for the security group and collect IDs to revoke."""
    rules_to_revoke = []

    paginator = ec2.get_paginator("describe_security_group_rules")
    pages = paginator.paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}],
    )

    for page in pages:
        rules_to_revoke.extend(
            select_rule_ids_to_revoke(page["SecurityGroupRules"])
        )

    return rules_to_revoke


def lambda_handler(event, context):
    """Revoke noncompliant ingress rules in security groups enabled for remediation."""
    detail = event.get("detail", {})
    event_name = detail.get("eventName")

    if event_name not in ["AuthorizeSecurityGroupIngress"]:
        return {"status": "ignored"}

    if detail.get("errorCode"):
        return {"status": "ignored"}

    group_id = (detail.get("requestParameters") or {}).get("groupId")
    if not group_id:
        logger.error("Event is missing requestParameters.groupId")
        return {"status": "invalid_event"}

    try:
        response = ec2.describe_security_groups(GroupIds=[group_id])
    except ClientError as error:
        error_code = error.response.get("Error", {}).get("Code")

        if error_code == "InvalidGroup.NotFound":
            logger.warning("Security group not found (group_id=%s)", group_id)
            return {"status": "group_not_found"}

        if error_code == "InvalidGroupId.Malformed":
            logger.warning("Malformed security group ID (group_id=%s)", group_id)
            return {"status": "invalid_event"}

        logger.exception(
            "Failed to describe security group (group_id=%s, error_code=%s)",
            group_id,
            error_code,
        )
        raise

    groups = response.get("SecurityGroups", [])
    if not groups:
        logger.warning("Security group not found (group_id=%s)", group_id)
        return {"status": "group_not_found"}

    security_group = groups[0]
    tags = {tag["Key"]: tag["Value"] for tag in security_group.get("Tags", [])}

    if tags.get("remediation-enabled") != "true":
        return {"status": "not_authorized"}

    rules_to_revoke = find_rules_to_revoke(group_id)
    if not rules_to_revoke:
        return {"status": "no_violations"}

    try:
        ec2.revoke_security_group_ingress(
            GroupId=group_id,
            SecurityGroupRuleIds=rules_to_revoke,
        )
    except (ClientError, BotoCoreError):
        logger.exception(
            "Failed to revoke ingress rules (group_id=%s, rule_ids=%s)",
            group_id,
            rules_to_revoke,
        )
        raise

    logger.info(
        "Revoked ingress rules (group_id=%s, rule_ids=%s)",
        group_id,
        rules_to_revoke,
    )
    return {"status": "revoked", "rule_ids": rules_to_revoke}
