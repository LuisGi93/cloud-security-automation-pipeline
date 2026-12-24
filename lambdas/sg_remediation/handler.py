import json
import logging
import os
from datetime import datetime, timezone

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

ALLOWED_CIDR = os.environ["ALLOWED_CIDR"]
SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]

ec2_config = Config(
    connect_timeout=3,
    read_timeout=5,
    retries={"max_attempts": 3, "mode": "standard"},
)
ec2 = boto3.client("ec2", config=ec2_config)
sns = boto3.client(
    "sns", config=Config(connect_timeout=2, read_timeout=3, retries={"total_max_attempts": 2})
)


def format_rule(rule):
    """Include only network fields in the notification."""
    if rule.get("CidrIpv4"):
        source_type, source = "ipv4", rule["CidrIpv4"]
    elif rule.get("CidrIpv6"):
        source_type, source = "ipv6", rule["CidrIpv6"]
    elif rule.get("PrefixListId"):
        source_type, source = "prefix_list", rule["PrefixListId"]
    elif rule.get("ReferencedGroupInfo"):
        source_type = "security_group"
        source = rule["ReferencedGroupInfo"].get("GroupId")
    else:
        source_type, source = "unknown", None

    return {
        "rule_id": rule["SecurityGroupRuleId"],
        "protocol": rule.get("IpProtocol"),
        "from_port": rule.get("FromPort"),
        "to_port": rule.get("ToPort"),
        "source_type": source_type,
        "source": source,
    }


def publish_notification(event, group_id, rules, status, error_code=None):
    """Publish remediation results to SNS and log notification failures."""
    detail = event.get("detail") or {}
    identity = detail.get("userIdentity") or {}
    sns_message = {
        "trigger": {
            "event_time": detail.get("eventTime"),
            "event_name": detail.get("eventName"),
            "cloudtrail_event_id": detail.get("eventID"),
            "account_id": event.get("account"),
            "region": event.get("region"),
            "actor_arn": identity.get("arn"),
            "source_ip": detail.get("sourceIPAddress"),
            "user_agent": detail.get("userAgent"),
        },
        "remediation": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "group_id": group_id,
            "status": status,
            "violation_count": len(rules),
            "rules": [format_rule(rule) for rule in rules],
        },
    }
    if status == "failed":
        sns_message["remediation"]["error_code"] = error_code

    try:
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Message=json.dumps(sns_message),
            Subject=f"[AWS Security] SG ingress remediation - {status.upper()}",
        )
    except (ClientError, BotoCoreError):
        logger.exception(
            "SNS publish failed (group_id=%s, remediation_status=%s)", group_id, status
        )


def is_allowed_rule(rule):
    """Check whether the rule allows SSH ingress from the approved CIDR."""
    return (
        rule.get("IsEgress") is False
        and rule.get("IpProtocol") == "tcp"
        and rule.get("FromPort") == 22
        and rule.get("ToPort") == 22
        and rule.get("CidrIpv4") == ALLOWED_CIDR
    )


def select_rules_to_revoke(rules):
    """Return ingress rules that violate the policy."""
    rules_to_revoke = []
    for rule in rules:
        if rule.get("IsEgress") is True:
            continue
        if not is_allowed_rule(rule):
            rules_to_revoke.append(rule)

    return rules_to_revoke


def find_rules_to_revoke(group_id):
    """Read all rule pages for the security group and collect rules to revoke."""
    rules_to_revoke = []

    paginator = ec2.get_paginator("describe_security_group_rules")
    pages = paginator.paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}],
    )

    for page in pages:
        rules_to_revoke.extend(
            select_rules_to_revoke(page["SecurityGroupRules"])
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

    rule_ids = [rule["SecurityGroupRuleId"] for rule in rules_to_revoke]
    try:
        result = ec2.revoke_security_group_ingress(
            GroupId=group_id,
            SecurityGroupRuleIds=rule_ids,
        )
    except (ClientError, BotoCoreError) as error:
        error_code = type(error).__name__
        if isinstance(error, ClientError):
            error_code = error.response.get("Error", {}).get("Code") or error_code
        logger.exception(
            "Revocation failed (group_id=%s, rule_ids=%s, error_code=%s)",
            group_id, rule_ids, error_code,
        )
        publish_notification(event, group_id, rules_to_revoke, "failed", error_code)
        raise

    if result.get("Return") is not True:
        logger.error("Unexpected revocation response (group_id=%s)", group_id)
        publish_notification(event, group_id, rules_to_revoke, "failed", "UnexpectedResponse")
        raise RuntimeError("EC2 did not confirm security group rule revocation")

    confirmed_ids = [
        rule.get("SecurityGroupRuleId")
        for rule in result.get("RevokedSecurityGroupRules", [])
    ]
    logger.info(
        "EC2 revocation succeeded (group_id=%s, requested_ids=%s, confirmed_ids=%s)",
        group_id, rule_ids, confirmed_ids,
    )
    publish_notification(event, group_id, rules_to_revoke, "revoked")
    return {"status": "revoked", "rule_ids": rule_ids}

