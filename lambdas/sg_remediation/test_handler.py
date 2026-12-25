import json
from importlib import import_module
from unittest.mock import Mock, patch

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError

GROUP_ID = "sg-0123456789abcdef0"


@pytest.fixture
def sns():
    return Mock()


@pytest.fixture
def handler_and_ec2(monkeypatch, sns):
    monkeypatch.setenv("ALLOWED_CIDR", "203.0.113.10/32")
    monkeypatch.setenv("SNS_TOPIC_ARN", "arn:aws:sns:eu-west-1:123456789012:test-remediation")
    ec2 = Mock()

    ec2.revoke_security_group_ingress.return_value = {"Return": True}
    clients = {"ec2": ec2, "sns": sns}
    with patch("boto3.client", side_effect=lambda name, **kwargs: clients[name]):
        handler = import_module("lambdas.sg_remediation.handler")

    monkeypatch.setattr(handler, "ec2", ec2)
    monkeypatch.setattr(handler, "sns", sns)
    return handler, ec2


@pytest.fixture
def event():
    return {
        "detail": {
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {"groupId": GROUP_ID},
        }
    }


def set_security_group(ec2, tags):
    ec2.describe_security_groups.return_value = {
        "SecurityGroups": [{"GroupId": GROUP_ID, "Tags": tags}],
    }


def enable_remediation(ec2):
    set_security_group(ec2, [{"Key": "remediation-enabled", "Value": "true"}])


def ssh_rule(rule_id, cidr, *, egress=False):
    return {
        "SecurityGroupRuleId": rule_id,
        "IsEgress": egress,
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "CidrIpv4": cidr,
    }

def test_group_with_tag_is_analyzed(handler_and_ec2, event,sns):
    handler, ec2 = handler_and_ec2
    enable_remediation(ec2)
    ec2.get_paginator.return_value.paginate.return_value = [
        {"SecurityGroupRules": []},
    ]

    result = handler.lambda_handler(event, None)

    ec2.get_paginator.assert_called_once()
    ec2.revoke_security_group_ingress.assert_not_called()
    sns.publish.assert_not_called()
    assert result == {"status": "no_violations"}


def test_group_with_tag_and_rules_is_analyzed(handler_and_ec2, event):
    handler, ec2 = handler_and_ec2
    enable_remediation(ec2)
    pages = [
        {
            "SecurityGroupRules": [
                ssh_rule("sgr-bad", "0.0.0.0/0"),
                ssh_rule("sgr-egress", "0.0.0.0/0", egress=True),
                ssh_rule("sgr-good", handler.ALLOWED_CIDR),
            ],
        },
    ]
    ec2.get_paginator.return_value.paginate.return_value = pages

    result = handler.lambda_handler(event, None)

    ec2.get_paginator.assert_called_once()
    ec2.revoke_security_group_ingress.assert_called_once_with(
        GroupId=GROUP_ID,
        SecurityGroupRuleIds=["sgr-bad"],
    )
    assert result == {"status": "revoked", "rule_ids": ["sgr-bad"]}


def test_pagination_failure_does_not_revoke_rules(handler_and_ec2, event):
    handler, ec2 = handler_and_ec2
    enable_remediation(ec2)

    first_page = {
        "SecurityGroupRules": [ssh_rule("sgr-bad", "0.0.0.0/0")],
    }
    error = ClientError(
        {"Error": {"Code": "RequestLimitExceeded"}},
        "DescribeSecurityGroupRules",
    )

    def pages_with_error():
        yield first_page
        raise error

    ec2.get_paginator.return_value.paginate.return_value = pages_with_error()

    with pytest.raises(ClientError):
        handler.lambda_handler(event, None)

    ec2.revoke_security_group_ingress.assert_not_called()


def test_group_not_found(handler_and_ec2, event):
    handler, ec2 = handler_and_ec2
    ec2.describe_security_groups.side_effect = ClientError(
        {"Error": {"Code": "InvalidGroup.NotFound"}},
        "DescribeSecurityGroups",
    )

    result = handler.lambda_handler(event, None)

    assert result == {"status": "group_not_found"}
    ec2.revoke_security_group_ingress.assert_not_called()


def test_revoke_failure_is_raised(handler_and_ec2, event):
    handler, ec2 = handler_and_ec2
    enable_remediation(ec2)
    pages = [
        {
            "SecurityGroupRules": [
                ssh_rule("sgr-bad", "0.0.0.0/0"),
                ssh_rule("sgr-egress", "0.0.0.0/0", egress=True),
                ssh_rule("sgr-good", handler.ALLOWED_CIDR),
            ],
        },
    ]
    ec2.get_paginator.return_value.paginate.return_value = pages
    ec2.revoke_security_group_ingress.side_effect = ClientError(
        {"Error": {"Code": "UnauthorizedOperation"}},
        "RevokeSecurityGroupIngress",
    )

    with pytest.raises(ClientError):
        handler.lambda_handler(event, None)

    ec2.revoke_security_group_ingress.assert_called_once_with(
        GroupId=GROUP_ID,
        SecurityGroupRuleIds=["sgr-bad"],
    )


def test_repeated_event_revokes_only_once(handler_and_ec2, event, sns):
    handler, ec2 = handler_and_ec2
    enable_remediation(ec2)
    good = ssh_rule("sgr-good", handler.ALLOWED_CIDR)
    bad = ssh_rule("sgr-bad", "0.0.0.0/0")
    ec2.get_paginator.return_value.paginate.side_effect = [
        [{"SecurityGroupRules": [good, bad]}],
        [{"SecurityGroupRules": [good]}],
    ]

    assert handler.lambda_handler(event, None)["status"] == "revoked"
    assert handler.lambda_handler(event, None)["status"] == "no_violations"
    sns.publish.assert_called_once()
    ec2.revoke_security_group_ingress.assert_called_once_with(
        GroupId=GROUP_ID, SecurityGroupRuleIds=["sgr-bad"]
    )


@pytest.mark.parametrize("changes", [
    {"IpProtocol": "udp"},
    {"FromPort": 21},
    {"ToPort": 23},
    {"CidrIpv4": "203.0.113.11/32"},
])
def test_disallowed_ingress(handler_and_ec2, changes):
    handler, _ = handler_and_ec2
    rule = ssh_rule("sgr-bad", handler.ALLOWED_CIDR)
    rule.update(changes)

    assert handler.select_rules_to_revoke([rule]) == [rule]


def test_revoke_across_pages(handler_and_ec2, event):
    handler, ec2 = handler_and_ec2
    enable_remediation(ec2)
    ec2.get_paginator.return_value.paginate.return_value = [
        {"SecurityGroupRules": [ssh_rule("sgr-a", "0.0.0.0/0")]},
        {"SecurityGroupRules": [ssh_rule("sgr-b", "203.0.113.11/32")]},
    ]

    handler.lambda_handler(event, None)

    ec2.revoke_security_group_ingress.assert_called_once_with(
        GroupId=GROUP_ID, SecurityGroupRuleIds=["sgr-a", "sgr-b"]
    )


def test_unrelated_event_is_ignored(handler_and_ec2, event):
    handler, ec2 = handler_and_ec2
    event["detail"]["eventName"] = "RevokeSecurityGroupIngress"

    result = handler.lambda_handler(event, None)

    assert result == {"status": "ignored"}
    assert ec2.mock_calls == []


def test_failed_authorization_is_ignored(handler_and_ec2, event):
    handler, ec2 = handler_and_ec2
    event["detail"]["errorCode"] = "Client.UnauthorizedOperation"

    result = handler.lambda_handler(event, None)

    assert result == {"status": "ignored"}
    assert ec2.mock_calls == []


def test_missing_group_id_is_invalid(handler_and_ec2, event):
    handler, ec2 = handler_and_ec2
    del event["detail"]["requestParameters"]["groupId"]

    result = handler.lambda_handler(event, None)

    assert result == {"status": "invalid_event"}
    assert ec2.mock_calls == []


def test_malformed_group_id_is_invalid(handler_and_ec2, event):
    handler, ec2 = handler_and_ec2
    event["detail"]["requestParameters"]["groupId"] = "invalid-id"
    ec2.describe_security_groups.side_effect = ClientError(
        {"Error": {"Code": "InvalidGroupId.Malformed"}},
        "DescribeSecurityGroups",
    )

    result = handler.lambda_handler(event, None)

    assert result == {"status": "invalid_event"}
    ec2.describe_security_groups.assert_called_once_with(GroupIds=["invalid-id"])
    ec2.get_paginator.assert_not_called()
    ec2.revoke_security_group_ingress.assert_not_called()


def prepare_violations(ec2):
    enable_remediation(ec2)
    rule = ssh_rule("sgr-a", "0.0.0.0/0")
    rule.update(Description="private", Tags=[{"Key": "owner", "Value": "private"}])
    other = {"SecurityGroupRuleId": "sgr-b", "IsEgress": False,
             "IpProtocol": "-1", "CidrIpv6": "::/0"}
    ec2.get_paginator.return_value.paginate.return_value = [
        {"SecurityGroupRules": [rule, other]}
    ]


def test_notification_reports_all_violations_without_metadata(handler_and_ec2, event, sns):
    handler, ec2 = handler_and_ec2
    prepare_violations(ec2)
    event.update(account="123456789012", region="eu-west-1")
    event["detail"].update(
        userIdentity={"arn": "test-actor"}, eventID="test-id", userAgent="aws-cli",
        sourceIPAddress="203.0.113.25", eventTime="2026-12-24T13:00:00Z",
    )
    handler.lambda_handler(event, None)
    sns.publish.assert_called_once()
    args = sns.publish.call_args.kwargs
    assert args["TopicArn"] == handler.SNS_TOPIC_ARN
    assert args["Subject"].endswith("REVOKED")
    assert "private" not in args["Message"]
    msg = json.loads(args["Message"])
    assert msg["trigger"] == {
        "event_name": "AuthorizeSecurityGroupIngress", "actor_arn": "test-actor",
        "account_id": "123456789012", "region": "eu-west-1",
        "cloudtrail_event_id": "test-id", "user_agent": "aws-cli",
        "source_ip": "203.0.113.25", "event_time": "2026-12-24T13:00:00Z",
    }
    result = msg["remediation"]
    assert result["status"] == "revoked"
    assert result["group_id"] == GROUP_ID
    assert "error_code" not in result
    assert result["violation_count"] == 2
    assert [r["rule_id"] for r in result["rules"]] == ["sgr-a", "sgr-b"]
    assert result["rules"][1]["from_port"] is None


@pytest.mark.parametrize("fields, kind, value", [
    ({"CidrIpv4": "0.0.0.0/0"}, "ipv4", "0.0.0.0/0"),
    ({"CidrIpv6": "::/0"}, "ipv6", "::/0"),
    ({"PrefixListId": "pl-123"}, "prefix_list", "pl-123"),
    ({"ReferencedGroupInfo": {"GroupId": "sg-123"}}, "security_group", "sg-123"),
    ({}, "unknown", None),
])
def test_rule_source(handler_and_ec2, fields, kind, value):
    handler, _ = handler_and_ec2
    formatted = handler.format_rule({"SecurityGroupRuleId": "sgr-a", **fields})
    assert formatted["source_type"] == kind
    assert formatted["source"] == value


@pytest.mark.parametrize("error, code", [
    (ClientError({"Error": {"Code": "UnauthorizedOperation"}},
                 "RevokeSecurityGroupIngress"), "UnauthorizedOperation"),
    (ReadTimeoutError(endpoint_url="https://ec2.example"), "ReadTimeoutError"),
])
def test_failure_notification_preserves_ec2_error(handler_and_ec2, event, sns, error, code):
    handler, ec2 = handler_and_ec2
    prepare_violations(ec2)
    ec2.revoke_security_group_ingress.side_effect = error
    with pytest.raises(type(error)) as caught:
        handler.lambda_handler(event, None)
    assert caught.value is error
    sns.publish.assert_called_once()
    args = sns.publish.call_args.kwargs
    assert args["Subject"].endswith("FAILED")
    result = json.loads(args["Message"])["remediation"]
    assert result["error_code"] == code
    assert result["status"] == "failed"


@pytest.mark.parametrize("response", [{"Return": False}, {}])
def test_unexpected_response(handler_and_ec2, event, sns, response):
    handler, ec2 = handler_and_ec2
    prepare_violations(ec2)
    ec2.revoke_security_group_ingress.return_value = response
    with pytest.raises(RuntimeError):
        handler.lambda_handler(event, None)
    result = json.loads(sns.publish.call_args.kwargs["Message"])["remediation"]
    assert result["error_code"] == "UnexpectedResponse"
    assert result["status"] == "failed"


def test_sns_failure_after_success(handler_and_ec2, event, sns, caplog):
    handler, ec2 = handler_and_ec2
    prepare_violations(ec2)
    sns.publish.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "Publish")
    assert handler.lambda_handler(event, None)["status"] == "revoked"
    assert "SNS publish failed" in caplog.text
    ec2.revoke_security_group_ingress.assert_called_once()


def test_sns_timeout_does_not_hide_ec2_error(handler_and_ec2, event, sns, caplog):
    handler, ec2 = handler_and_ec2
    prepare_violations(ec2)
    error = ClientError({"Error": {"Code": "UnauthorizedOperation"}},
                        "RevokeSecurityGroupIngress")
    ec2.revoke_security_group_ingress.side_effect = error
    sns.publish.side_effect = ReadTimeoutError(endpoint_url="https://sns.example")
    with pytest.raises(ClientError) as caught:
        handler.lambda_handler(event, None)
    assert caught.value is error
    assert "SNS publish failed" in caplog.text


def test_group_without_tag_is_ignored(handler_and_ec2, event, sns):
    handler, ec2 = handler_and_ec2
    set_security_group(ec2, tags=[])

    result = handler.lambda_handler(event, None)

    assert result == {"status": "not_authorized"}
    ec2.get_paginator.assert_not_called()
    ec2.revoke_security_group_ingress.assert_not_called()
    sns.publish.assert_not_called()

