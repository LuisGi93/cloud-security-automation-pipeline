from importlib import import_module
from unittest.mock import Mock, patch

import pytest
from botocore.exceptions import ClientError

GROUP_ID = "sg-0123456789abcdef0"


@pytest.fixture
def handler_and_ec2(monkeypatch):
    ec2 = Mock()

    with patch("boto3.client", return_value=ec2):
        handler = import_module("lambdas.sg_remediation.handler")

    monkeypatch.setattr(handler, "ec2", ec2)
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


def test_group_without_tag_is_ignored(handler_and_ec2, event):
    handler, ec2 = handler_and_ec2
    set_security_group(ec2, tags=[])

    result = handler.lambda_handler(event, None)

    assert result == {"status": "not_authorized"}
    ec2.get_paginator.assert_not_called()
    ec2.revoke_security_group_ingress.assert_not_called()


def test_group_with_tag_is_analyzed(handler_and_ec2, event):
    handler, ec2 = handler_and_ec2
    enable_remediation(ec2)
    ec2.get_paginator.return_value.paginate.return_value = [
        {"SecurityGroupRules": []},
    ]

    result = handler.lambda_handler(event, None)

    ec2.get_paginator.assert_called_once()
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


def test_repeated_event_revokes_only_once(handler_and_ec2, event):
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

    assert handler.select_rule_ids_to_revoke([rule]) == ["sgr-bad"]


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

