resource "aws_cloudwatch_event_target" "to_sns" {
  rule = aws_cloudwatch_event_rule.sg_ingress_authorized.name
  arn  = var.sns_topic_arn
}

resource "aws_cloudwatch_event_rule" "sg_ingress_authorized" {
  name        = "${var.name_prefix}-sg-ingress-authorized"
  description = "Detects AuthorizeSecurityGroupIngress calls for the security group remediation scenario"
  event_pattern = jsonencode({
    source        = ["aws.ec2"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["AuthorizeSecurityGroupIngress"]
    }
  })
}

resource "aws_sns_topic_policy" "allow_events" {
  arn = var.sns_topic_arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = var.sns_topic_arn
      Condition = { ArnEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.sg_ingress_authorized.arn } }
    }]
  })
}
