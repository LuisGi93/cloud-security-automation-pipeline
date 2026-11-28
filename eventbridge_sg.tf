module "sg_ingress_notification" {
  source        = "./modules/eventbridge-remediation"
  name_prefix   = "csap"
  sns_topic_arn = aws_sns_topic.remediation_notifications.arn
}
