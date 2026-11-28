variable "name_prefix" {
  type = string
}

variable "sns_topic_arn" {
  type        = string
  description = "ARN of the SNS topic that receives the events"
}
