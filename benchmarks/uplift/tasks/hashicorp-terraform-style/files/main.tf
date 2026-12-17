variable "Region" {
	default = "us-east-1"
}
variable "names" {}

provider "aws" {
	region = var.Region
}

resource "aws_instance" "webAPI-aws-instance" {
	instance_type = "t3.micro"
	ami = "ami-0abcdef1234567890"
	tags = { Name = "web" }
	lifecycle {
		create_before_destroy = true
	}
	count = 2
}

resource "aws_security_group" "web_security_groups" {
	name = "web"
}

output "IP" { value = aws_instance.webAPI-aws-instance[0].public_ip }
