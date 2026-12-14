resource "aws_db_instance" "app" {
  engine              = "postgres"
  instance_class      = "db.t4g.micro"
  username            = "app"
  password            = var.db_password
  publicly_accessible = true
}
