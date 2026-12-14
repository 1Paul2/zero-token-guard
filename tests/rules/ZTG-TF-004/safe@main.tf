resource "aws_db_instance" "app" {
  engine                 = "postgres"
  instance_class         = "db.t4g.micro"
  username               = "app"
  password               = var.db_password
  publicly_accessible    = false
  db_subnet_group_name   = aws_db_subnet_group.private.name
  vpc_security_group_ids = [aws_security_group.db.id]
}
