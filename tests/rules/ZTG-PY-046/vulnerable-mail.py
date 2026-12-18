import smtplib


def send(message, user, password):
    with smtplib.SMTP("smtp.example.com", 587) as server:
        server.login(user, password)
        server.send_message(message)
