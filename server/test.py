from server.services.email_service import EmailService

ok, msg = EmailService().send_approval_email(
    "Test Email",
    "This is a test email from SOAR system"
)

print(ok, msg)
