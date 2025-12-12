# server/services/email_service.py
import os
from pathlib import Path
import smtplib
from email.message import EmailMessage
from string import Template
import urllib.parse
import re

TEMPLATE_PATH = Path(__file__).parent.parent / "templates" / "approve_email.html"

# SMTP static settings (you said you don't use .env)
SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USER = "balaji2375n@gmail.com"
SMTP_PASS = "jkmimardrlxxlnou"
SMTP_FROM = "balaji2375n@gmail.com"

# Use localhost in emailed link (user will copy/paste on server)
APPROVE_HOST = "127.0.0.1"
APPROVE_PORT = 8000


def _render_template_text(host, alert, token):
    """
    Render HTML template supporting:
      - Jinja-style {{ var }}
      - string.Template $var
      - fallback sample HTML
    Returns (html, approve_url).
    """
    if TEMPLATE_PATH.exists():
        tpl_text = TEMPLATE_PATH.read_text(encoding="utf-8")
    else:
        tpl_text = """
        <html>
          <body style="font-family: Arial, sans-serif; font-size: 15px;">
            <h3>SOAR Alert — Approval Required</h3>
            <p><b>Host:</b> $host</p>
            <p><b>Type:</b> $approve_url</p>
            <p><b>Summary:</b> $desc</p>

            <p>
              <a href="$approve_url"
                 style="display:inline-block;padding:12px 18px;background:#007BFF;color:white;text-decoration:none;border-radius:6px;font-size:16px;">
                 YES — Run Playbook
              </a>
            </p>

            <p>If the button doesn't work, copy & paste this URL into a browser on the server machine:</p>
            <p><code>$approve_url</code></p>
          </body>
        </html>
        """

    # prepare values
    vals = {
        "host": host or "UNKNOWN",
        "atype": (alert or {}).get("type", "unknown"),
        "desc": (alert or {}).get("description", (alert or {}).get("evidence", {}).get("msg", "")),
    }

    # build approve url (url-encode token)
    safe_token = urllib.parse.quote_plus(token or "")
    approve_url = f"http://{APPROVE_HOST}:{APPROVE_PORT}/approve?token={safe_token}"
    vals["approve_url"] = approve_url
    vals["token"] = safe_token

    # If template uses Jinja-like {{ var }}, replace those first
    if "{{" in tpl_text and "}}" in tpl_text:
        def jinja_replace(match):
            key = match.group(1).strip()
            return vals.get(key, "")

        html = re.sub(r"\{\{\s*([^}]+)\s*\}\}", lambda m: jinja_replace(m), tpl_text)
    else:
        # fallback to string.Template substitution for $var placeholders
        try:
            html = Template(tpl_text).substitute(vals)
        except Exception:
            # if substitution fails, do a simple replace for known keys as last resort
            html = tpl_text
            for k, v in vals.items():
                html = html.replace(f"${k}", str(v)).replace("{" + k + "}", str(v))

    return html, approve_url


def send_approval_email(to_address: str = None, host: str = None, alert: dict = None, token: str = None):
    """
    Send approval email. Defaults recipient to SMTP_FROM if to_address missing.
    """
    to_addr = to_address or SMTP_FROM

    html, approve_url = _render_template_text(host, alert or {}, token or "")

    msg = EmailMessage()
    msg["Subject"] = f"[SOAR] Approval required for host {host or 'unknown'}"
    msg["From"] = SMTP_FROM
    msg["To"] = to_addr
    msg.set_content("This email contains HTML. If the button doesn't work, copy & paste the URL below into a browser on the server machine.")
    msg.add_alternative(html, subtype="html")

    # helpful logs
    print("[email_service] Sending approval email to:", to_addr)
    print("[email_service] Approval URL (copy/paste into server browser):", approve_url)

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as smtp:
            smtp.ehlo()
            smtp.starttls()
            smtp.ehlo()
            if SMTP_USER and SMTP_PASS:
                smtp.login(SMTP_USER, SMTP_PASS)
            smtp.send_message(msg)
        print("[email_service] Email successfully sent to", to_addr)
        return True
    except Exception as e:
        print("[email_service] ERROR sending email:", repr(e))
        return False
