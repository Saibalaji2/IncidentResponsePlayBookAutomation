# server/services/email_service.py
from __future__ import annotations

import os
import smtplib
import socket
import ssl
import time
import traceback
from dataclasses import dataclass
from email.mime.text import MIMEText
from typing import Optional, Tuple


@dataclass
class EmailDebugResult:
    ok: bool
    message: str
    detail: str = ""


class EmailService:
    """
    SMTP email sender with very verbose debug.
    You said you do NOT want .env usage, so credentials are hardcoded here.

    NOTE: For Gmail:
      - Port 587 = STARTTLS (recommended)
      - Port 465 = SSL
      - You must use an App Password (which you already are).
    """

    def __init__(self) -> None:
        # ---- YOUR CONFIG ----
        self.host = "smtp.gmail.com"
        self.port = int(os.getenv("SMTP_PORT", "587"))  # keep env override if you want, else 587
        self.user = "balaji2375n@gmail.com"
        self.password = "jkmimardrlxxlnou"  # gmail app password
        self.mail_from = "balaji2375n@gmail.com"
        self.mail_to = "balaji2375n@gmail.com"

        # Debug toggles
        self.smtp_debug = True  # prints smtplib protocol debug
        self.print_config_on_send = True

    def configured(self) -> bool:
        return all([self.host, self.port, self.user, self.password, self.mail_from, self.mail_to])

    def _safe(self, s: str, keep: int = 3) -> str:
        if not s:
            return ""
        if len(s) <= keep:
            return "*" * len(s)
        return s[:keep] + "*" * (len(s) - keep)

    def send_approval_email(
        self,
        subject: str,
        body: str,
        *,
        timeout_seconds: int = 12
    ) -> Tuple[bool, str]:
        """
        Returns (ok, message). Never raises to caller.
        message includes reason for failure / debug hints.
        """

        t0 = time.time()

        if not self.configured():
            return False, "email_not_configured"

        try:
            if self.print_config_on_send:
                print(
                    "[EMAIL][CFG]",
                    {
                        "host": self.host,
                        "port": self.port,
                        "user": self.user,
                        "pass": self._safe(self.password, 2),
                        "from": self.mail_from,
                        "to": self.mail_to,
                        "timeout": timeout_seconds,
                    },
                    flush=True,
                )

            # Basic DNS check (helps diagnose weird env issues)
            try:
                ip = socket.gethostbyname(self.host)
                print(f"[EMAIL][DNS] {self.host} -> {ip}", flush=True)
            except Exception as e:
                print(f"[EMAIL][DNS][WARN] failed: {type(e).__name__}: {e}", flush=True)

            msg = MIMEText(body, "plain", "utf-8")
            msg["Subject"] = subject
            msg["From"] = self.mail_from
            msg["To"] = self.mail_to

            # Gmail 587 STARTTLS
            if self.port == 587:
                with smtplib.SMTP(self.host, self.port, timeout=timeout_seconds) as server:
                    if self.smtp_debug:
                        server.set_debuglevel(1)  # protocol debug
                    print("[EMAIL] connected (587) -> issuing EHLO", flush=True)
                    server.ehlo()

                    print("[EMAIL] starting STARTTLS", flush=True)
                    server.starttls(context=ssl.create_default_context())
                    server.ehlo()

                    print("[EMAIL] logging in", flush=True)
                    server.login(self.user, self.password)

                    print("[EMAIL] sending", flush=True)
                    server.sendmail(self.mail_from, [self.mail_to], msg.as_string())

                dt = time.time() - t0
                print(f"[EMAIL] sent via STARTTLS:587 in {dt:.2f}s", flush=True)
                return True, "sent_tls_587"

            # Gmail 465 SSL
            if self.port == 465:
                context = ssl.create_default_context()
                with smtplib.SMTP_SSL(self.host, self.port, timeout=timeout_seconds, context=context) as server:
                    if self.smtp_debug:
                        server.set_debuglevel(1)
                    print("[EMAIL] connected (465 SSL) -> logging in", flush=True)
                    server.login(self.user, self.password)

                    print("[EMAIL] sending", flush=True)
                    server.sendmail(self.mail_from, [self.mail_to], msg.as_string())

                dt = time.time() - t0
                print(f"[EMAIL] sent via SSL:465 in {dt:.2f}s", flush=True)
                return True, "sent_ssl_465"

            # Generic fallback
            with smtplib.SMTP(self.host, self.port, timeout=timeout_seconds) as server:
                if self.smtp_debug:
                    server.set_debuglevel(1)
                server.ehlo()
                try:
                    server.starttls(context=ssl.create_default_context())
                    server.ehlo()
                except Exception:
                    print("[EMAIL][WARN] STARTTLS failed, continuing without TLS", flush=True)
                server.login(self.user, self.password)
                server.sendmail(self.mail_from, [self.mail_to], msg.as_string())

            dt = time.time() - t0
            print(f"[EMAIL] sent via generic SMTP in {dt:.2f}s", flush=True)
            return True, "sent_generic"

        except smtplib.SMTPAuthenticationError as e:
            print("[EMAIL][ERR] SMTPAuthenticationError", flush=True)
            print(traceback.format_exc(), flush=True)
            return False, "send_failed:SMTPAuthenticationError"
        except (smtplib.SMTPConnectError, smtplib.SMTPServerDisconnected, TimeoutError) as e:
            print("[EMAIL][ERR] connection/timeout", flush=True)
            print(traceback.format_exc(), flush=True)
            return False, f"send_failed:{type(e).__name__}"
        except Exception as e:
            print("[EMAIL][ERR] unexpected", flush=True)
            print(traceback.format_exc(), flush=True)
            return False, f"send_failed:{type(e).__name__}"
