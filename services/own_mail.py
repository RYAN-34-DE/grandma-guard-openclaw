"""Mail that Grandma Guard sends. Each one is signed, so the bridge can skip it on the next check. A scammer cannot
sign a mail, so writing "sent by Grandma Guard" does not hide it from the check."""
import email.message, email.utils, hashlib, hmac, smtplib, ssl
from pathlib import Path

KEY, HEADER = Path(__file__).resolve().parent.parent / "run/tokens/mail", "X-Grandma-Guard"


def sign(text):
    # Mail services change line ends and trailing spaces, so only the words are signed.
    return hmac.new(KEY.read_bytes().strip(), " ".join(text.split()).encode(), hashlib.sha256).hexdigest()


def is_ours(header, text):
    return bool(header) and hmac.compare_digest(str(header).strip().encode(), sign(text).encode())


def send(c, to, subject, text):
    """c: {"host", "user", "password_file"}. Raises OSError if it was not sent."""
    m = email.message.EmailMessage()
    m["From"], m["To"], m["Subject"] = c["user"], ", ".join(to), subject
    m["Date"], m["Message-ID"] = email.utils.formatdate(), email.utils.make_msgid(domain="grandma-guard.invalid")
    m[HEADER] = sign(text)
    m.set_content(text)
    with smtplib.SMTP_SSL(c["host"], c.get("port", 465), timeout=20, context=ssl.create_default_context()) as s:
        s.login(c["user"], Path(c["password_file"]).expanduser().read_text().strip())
        s.send_message(m)
