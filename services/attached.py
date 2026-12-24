"""What a mail carries besides its words: pictures, PDFs, QR codes and calendar invites. Scammers hide text there because
filters only read the words.

Files are opened in "grandma-reader", an OpenShell sandbox of its own without any network (policy/reader.yaml), never on
this computer. What comes back is plain text. It joins the mail, so the guard hides the numbers in it like everywhere else.
"""
import base64, hashlib, html, re, subprocess, threading, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
O = ["openshell", "--gateway-endpoint", "http://127.0.0.1:18090", "sandbox"]
KINDS = {"image/png": "png", "image/jpeg": "jpeg", "image/jpg": "jpeg", "image/gif": "gif", "image/webp": "webp", "application/pdf": "pdf"}
A_MAIL, AN_HOUR, BIG = 4, 120, 8_000_000
LOCK, SEEN, WHEN = threading.Lock(), {}, []


def reader(*a, **more):
    return subprocess.run([*O, *a], capture_output=True, **more)


def read(kind, data):
    """The words in one file, or None if it could not be read."""
    key = hashlib.sha256(data).hexdigest()
    with LOCK:  # one file at a time
        if key in SEEN:
            return SEEN[key]
        WHEN[:] = [t for t in WHEN if t > time.time() - 3600]
        if len(WHEN) >= AN_HOUR or not data or len(data) > BIG:
            return None
        WHEN.append(time.time())
        run = lambda: reader("exec", "--name", "grandma-reader", "--no-tty", "--timeout", "40", "--", "python3", "/opt/agent/read.py", kind, input=data, timeout=50)
        try:
            r = run()
            if r.returncode:  # not there yet, or an old one that stopped
                reader("delete", "grandma-reader", timeout=30)
                reader("create", "--name", "grandma-reader", "--policy", str(ROOT / "policy/reader.yaml"), "--no-tty", "--detach", "--", "sleep", "infinity", timeout=60)
                r = run()
        except (OSError, subprocess.TimeoutExpired):
            return None
        if r.returncode:
            return None
        SEEN[key] = r.stdout.decode("utf-8", "replace").strip()[:6000]
        return SEEN[key]


# Parts that carry nothing to read: signatures, delivery notes.
HARMLESS = {"application/pgp-signature", "application/pkcs7-signature", "application/x-pkcs7-signature", "message/delivery-status", "message/rfc822", "text/calendar", "text/rfc822-headers", "application/ics"}
BY_NAME = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "gif": "image/gif", "webp": "image/webp", "pdf": "application/pdf", "html": "text/html", "htm": "text/html", "txt": "text/plain"}
ENDINGS = ("doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "rtf", "odt", "txt", "csv", "zip", "rar", "7z", "gz", "iso", "img", "exe", "msi", "js", "vbs", "bat", "cmd", "lnk", "apk", "svg", "eml", "msg", "vcf",
           "mp3", "m4a", "wav", "ogg", "mp4", "mov", "heic", "tif", "tiff", "bmp", "one", "url", "html", "htm", "shtml", "xhtml")


def ending(name):
    """"docx". Only from a fixed list, because the sender chooses the name."""
    end = str(name or "").lower().rpartition(".")[2]
    return end if end in ENDINGS else "unknown kind"


def page(text):
    """The words of a web page."""
    low, out, at = text.lower(), [], 0
    for m in re.finditer(r"<(script|style|template)\b|<!--", low):  # one pass, so a page full of open tags takes no time
        if m.start() >= at:
            end = low.find("-->" if m[0] == "<!--" else f"</{m[1]}", m.end())
            out.append(text[at:m.start()])
            at = (low.find(">", end) + 1 if end >= 0 else 0) or len(text)
    text = " ".join([*out, text[at:]])
    return " ".join(html.unescape(re.sub(r"<[^<>]*>", " ", text)).split())[:6000]


def far_pictures(text):
    """How many pictures the mail loads from the internet, and the words that stand in for them. The pictures are never
    opened: that would tell the sender that she read the mail. Dots that track her do not count."""
    n, words = 0, []
    for tag in re.findall(r"(?is)<img\b(?:[^<>\"']|\"[^<\"]*\"|'[^<']*')*>", text[:1_000_000]):
        get = lambda k: next((a or b or c for a, b, c in re.findall(rf"(?is)\s{k}\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", tag)), "")
        if not re.match(r"\s*(?:https?:)?//", get("src"), re.I) or re.match(r"\s*[0-3](?:px)?\s*$", get("width")) or re.match(r"\s*[0-3](?:px)?\s*$", get("height")):
            continue
        n += 1
        if len(get("alt").split()) >= 3:  # "Logo" says nothing
            words.append(" ".join(html.unescape(get("alt")).split())[:300])
    return n, "\n".join(dict.fromkeys(words))[:2000]


def inside(text):
    """Pictures that are written into the page itself. Some mail programs show them."""
    out = []
    for kind, data in re.findall(r"(?i)\bdata:(image/(?:png|jpe?g|gif|webp));base64,([A-Za-z0-9+/=\s]{300,})", text[:8_000_000]):
        try:
            out.append((kind.lower().replace("jpg", "jpeg"), base64.b64decode("".join(data.split()) + "==")))
        except ValueError:
            pass
    return out


def invite(text):
    """The words of a calendar invite."""
    text = re.sub(r"\r?\n[ \t]", "", text)  # long lines are folded
    get = lambda k: [re.sub(r"\\n", "\n", v, flags=re.I).replace("\\,", ",").replace("\\;", ";") for v in re.findall(rf"(?im)^{k}(?:;[^:\r\n]*)?:(.*?)\r?$", text)]
    out = [f"{name}: {v}" for k, name in (("SUMMARY", "Event"), ("ORGANIZER", "From"), ("LOCATION", "Place"), ("DESCRIPTION", "Text")) for v in get(k)[:3] if v.strip()]
    return "\n".join(out)[:6000]


def words(files, enough):
    """files: [(mime type, bytes)]. enough: the mail has words of its own, so a picture that cannot be read is no reason to
    warn the family. Returns text to add to the mail."""
    out, missed = [], False
    for kind, data in files[:A_MAIL]:
        got = read(KINDS[kind], data)
        missed |= got is None
        if got:
            out.append(f"Words in an attached {'PDF' if kind.endswith('pdf') else 'picture'}:\n{got}")
    if missed:
        out.append("[withheld: a picture or file could not be read]" if not enough else "One picture or file in this mail could not be read.")
    return "\n\n".join(out)
