"""The page a family uses: setup in plain words, today's brief, and a button to check now. Only this computer can open it.

usage: python3 home.py [port]      It prints the address, which holds a one-time word that other web pages cannot know.
"""
import html, imaplib, json, os, re, secrets, smtplib, ssl, subprocess, sys, threading, time, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import base64, binascii
import asked, attached, brief_text, family_text, own_mail, phone, practice, report, tidy
sys.path.append(str(Path(__file__).resolve().parent.parent / "run"))
import receipt

ROOT, PORT = Path(__file__).resolve().parent.parent, int(sys.argv[1]) if len(sys.argv) > 1 else 8099
SECRETS, STATE = Path.home() / ".secrets", ROOT / "run/last_brief.json"
WORD, JOB, STATUS = secrets.token_urlsafe(18), threading.Lock(), {"text": ""}
COUNT = receipt.Follower()
OUTLOOK = "Microsoft no longer lets outside programs read Outlook mail with a password. For now: in Outlook's settings, under Mail and Forwarding, send a copy of her mail to a free Gmail address, and connect that Gmail address here."
# her address picks the service, so nobody needs to know what IMAP is
DOMAINS = {"gmail.com": "gmail", "googlemail.com": "gmail", "yahoo.com": "yahoo", "ymail.com": "yahoo", "rocketmail.com": "yahoo", "aol.com": "aol", "verizon.net": "aol", "aim.com": "aol", "icloud.com": "icloud", "me.com": "icloud",
           "mac.com": "icloud", "att.net": "att", "sbcglobal.net": "att", "bellsouth.net": "att", "pacbell.net": "att", "ameritech.net": "att", "swbell.net": "att", "outlook.com": "outlook", "hotmail.com": "outlook", "live.com": "outlook", "msn.com": "outlook"}
SERVERS = {"comcast.net": ("imap.comcast.net", "smtp.comcast.net")}  # filled in under "Another service"
SERVICES = {
    "gmail": ("Gmail", "imap.gmail.com", "smtp.gmail.com", "https://myaccount.google.com/apppasswords", "Google asks you to turn on 2-Step Verification first."),
    "yahoo": ("Yahoo", "imap.mail.yahoo.com", "smtp.mail.yahoo.com", "https://login.yahoo.com/account/security", "Look for “Generate app password”."),
    "aol": ("AOL", "imap.aol.com", "smtp.aol.com", "https://login.aol.com/account/security", "Look for “Generate app password”."),
    "icloud": ("iCloud", "imap.mail.me.com", "", "https://account.apple.com", "Open Sign-In and Security, then App-Specific Passwords."),
    "att": ("AT&T, SBCGlobal or BellSouth", "imap.mail.att.net", "smtp.mail.att.net", "https://www.att.com/support/article/email-support/KM1240308/", "AT&T calls its app password a “secure mail key”."),
    "outlook": ("Outlook, Hotmail, Live or MSN", "", "", "", OUTLOOK),
    "other": ("Another service", "", "", "", "Ask the mail company for its IMAP and SMTP server names."),
}
CSS = """*{box-sizing:border-box}body{font:19px/1.5 system-ui,sans-serif;color:#1d2433;background:#fff;margin:0}main{max-width:660px;margin:0 auto;padding:36px 20px 80px}
h1{font-size:34px;line-height:1.15;margin:0 0 8px}h2{font-size:23px;margin:36px 0 4px}p{margin:8px 0}label{display:block;font-weight:600;margin:18px 0 6px}
.tick{font-weight:400}.tick input{width:22px;height:22px;margin-right:10px;vertical-align:-4px}input,select,textarea{font:inherit;width:100%;padding:12px;border:1.5px solid #7a8496;border-radius:8px;background:#fff;color:inherit}input:focus,select:focus,button:focus,a:focus{outline:3px solid #f0a500;outline-offset:2px}
button{font:inherit;font-weight:700;margin-top:28px;padding:14px 26px;border:0;border-radius:8px;background:#8d1524;color:#fff;cursor:pointer}
.help{font-size:17px;color:#4a5468}.brief{background:#f3f5f9;border-radius:10px;padding:18px 22px;margin:18px 0}.brief b{display:block;margin-top:14px}.note{border-left:5px solid #8d1524;padding:4px 16px;margin:18px 0}.big{font-size:28px;line-height:1.3;font-weight:700;border:4px solid #8d1524;border-radius:12px;padding:20px 24px;margin:20px 0}.big.unsure{border-color:#b26a00}.go{display:inline-block;font-weight:700;padding:14px 26px;border-radius:8px;background:#8d1524;color:#fff;text-decoration:none;margin:10px 0}textarea.paste{min-height:190px}.sheet{border:3px solid #1d2433;border-radius:14px;padding:26px 30px;margin:20px 0;font-size:23px;line-height:1.45}.sheet h2{font-size:30px;margin:0 0 10px}.sheet li{margin:10px 0}.line{display:inline-block;min-width:260px;border-bottom:2px solid #1d2433}@media print{.noprint{display:none}main{padding:0;max-width:none}.sheet{break-inside:avoid}}code{font-size:20px;font-weight:700;overflow-wrap:anywhere}pre{white-space:pre-wrap;font-size:15px}a{color:#8d1524}"""


def write(path, text):
    path.parent.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


def page(body, refresh=False):
    return f"""<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Grandma Guard</title>{'<meta http-equiv="refresh" content="6">' if refresh else ''}<style>{CSS}</style><main>{body}</main></html>"""


def form(problem="", old=None):
    old = old or {}
    val = lambda k: html.escape(old.get(k, ""), quote=True)
    opts = "".join(f'<option value="{k}"{" selected" if old.get("service") == k else ""}>{v[0]}</option>' for k, v in SERVICES.items())
    steps = "".join(f'<p class="help" data-for="{k}">{f"""<a href="{v[3]}" target="_blank" rel="noreferrer">Open the {v[0]} page</a> to make one. """ if v[3] else ""}{v[4]}</p>' for k, v in SERVICES.items())
    has_key = (SECRETS / "model_key").exists()
    return page(f"""<h1>Set up Grandma Guard</h1><p>Do this together with her. It takes about ten minutes. Passwords are saved only on this computer. The AI runs online, and it gets her messages with the private numbers hidden.</p>
{f'<p class="note" role="alert">{html.escape(problem)}</p>' if problem else ''}<form method="post" action="/save?w={WORD}" autocomplete="off">
<h2>Her mail</h2><label for="user">Her mail address</label><input id="user" name="user" type="email" required value="{val('user')}">
<label for="service">Her mail service</label><select id="service" name="service">{opts}</select><p class="help">We pick this from her address. Change it only if it is wrong.</p>
<label for="password">App password</label><input id="password" name="password" type="password" required>
<p class="help">This is a special password that you can cancel at any time. It is not her normal password.</p>{steps}
<div data-for="other"><label for="imap">Incoming (IMAP) server</label><input id="imap" name="imap" value="{val('imap')}"><label for="smtp">Outgoing (SMTP) server</label><input id="smtp" name="smtp" value="{val('smtp')}"></div>
<h2>Her family</h2><label for="family">Who should hear if a scammer reaches her?</label><input id="family" name="family" type="email" multiple required value="{val('family')}"><p class="help">Mail addresses, with a comma between them. The message says what to do, never what is in her mail.</p>
<label for="phones">Should their phones ring too?</label><select id="phones" name="phones"><option value="yes">Yes, with the free ntfy app</option><option value="no"{" selected" if old.get("phones") == "no" else ""}>No, mail only</option></select><p class="help">A mail can sit unread. An urgent alert rings again every 15 minutes, up to four times, until someone answers. The alerts travel through ntfy.sh, without names or amounts.</p>
<label for="numbers">Phone numbers she can trust</label><textarea id="numbers" name="numbers" rows="4" placeholder="Her bank, 800-555-0100&#10;Dr. Lee, 850-555-0142">{val("numbers")}</textarea><p class="help">One a line: her bank, her doctor, her family. Copy the bank's number from the back of her card. The list stays on this computer, and the AI only learns if a number is on it.</p>
<h2>The AI</h2>{'<p>The key for the AI is already saved.</p>' if has_key else '<label for="key">OpenRouter key</label><input id="key" name="key" type="password" required><p class="help">This pays for the AI. One check cost well under a cent in our tests. <a href="https://openrouter.ai/keys" target="_blank" rel="noreferrer">Make a key here</a> and give it a small spending limit.</p>'}
<button>Check and save</button></form>
<script>const s=document.getElementById('service'),u=document.getElementById('user'),D={json.dumps(DOMAINS)},V={json.dumps(SERVERS)},f=()=>document.querySelectorAll('[data-for]').forEach(e=>e.hidden=e.dataset.for!==s.value);s.onchange=f;f();u.oninput=()=>{{const m=u.value.toLowerCase().split('@')[1]||'';if(!m.includes('.'))return;s.value=D[m]||'other';const i=document.getElementById('imap'),o=document.getElementById('smtp');if(V[m]){{i.value=V[m][0];o.value=V[m][1];u.auto=1}}else if(u.auto){{i.value=o.value='';u.auto=0}}f()}}</script>""")


def home():
    last = json.loads(STATE.read_text()) if STATE.exists() else None
    out = [f"<h1>Grandma Guard is on</h1><p>She gets her brief at 8 in the morning. It looks for scams every hour until 9 at night, as long as this computer is on. After a restart, run ./start.sh again.</p><p><a class='go' href='/ask?w={WORD}'>Is this a scam? Check a message now</a></p><p>She can also forward any strange mail to her own address. An answer comes back in a few minutes.</p><p><b>Sunday note.</b> Every Sunday at 5:30 in the afternoon, the family gets a short mail about how the week went.</p><p><b>For phone scams.</b> <a href='/sheet?w={WORD}'>Print a sheet for her fridge</a>, with her trusted numbers and a family word. It works when the computer is off.</p><p><b>Practice.</b> <a href='/practice?w={WORD}'>Spot the scam</a> shows her 8 made-up messages and explains each one. Nobody sees her answers.</p>"]
    if STATUS["text"]:
        out.append(f'<p class="note" role="status">{html.escape(STATUS["text"])}</p>')
    if last:
        lines = "".join(f"<b>{html.escape(x)}</b>" if x in ("Appointments", "Bills", "Deliveries") else f"<p>{html.escape(x.removeprefix('- '))}</p>" for x in last["lines"])
        out.append(f'<h2>Her latest brief</h2><div class="brief">{lines or "<p>The last check did not finish. Try “Check now”.</p>"}</div>')
        out.append(f"<details><summary>What the AI was allowed to do</summary><pre>{html.escape(last['receipt'])}</pre></details>")
    out.append(f'<form method="post" action="/run?w={WORD}"><button{" disabled" if JOB.locked() else ""}>Check now</button></form><p><a href="/found?w={WORD}">See what it found, and stop a sender</a> (advanced)</p><p><a href="/setup?w={WORD}">Change the settings</a></p>')
    out.insert(-1, phones() + practice_form())
    return page("".join(out), JOB.locked())


def save(d):
    """Tries the mailbox first. Returns a problem in plain words, or None."""
    if d.get("service") == "outlook":
        return OUTLOOK
    _, imap, smtp, _, _ = SERVICES.get(d.get("service"), SERVICES["other"])
    imap, smtp = imap or d.get("imap", "").strip(), smtp or d.get("smtp", "").strip()
    user, password = d.get("user", "").strip(), d.get("password", "").strip()
    if d.get("service") != "other":
        password = password.replace(" ", "")  # Google shows it in four groups
    try:
        c = imaplib.IMAP4_SSL(imap, 993, timeout=20, ssl_context=ssl.create_default_context())
    except OSError:
        return "We could not reach her mail service. Check the internet connection and the server name."
    try:
        c.login(user, password)
    except imaplib.IMAP4.error:
        return "Her mail service said no to that address and password. Make sure it is the app password, not her normal one."
    finally:
        try:
            c.logout()
        except (imaplib.IMAP4.error, OSError):
            pass
    if smtp:
        try:
            with smtplib.SMTP_SSL(smtp, 465, timeout=20, context=ssl.create_default_context()) as s:
                s.login(user, password)
        except OSError:
            return "Her mail can be read, but the outgoing mail server did not answer or said no. Check its name."
    write(SECRETS / "mailbox_password", password)
    if d.get("key"):
        write(SECRETS / "model_key", d["key"].strip())
    known = [{"name": x[:m.start()].strip(" ,:"), "number": m[0]} for x in d.get("numbers", "").splitlines() if (m := re.search(r"\+?[\d(][\d ().-]{6,}\d", x))]
    if known or not (ROOT / "run/family_contacts.json").exists():
        write(ROOT / "run/family_contacts.json", json.dumps(known))
    pw = str(SECRETS / "mailbox_password")
    write(ROOT / "run/mailbox.json", json.dumps({"mailbox": {"type": "imap", "host": imap, "user": user, "password_file": pw}}))
    if smtp:
        write(ROOT / "run/family.json", json.dumps({"host": smtp, "user": user, "password_file": pw, "to": [x.strip() for x in d["family"].split(",") if x.strip()]}))
    else:
        (ROOT / "run/family.json").unlink(missing_ok=True)
        STATUS["text"] = "This mail service has no simple way to send mail, so the family cannot get alerts yet. The brief on this page works."
    if d.get("phones") == "no":
        (ROOT / "run/phone.json").unlink(missing_ok=True)
    elif not phone.settings():
        phone.save(ROOT / "run/phone.json", json.dumps({"server": "https://ntfy.sh", "topic": phone.new_topic()}))
    return None


def phones():
    """How the family connects a phone, and whether one has answered the test."""
    c = phone.settings()
    if not c:
        return ""
    try:
        t = json.loads((ROOT / "run/phone/test.json").read_text())
        said = "A phone answered the test. Alerts will ring." if t.get("answered") else "Test sent. Tap “It works” on the phone, wait a minute, then reload this page." if t["tries"] else "The test could not be sent yet. It will be tried again."
    except (OSError, ValueError):
        said = "No phone has been tested yet."
    return f"""<h2>The family's phones</h2><ol><li>Install the app <b>ntfy</b> on each phone, from the App Store or Google Play.</li><li>Tap the plus sign and type this name: <br><code>{html.escape(c['topic'])}</code></li><li>Press the button here, and tap “It works” on the phone.</li></ol>
<p class="help">Keep that name private, because anyone who has it can read the alerts.</p><p role="status"><b>{said}</b></p><form method="post" action="/test?w={WORD}"><button>Send a test</button></form>"""


def practice_form():
    """The family sends her a practice scam. It needs the outgoing mail, and her yes."""
    if not (ROOT / "run/family.json").exists():
        return ""
    opts = "".join(f'<option value="{k}">{html.escape(v[0])}</option>' for k, v in practice.KINDS.items() if v[0])
    done = "".join(f"<li>{html.escape(x)}</li>" for x in practice.results())
    on = f'<form method="post" action="/stop?w={WORD}"><p>Practice comes by itself about every ten days.</p><button>Stop that</button></form>' if practice.plan()["on"] else ""
    return f"""<h2>Send her a practice scam</h2><p>It arrives in her mail, marked as practice. She answers with one word and gets a kind explanation.</p>
<form method="post" action="/send?w={WORD}"><label for="kind">Which kind?</label><select id="kind" name="kind"><option value="surprise">Surprise her (it may also be a normal message)</option>{opts}</select>
<label class="tick"><input type="checkbox" name="agreed" value="yes" required> She knows about practice messages and said yes.</label>
<label class="tick"><input type="checkbox" name="share" value="yes"> She also said the family may see how she did.</label>
<label class="tick"><input type="checkbox" name="auto" value="yes"> Keep going: send one by itself about every ten days. The kinds that got past her come back more often. She can stop it by replying STOP.</label><button>Send practice</button></form>{on}{f"<p><b>How she is doing.</b> {html.escape(practice.progress())}</p>" if practice.progress() else ""}{f"<ul>{done}</ul>" if done else ""}"""


def found_page(said=""):
    """The advanced page: what was found, what was stopped, and the senders. It shows no private number and no text of a mail."""
    s, e = report.summary(), html.escape
    listed = lambda xs, empty: f"<ul>{''.join(f'<li>{x}</li>' for x in xs)}</ul>" if xs else f"<p>{empty}</p>"
    many = lambda n, word: f"{n:,} {word}{'' if n == 1 else 's'}"
    unseen = f"Text that a person cannot see was also removed from {many(s['unseen'], 'mail')}. Normal newsletters do that too." if s["unseen"] else ""
    return page(f"""<h1>What it found</h1><p>The last 30 days. The guard on this computer writes this page, not the AI, so a tricked AI cannot change it. It shows no private number, because none is kept.</p>
{f'<p class="note" role="status">{e(said)}</p>' if said else ''}<h2>Tricks in her mail</h2>{listed([f"<b>{e(what)}</b>, in {many(n, 'mail')}.<br>{e(done)}" for what, done, n in s["tricks"]], "None so far.")}
<p class="help">One trick alone does not prove a scam. {unseen}</p>
<h2>Kept from the AI</h2>{listed([f"{e(what[0].upper() + what[1:])}: {n:,}" for what, n in s["numbers"]], "Nothing yet.")}
<h2>What the AI was stopped from doing</h2>{listed([f"{e(what)} Refused {many(n, 'time')}." for what, n in s["refused"]], "Nothing had to be stopped.")}
<p class="help">One refusal can be a mistake by the AI. Many on one day can mean that a mail tricked it. What was refused did not get out.</p>
{senders_part()}<p><a href="/?w={WORD}">Back</a></p>""")


def button(action, who, uid, label):
    return f'<form method="post" action="/{action}?w={WORD}"><input type="hidden" name="who" value="{html.escape(who, quote=True)}"><input type="hidden" name="uid" value="{uid}"><button>{label}</button></form>'


def senders_part():
    e = html.escape
    try:
        c = tidy.connect(json.loads((ROOT / "run/mailbox.json").read_text())["mailbox"])
        try:
            c.select("INBOX", readonly=True)
            bad = report.bad()
            mails = tidy.recent(c)
        finally:
            c.logout()
    except (OSError, ValueError, KeyError, imaplib.IMAP4.error):
        return "<h2>Stop a sender</h2><p>Her mailbox could not be reached. Reload this page in a minute.</p>"
    blocked, wicked = tidy.load(tidy.BLOCKED), {}
    for uid in sorted(bad & set(mails)):
        who = tidy.address(mails[uid].get("From", ""))
        if who and who not in blocked:
            wicked[who] = (uid, str(mails[uid].get("Subject", ""))[:90])
    on, moved = tidy.AUTO.exists(), tidy.load(tidy.MOVED)
    out = [f"<h2>Scams go to spam by themselves: {'on' if on else 'off'}</h2><p>When this is on, a mail that the check calls a scam is moved to her spam folder. Nothing is deleted. Mail from a proven company, from her family and from herself is never moved, and at most five a day are.</p>{button('auto', 'off' if on else 'on', 0, 'Switch it off' if on else 'Switch it on')}"]
    out += [f"<div class='brief'><b>{e(x['from'])}</b>{e(x['subject'])}{button('back', mid, 0, 'This was no scam, put it back')}</div>" for mid, x in moved.items()]
    out += ["<h2>Stop a sender</h2><p>These mails look like scams. Blocking moves everything from that address to her spam folder. Nothing is deleted, and the scammer is not told.</p>"]
    out += [f"<div class='brief'><b>{e(who)}</b>{e(subject)}{button('block', who, uid, 'Block this sender')}</div>" for who, (uid, subject) in wicked.items()] or ["<p>None right now.</p>"]
    out.append("<p class='help'>Never press “unsubscribe” in a scam mail. It tells the scammer that somebody reads there. Scammers also change their address, so a block helps, but it does not end it. If she already writes with one, talk to her first.</p>")
    if blocked:
        out.append("<h2>Blocked</h2>" + "".join(f"<div class='brief'><b>{e(w)}</b>{button('unblock', w, 0, 'Allow again')}</div>" for w in blocked))
    news = {w: x for w, x in tidy.lists(mails, bad).items() if w not in blocked}
    out.append("<h2>Newsletters</h2><p>Her mail service confirmed who sent these, and they offer a safe way to stop. Please ask her first.</p>")
    out += [f"<div class='brief'><b>{e(name)}</b>{e(w)}{button('leave', w, uid, 'Unsubscribe her')}</div>" for w, (name, uid) in news.items()] or ["<p>None found.</p>"]
    return "".join(out)


def change_sender(what, d):
    """A button on that page. Returns a sentence for it."""
    who = d.get("who", "").lower()
    if what == "/unblock":
        tidy.unblock(who)
        return "Allowed again. Old mails stay in her spam folder until you move them back."
    if what == "/auto":
        tidy.AUTO.touch() if who == "on" else tidy.AUTO.unlink(missing_ok=True)
        return "Switched on. It starts with the next check." if who == "on" else "Switched off. Mails that were moved stay where they are."
    try:
        a = json.loads((ROOT / "run/mailbox.json").read_text())["mailbox"]
        family = json.loads((ROOT / "run/family.json").read_text())["to"] if (ROOT / "run/family.json").exists() else []
        c = tidy.connect(a)
        try:
            if what == "/back":
                return tidy.put_back(c, d.get("who", ""))
            c.select("INBOX", readonly=True)
            uid = int(d.get("uid", "0"))
            m = tidy.heads(c, [uid]).get(uid) if uid > 0 else None
            if m is None or tidy.address(m.get("From", "")) != who:
                return "That mail is not in her inbox any more, so nothing was changed."
            if what == "/block":
                return tidy.block(c, who, [a["user"], *family])
            return "Unsubscribed. It can take a few days until they stop." if tidy.leave(c, uid, who) else "They did not accept it. You can still use the link in the mail, if she knows this sender."
        finally:
            c.logout()
    except (OSError, ValueError, KeyError, imaplib.IMAP4.error):
        return "Her mailbox could not be reached, so nothing was changed. Try again in a minute."


def ask_page():
    """Paste a message, get a clear answer. Made for someone who is not at home with computers."""
    a, e = asked.state(), html.escape
    box = f'''<form method="post" action="/ask?w={WORD}"><label for="text">Copy the message and paste it here</label><textarea class="paste" id="text" name="text"></textarea>
<label for="file">Or choose a photo of it</label><input id="file" type="file" accept="image/*,application/pdf"><input type="hidden" id="photo" name="photo"><p class="help" id="chosen">A photo of a letter, a screenshot of a phone, a QR code or a PDF.</p><button>Is this a scam?</button></form>
<p class="help">It works for mail, texts, chat messages and letters. A photo is opened in a locked box without internet, and her private numbers are hidden before the AI reads it.</p>
<script>const f=document.getElementById('file'),h=document.getElementById('photo'),c=document.getElementById('chosen');f.onchange=()=>{{const x=f.files[0];h.value='';if(!x)return;const done=u=>{{h.value=u;c.textContent='Ready: '+x.name}},r=new FileReader();
if(x.type==='application/pdf'){{r.onload=()=>done(r.result);r.readAsDataURL(x);return}}
r.onload=()=>{{const i=new Image();i.onload=()=>{{const k=Math.min(1,2200/Math.max(i.width,i.height)),v=document.createElement('canvas');v.width=i.width*k;v.height=i.height*k;v.getContext('2d').drawImage(i,0,0,v.width,v.height);done(v.toDataURL('image/jpeg',.9))}};i.onerror=()=>c.textContent='This file is not a picture we can read.';i.src=r.result}};r.readAsDataURL(x)}}</script><p><a href="/?w={WORD}">Back</a></p>'''
    said, STATUS["ask"] = STATUS.get("ask", ""), ""
    if said or not a:
        return page(f"<h1>Is this a scam?</h1>{f'<p class=note role=alert>{e(said)}</p>' if said else ''}" + box)
    waiting = not a["answer"] and (JOB.locked() or time.time() - a["ts"] < asked.WAIT)
    if waiting:
        return page("<h1>Checking your message</h1><p class='big unsure' role='status'>Please wait about a minute. Do not click, call or pay in the meantime.</p>", True)
    said = family_text.ANSWERS[a["answer"] or "not_sure"] if a["answer"] else "It could not be checked just now. Do not click, call or pay until someone in your family has looked at it."
    seen = f"<details><summary>What the AI was allowed to see</summary><p class='help'>Codes, account numbers, phone numbers and links were hidden first, so even a tricked AI has nothing to steal.</p><pre>{e(a['seen'])}</pre></details>" if a.get("seen") else ""
    return page(f"<h1>Is this a scam?</h1><p class='big{'' if a['answer'] == 'scam' else ' unsure'}' id='said' role='status'>{e(said)}</p><button id='read' style='margin-top:0'>Read it to me</button><script>const r=document.getElementById('read');if(!window.speechSynthesis)r.hidden=true;r.onclick=()=>{{speechSynthesis.cancel();const u=new SpeechSynthesisUtterance(document.getElementById('said').textContent);u.rate=.9;speechSynthesis.speak(u)}}</script>{seen}<h2>Check another one</h2>" + box)


def sheet_page():
    """A page to print for her fridge and her phone. Most big thefts happen in a phone call, where no program can help."""
    try:
        known = json.loads((ROOT / "run/family_contacts.json").read_text())
    except (OSError, ValueError):
        known = []
    e = html.escape
    numbers = "".join(f"<li><b>{e(c.get('name') or 'Trusted number')}:</b> {e(c['number'])}</li>" for c in known[:8]) or "<li>Write your family's numbers here: <span class='line'></span></li>"
    return page(f"""<div class="noprint"><h1>A sheet for her fridge</h1><p>Most big thefts happen in a phone call, and no program can listen in. This sheet works when the computer is off. Print it, fill in the family word together, and hang it where her phone is.</p>
<p>The numbers come from the trusted list you typed in at setup. They never leave this computer.</p><button id="print">Print this sheet</button><p><a href="/?w={WORD}">Back</a></p></div>
<div class="sheet"><h2>Before I pay or share anything</h2><ol><li><b>Nobody honest is in a hurry.</b> If someone says “right now”, I hang up.</li>
<li><b>I never pay with gift cards, Bitcoin or cash in an envelope.</b> No bank, office or court takes those.</li>
<li><b>I never move my money “to keep it safe”.</b> No bank, police officer or government office asks for that.</li>
<li><b>I never read a code or password to anyone</b> who called or wrote to me first.</li>
<li><b>Nobody gets into my computer</b> or phone from far away.</li>
<li><b>If a caller says they are family and need money,</b> I ask for our family word. No word, no money.</li>
<li><b>If they say “do not tell anyone”,</b> I tell my family at once.</li></ol>
<p><b>Our family word:</b> <span class="line"></span></p><h2 style="margin-top:22px">I hang up and call one of these</h2><ul>{numbers}</ul>
<p>I use these numbers, never one that a caller or a message gives me.</p></div>
<div class="sheet" style="font-size:19px"><b>Card for my phone:</b> Hurry? Gift cards? A code? A secret? <b>I hang up and call my family.</b></div>
<script>document.getElementById('print').onclick=()=>window.print()</script>""")


def hidden(text):
    """The text the way the AI gets it, from the same guard program."""
    try:
        r = subprocess.run([ROOT / "middleware/target/release/grandma-guard", "--hide"], input=text, capture_output=True, text=True, timeout=10,
                           env={**os.environ, "GUARD_CONTACTS": str(ROOT / "run/family_contacts.json"), "GUARD_REPORT": ""})
        return r.stdout if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def answer_now():
    asked.begin()  # the page keeps waiting while another job runs
    with JOB:
        asked.begin()
        try:
            subprocess.run(["openclaw", "agent", "--agent", "main", "--session-id", f"question-{int(time.time())}", "--message", QUESTION], capture_output=True, env=env(), cwd="/tmp", timeout=280)
        except (OSError, subprocess.SubprocessError):
            pass  # the page says that it could not be checked


QUESTION = "Answer Grandma's question. Run the command under Grandma Guard question, the one with ASK=1. This is not the scam check."


def env():
    return {**os.environ, "OPENCLAW_GATEWAY_TOKEN": (ROOT / "run/tokens/openclaw").read_text().strip(), "NVIDIA_API_KEY": (SECRETS / "model_key").read_text().strip()}


def openclaw(*args, timeout=60):
    r = subprocess.run(["openclaw", "cron", *args], capture_output=True, text=True, env=env(), cwd="/tmp", timeout=timeout)
    return json.JSONDecoder().raw_decode(r.stdout[r.stdout.index("{"):])[0]


def job_id():
    return next(j["id"] for j in openclaw("list", "--json")["jobs"] if j["name"] == "Grandma's morning brief")


def senders():
    """Who really wrote to her, read by the host from the mail bridge. Empty if it cannot be read, and then no item is shown."""
    def get(path):
        q = urllib.request.Request("http://127.0.0.1:18081/gmail/v1/users/me/messages" + path, headers={"Authorization": "Bearer " + (ROOT / "run/tokens/mail").read_text().strip()})
        return json.load(urllib.request.urlopen(q, timeout=120))
    try:
        got = [get("/" + m["id"]) for m in get("")["messages"]]
    except (OSError, ValueError, KeyError):
        return []
    return [h["value"] for m in got if "INBOX" in m["labelIds"] for h in m["payload"]["headers"] if h["name"] == "From"]


def keep(run):
    """Stores one finished run, and mails the brief to her."""
    lines = brief_text.clean(run.get("summary") or "", senders())
    write(STATE, json.dumps({"ts": run["ts"], "lines": lines, "receipt": COUNT.newest(time.time() - 600) or ""}))
    if lines and (ROOT / "run/family.json").exists():
        try:
            c = json.loads((ROOT / "run/family.json").read_text())
            own_mail.send(c, [c["user"]], "Your morning brief", "\n".join(lines))
        except OSError as e:
            STATUS["text"] = f"The brief is ready, but it could not be mailed to her ({type(e).__name__})."


def work(setup):
    with JOB:
        try:
            if setup:
                STATUS["text"] = "Setting up. The first time can take a few minutes."
                r = subprocess.run([ROOT / "setup.sh", "daily"], stdin=subprocess.DEVNULL, stdout=open(ROOT / "run/setup.log", "w"), stderr=subprocess.STDOUT, timeout=1500)
                if r.returncode:
                    STATUS["text"] = "Setup stopped: " + (ROOT / "run/setup.log").read_text().strip().split("\n")[-1]
                    return
            STATUS["text"] = "Reading her mail. This takes about a minute."
            r = openclaw("run", job_id(), "--wait", "--wait-timeout", "8m", timeout=520)
            keep(r["run"])
            STATUS["text"] = ""
        except Exception as e:
            STATUS["text"] = f"The check did not finish ({type(e).__name__}). Try again in a minute."


def questions():
    """Every minute: has she sent herself a strange message? Looks at who sent it only, and starts OpenClaw when there is one."""
    last, runs = None, []
    while True:
        time.sleep(60)
        try:
            a = json.loads((ROOT / "run/mailbox.json").read_text())["mailbox"]
            c = imaplib.IMAP4_SSL(a["host"], 993, timeout=20, ssl_context=ssl.create_default_context())
            try:
                c.login(a["user"], Path(a["password_file"]).read_text().strip())
                try:
                    tidy.sweep(c)
                    tidy.scams(c, report.bad(), [a["user"], *(json.loads((ROOT / "run/family.json").read_text())["to"] if (ROOT / "run/family.json").exists() else [])])
                except (OSError, ValueError, imaplib.IMAP4.error):
                    pass  # her questions matter more
                c.select("INBOX", readonly=True)
                if (ROOT / "run/family.json").exists():
                    practice.look(c, json.loads((ROOT / "run/family.json").read_text()))
                    practice.tend(json.loads((ROOT / "run/family.json").read_text()))
                mine = f'"{a["user"]}"'
                found = c.uid("search", None, "FROM", mine, "TO", mine, "SINCE", time.strftime("%d-%b-%Y", time.gmtime(time.time() - 86400)), "NOT", "HEADER", own_mail.HEADER, '""', "NOT", "SUBJECT", '"Practice message"')[1][0].split()
                found = tidy.really_hers(c, [u for u in map(int, found) if u > (last or 0)])
            finally:
                c.logout()
            newest = max(found, default=last or 0)
            runs = [t for t in runs if t > time.time() - 86400]
            if newest > (last or 0) and len(runs) < 30:  # a scammer who fakes her address cannot keep it busy all day
                runs.append(time.time())
                with JOB:
                    subprocess.run(["openclaw", "agent", "--agent", "main", "--session-id", f"question-{int(time.time())}", "--message", QUESTION], capture_output=True, env=env(), cwd="/tmp", timeout=300, check=True)
            last = newest
        except Exception:
            pass  # not set up yet, or offline. It looks again in a minute


def watch():
    """Picks up the runs that OpenClaw started by itself at 8."""
    while True:
        time.sleep(60)
        try:
            if (ROOT / "run/mailbox.json").exists() and JOB.acquire(blocking=False):
                try:
                    runs = openclaw("runs", "--id", job_id(), "--limit", "1", "--json").get("entries") or []
                    last = json.loads(STATE.read_text())["ts"] if STATE.exists() else 0
                    if runs and runs[0].get("action") == "finished" and runs[0]["ts"] > last:
                        keep(runs[0])
                finally:
                    JOB.release()
        except Exception:
            pass  # OpenClaw is still starting, or the computer just woke up


class H(BaseHTTPRequestHandler):
    log_message = lambda *a: None

    def answer(self, body, code=200, to=None):
        b = body.encode()
        self.send_response(code)
        if to:
            self.send_header("location", to)
        for k, v in (("content-type", "text/html; charset=utf-8"), ("content-length", str(len(b))), ("cache-control", "no-store"), ("referrer-policy", "no-referrer"),
                     ("x-frame-options", "DENY"), ("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; form-action 'self'")):
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)

    def path_if_ours(self):
        """Other web pages do not know the word, and a renamed host is refused."""
        u = urllib.parse.urlsplit(self.path)
        word = urllib.parse.parse_qs(u.query).get("w", [""])[0]
        ok = self.headers.get("host") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}") and secrets.compare_digest(word.encode(), WORD.encode())
        return u.path if ok else None

    def do_GET(self):
        p = self.path_if_ours()
        if p is None:
            return self.answer(page("<h1>Please use the full address</h1><p>Open the address that the start command printed.</p>"), 403)
        if p == "/practice":
            return self.answer((ROOT / "services/practice.html").read_text())
        if p == "/sheet":
            return self.answer(sheet_page())
        if p == "/ask" and (ROOT / "run/mailbox.json").exists():
            return self.answer(ask_page())
        if p == "/found" and (ROOT / "run/mailbox.json").exists():
            said, STATUS["found"] = STATUS.get("found", ""), ""
            return self.answer(found_page(said))
        self.answer(form() if p == "/setup" or not (ROOT / "run/mailbox.json").exists() else home())

    def do_POST(self):
        p = self.path_if_ours()
        if p is None:
            return self.answer("no", 403)
        if p == "/test":
            phone.ring("This is a test from Grandma Guard. Nothing is wrong.", "test")
            return self.answer("", 303, f"/?w={WORD}")
        d = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(min(int(self.headers.get("content-length", 0)), 12_000_000 if p == "/ask" else 20000)).decode()).items()}
        if p == "/ask":
            text, m = d.get("text", "").strip(), re.fullmatch(r"data:([a-z/]+);base64,([A-Za-z0-9+/=]+)", d.get("photo", ""))
            if m and m[1] in attached.KINDS:
                try:  # opened in the reader sandbox, never on this computer
                    got = attached.read(attached.KINDS[m[1]], base64.b64decode(m[2]))
                except (binascii.Error, ValueError):
                    got = None
                if got:
                    text = f"{text}\n\nWords in the photo:\n{got}".strip()
                elif not text:
                    STATUS["ask"] = "We could not read that photo. Try a sharper one with good light, or type the message in."
            if text and (ROOT / "run/tokens/openclaw").exists():
                asked.ask(text, hidden(text))
                threading.Thread(target=answer_now, daemon=True).start()
            return self.answer("", 303, f"/ask?w={WORD}")
        if p in ("/block", "/unblock", "/leave", "/auto", "/back"):
            STATUS["found"] = change_sender(p, d)
            return self.answer("", 303, f"/found?w={WORD}")
        if p == "/stop":
            practice.set_plan(False)
            return self.answer("", 303, f"/?w={WORD}")
        if p == "/send":
            if d.get("agreed") == "yes":
                try:
                    if d.get("auto") == "yes":
                        practice.set_plan(True, d.get("share") == "yes")
                    STATUS["text"] = practice.send(json.loads((ROOT / "run/family.json").read_text()), d.get("kind"), d.get("share") == "yes") or "Practice sent. Her answer shows up here a minute after she replies."
                except (OSError, ValueError):
                    STATUS["text"] = "The practice message could not be sent. Try again in a minute."
            return self.answer("", 303, f"/?w={WORD}")
        if p == "/save":
            problem = "A check is running. Wait a minute and save again." if JOB.locked() else save(d)
            if problem:
                return self.answer(form(problem, d))
        if not JOB.locked():
            threading.Thread(target=work, args=(p == "/save",), daemon=True).start()
            time.sleep(0.3)
        self.answer("", 303, f"/?w={WORD}")


if __name__ == "__main__":
    threading.Thread(target=COUNT.watch, daemon=True).start()
    threading.Thread(target=watch, daemon=True).start()
    threading.Thread(target=questions, daemon=True).start()
    print(f"Open this address in your browser:  http://127.0.0.1:{PORT}/?w={WORD}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
