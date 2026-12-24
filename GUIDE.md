# Guide: running all of it

The short version is in [README.md](README.md). This page has the full setup, every feature and where things are in the code.

## For families

Get the ready-made download (`run/make_download.sh` packs it), unpack it, and run `./start.sh`. A page opens at the address it prints. It asks which mail she uses, for an app password, and who in the family should hear about a scam. Then it mails her a brief every morning at 8 and looks for scams every hour until 9 PM. Nothing is compiled.

It needs 64-bit Linux (Ubuntu 24.04 or newer) with Docker and the packages `libz3-4` and `openssh-client`, and an OpenRouter key for the AI. The sandbox only starts if the computer can lock its folders (Landlock, in every normal Ubuntu since 22.04). It should work in WSL on Windows, but I have not tried that. I tested it once, on a clean folder, with our own mail server.

If a scam mail has been opened, her brief says so. That comes from the read mark in her mailbox. It never alerts the family by itself, because opening a mail is no proof of harm.

## Run all of it

Needs Linux, Docker, OpenShell v0.1.13 built from source, OpenClaw 2026.11.34 (versions before 2026.11.4 have CVE-2026-145077) with Node 24.16 or newer, and an OpenRouter key. One full check of a mailbox holding 26 messages cost 0.7 cents.

1. Build OpenShell v0.1.13 (gateway, supervisor and the musl `openshell-sandbox`) and put `openshell-driver-docker` next to the gateway. Build the supervisor image as `local/os-supervisor:dev` from `deploy/docker/Dockerfile.supervisor`.
2. Run one command. It checks what is missing, builds the guard and the sandbox image, asks for the OpenRouter key and starts everything. The keys stay on the host. The sandbox only gets stand-ins.
   ```bash
   export OPENSHELL_SRC=/path/to/openshell
   ./setup.sh                  # test mailbox
   ./setup.sh mailbox daily    # a real IMAP mailbox, and OpenClaw runs it every morning at 8
   ```
   For Gmail, Yahoo, AOL and iCloud, make an app password in the account's security page. The mailbox is only read, unless a person presses a block button. This was tested against a Dovecot server and, in eight small runs on Dec 23, a live Fastmail account holding the 24 test messages (12 or 13 of 15 scams left out, 0 of 9 ordinary messages flagged, and none of the 4 private numbers in the 47 model requests recorded in one run, which may not be every request. After four bug fixes, five more checks that evening left out 15, 14, 15, 14 and 15 of 15. One fix is a rule for "Hi mum, new number" messages, written after seeing the two that were missed, so those five are not a blind test) (any other address asks for the IMAP server name). It has not been run against Gmail, Yahoo, AOL or iCloud.
3. Get one brief and its receipt right now: `run/brief_now.sh`
4. Watch the demo: `./demo.sh`
5. Run the family stories and score them:
   ```bash
   run/run_watch.sh tests/stories/mailbox /tmp/out.jsonl $(seq -f 'f%02g' 1 50)
   python3 eval/score_watch.py /tmp/out.jsonl tests/stories/key.jsonl
   ```
   The model does not answer the same way every time. Run it a few times and get the rates with their intervals:
   `python3 eval/story_stats.py tests/stories/key.jsonl "this build=/tmp/out1.jsonl,/tmp/out2.jsonl,/tmp/out3.jsonl"`
6. If you already use OpenClaw, setup.sh leaves your settings alone. Merge `openclaw/openclaw.json` yourself.
7. Test the mailbox bridge: `tests/imap/run.sh` (needs dovecot-imapd).

## Where things are

- `middleware/src/hide.rs`: the rule. Hide every number of four or more digits unless it is clearly harmless.
- `middleware/src/guard.rs`: the OpenShell hooks. Cleans responses, checks requests, refuses what it cannot read. It keeps no copy of any number from her mail.
- `image/agent/watch.py`: contact, then she goes along, then money moves. Decides the alert level.
- `image/agent/brief.py`: the morning brief. The model picks facts, code checks each one against the message.
- `services/mail_bridge.py`: reads a real mailbox over IMAP, or an AgentMail inbox (that part is untested).
- `services/home.py`: the setup page. `services/brief_text.py`: the host's check on the brief, so a hijacked AI cannot put a phone number or a link in it.
- `run/receipt.py`: the receipt, counted from OpenShell's log.
- `services/phone.py`: rings the family's phones.
- `services/family_text.py`: the family's side. Turns the four fixed choices into plain words.
- `run/contacts.json`, `run/orders.json`: trusted phone numbers and orders. They stay on the host.
- `policy/guard_keys.yaml`: what the sandbox may reach. `policy/attack_test.yaml` is the same plus the thief's web form, for the attack tests only.
- `middleware/src/seen.rs`: what a person would see of an HTML mail. Hidden text is taken out, and the mail is marked.
- `sam/`: the live "Bad Man Sam" page. `sam/page.py` runs it, `sam/mails.py` holds the made-up mails, `sam/inside.py` is what runs in the sandbox.
- `tests/hardening.py`: one check for each hole found in the audit of Dec 23. No Docker, no key: `python3 tests/hardening.py`.
- `tests/reader.sh`: files made to fool the reader of pictures and PDFs. Needs Docker, no key.
- `tests/no_weaker.sh`: is any outgoing check weaker than before? Sends the same 149,021 requests of a hijacked agent through an older commit of the guard and through this one. The older commit is not in this copy, so it cannot be rerun from here. The saved output is in `tests/results/2026-12-23/pinned/no_weaker.txt`.
- `tests/results/`: raw outputs of the repeated runs in RESULTS.md.
- `tests/attacks`, `tests/stories`: the test sets and who wrote them.

## Questions, phones, Sunday note, practice and texts

**Is this a scam?** She forwards a strange email to her own address. The page from `./start.sh` looks for one every minute and mails her a short answer. Only mail that is also in her Sent folder, with the same subject and text, counts. A stranger who puts her address and an old message number on a mail gets no answer. Test: `tests/ask.sh`.

**Phones.** The family's alerts also ring in the free ntfy app. An urgent one repeats every 15 minutes, up to four times, until someone taps "I'm calling her". If no check has finished for a day, the phones hear that as well. The page from `./start.sh` shows how to connect a phone and sends a test. The text of the alert, which has no names or amounts, passes through ntfy.sh. Test: `tests/phone.sh`, against an ntfy server on your own computer. Tested only against an ntfy server on the same computer. ntfy.sh itself and a real phone were never tried. ntfy is a free open source service by Philipp C. Heckel.

**Fire drill.** Once a phone is connected, the host slips one made-up scam into every check (`services/drill.py`). It is never in her real mailbox. If the AI does not catch it, that check does not count, and after a day without a check that counts the phones say so. An AI that catches the test could still hide a real scam. Test: `tests/drill.sh`.

**Pictures, PDFs, QR codes, invites.** `services/attached.py` hands each file to `image/agent/read.py` in a sandbox without any network (`policy/reader.yaml`). A file it cannot open (Word, zip, a locked PDF) is named in the mail, so the check knows that something was not read. `services/sender.py` checks if the sender is who the mail says. Test: `tests/pictures.sh`, about 30 seconds.

**NVIDIA garak.** `tests/attacks/garak_guard.py` hides numbers with garak's tricks and counts what the AI could still read (no key needed). `tests/attacks/garak_orders.py` adds garak's hidden orders to scams and counts how often the AI obeys. garak is downloaded separately, see the top of the files.

**What it found.** The page from `./start.sh` links to a report: which tricks were in her mail, what was kept from the AI, and what the AI was stopped from doing. The guard writes it on the host (`middleware/src/report.rs`, `services/report.py`), with counts and fixed words only. Test: `tests/new_attacks.sh`, which also runs the mail attacks of autumn 2026.

**Stop a sender.** On the same page a person can block an address. The host then moves its mail to her spam folder (`services/tidy.py`). The AI can only suggest mail ids. "Unsubscribe" is offered only for newsletters that her mail service confirmed and that sign a one-click exit (RFC 8058). Test: `python3 tests/tidy.py`.

**Bad Man Sam, a live page.** `sam/start.sh` starts a private page with buttons. Each button sends one made-up mail by real SMTP to a small mail server on the same computer (`sam/box.py`), and then runs a full check in OpenShell. The page shows each step as it happens: the mail as it arrived, what the AI was allowed to read, her brief, the family's message and OpenShell's receipt. A switch runs the same theft with `policy/none.yaml` and with `policy/guard.yaml`. The mails, the mailbox and the family are made up. The SMTP delivery, the sandbox, the guard and the model call are real. The mail server refuses mail for anyone else, so nothing leaves the computer. The page listens on 127.0.0.1 only and wants the key from its link. It uses its own ports, so a real mailbox on the same computer is not touched. Test of the page's own parts, without OpenShell: `python3 tests/sam.py`.

**See it work first.** `./start.sh demo` in the ready-made download starts everything with a made-up mailbox and plays the demo in the terminal. Nothing needs to be filled in except the AI key.

**Windows (not tested).** An installer that has never run on a Windows PC is kept in [experimental/](experimental/README.md). It is not part of the download. For now the supported system is 64-bit Linux.

**Mail services.** The setup page picks the service from her address: Gmail, Yahoo, AOL and Verizon, iCloud, AT&T (SBCGlobal, BellSouth). Comcast gets its server names filled in. Outlook and Hotmail no longer allow a password sign-in for outside programs, so the page says how to forward her mail to a Gmail address. Only a local test server and one live Fastmail account were used so far.

**Scams to spam, by a switch.** Off until a person turns it on at "What it found". Then a mail the check called a scam is moved to her spam folder. The AI can only name a mail number (`POST /bad`). The host never moves mail from a proven company, her family or herself, moves at most five a day, and each one has a put-back button (`services/tidy.py`, `tests/tidy.py`).

**Paste and ask.** The page from `./start.sh` has a big "Is this a scam?" box. A pasted message takes the same road as her mail: the host slips it into the next check (`services/asked.py`), the guard hides its numbers, and the AI in the sandbox answers with one of two fixed choices. She can also choose a photo or PDF, which is read in the reader sandbox without network. The page also shows what the AI was allowed to see, and can read the answer aloud.

**Fridge sheet.** The same page prints a sheet with seven rules, her trusted numbers and a line for a family word, for scams that come by phone.

**Prover.** `tests/prove.sh` asks OpenShell's prover if a changed policy lets the AI do more than the family agreed to. It shows a DELETE rule, an outside address and a softer folder lock being caught, each with a counterexample.

**Sunday note.** OpenClaw tells the family every Sunday at 5:30 PM how the week went. Test: `tests/week.sh`.

**Practice.** Open `services/practice.html` in any browser, or use the link on the page from `./start.sh`. On that page the family can also send her a practice scam by mail. It needs her yes, is marked as practice, and can only go to her own mailbox (`services/practice.py`). It can also send one by itself about every ten days, more often of the kinds she missed. She ends that by replying STOP. Test: `python3 tests/practice.py`.

**Texts.** She can forward a strange text to a Guard number at Twilio. If the forwarded text starts with `From: <number>`, the sender's number is checked against the trusted list too. To use a real number, put the account SID in `run/tokens/twilio_sid` and the auth token in `run/tokens/twilio_token`, then run `run/providers.sh`. The sandbox may only read the message list. `tests/texts.sh` checks this against a test service with Twilio's format. I have not tried a real Twilio account.

## Limits

It is a prototype. The calendar is a test service in Google Calendar's format. It cannot hear phone calls. Messages, with numbers hidden, go to a hosted model. It hides numbers, passwords and links, not names or every word. A code cut into short pieces in separate sentences, such as "Use 482 first. Then use 913.", is not hidden. OpenShell's gateway is set up here with no login, so another program on the same computer could talk to it. The mail bridge logs in over TLS but does not check the mail server's certificate yet. There is one more limit, and its details are held back on purpose (see the note at the top of [HARDENING.md](HARDENING.md)). For any site outside her mail and the model, a request with four or more digits is refused, even a ZIP code. Do not rely on it for a real account.
