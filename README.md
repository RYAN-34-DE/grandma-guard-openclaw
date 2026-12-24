# Grandma Guard

**An OpenClaw helper that reads an older parent's email, gives her a short morning brief, and tells her family when a scammer has reached her. It hides her private numbers before the AI reads the mail.**

[![Her bank sends "Your code is 482913". Her AI reads "Your code is [CODE-bed050]". Click to watch the video.](post/cover.png)](https://youtu.be/kBOVmoZGy_o)

**[▶ Watch the video](https://youtu.be/kBOVmoZGy_o)** · [See the evidence](EVIDENCE.md) · [Try it](#try-it)

## Why I built it

I'm Ry, and I made this for my mom. Every time I went to her house I ended up going through her phone, her bank account and her email, asking what she clicked. My mom is not dumb. These people are just very good at what they do. I got frustrated, I made her feel bad, and she stopped telling me when something went wrong.

I wanted something that just tells me when a scammer gets to her, so I can go over there and spend time with my mom.

## The result

An AI that reads her mail can be tricked by a scam email into sending her bank codes to a thief. So I had a script play a hijacked AI, inside the real OpenShell sandbox, and try 5,000 thefts on each of four setups.

| Setup | Numbers stolen, of 5,000 |
|---|---:|
| No protection | 5,000 |
| Check what goes out, simple | 4,360 |
| Check what goes out, the strongest I could build | 475 |
| **Grandma Guard: hide the numbers before the AI reads** | **0** |

**Don't trust the zero on its own.** I had already fixed the guard against those messages. On three new sets it had never seen, it hid **95.3%, 90.5% and 97.6%** of the numbers on the first try.

## Try it

You need Rust 1.95 or newer and Python 3. No Docker, no API key.

```bash
./try.sh
```

It builds the guard, makes 20,000 messages that each hold a private number, and counts how many an AI could still read. You should see 5,000 without the guard and 0 with it, four times. The first run takes a few minutes. This checks the guard only. It does not start OpenShell or OpenClaw.

**No Rust?** Download [`web/index.html`](web/index.html) and open it in your browser. Paste in an email and see what the AI would be allowed to read. Nothing you paste leaves your computer.

To run all of it, with OpenShell, OpenClaw and a mailbox, see [GUIDE.md](GUIDE.md).

## How it works

- **OpenClaw runs the job.** It starts the brief at 8 every morning and a scam check every hour until 9 PM.
- **OpenShell is the locked room and its door.** The AI's tools work inside. They can only reach the places on a short list, and a thief's website is not on it.
- **Grandma Guard stands at the door.** It swaps private numbers for random labels before the AI reads the mail, and checks what goes out. If it crashes or freezes, OpenShell delivers no mail to the AI.
- **A small NVIDIA model, Nemotron, answers short questions.** Is this a scam? Did she answer it? It picks from fixed lists, so a hijacked AI can't write its own words to her family.
- **The family hears about it when a scammer has reached her,** not for every spam mail.

![Mail passes through the guard into the AI's sandbox, and requests pass through the guard again on the way out. A thief's server is refused.](post/architecture.png)

The rule that hides numbers is in [`middleware/src/hide.rs`](middleware/src/hide.rs). What the AI's sandbox may reach is in [`policy/guard_keys.yaml`](policy/guard_keys.yaml).

## Check my work

- [EVIDENCE.md](EVIDENCE.md): each claim, the file behind it, and how to check it. Where the proof is thin, it says so.
- [RESULTS.md](RESULTS.md): the full test results, including the bad ones.
- [HARDENING.md](HARDENING.md): I had AI attack the whole project. It found 49 holes, and 48 are closed. A second look found two more, both closed.

## What it can't do

- **It's a prototype. Don't rely on it for a real account yet.** I tested it with made-up mailboxes and one live Fastmail test account, not with Gmail, Yahoo, AOL or iCloud.
- **Some numbers can get through.** A code split across two sentences, like "Use 482 first. Then use 913.", is not hidden. Neither is a secret written as a plain word.
- **It misses some scams and raises some false alarms.** In 450 runs of made-up family stories, nobody was told in 13 of the 264 runs with a scam. There was a false alarm in 27 of the 186 without one.
- **It can't hear phone calls.**
- **Her mail, with the numbers hidden, goes to an AI model hosted online.**
- **It needs 64-bit Linux** to run in full.

Testing also turned up some findings about OpenShell itself. I'm holding the details back, because OpenShell asks for security findings to be reported privately.

## Credits

The idea is mine and I ran the project from start to finish. I used AI tools for much of the coding and the tests.

The guard started from NVIDIA's content-guard example (Apache-2.0). It is built on [OpenClaw](https://github.com/openclaw/openclaw) and [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell). Phone alerts use [ntfy](https://ntfy.sh) by Philipp C. Heckel. Pictures are read with Tesseract, ZBar and Poppler. Where the test messages come from is in [data/SOURCES.md](data/SOURCES.md), and the license is in [LICENSE](LICENSE).

Made for the DEV OpenClaw Challenge, Round 2.
