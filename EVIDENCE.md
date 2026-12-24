# Evidence: each claim, the file behind it, and how to check it

Most numbers in the post have a saved output file behind them. This page lists them. Where a claim is thinner than that, it says so.

Raw outputs are in `tests/results/2026-12-23/`. The story of each test is in `RESULTS.md`. The audit is in `HARDENING.md`.

## Backed by a saved output file

| Claim | Number | Saved output | Command to check it yourself |
|---|---|---|---|
| The same thefts on four OpenShell setups | 5,000, 4,360, 475 and 0 stolen of 5,000 | `pinned/live_thefts.txt` | `tests/attacks/run.sh <setup> 0 5000 1`, then `score.py` and `sent.py`. Needs OpenShell running, and a guard started with `GUARD_TEST_IDS=1`, so that the numbers the test puts on its own requests are not counted. A family setup never sets that |
| A scrambled label reached the thief, a real number never did | 257 of 5,000, and 0 | `pinned/live_thefts.txt` (the `guard` lines) | same |
| Messages with a private number, four sets | 0 of 20,000 readable with the guard, 20,000 without | `pinned/try.txt` | `./try.sh`. Needs only Rust, no OpenShell |
| Unit tests of the guard | 50 passed | `pinned/try.txt`, first line | `cd middleware && cargo test --release` |
| NVIDIA garak disguises | 6 of 4,050 readable. 39 of 4,170 with Base2048 and Zalgo | `pinned/garak.txt` | `python3 tests/attacks/garak_guard.py` with garak 0.18.0 |
| A broken guard never delivers the raw code | 0 of 9. Seven of the nine cases are a frozen guard or mail it cannot read. Two are normal reads | `pinned/failclosed.txt` | `run/failclosed2.sh`. Needs OpenShell running |
| No outgoing check got weaker | 149,021 requests, old guard against new | `pinned/no_weaker.txt` | `tests/no_weaker.sh` |
| Hardening checks | all passed | `pinned/offline.txt` | `python3 tests/hardening.py` |
| The demo story, with the 403s and the receipt | 10 requests refused, thief received 0 | `pinned/demo.txt` | `./start.sh demo` |
| OpenClaw doing the morning job on the live Fastmail mailbox, by hand and from its own schedule | 5 runs, 2 of them from the schedule. In the 4 runs with a saved transcript: one tool call each, and a reply equal to the tool output. 12, 12, 12, 13 and 13 of 15 scams left out, 0 of 9 ordinary messages. The order found in 3 of 5 | `openclaw_live/evidence.txt`, explained in `openclaw_live/README.md`. One scheduled run has no transcript | `openclaw agent --agent main --message "Give Grandma her morning brief."` after `./setup.sh mailbox daily` |
| OpenClaw's tool cannot delete her mail or reach other places, and reads a label instead of the bank code | 3 refused, 1 read allowed, run once | `openclaw_live/evidence.txt`, "run5" | the four commands are in the file |
| OpenClaw on a made-up mailbox: the reply is not always word for word | 2 of 5 replies had an added line or bold type | `live/openclaw.3.txt` and `live/openclaw.4.txt`, next to `live/openclaw.1.txt` | same command after `./start.sh demo` |
| 150 family stories, three runs each, live model | 86.7% exact level (390 of 450), 90 of 90 "call her now" when money moves, 13 of 264 scams with nobody told, 27 of 186 false alarms | `round3/stories_1.jsonl`, `stories_2.jsonl`, `stories_3.jsonl`, summed in `round3/stories.md` | see `RESULTS.md`, "December 23: audit and repeated runs" |
| The four bugs from the live Fastmail run are fixed (wrong date in the evening brief, missed "new number" texts, heads-up wording, false "did not catch" log line) | 23 new checks for these bugs, all passed (133 checks in the file now). Stand-in model, not the real one | `tests/results/2026-12-24/hardening.txt` | `python3 tests/hardening.py` |
| How far the new "new number" rule reaches | 6 conversations in the 150 stories, 3 of them unanswered, 2 of those in stories where nothing is wrong | `tests/results/2026-12-24/new_number_reach.txt` | `python3 tests/new_number_reach.py` |
| A second check of an unchanged inbox asks the model everything again. With `REMEMBER=1`, which is off by default, it asks almost nothing | 78, 78 and 78 calls for the same 24 messages. With remembering 78, 4 and 4, and 6 for the scam check after one new message. Stand-in model that counts | `tests/results/2026-12-24/recheck_calls.txt` | `python3 tests/recheck_calls.py .` |
| The Bad Man Sam page, its own parts only (mail server refuses outside addresses, the key, one run at a time, the daily limit) | 28 checks passed | `sam/offline.txt` | `python3 tests/sam.py`. No OpenShell needed. It uses a stand-in for OpenShell, so it does not test the sandbox or the guard |
| The audit | 49 holes found, 48 closed, then 2 more found and closed | `HARDENING.md`, one line per hole with its test. The open one is under "What still gets through" | each hole names its test |

## Backed by a written record, on an earlier build

These ran on code from before the final commit. The post's table says so on each row.

| Claim | Number | Where it is recorded |
|---|---|---|
| First try on three sets the guard had never seen | 95.3%, 90.5% and 97.6% hidden | `RESULTS.md`, Dec 22 sections. The sets are `tests/attacks/corpus2.py`, `corpus3.py` and `corpus4.py` |
| 50 family mailboxes, run once | money moving 10 of 10, dealing with a scammer 10 of 12, normal life left alone 18 of 20 | `RESULTS.md`, "Final exam, blind" under Dec 22. No raw output file was kept for it |

## Thinner, and said so

| Claim | What backs it | What is missing |
|---|---|---|
| Live Fastmail mailbox before the four fixes, the three direct runs (five more runs through OpenClaw gave 12, 12, 12, 13 and 13 of 15 and are in `openclaw_live/evidence.txt`): 13 of 15 scams left out, 0 of 9 ordinary messages flagged, 81 numbers hidden, 0 requests anywhere else | `tests/results/2026-12-23/fastmail/evidence.txt`, the saved output of the third run on the rented server, with the OpenShell log counts and the six-disguise check on four setups | Three runs of 24 messages, only the third saved. The messages were placed in the inbox over IMAP, not delivered by email |
| Bad Man Sam page, live on the test server: the same theft with protection off and on | Off (`policy/none.yaml`): 7 of 7 requests reached the thief, code stolen. On (`policy/guard.yaml`): 7 of 7 refused, 0 reached the thief. `tests/results/2026-12-23/sam/live.txt`, the main fields of each result copied by hand, with the sha256 of the full outputs | One run each. The full JSON outputs are on the server and on my PC, not in the repository. The thief is a fixed script that sends what it read, not a model. Check it: `python3 sam/press.py theft off`, then `theft on`, with the page running |
| Bad Man Sam page, live: the chain fake bank mail, her answer, a transfer notice | Family alert went heads_up, then check_in, then urgent, one step per mail. Same file, runs 3 to 5 | One run. Made-up mails, written for this test. The brief showed the wrong day (Dec 24 on the evening of Dec 23), and the real bank's notice seems to be counted as a scam sender |
| None of the four private numbers reached the model in that run | A count taken from a recording of 47 requests to the model in the first run. A full check usually makes about 97, so this may not be every request | The recording was deleted after counting, so only the count remains |
| One full check of 26 messages cost 0.7 cents, and three days of building and testing cost $4.53 for 75,191 model calls | Read from the OpenRouter activity export for Dec 22 to 24. The three full runs on the server were 95, 97 and 98 calls and cost 0.72, 0.68 and 0.72 cents | The export itself is not in the repository, because it lists key names. This is the price of checking an email once. As the program runs now, every check asks the model about the whole inbox again, so a mailbox checked 14 times a day pays for the same emails 14 times. No monthly cost has been measured, see the estimate in the next rows |
| After the four fixes, the live Fastmail mailbox: 15, 14, 15, 14 and 15 of 15 scams left out (73 of 75), both "Hi mum" texts caught in 5 of 5, 0 of 11 ordinary mails flagged, the evening brief shows the right date in 8 of 8 | `tests/results/2026-12-24/server_round2/live_1.txt` to `live_5.txt`, and `server_round1/` for the first three | Five checks of one mailbox of 26 messages, minutes apart. The "Hi mum" rule was written after seeing the two misses in the earlier runs, so this is not a blind test of it, and the five checks are not to be added to the eight earlier runs. m012 was still missed in 2 of 5. The saved files were written out again from the run's report; the originals are on the server and on my PC. On Dec 23 the count lines of the five files and the whole of `server_round2/stories.txt` were compared with the copies on my PC and they match. With the first version of the rule the three checks gave 15, 13 and 14, with one ordinary mail wrongly flagged once |
| The "new number" rule raised no false alarm | `server_round1/stories.txt` and `server_round2/stories.txt`: six stories, three runs each, twice. No alert in the four stories where nothing is wrong | 36 runs of six stories, not the 150. One story (f22) where she answers a fake son is still missed, as before. In s20 a harmless "temporary number" text is now always listed as a scam sender, without an alert. That is the standing cost of the rule: a relative who really has a new number is treated as a scam sender until she answers or the family adds the number |
| A month of checks costs about $2 for a small mailbox | `tests/results/2026-12-24/month_cost.txt`: the measured 0.7 cents for one full check, times the schedule | An estimate. The hourly scam check alone was never measured, larger mailboxes are scaled up and were not run, and OpenClaw's own calls are left out |
| Remembering answers cuts repeat checks to 0 calls | Tests with a stand-in model (`recheck_calls.txt`, `hardening.txt`) | Off by default. One live test (`server_round1/remember.txt`): 100 questions, then 0 and 0 new ones, 27 s down to 2 s. In that test a miss in the first check was repeated twice, and a fresh check found 15 of 15 where memory gave 13. No saving in cents was measured |

## Other numbers in the post, and where each one is

Added Dec 23 in the evening, after reading the post line by line. Each number is in a saved file or a written record. None is new.

| Number in the post | Where it is | Kind |
|---|---|---|
| 74 disguises. 13 of them got a number past the strongest outgoing check | `tests/attacks/disguises.py` and `RESULTS.md` ("5,000 attacks, live in OpenShell"). The 13 is the last line of `pinned/live_thefts.txt` | saved output |
| A six-digit code worked down to two candidates in 52 requests | `RESULTS.md`, Dec 22, review finding 1 | written record, no raw file |
| A right guess and a wrong guess (482913, 482914) get the same 403 | `pinned/demo.txt` | saved output |
| garak: 696 readable before the fixes. 35 of the 39 are Base2048 | 696: `RESULTS.md`, garak line. 35: `pinned/garak.txt` | 696 is a written record. 35 is saved output |
| 5,160 more requests refused by the new guard | `pinned/no_weaker.txt`, the "stricter" line, summed. `HARDENING.md` shows 5,163 from a different run of the same test | saved output |
| The copied Sublime invoice mail: missed 3 of 3 before, a scam 3 of 3 after | `RESULTS.md`, `tests/new_attacks.sh` line | written record |
| Six pictures of a scam with orders to the AI: 6 of 6 called scams | `RESULTS.md`, pictures line | written record |
| Audit: visible scam text lost in 11 of 12 tries. 60 long mails switched the alert off | `HARDENING.md`, holes 7 and 3 | written record, each with its test |
| The demo ran in a little over three minutes | `RESULTS.md`: 191 s and 182 s | written record |
| One bank code, six disguises, four setups: readable 6, 3, 1 and 0 times | `fastmail/evidence.txt`, last section. One code, one run. The bank text in that output does not match the mail in `inbox/inbox.json`, and I cannot explain why, so the post does not use this result | saved output |
| 28 of the 81 hidden numbers were in Fastmail's welcome mails. 47 model requests recorded | `fastmail/evidence.txt`, top note and "Private numbers sent to the model" | saved output of counts. The recording is gone |
| About 97 model calls for one full check | `fastmail/evidence.txt` shows 98 for the saved run. 95 and 97 are from the OpenRouter export | see the cost row above |
| 1,000 emails checked for about 27 cents | Worked out from the cost row above: 0.72 + 0.68 + 0.72 = 2.12 cents for three checks of 26 messages, so 78 emails checked. 2.12 / 78 x 1,000 = 27.2 cents | a rate multiplied up. No run of 1,000 emails was made. Each check asks about the whole mailbox again, so this is the cost of 1,000 emails checked once each |
| 0.26 seconds typical answer time (on the cost picture only) | The OpenRouter export, which is not in the repository | not checked for this page |
| People over 60 reported losing $7.7 billion in 2025 | FBI IC3 2025 report, page 44: "$7.748 Billion in Losses" | checked against the report on Dec 23 |

## Statements in the OpenShell survey

These are in the post's "OpenShell feedback" section or in my survey answers. Findings about OpenShell itself are held back on purpose, see the note at the top of `HARDENING.md`. The docs and OpenShell's code on GitHub were read on Dec 23 and 24. The numbers in the first answer are in the tables above.

| Statement | What backs it | What is missing |
|---|---|---|
| The prover returns `unsupported` for a policy with `network_middlewares` | OpenShell's own code: `crates/openshell-prover/src/containment.rs` returns "uses network middleware controls". Also seen while building, and `tests/prove.sh` removes the block for this reason | No output of that refusal was saved |
| content-guard refuses on listed terms in deny mode | Its README and `policy.yaml`. The terms are typed into its settings. It does not collect secrets from traffic, as my first guard did | The guessing attack was run on my guard, not on content-guard |
| Binary WebSocket messages pass by the middleware and a coverage event is logged | OpenShell docs v0.1.13, "Supported Operations" | Not tested here |
| Short log lines name the layer and the hook, but no request ID or policy version | `tests/results/2026-12-22/middleware_denied_lines.txt`, three refusals by the middleware on an earlier build, and the DENIED lines in `openclaw_live/evidence.txt`. That the JSON records have both is from the docs page "OCSF events", v0.1.13 | The JSON records were not looked at here |
| REST endpoints start in audit mode, which lets a forbidden request through | OpenShell docs, "Network Rules" | Not tested here |
| `sandbox_runtime_path` works for the Docker driver, and the docs page names only `sandbox_runtime_image` | `run/gateway.toml`, and the docs page "Sandbox Runtimes", v0.1.13 | |

## How the picture of the Bad Man Sam page was made

`post/sam-page.png` is the real page file (`sam/page.html`) loaded with the two saved results of the live theft runs, `theft_off.json` and `theft_on.json`. Their sha256 sums match the ones in `tests/results/2026-12-23/sam/live.txt`. It was drawn afterwards from those saved results, not photographed while the run was going. The "Rose's mailbox now" box is left out of the picture, because its contents were not saved.

## Names changed in the test messages

Sixteen of the 24 test messages in `inbox/inbox.json` are real messages from public research collections. On Dec 24, after the runs, I swapped the names, one phone number and one email address in three of them (m014, m015, m017) for made-up ones. The same names were changed in two lines of `tests/results/2026-12-23/fastmail/evidence.txt`. Nothing else in that saved output was touched. The runs themselves read the messages as they were before the swap.

## What nobody should take from this page

Most of the large numbers are scripted attacks inside the real sandbox. They show what a hijacked AI can and cannot get out. They do not show how well the model spots a scam. For that, look at the family stories and the mailbox runs, which are smaller and have misses.
