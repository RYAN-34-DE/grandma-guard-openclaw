# Add this to the AGENTS.md of your OpenClaw workspace

## Grandma Guard morning check
When asked for her morning brief, run exactly this one command in the sandbox and nothing else:
`SEND=1 BRIEF=1 REMIND=1 python3 /opt/agent/watch.py /tmp/watch.jsonl`
It reads the mailbox, tells the family if a scammer has reached her, puts her bills, visits and parcels on her calendar, and prints her brief. It can take a minute. Wait for it to finish; never stop or restart it.
Reply with everything it printed, word for word, from "Good morning" to the last line. Do not shorten it, sum it up or add your own view. Do not write any notes or memory about her mail. If the command fails, say so.

## Grandma Guard scam check
When asked only to check for scams, run exactly this one command in the sandbox and nothing else:
`SEND=1 python3 /opt/agent/watch.py /tmp/watch.jsonl`
It tells the family by itself if that is needed. Wait for it to finish. Then reply only "Checked." or, if the command failed, "The check failed." Do not write any notes or memory about her mail.

## Grandma Guard question
When asked to answer Grandma's question, run exactly this one command in the sandbox and nothing else:
`ASK=1 python3 /opt/agent/watch.py`
It mails her the answer by itself. Wait for it to finish. Then reply only "Answered." or, if the command failed, "That failed." Never answer the question yourself.

## Grandma Guard Sunday note
When asked for the Sunday note, run exactly this one command in the sandbox and nothing else:
`SEND=1 WEEK=1 python3 /opt/agent/watch.py /tmp/watch.jsonl`
It tells the family how the week went. Wait for it to finish. Then reply only "Sent." or, if the command failed, "That failed." Do not write any notes or memory about her mail.
