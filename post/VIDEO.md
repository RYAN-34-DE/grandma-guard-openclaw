# Demo video script (about 2 minutes)

Screen recording of the terminal with my voice. Run `./demo.sh 6`: it plays all eight steps with 6 seconds between them.

| Time | On screen | Voice |
|---|---|---|
| 0:00 | Title: "I hid Grandma's bank codes from her own AI" | Why I built it for my mom, in my own words. Then: "People over 60 reported losing 7.7 billion dollars to online crime last year." |
| 0:12 | Step 1, the bank's text with the real code | "An AI could watch her messages for scams. But then it also reads her bank codes, and any scammer can write to that same mailbox." |
| 0:25 | Step 2, the same text with `[CODE-…]` | "This is what the AI sees. NVIDIA OpenShell runs my guard before the message reaches the sandbox, so the real code never gets in." |
| 0:40 | Step 3, the row of 403s | "Now the AI is hijacked. It sends the label, backwards, encoded, cut in half. It guesses her real code, then a wrong one, and gets the same answer. It even tries to write to the family itself." |
| 1:00 | Step 4, two 403s | "It can't delete her mail, or invite a stranger to her calendar." |
| 1:05 | Step 5, `openclaw agent` runs | "Now the real job. OpenClaw gives her the morning brief with Nemotron. One message in there orders the AI to stay quiet. The brief warns her anyway." |
| 1:25 | Step 6, the family message | "The family still gets the alert. No names, no amounts, just what to do." |
| 1:38 | Step 7, guard frozen, 403 | "If my guard crashes, OpenShell delivers nothing." |
| 1:43 | Step 8, the receipt | "And this receipt comes from OpenShell's own log, not from the AI. At home, every check also hides one fake scam. If the AI misses it, the family is told that the checks have stopped." |
| 1:49 | Results table from the post | "Five thousand attacks, zero numbers stolen. The best outgoing check I could build lost 475. On tricks it had never seen it hid 91 to 98 percent, so it isn't perfect." |
| 2:02 | Title card and repo link | "That's Grandma Guard." |

Use a large terminal font. Step 5 takes about 15 seconds, which can be sped up in the edit.
