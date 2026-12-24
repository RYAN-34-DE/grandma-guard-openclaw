"""What a month of checks costs with today's schedule. An estimate, worked out from one measured number.
usage: python3 tests/month_cost.py"""
# Measured (EVIDENCE.md): one full run, scam check plus brief, on the live mailbox of 26 messages cost 0.72, 0.68 and 0.72 cents
# and made 95, 97 and 98 model calls.
FULL_CENTS, FULL_CALLS, SENDERS = 0.71, 97, 25
# Counted from the code (image/agent/watch.py, brief.py) for that mailbox: 2 questions per sender, 1 more for each of the
# 13 scam senders, 1 to name the kind of scam = 64 for the scam check. 3 brief questions for each of the 12 cleared senders = 36.
SCAM_CALLS, BRIEF_CALLS = 2 * SENDERS + 13 + 1, 3 * 12
# The schedule (setup.sh): brief with scam check at 8 AM, scam check every hour from 9 AM to 9 PM, Sunday note.
PER_DAY_SCAM_ONLY, SUNDAYS = 13, 4.3
per_call = FULL_CENTS / FULL_CALLS
scam = SCAM_CALLS * per_call
print(f"one full run: {FULL_CENTS} cents measured. Scam check alone: about {scam:.2f} cents (estimated, {SCAM_CALLS} of {SCAM_CALLS + BRIEF_CALLS} calls counted from the code)")
def month(senders, rechecks):
    k = senders / SENDERS
    day = k * (FULL_CENTS + rechecks * scam)
    return (day * 30 + k * SUNDAYS * scam) / 100
print("\nA month of 30 days, in dollars. The check reads the last 30 days of mail, and the model is asked per sender.")
print(f"{'senders in 30 days':>20} {'today: every check asks again':>32} {'if each sender were asked once a day':>38}")
for s in (25, 100, 300, 1000):
    print(f"{s:>20} {month(s, PER_DAY_SCAM_ONLY):>32.2f} {month(s, 0):>38.2f}")
print("""
What this leaves out and assumes:
- Every model call is taken to cost the same. Long conversations cost more, short ones less.
- The scam check alone was never measured live. Its share is counted from the code.
- OpenClaw's own model calls to start each job (15 jobs a day) are not in here. They were not measured.
- The rows above 25 senders are the measured mailbox scaled up. No mailbox of that size was run.
- "Asked once a day" is not how the program works today.""")
