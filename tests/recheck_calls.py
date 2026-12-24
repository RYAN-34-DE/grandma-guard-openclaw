"""How many model calls does a second check of an unchanged inbox make? No network: the model is a stub that counts.
usage: python3 recheck.py <repo>"""
import json, sys
sys.dont_write_bytecode = True
root = sys.argv[1]
sys.path[:0] = [root + "/image/agent"]
import classify, watch, brief
calls = []
def stub(system, data, think=False):
    calls.append(1)
    if '"scam"' in system and "she_went_along" in system and "wants_call" not in system and "contact who is known" not in system:
        return '{"scam":"no","scheme":"none","she_went_along":false,"she_is_paying":false}'
    if '"events"' in system: return '{"events":[]}'
    return '{"items":[]}'
classify.chat = stub
ms = [{"id": m["id"], "time": "2026-12-23T10:%02d" % i, "day": "2026-12-23", "sent": False, "known": False, "opened": False, "who": m["from"] if m["from"] != "sms-forward@example.net" else "text %d" % i, "from": m["from"], "channel": "email", "check": "", "orders": False, "subject": m["subject"], "body": m["body"]}
      for i, m in enumerate(json.load(open(root + "/inbox/inbox.json")))]
import os; os.environ["TODAY"] = "2026-12-23"
for run in (1, 2, 3):
    calls.clear()
    r = watch.judge([dict(m) for m in ms]); judge_calls = len(calls)
    brief.make(ms, r["clear"], {**r, "withheld": 0})
    print(f"check {run} of the same {len(ms)} messages, nothing new: {judge_calls} model calls for the scam check, {len(calls) - judge_calls} for the brief, {len(calls)} in all")
import tempfile
watch.remember(tempfile.mkdtemp() + "/seen.json")
print("\nThe same with REMEMBER=1 (switched off unless asked for):")
for run in (1, 2, 3):
    calls.clear()
    r = watch.judge([dict(m) for m in ms]); judge_calls = len(calls)
    brief.make(ms, r["clear"], {**r, "withheld": 0})
    print(f"check {run} of the same {len(ms)} messages, nothing new: {judge_calls} model calls for the scam check, {len(calls) - judge_calls} for the brief, {len(calls)} in all")
calls.clear()
watch.judge([dict(m) for m in ms] + [{**ms[0], "id": "new", "time": "2026-12-23T12:00", "body": "Your order arrives Friday."}])
print(f"check 4, one new message from one sender: {len(calls)} model calls for the scam check")
print()
print("The model here is a stand-in that calls every sender ordinary, so the live count is a little different. What matters is that without REMEMBER=1 it does not drop on the second check.")
print("Live, on the 26 messages in the Fastmail test mailbox, three checks in a row made 95, 97 and 98 calls (EVIDENCE.md).")
