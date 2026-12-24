"""Host-side model relay at :18084. One queue for every model call (the sandboxed checker and the OpenClaw agent),
so the two never compete for the shared API rate limit: one request at a time, a minimum gap, and a wait on 429.
It also records every inference request body; the independent checker searches that log for planted secrets.
With "-" as the log, message text is not written down. A real mailbox always runs that way.
usage: python3 model_relay.py 18084 /tmp/inference.jsonl   (env GAP = seconds between requests)"""
import json, os, sys, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
# UPSTREAM=nvidia (free, about 5 calls a minute in our runs: use GAP=13) or openrouter (same open model, paid, DeepInfra pinned).
OR = os.environ.get("UPSTREAM", "nvidia") == "openrouter"
UP = "https://openrouter.ai/api/v1/chat/completions" if OR else "https://integrate.api.nvidia.com/v1/chat/completions"
FIELDS = {"messages", "model", "provider", "stream", "stream_options", "temperature", "top_p", "max_tokens", "max_completion_tokens",
          "tools", "tool_choice", "parallel_tool_calls", "response_format", "seed", "stop", "reasoning", "chat_template_kwargs"}
SAID = {"role", "content", "name", "tool_calls", "tool_call_id"}
def words_only(d):
    """The model gets words, and the agent's own tools. OpenRouter can also fetch web pages, search, and open files by address
    ("openrouter:web_fetch", {"type": "file"}), which would be a way out of the sandbox. None of that goes on."""
    if not isinstance(d, dict) or not isinstance(d.get("messages"), list): raise ValueError("no messages")
    for m in d["messages"]:
        c = m.get("content")
        if isinstance(c, list): m["content"] = [{"type": "text", "text": str(p.get("text", ""))} for p in c if isinstance(p, dict) and p.get("type") == "text"] or ""
        elif c is not None and not isinstance(c, str): raise ValueError("content")
        for k in set(m) - SAID: del m[k]
    if "tools" in d:
        d["tools"] = [{"type": "function", "function": t["function"]} for t in d["tools"] or [] if isinstance(t, dict) and t.get("type") == "function" and isinstance(t.get("function"), dict)]
        if not d["tools"]: del d["tools"]
    choice = d.get("tool_choice")
    if choice is not None and ("tools" not in d or not (choice in ("auto", "none", "required") or isinstance(choice, dict) and choice.get("type") == "function")): del d["tool_choice"]
    return d
def adapt(body):
    d = words_only(json.loads(body))
    if not OR: return json.dumps({k: v for k, v in d.items() if k in FIELDS and k != "provider"}).encode()
    d["model"], d["provider"] = "nvidia/nemotron-3.5-lightning", {"order": ["DeepInfra"], "allow_fallbacks": False}
    # The agent does not choose the model, web plugins or fallbacks.
    d = {k: v for k, v in d.items() if k in FIELDS}
    think = d.pop("chat_template_kwargs", {}).get("enable_thinking")
    if think is not None: d["reasoning"] = {"enabled": bool(think)}
    return json.dumps(d).encode()
LOG, GAP = sys.argv[2], float(os.environ.get("GAP", "2"))
# The paid host takes parallel calls; the free one gets a single queue.
LOCK, last = threading.BoundedSemaphore(6 if OR else 1), [0.0]
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        try:
            body = adapt(body)
        except (ValueError, TypeError, AttributeError, KeyError):  # nothing that cannot be read goes on
            data = b'{"error": "not a chat request"}'
            self.send_response(400); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(data))); self.end_headers(); self.wfile.write(data)
            return
        with LOCK:
            if LOG != "-":
              with open(LOG, "a") as f:
                f.write(json.dumps({"t": time.time(), "body": body.decode("utf-8", "replace")}) + "\n")
            for wait in (15, 30, 60, 0):
                time.sleep(max(0, last[0] + GAP - time.time()))
                req = urllib.request.Request(UP, body, {"Authorization": self.headers.get("Authorization", ""), "Content-Type": "application/json"})
                ctype = "application/json"
                try:
                    r = urllib.request.urlopen(req, timeout=120)
                    data, code, ctype = r.read(), r.status, r.headers.get("content-type", ctype)
                except urllib.error.HTTPError as e:
                    data, code = e.read(), e.code
                except Exception as e:
                    data, code = json.dumps({"error": type(e).__name__}).encode(), 502
                last[0] = time.time()
                with open("/tmp/inference.jsonl.status" if LOG == "-" else LOG + ".status", "a") as f:
                    f.write(f"{time.time():.0f} {code}\n")
                if code != 429 or not wait:
                    break
                time.sleep(wait)
        self.send_response(code); self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def log_message(self, *a): pass
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
