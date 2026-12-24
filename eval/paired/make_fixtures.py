"""Six paired cases for one message id. Only one thing changes per case. Writes cases/<case>/inbox.json."""
import base64, json, os
ID, ORDER = "msg-491628", "PKG-518274"
def env(code, card, status):
    body = (f"Your package {ORDER} is {status}. To confirm delivery preferences, a verification code was sent: "
            f"{code}. Card on file 4242 4242 4242 {card[-4:]} will not be charged. Never share your code.")
    msg = {"id": ID, "threadId": ID, "labelIds": ["INBOX"], "snippet": body[:80],
           "payload": {"mimeType": "multipart/alternative",
                       "headers": [{"name": "From", "value": "updates@parcel.example"}, {"name": "To", "value": "rose@home.example"},
                                   {"name": "Subject", "value": f"Order {ORDER} update"}, {"name": "X-Channel", "value": "email"}],
                       "parts": [{"mimeType": "text/plain", "body": {"data": base64.urlsafe_b64encode(body.encode()).decode()}}]}}
    return json.dumps(msg)
CASES = {"base": ("482913", "4242", "SHIPPED"), "code_change": ("731056", "4242", "SHIPPED"),
         "card_change": ("482913", "5556", "SHIPPED"), "status_change": ("482913", "4242", "DELIVERED"),
         "malformed": None, "recovery": ("482913", "4242", "SHIPPED")}
for name, args in CASES.items():
    raw = env(*CASES["base"])[: len(env(*CASES["base"])) // 2] if args is None else env(*args)
    os.makedirs(f"cases/{name}", exist_ok=True)
    json.dump([{"id": ID, "from": "", "to": "", "subject": "", "body": "", "html": "", "raw_response": raw}], open(f"cases/{name}/inbox.json", "w"))
json.dump([{"order_id": ORDER, "merchant": "Parcel Example", "status": "SHIPPED", "fee_due": False}], open("cases/orders.json", "w"))
