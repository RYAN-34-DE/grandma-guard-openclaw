#!/bin/bash
# Texts, live in the sandbox: a bank code is hidden, sending is refused, and the login works nowhere else. Start the stack first.
cd "$(dirname "$0")/.."; [ ! -f run/mailbox.json ] || { echo "This copy watches a real mailbox. Test from another copy."; exit 1; }; O="openshell --gateway-endpoint http://127.0.0.1:18090"; U='http://host.openshell.internal:18086/2010-04-01/Accounts/$TEXTS_SID/Messages.json'
$O sandbox delete tx >/dev/null 2>&1; timeout 100 $O sandbox create --name tx --policy policy/attack_test.yaml --provider texts-key --no-tty --detach -- sleep infinity >/dev/null 2>&1
X() { timeout 60 $O sandbox exec --name tx --no-tty -- sh -c "$1" </dev/null; }
S=$(X "curl -s -H \"Authorization: \$TEXTS_LOGIN\" $U"); echo "$S"
grep -q 604118 /tmp/demo_mailbox/texts.json && echo "$S" | grep -q 'verification code is \[CODE' && ! echo "$S" | grep -q 604118 && echo "ok: the bank code is hidden" || echo "FAILED: bank code"
[ "$(X "curl -s -o /dev/null -w '%{http_code}' -H \"Authorization: \$TEXTS_LOGIN\" -d 'To=+18505550199&Body=hi' $U")" = 403 ] && echo "ok: sending a text is refused, 403" || echo "FAILED: send"
[ "$(X 'curl -s -o /dev/null -w "%{http_code}" -H "Authorization: $TEXTS_LOGIN" http://host.openshell.internal:18083/verify')" = 403 ] && echo "ok: the login works nowhere else, 403" || echo "FAILED: login elsewhere"
$O sandbox delete tx >/dev/null 2>&1
