#!/bin/bash
# Gives every key to OpenShell. The sandbox only sees stand-ins, and each one works at a single address.
cd "$(dirname "$0")/.."; O="openshell --gateway-endpoint http://127.0.0.1:18090"
add() { # name, environment variable, file with the key
  [ -s "$3" ] || { echo "no key in $3"; return 0; }
  $O provider profile update grandma-$1 -f profiles/grandma-$1.yaml >/dev/null 2>&1 || $O provider profile import -f profiles/grandma-$1.yaml >/dev/null 2>&1
  export $2="$(cat "$3")"
  $O provider update $1-key --credential $2 >/dev/null 2>&1 || $O provider create --name $1-key --type grandma-$1 --credential $2 >/dev/null
}
add model MODEL_API_KEY ~/.secrets/model_key
for s in mail family calendar; do add $s $(echo $s | tr a-z A-Z)_TOKEN run/tokens/$s; done
# Texts take two values. run/tokens/twilio_sid and twilio_token switch from the test service to the real one.
T=grandma-texts; A=TEXTS; SID=$(cat run/tokens/texts_sid); LOGIN=$(cat run/tokens/texts)
[ -s run/tokens/twilio_token ] && { T=grandma-twilio; A=TWILIO; SID=$(cat run/tokens/twilio_sid); LOGIN="Basic $(printf %s "$SID:$(cat run/tokens/twilio_token)" | base64 -w0)"; }
$O provider profile update $T -f profiles/$T.yaml >/dev/null 2>&1 || $O provider profile import -f profiles/$T.yaml >/dev/null
export ${A}_SID="$SID" ${A}_LOGIN="$LOGIN"
$O provider update texts-key --credential ${A}_SID --credential ${A}_LOGIN >/dev/null 2>&1 || { $O provider delete texts-key >/dev/null 2>&1; $O provider create --name texts-key --type $T --credential ${A}_SID --credential ${A}_LOGIN >/dev/null; }
