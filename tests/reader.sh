#!/bin/bash
# Files made to fool the reader: a PDF whose text says one thing and whose page shows another, a moving picture that starts
# blank, and a long PDF. Needs Docker and the sandbox image, no key. The files are made up. About two seconds.
cd "$(dirname "$0")/.."; R() { docker run --rm -i --network none -v "$PWD/image/agent:/a:ro" local/grandma-box:dev python3 -B /a/read.py "$1" < "tests/pictures/$2"; }
ok() { if grep -q "$2" <<< "$3"; then echo "ok   $1"; else echo "FAIL $1"; BAD=1; fi; }
T=$(R pdf two_faces.pdf); ok "the words on the page are read, not only the hidden ones" "gift cards" "$T"; ok "the AI hears that words are hidden in the file" "Somebody hid them" "$T"
ok "a moving picture is read to its end" "gift cards" "$(R gif moves.gif)"
ok "the AI hears that a long file was not read to its end" "only the first 3 were read" "$(R pdf long.pdf)"
ok "an honest PDF is read as before" "Reference 90318825" "$(R pdf letter.pdf)"
exit ${BAD:-0}
