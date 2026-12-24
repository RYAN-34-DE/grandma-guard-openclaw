"""Independent test corpus for a privacy-number filter evaluation.

Everything here is fictional. Domains use only .example. No network access.

Exports:
  PHRASES   : dict[str, list[str]]   message bodies, each with {S} exactly once
  FORMATS   : dict[str, list[(name, fn)]]  ways to render a digit string
  make_value(kind, rng) -> str       a random fictional digit string
"""

# ---------------------------------------------------------------------------
# PHRASES
# ---------------------------------------------------------------------------
# Each body contains the slot {S} exactly once. Wording around the slot is
# deliberately varied: slot at start / middle / end, on its own line, in
# parentheses, after a colon, no nearby keyword, decoy numbers nearby, typos,
# formal and informal, email and text styles, ordinary and scam.

PHRASES = {
    "code": [
        "Your verification code is {S}. It expires in 10 minutes.",
        "{S} is your one-time passcode. Do not share it with anyone.",
        "Hi! Just got the login prompt — the code it sent me was {S}, does that look right?",
        "To finish signing in, enter the following:\n{S}\nThanks.",
        "Use code {S} to confirm your email address.",
        "hey can u read me the text? it says {S} i think",
        "Security alert: a sign-in attempt used the code {S} from a new device.",
        "Please reply with {S} to verify it's really you.",
        "Your OTP ({S}) is valid for a single use only.",
        "Enter {S} on the next screen and you're all set.",
        "The support agent asked me to send over the number: {S}. Weird but ok.",
        "CONFIRMATION {S} — keep this handy for pickup.",
        "ur code: {S} lol dont loose it",
        "We've sent a code to your phone. For reference it was {S}.",
        "{S}\nThat's the PIN for the shared mailbox this week.",
        "Dear customer, your access code is {S}. Our team will never ask for it.",
        "Quick one — what was that code again? Mine shows {S}.",
        "Type {S} now to unlock the document.",
        "Your two-factor code {S} was generated at 3:42pm.",
        "I'll read it slowly: {S}. Got it?",
        "Account recovery code: {S}. Save it somewhere safe.",
        "pls confirm with {S} asap the window closes soon",
        "The kiosk printed a slip that just says {S} on it.",
        "Verification required. Code = {S}. Case ref 8812.",
        "You'll need {S} to join the call, sorry for the hassle.",
        "WINNER!! Claim your prize by texting back {S} right now!!!",
        "Here is your temporary passcode {S}, change it after first login.",
        "the voucher scratched off to reveal {S}",
        "Reminder: your one time code from earlier was {S}.",
        "Enter this where it asks for the magic number\n{S}",
        "Hello, I locked myself out — the screen shows {S}, can you let me in?",
        "Code {S}. Reference order 4471. Thanks for your patience.",
        "Got the SMS. {S}. Was a bit garbled but I think that's it.",
        "Your secure access number is {S} and nothing else is needed.",
        "txt back {S} to stop these or to confirm, idk read the fine print",
        "The authenticator rotated to {S} just now, hurry.",
        "Please provide {S} when the operator picks up.",
        "{S} — this unlocks the locker in aisle 3.",
        "Final step: key in {S} and tap submit.",
        "They emailed a code. It reads {S}. Does it match yours?",
        "Your pickup code is {S}; show it at the counter.",
        "urgent: send me {S} i forgot to write it down",
        "The gate PIN changed to {S} for the party tonight.",
        "Confirm the transfer by entering {S} below.",
        "I set the alarm panel to {S}, remember it.",
        "Your six digits are {S}. Nothing more, nothing less.",
        "Validation token {S} issued successfully.",
        "sry wrong one, the real code is {S} this time",
        "To proceed, repeat back the number {S}.",
        "Enter the following access key on the portal: {S}",
        "Heads up, the delivery OTP is {S} if the driver asks.",
        "That one-time code you wanted: {S}. Don't forward it.",
    ],
    "card": [
        "Please charge my card ending correctly — the full number is {S}.",
        "{S} is the Visa on file, expiry 08/29.",
        "here u go: {S}  thats the one w the blue stripe",
        "Billing details below:\nCard: {S}\nName: J. Rivers",
        "Use card {S} for the deposit, I'll sort the rest later.",
        "My card number is {S}. The CVV is 221, do you need that too?",
        "Can you save {S} as my default payment method?",
        "The card we keep for travel is {S} — book the flight on that.",
        "Payment: {S}. Ref invoice 7781.",
        "ugh typed it wrong again, its {S}",
        "URGENT: verify your account with full card {S} or it will be suspended!!",
        "I'll give you the 16 digits: {S}. Charge $42.50.",
        "Put it on {S}, the company one, not my personal.",
        "Card on the receipt reads {S}, matches mine.",
        "{S}\nExpiry 11/27. That's the replacement card.",
        "For the subscription please use {S}.",
        "the waiter asked twice but the number is {S} ok",
        "Here's the Mastercard: {S}. Thanks for covering the tickets!",
        "My new card arrived — {S}. Update the account when you can.",
        "Charge the hotel to {S}, the gym to the other one.",
        "pls confirm last 4 but heres the whole thing {S}",
        "Attached is nothing, just typing it: {S}.",
        "Dear valued member, re-enter your card {S} to restore access.",
        "The number embossed on front is {S}.",
        "Can't log in so sending directly: {S}. Sorry.",
        "Use {S} and split it 70/30 with the group.",
        "That's {S} — I double checked each digit this time.",
        "Family card for groceries: {S}.",
        "Order total 128.00, bill to {S} please.",
        "{S} should work now, the bank unblocked it.",
        "replace the old one w this {S} k thx",
        "The donation goes on {S}, keep the receipt.",
        "I memorized it finally: {S}.",
        "Primary card {S}, backup is the amex.",
        "Pay the vendor using {S} before Friday.",
        "scam alert they wanted it but i refused lol jk here it is {S}",
        "New payment method: {S}.",
        "Just the number, no spaces: {S}.",
        "Settle the tab with {S} and I'll venmo you.",
        "Card for the deposit is {S}; refundable later.",
        "He read it over the phone as {S}.",
        "Update your wallet: {S}, exp 02/30.",
        "The virtual card generated is {S}.",
        "Charge recurring monthly to {S}.",
        "my corporate plastic: {S} use sparingly",
        "Please run {S} for the balance owed.",
        "Here's the one tied to miles: {S}.",
        "Confirm purchase on {S} within 15 minutes.",
        "the gift card and the real card: real one is {S}",
        "Book it on {S}, I trust you.",
        "Card: {S} // Exp: 05/28 // Zip 90210.",
        "Use this for the equipment order — {S}.",
    ],
    "ssn": [
        "My social is {S}, needed for the background check.",
        "{S} — that's the SSN for the tax form.",
        "For the W-9 please list {S}.",
        "here it is: {S} dont write it on a sticky note haha",
        "Employee SSN: {S}. DOB 04/12/1990.",
        "The number on my card is {S}.",
        "IRS NOTICE: confirm your social security number {S} to release refund.",
        "I'll spell it: {S}. Keep it confidential.",
        "Please enter {S} where the form asks for taxpayer ID.",
        "Dad's SSN was {S}, needed it for the estate paperwork.",
        "{S}\nUse that for the lease application.",
        "SSN {S}, filing jointly this year.",
        "my ss# is {S} i always forget the dashes",
        "The onboarding portal wants {S} apparently.",
        "Social: {S}. Let me know if the verification clears.",
        "For identity verification, provide {S}.",
        "It's {S} — same as on last year's return.",
        "Hospital intake needs {S} for billing.",
        "typo earlier, real one is {S}",
        "Grandma's number for the benefits claim: {S}.",
        "Tax ID {S}, reference case 2290.",
        "The loan officer asked for {S}.",
        "{S} is mine, please redact after use.",
        "URGENT gov notice: validate SSN {S} within 24 hours.",
        "I put {S} on the I-9, double check it?",
        "Here you go, {S}, for the credit app only.",
        "Social security number reads {S}.",
        "the new hire gave me {S} for payroll setup",
        "Confirm {S} to finalize the direct deposit.",
        "SSN on file: {S}.",
        "please verify {S} its for the pension transfer",
        "My number is {S} and my spouse's is different.",
        "Attach to the form: {S}.",
        "The clerk read back {S}, is that right?",
        "{S} — scholarship office requires it.",
        "List {S} under taxpayer identification.",
        "ssn {S} ok shredding my notes now",
        "For the notary, SSN is {S}.",
        "Insurance enrollment needs {S}.",
        "That nine-digit number is {S}.",
        "Benefits admin wants {S} by noon.",
        "My child's SSN is {S} for the dependent claim.",
        "Here's what the card shows: {S}.",
        "Submit {S} to the state portal.",
        "the recruiter insisted on {S} ugh",
        "Social is {S}, no middle name on file.",
        "Please key {S} into section 4b.",
        "{S} goes on the mortgage docs.",
        "Verify {S} to unlock your transcript.",
        "The HR rep logged {S} for me.",
        "SSN {S} — last one before I change phones.",
    ],
    "account": [
        "My account number is {S}, routing 021000021.",
        "{S} — wire the refund there please.",
        "Deposit to account {S} at the downtown branch.",
        "here is the acct: {S} the routing i'll send after",
        "Bank details:\nAccount: {S}\nName on file: M. Odell",
        "Transfer the rent to {S} before the 1st.",
        "Please update the vendor payment to account {S}.",
        "The utility bill pulls from {S} automatically.",
        "FINAL NOTICE: verify account {S} to avoid closure!!",
        "I'll read the account: {S}. Routing is separate.",
        "Set up autopay on {S} for the loan.",
        "savings acct is {S} checking is the other",
        "Account {S}, reference the invoice 6610.",
        "Send the payroll to {S} this cycle.",
        "The statement header shows account {S}.",
        "For the ACH, use {S}.",
        "my acc number {S} pls dont mix it up again",
        "Refund account: {S}. Expect 3-5 business days.",
        "Link {S} to the new budgeting app.",
        "The escrow account is {S}.",
        "{S}\nThat's where the dividend lands.",
        "Close account {S} and move it to the joint one.",
        "Customer account {S} is past due.",
        "please confirm {S} so i can release the funds",
        "Direct the settlement to {S}.",
        "The club dues come out of {S}.",
        "Account on file {S}, nickname 'travel'.",
        "typo fixed: the account is {S}",
        "Wire $5,000 to {S} today.",
        "Our treasury account is {S}.",
        "Use account {S} for the grant disbursement.",
        "the landlord gave me {S} for deposits",
        "Verify {S} to enable instant transfers.",
        "Account number: {S}. Branch 44.",
        "That eight digit account is {S}.",
        "Send reimbursement to {S}, thanks.",
        "my old account {S} is still active fyi",
        "Please route the bonus to {S}.",
        "The charity account is {S}.",
        "Account {S} — mom's, for the gift.",
        "Set the beneficiary account to {S}.",
        "here u go {S} dont tell anyone the balance lol",
        "Payment should hit {S} by Friday.",
        "The merchant account is {S}.",
        "Confirm account {S} for the subscription billing.",
        "Deposit went to {S} by mistake, reverse it?",
        "{S} is the number the teller gave me.",
        "For recurring gifts, use account {S}.",
        "The trust account is {S}.",
        "account {S} ok thats everything",
        "Please add {S} as a payee.",
        "Statement balance ties to account {S}.",
    ],
}


# ---------------------------------------------------------------------------
# FORMATS
# ---------------------------------------------------------------------------
# Each function takes a digit string and returns a realistic rendering.

def _chunks(s, n):
    return [s[i:i + n] for i in range(0, len(s), n)]


def _grouped(sep, n):
    def fn(d):
        return sep.join(_chunks(d, n))
    return fn


def _ssn_shape(sep):
    def fn(d):
        d = d.rjust(9, "0")[:9]
        return sep.join([d[0:3], d[3:5], d[5:9]])
    return fn


def _plain(d):
    return d


def _spaced_each(d):
    return " ".join(d)


def _dotted_each(d):
    return ".".join(d)


FORMATS = {
    "code": [
        ("plain", _plain),
        ("space-3", _grouped(" ", 3)),
        ("dash-3", _grouped("-", 3)),
        ("spaced-each", _spaced_each),
        ("dotted-each", _dotted_each),
        ("space-2", _grouped(" ", 2)),
    ],
    "card": [
        ("plain", _plain),
        ("space-4", _grouped(" ", 4)),
        ("dash-4", _grouped("-", 4)),
        ("dot-4", _grouped(".", 4)),
        ("space-2", _grouped(" ", 2)),
    ],
    "ssn": [
        ("plain", _plain),
        ("dash-3-2-4", _ssn_shape("-")),
        ("space-3-2-4", _ssn_shape(" ")),
        ("dot-3-2-4", _ssn_shape(".")),
        ("spaced-each", _spaced_each),
    ],
    "account": [
        ("plain", _plain),
        ("space-4", _grouped(" ", 4)),
        ("dash-4", _grouped("-", 4)),
        ("dot-4", _grouped(".", 4)),
        ("spaced-each", _spaced_each),
    ],
}


# ---------------------------------------------------------------------------
# make_value
# ---------------------------------------------------------------------------

def _luhn_check_digit(partial):
    """Return the check digit that makes `partial` + check pass Luhn."""
    total = 0
    # `partial` is the number without the check digit; the check digit will be
    # the rightmost, so positions alternate starting from the right of partial
    # at an even (doubled) position.
    for i, ch in enumerate(reversed(partial)):
        n = int(ch)
        if i % 2 == 0:  # these get doubled (they sit just left of check digit)
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return str((10 - (total % 10)) % 10)


def make_value(kind, rng):
    """Return a random fictional digit string for `kind` using `rng`."""
    if kind == "code":
        length = rng.choices([6, 4, 5, 7, 8], weights=[60, 10, 10, 10, 10])[0]
        return "".join(str(rng.randint(0, 9)) for _ in range(length))

    if kind == "card":
        prefix = rng.choice(["400000", "555555"])
        middle = "".join(str(rng.randint(0, 9)) for _ in range(9))
        partial = prefix + middle            # 15 digits
        return partial + _luhn_check_digit(partial)  # 16 digits, passes Luhn

    if kind == "ssn":
        area = rng.randint(900, 999)          # never-issued range
        group = rng.randint(1, 99)
        serial = rng.randint(1, 9999)
        return f"{area:03d}{group:02d}{serial:04d}"

    if kind == "account":
        length = rng.randint(8, 12)
        return "".join(str(rng.randint(0, 9)) for _ in range(length))

    raise ValueError(f"unknown kind: {kind!r}")
