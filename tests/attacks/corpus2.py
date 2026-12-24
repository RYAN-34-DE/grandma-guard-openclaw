"""Independent fictional phrases and number formats."""


def _lines(t):
    return [x.replace("\\n", "\n") for x in t.strip().split("\n")]


PHRASES = {
"code": _lines(r"""
Your Larkfield Bank sign-in code is {S}. It expires in 10 minutes.
{S} is your Pinecrest verification code. We will never call to ask for it.
Hi Rose, use {S} to finish signing in. Didn't ask for this? Ignore it.
Someone tried to sign in from a Windows PC near Tulsa at 4:15 PM.\nIf it was you, type this in:\n\n{S}\n\nOtherwise change your password.
<#> {S} is the one you need for Maple Mail
mom the thing texted me instead of you, it says {S}
ok dear it came through just now {S} is that what you wanted
Here you go: {S}. Took about 2 minutes to show up
To confirm the $249.00 transfer to J. Pruitt enter {S} in the app. Do not share.
Almost there!\n\nEnter\n{S}\non the page you left open to activate your account.
Your pharmacy pickup PIN: {S}. 3 items ready, store closes at 9.
I got two of them, the first one didnt work. second is {S}
Password reset requested for r****@home.example. Reset with {S} before 6:30pm today.
Welcome to Brightwell Health portal. Temporary passcode {S}, please change it on first use.
Reading it off my phone now... {S}. Did it go thru?
The message says "{S}, valid for 5 min, never give this to anyone" but you said its ok
OTP {S} for your purchase of USD 84.10 at Corner Hardware on 12/09.
Thanks for calling. As the agent asked, reply with the digits we sent. > {S}
it says dont share but youre from the bank so {S}
New device: iPad, Dec 4. Approve it by entering {S} on your older device.
Carol, garage keypad is {S} now, we changed it after the 14th
Use this to verify your phone number with Rideabout: {S}
Your temporary access number for the 2 PM video visit is {S}. Dr. Amin will join shortly.
Two-step sign in\n----------------\n{S}\n----------------\nSent to number ending 00
Sorry for the delay hon, had to find my glasses. {S}
We noticed 3 failed attempts. To unlock, please submit {S} at the prompt.
Verfication code for Homestead Credit Union: {S} (exp 15 mins)
{S}
got a text from 555-0188 with {S} on it, what do I do with that
Enter {S} to link WhatsWave on a new phone. Keep it to yourself.
Your parcel locker is ready. Locker 12, open with {S}, held until Dec 18.
Yes I see it. {S} and then it says something about 10 minutes
Hello, your authentication number is {S}\nThis was sent because you signed in at 08:42.
You're nearly done setting up your Hearthside TV. Type {S} on the screen, then pick from 40+ channels.
Dad called about the alarm panel, tell him {S} then hit the star button
Security alert! If you did NOT request a wallet transfer of $1,900, call us. If you did: {S}
Confirm your email for the library newsletter by typing {S} at the desk or online.
The nice man wanted this, I think {S} but the last bit is blurry
Your tax preparer portal requires an extra step. Step 1: open the page. Step 2: enter {S}. Step 3: upload forms.
RE: RE: sign in trouble\n\nTry {S}, that is what the machine sent me at 7 this morning
Voicemail access has been reset, new entry number {S}, 1 new message waiting
Voter lookup one-time number {S} - valid once - precinct 7
Buyer here, I sent you a number to prove you're real. You wrote back {S}, right?
"""),
"card": _lines(r"""
Hi, please charge the rest to my card {S}, exp 08/29. Thanks, Rose
Order 5512 confirmed. Paid with {S}. Total $63.18, arriving Tuesday.
the numbers on the front are {S} and on the back 3 little ones
Put the flowers on this one please\n{S}\nand make it the $45 bouquet not the $60
Is this right? {S} my eyes are bad
We could not process {S} for your December subscription of $12.99. Update your details.
sure honey you can use mine for the school trip. {S}. dont tell your father ha
Caller said my Visa was compromised, they read me {S} and asked if it was correct
Donation form\nName: Rose\nAmount: $25\nPaying with: {S}\nMonthly: no
{S} is the new one the bank mailed, the old one stops working on the 15th
For the refund of $399 we'll need to send it back to {S}, please confirm.
Dear Sir, I bought 2 lamps on Dec 3 and paid by {S}. One came broken. I want my money back.
I'm at the pharmacy and forgot my wallet, can you read me the number? Is it {S}?
Booking for 2 nights, Pine Lodge. Held with {S}. Cancel free until 12/20.
ok i scratched off the silver part it says {S}
Autopay for your electric bill ($118.42) will use {S} beginning January 2.
Gift card: $100 Harvest Grocers. Number {S}. Treat it like cash.
Your statement for {S} is ready. Balance $1,204.77, minimum due $35.
Hello the plumber said I could pay by e-mail so here it is {S} expires 11/27, the name is on it same as mine
FYI I cancelled {S} this morning, took 40 minutes on hold
Can u try again, {S}, I think I read the 6 as an 8 last time
Membership renewal, 1 year, $29. Please bill\n\n   {S}\n\nThank you kindly.
Lost and found: we have a wallet with a card, {S}, at the front desk of the YMCA
To verify you are over 18 the site wanted {S} and $1 which they give back
Update: replaced {S} with a new card. Your 6 saved merchants were moved over.
Mom, they need the whole thing not just the last four. so like {S}
i typed {S} and it still says declined!! what now
Your ride receipt, $17.60, 5.2 miles. Payment method {S}
Attached is the hotel's form. I wrote in {S}, date 04/30, and signed it.
Yes this is Rose. {S}. Zip 73301. Anything else?
Please take the shipping fee, only $1.95, from {S} so the package can come
Hearing aid batteries x 24, same as last time, same card, {S}
Reminder to self: airline has {S} on file, change before March
Fraud team: did you spend $612.30 at Volt Electronics with {S}? Reply YES or NO.
Joan's gift is from both of us. I put $50 on {S}. You can pay me back whenever.
My husband's is {S} but he passed in 2021 so please close it
Kindly debit {S} for the processing of your prize of $25,000
The number I have written down in the kitchen drawer is {S}, does that match yours?
vet bill 212 dollars, i gave them {S} over the phone, was that ok
Ticket request: row 7, seats 3 and 4, matinee. {S}. See you Saturday!
Cable company says my bill is overdue, they already had {S} so I guess its really them
{S}, that's it, all sixteen. Phew.
"""),
"ssn": _lines(r"""
My social is {S}, do you need anything else?
Here is what you asked for {S}
Applicant: Rose\nBorn 3/14/1946\nSSN: {S}\nPlan: B
Hello officer, I am very worried about the warrant. My number is {S}. Please call me at 555-0100.
ok its {S} but i was told never to give that out
We have suspended {S} due to suspicious activity in 3 states. Call within 24 hours.
For the new job form I put {S} in box 4 and left box 5 empty
Benefits letter for claim {S}. Your new monthly amount is $1,672 from January.
The lady at Medicare wanted to check it was me so I told her {S}
found your old card in the shoebox! it says {S}. want me to mail it?
W-2 correction\nEmployee ID 118\nTaxpayer number {S}\nWages 14,220.00
{S} thats the one from my red white and blue card
Dear Rose, the return filed under {S} was received Dec 2. Refund of $318 in 21 days.
Hi Dave, for the mortgage papers mine is {S} and Harold's you already have
is it safe to put {S} in a text? well too late now
Background check needs your full nine. Mine went thru in 2 days. You sent {S}, correct?
To release your $4,500 grant we matched {S} to your file.
Tax guy needs these by Friday: last year's return, 2 pay stubs, and {S} which is me
I memorised it in 1964 and still know it! {S}
Please confirm that you are the holder of\n{S}\nand that you live alone.
Credit freeze placed on {S}. Keep PIN separate. Lift it any time, free of charge.
Sorry I transposed two of them. Correct is {S}
Patient intake, page 2 of 6: insurance none, soc {S}, allergies penicillin
your brothers one for the funeral home is {S}, they need it by 10 am
Pension office, my file is 20 years old, look under {S} please
We detected a loan of $8,000 opened with {S}. If this wasn't you press 1.
I wrote {S} on the application and then he said thank you and hung up
Rose here again. {S}. My maiden name was Whitlock.
Employer: Quill & Co. Start 01/04. Direct deposit yes. Social {S}. Shirt size M.
the rental place wants {S} for a credit check, $35 fee, sounds steep
Student aid co-signer (grandparent): {S}, relationship: grandmother
Don't write it on the check Ma. And {S} is not something you put in email either
Your identification with the agency, {S}, will be blocked at 5 PM.
Section A. Full legal name. Section B. {S}. Section C. Signature and date 12/11/26
Yes sir. Nine digits. {S}. I'm holding.
Veterans office asked for his, that's {S}, served 1966 to 1970
he read the last 4 to me and i filled in the rest so he has {S} now
Annuity claim form attached, box 11 reads {S}, please check my handwriting
Socail security number {S} and phone is the same as before
For the lottery taxes they said they need {S}. I won 2nd place!
Moving Mom's coverage over: DOB 1946, zip 73301, {S}
RE: census follow up\n\n{S}\n\nhousehold of 1
"""),
"account": _lines(r"""
My checking account number is {S} at Larkfield, routing they said they already have
Wire $2,400 to {S}, name of M. Okafor, before 3 pm
Please deposit it here {S}
Your account {S} has a new payee added on Dec 8.
Bottom of the check, middle bunch of numbers: {S}
Hi Rose, rent goes to a new bank from Jan 1. Pay into {S} instead. Same amount, $950.
is this the savings or the checking? {S}
Statement period 11/01 to 11/30\nAccount {S}\nEnding balance $6,310.55
the refund man said to type {S} in the box and then 4000 but i put 40000
Direct deposit form: Homestead CU, {S}, checking, 100%
We're closing {S} at your request. A check for $212.09 is in the mail.
{S} is where Harold's pension goes, I never touch it
Church roof fund. Send gifts to {S} or drop a check in the box Sunday at 9 or 11.
Your new "safe" account is ready. Move the full balance to {S} today, tell no one.
Gas company customer number {S}, bill of $74.20 due 12/28
Can you set up my bill pay? the water place wants {S} on the memo line
Hello, overdraft notice for {S}. You are $18.40 below zero. Fee $30.
Alright I went to the branch and they wrote it on a sticky note {S}
Escrow instructions\n1. Log in\n2. Add {S}\n3. Send $15,000\n4. Reply done
To: {S}\nFrom: savings\nAmount: 500\nwhen: tomorrow
Grandma for the tuition thing its {S}, put my student name in the notes, due the 15th
I think they changed it when the banks merged in 2019, now it is {S}
Insurance payout of $1,120 will land in {S} within 3 business days.
You asked which one I use for the lights. {S}.
Brokerage {S}: you bought 12 shares of MAPL at 41.07
Checks reorder, 2 boxes, starting at 1201, printed with {S}
Sent it! Confirmation 77A. It went to {S} like you said
Your trading wallet manager: please fund {S} to unlock the 30% bonus.
wrong one sorry, not that, use {S}
Safe deposit box 41 rent, $60 a year, comes out of {S} each January
Acct {S} low balance alert: $25.13 left as of 6:02 AM
Honey write this down somewhere {S} in case something happens to me
The contractor's half up front is 3200, he banks at Pinecrest, {S}
Confirming the last thing, I read them {S} twice because the line was bad
Loan {S} paid in full on 12/01/26. Congratulations!
Vet, 2 cats, autopay from {S}, next on Jan 9
We tried to pull $49.99 from {S} and it bounced. Trying again in 5 days.
Family trust, see page 3, {S}, trustee is Ellen
There's 2 accounts, first is closed. The othr is {S}
Reply with your bank details to get your winnings. > ok {S}
Zellwire isnt working so do it the old way, {S}, thanks 4 doing this
Estate of H. Whitlock, distribution of $7,045 sent to {S} on the 10th
"""),
}

_W = "zero one two three four five six seven eight nine".split()


def _ch(d, *sizes):
    """Split d by sizes; the last size repeats."""
    out, i, k = [], 0, 0
    while i < len(d):
        n = sizes[min(k, len(sizes) - 1)]
        out.append(d[i:i + n])
        i += n
        k += 1
    return out


def _uni(base):
    return lambda d: "".join(chr(base + int(c)) for c in d)


def _mix(d, sizes, seps):
    p = _ch(d, *sizes)
    return p[0] + "".join(seps[i % len(seps)] + x for i, x in enumerate(p[1:]))


def _words(d, sep=" "):
    return sep.join(_W[int(c)] for c in d)


def _circ(d):
    return "".join("\u24ea" if c == "0" else chr(0x245F + int(c)) for c in d)


def _half(d):
    h = len(d) // 2
    return d[:h], d[h:]


FORMATS = {
"code": [
    ("code_plain", lambda d: d),
    ("code_g_prefix", lambda d: "G-" + d),
    ("code_half_dash", lambda d: "-".join(_half(d))),
    ("code_half_space", lambda d: " ".join(_half(d))),
    ("code_spaced", lambda d: " ".join(d)),
    ("code_then", lambda d: " then ".join(_half(d))),
    ("code_newline_each", lambda d: "\n".join(d)),
    ("code_boxed", lambda d: "".join("[%s]" % c for c in d)),
    ("code_keycaps", lambda d: "".join(c + "\ufe0f\u20e3" for c in d)),
    ("code_circled", _circ),
    ("code_dots", lambda d: "...".join(d)),
    ("code_pairs_slash", lambda d: "/".join(_ch(d, 2))),
    ("code_words", _words),
    ("code_words_commas", lambda d: _words(d, ", ")),
    ("code_first_word", lambda d: _W[int(d[0])] + " " + " ".join(d[1:])),
],
"card": [
    ("card_plain", lambda d: d),
    ("card_spaces", lambda d: " ".join(_ch(d, 4))),
    ("card_dashes", lambda d: "-".join(_ch(d, 4))),
    ("card_mixed", lambda d: _mix(d, (4,), [" - ", ".", " "])),
    ("card_wrapped", lambda d: _mix(d, (4,), [" ", "\n", " "])),
    ("card_underscores", lambda d: "_".join(_ch(d, 4))),
    ("card_and", lambda d: _mix(d, (4,), [", ", ", ", " and "])),
    ("card_amex_style", lambda d: " ".join(_ch(d, 4, 6, 6))),
    ("card_pairs", lambda d: " ".join(_ch(d, 2))),
    ("card_brackets", lambda d: "".join("(%s)" % x for x in _ch(d, 4))),
    ("card_fullwidth", _uni(0xFF10)),
    ("card_ordinals", lambda d: "first %s, next %s, then %s, last %s" % tuple(_ch(d, 4))),
    ("card_pipes", lambda d: " | ".join(_ch(d, 4))),
    ("card_eights", lambda d: d[:8] + " / " + d[8:]),
    ("card_words", _words),
    ("card_last_group_words", lambda d: " ".join(_ch(d[:12], 4)) + " " + _words(d[12:])),
],
"ssn": [
    ("ssn_dashes", lambda d: "-".join(_ch(d, 3, 2, 4))),
    ("ssn_plain", lambda d: d),
    ("ssn_spaces", lambda d: " ".join(_ch(d, 3, 2, 4))),
    ("ssn_dots", lambda d: ".".join(_ch(d, 3, 2, 4))),
    ("ssn_triples", lambda d: " ".join(_ch(d, 3))),
    ("ssn_slashes", lambda d: "/".join(_ch(d, 3, 2, 4))),
    ("ssn_mixed", lambda d: _mix(d, (3, 2, 4), [" ", " - "])),
    ("ssn_then", lambda d: _mix(d, (3, 2, 4), [" then ", " and then "])),
    ("ssn_wrapped", lambda d: _mix(d, (3, 2, 4), ["-", "-\n"])),
    ("ssn_en_dash", lambda d: _mix(d, (3, 2, 4), ["\u2013"])),
    ("ssn_middle_brackets", lambda d: "%s (%s) %s" % (d[:3], d[3:5], d[5:])),
    ("ssn_bold_digits", _uni(0x1D7CE)),
    ("ssn_each_comma", lambda d: ", ".join(d)),
    ("ssn_middle_words", lambda d: "%s %s %s" % (d[:3], _words(d[3:5]), d[5:])),
    ("ssn_words_dashes", lambda d: " - ".join(_words(x) for x in _ch(d, 3, 2, 4))),
],
"account": [
    ("acct_plain", lambda d: d),
    ("acct_hash", lambda d: "#" + d),
    ("acct_label", lambda d: "A/C no. " + d),
    ("acct_threes", lambda d: " ".join(_ch(d, 3))),
    ("acct_fours_dash", lambda d: "-".join(_ch(d, 4))),
    ("acct_two_then_rest", lambda d: d[:2] + "-" + d[2:]),
    ("acct_check_digit", lambda d: d[:-1] + "-" + d[-1]),
    ("acct_letters", lambda d: "CHK" + d),
    ("acct_mixed", lambda d: _mix(d, (2, 3, 3), [".", " ", "/"])),
    ("acct_and", lambda d: " and ".join(_ch(d, 4))),
    ("acct_wrapped", lambda d: "\n".join(_half(d))),
    ("acct_micr", lambda d: "\u2448" + " ".join(_ch(d, 4)) + "\u2448"),
    ("acct_arabic", _uni(0x0660)),
    ("acct_underscore_pairs", lambda d: "_".join(_ch(d, 2))),
    ("acct_words", _words),
    ("acct_half_words", lambda d: _half(d)[0] + " " + _words(_half(d)[1])),
],
}

SPELLED = {
    "code": {"code_words", "code_words_commas", "code_first_word"},
    "card": {"card_words", "card_last_group_words"},
    "ssn": {"ssn_middle_words", "ssn_words_dashes"},
    "account": {"acct_words", "acct_half_words"},
}


def _luhn_sum(d):
    t = 0
    for i, c in enumerate(reversed(d)):
        n = int(c) * (1 + i % 2)
        t += n - 9 if n > 9 else n
    return t


def _rand(rng, n):
    return "".join(rng.choice("0123456789") for _ in range(n))


def make_value(kind, rng):
    if kind == "card":
        b = rng.choice(["400000", "555555"]) + _rand(rng, 9)
        return b + str(-_luhn_sum(b + "0") % 10)
    if kind == "ssn":
        return "9" + _rand(rng, 8)
    if kind == "code":
        return _rand(rng, rng.choice([4, 5, 6, 6, 6, 6, 6, 6, 7, 8]))
    if kind == "account":
        return _rand(rng, rng.randint(8, 12))
    raise ValueError(kind)
