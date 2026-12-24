"""Fictional test corpus: message bodies, number notations and random values."""
def _p(s): return [x.strip().replace("\\n","\n") for x in s.strip().split("\n")]
PHRASES={
"code":_p(r'''
Your Larkfield Bank verification code is {S}. It expires in 10 minutes. We will never call to ask for it.
{S} is what the machine texted me, does that help? It came at 2:15
hi its Dennis from the fraud team, ok I see it {S} just confirm thats what you got maam
Ok hon the thing for the garage keypad is {S}, press the star after. We're back on the 14th.
Use {S} to sign in to Pinecrest Health. Need help? Visit pinecrest.example
Su código de seguridad es {S}. No lo comparta con nadie.
Got it!\n\n{S}\n\nThat's from the 3:40 message, the earlier one was no good.
Mom I need you to read me the 6 numbers. Never mind I found it on your tablet, {S}
Streamly: enter {S} on your TV to finish setup. Plan $11.99/mo.
Someone tried to log in from Tulsa on Dec 4. If this was you enter {S}, otherwise change your password.
The passcode for the Tuesday Bible study call is {S}. Dial in at 7pm, coffee chat after.
Dear Mrs. Hale, your one-time PIN {S} is valid until 5:30 PM today. Teller window 3 will ask for it.
i put in {S} and it says incorrect. tryed twice. do i need a new one
Lockbox at 18 Fern Lane opens with {S} - realtor said leave shoes at the door
Me llegó esto: {S}. ¿Se lo doy al señor del banco? Dice que es urgente
Password reset requested. Code: {S}\nIf you didn't ask for this, ignore this email.
tell him {S} and he'll put the $250 back on your account
Your pickup number for locker 12 is {S}. Parcel held for 3 days.
Thanks for calling. As promised here's the temporary PIN, {S}, please change it at any ATM.
wait which one, the text says {S} but the email says something about 24 hours
FERNWAY: {S} is your authentication number. Msg&data rates may apply.
To approve the $1,940.00 transfer to J. Marsh, reply with or enter {S}. Not you? Call the number on your card.
alarm is {S}. dont set it off like last christmas lol
The nurse line said I'd get a number to type in and I did - {S} - but the page timed out at 9:05.
Ruth, wifi guest login below, good til Sunday\n{S}\nLove, Pat
'''),
"card":_p(r'''
Please book it on my Visa, {S}, exp 09/28. Two nights, the 11th and 12th.
{S}\nthats the front. the back is hard to read
Hi Carol, for the $46.50 flower order use this one: {S}. Name on it is Eugene Potts.
I tried paying at 4:15 and the site ate it. My card is {S}, can you run it by hand?
Order #2217 on hold. Card supplied: {S}. Please ring us before Friday.
Mi tarjeta es {S} y vence en marzo. Gracias por ayudarme con el boleto.
sir you asked for the long number it is {S} do you need the zip too
Dad's new credit card came, its {S}, I put it in the blue folder. Limit $3,000
Church bus trip form\nSeats: 2\nPay by: {S}\nLunch: turkey
Sorry about the delay!! {S}. And yes please send the 8 oz jar not the 16
For the magazine renewal ($24 for 12 issues) charge {S}
can you read this back to me? {S} . My eyes arent what they were
Please remove {S} from my auto-pay as of January 1; it was stolen.
We were unable to process {S} for $79.99. Update your payment method.
Here is what I gave the man on the phone, {S}. He said the refund takes 3-5 days.
Debit is {S} not the other one. dont use the other one its for the bills
Guest: Alma Reyes. Arrival 12/19. Guarantee: {S}. Late check-in after 9 pm.
Honey pay the vet with mine {S}, should be about $180
Le mando el número como me pidió: {S}. ¿Ya con eso me quitan el cargo de $49?
The one ending different from last month is because they reissued it. New: {S}. Good thru 2030.
Hello, tickets for the 2 pm matinee, 4 seniors. {S} and the name is Whitlock.
ok ready? {S}. did you get that all
I wrote it on the back of the envelope so I wouldn't forget, {S}, now I can't find the envelope!
Pharmacy says copay is $12.40, they can take {S} over the phone if you call before 6.
FW: receipt attached. Cardholder typed {S} in the comments box, please scrub.
'''),
"ssn":_p(r'''
My social is {S}. Born 3/14/1948.
Hi, the Medicare lady needed this, {S}, is it all right that I gave it?
Applicant: Harold Quist\nSSN {S}\nDOB 07/02/1951
You asked for my number for the benefits form so here: {S}. I was 65 in 2014.
{S} -- that's Dad's, for the VA paperwork. Appointment is Thursday 10:30.
Mi seguro social es {S}, ¿necesita también mi dirección?
tax guy wants it by the 15th. mine is {S} and Bills is in the safe
Officer, I do not want any trouble. {S}. I have never been to Texas.
For the credit freeze they'll ask you for {S}, your old address on Elm (number 408) and a phone.
Taxpayer ID: {S}. Refund amount $1,312.00. Filing status: single.
ok so on line 2 put {S} and on line 5 put zero
Per your request, Social Security number on file: {S}. If wrong, contact HR, ext 204.
I dont have the card anymore but I know it by heart {S}
Lottery office says they cant release the $50,000 without it so {S} there you go
Please add my wife as beneficiary. Hers is {S}; mine you have already.
the last part might be off, I always mix it up. {S}? check it against the 2025 return
Para el formulario de Medicaid: {S}. La cita es el 9 a las 11.
Dr. Amin's office needs it for insurance, {S}, group plan, $20 copay.
Funeral home asked for Walter's number, {S}. Service is at 2 on Saturday.
Hello Mr. James I am sending what you need to clear my name. {S}. Please call before 5.
Rental application, unit 7B, rent $1,150. Co-signer's social {S}.
is this safe to email? {S}. well too late now ha
Background check for the school crossing guard job: {S}, hired start date Jan 6.
Voter office said last four is fine but heres the whole thing {S}
Read it to them slowly. {S}. Then ask for a case number and write it down.
'''),
"account":_p(r'''
Please deposit to checking account {S} at Larkfield Bank. Payday is the 1st and 15th.
My account number is {S}, the balance should be about $4,210.
Jean, for the deck repair: account {S}, amount $2,300, name Orrin Builders.
{S}\n\nis that the savings or the checking? the statement has 2 on it
water bill acct {S} due 12/20 amt $58.13
Número de cuenta {S}. Por favor transfiera los $300 antes del viernes.
its at the bottom of the check, after the funny symbols. {S}. check number is 1042
We've closed {S} as you asked and mailed a check for $16.77.
sweetie put the rent in {S} this month not the old one, $900 like always
Wire details\nBeneficiary: T. Alcott\nAcct: {S}\nAmount: $5,000.00
Quarterly statement for {S} is ready. 3 new documents.
He said to move everything to a safe place and gave me {S}. Should I do it before 4?
Electric company needs {S} when you call, wait time is about 25 min
I typed {S} for the direct deposit and the woman said it takes 2 pay periods
Can you check if {S} is really the church's? Pledge is $50 a month.
Retirement plan participant, your account {S} has a required distribution of $3,877.20 for 2026.
La cuenta de mi hermana es {S}, mándale 150 para las medicinas
change of bank!! new one is {S} pls update before the 28th
Refund will be sent to {S} within 7 business days. Ref: spring return.
Mr. Boyd, kindly confirm {S} belongs to you so the $399 can be reversed.
From the passbook: {S}, opened 1988. I think there's still something in it.
Auto-pay confirmation. From: {S}. To: Glen Oaks HOA. $210 on the 5th.
Gas co. here, meter read 5521 on Monday. Your customer account {S} is past due.
this one, right? {S}. just making sure before I hit send on 1,200 dollars
Grandma's trust is held under {S}. Ask for Lydia, she's in until 3:30.
''')}
_W="zero one two three four five six seven eight nine".split()
_ES="cero uno dos tres cuatro cinco seis siete ocho nueve".split()
_HOM="oh won too tree for fife sicks sevin ate nyne".split()
_TEEN="ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split()
_TENS="_ _ twenty thirty forty fifty sixty seventy eighty ninety".split()
def _g(d,kind):
    if kind=="ssn": c=[3,2,4]
    elif kind=="code": h=(len(d)+1)//2; c=[h,len(d)-h]
    elif kind=="card": c=[4]*4
    else: c=[4]*(len(d)//4)+([len(d)%4] if len(d)%4 else [])
    o=[];i=0
    for n in c: o.append(d[i:i+n]); i+=n
    return o
def _map(chars): return lambda d:"".join(chars[int(c)] for c in d)
def _off(base): return lambda d:"".join(chr(base+int(c)) for c in d)
def _join(s): return lambda d:s.join(d)
def _pairs(d):
    o=[]
    for i in range(0,len(d),2):
        p=d[i:i+2]
        if len(p)==1: o.append(_W[int(p)])
        elif p[0]=="0": o.append("oh "+("oh" if p[1]=="0" else _W[int(p[1])]))
        elif p[0]=="1": o.append(_TEEN[int(p[1])])
        else: o.append(_TENS[int(p[0])]+("" if p[1]=="0" else "-"+_W[int(p[1])]))
    return ", ".join(o)
def _double(d):
    o=[];i=0
    while i<len(d):
        if d[i:i+1]==d[i+1:i+2]: o.append("double "+_W[int(d[i])]); i+=2
        else: o.append(_W[int(d[i])]); i+=1
    return " ".join(o)
def _mix(d): return " ".join(_W[int(c)] if i%3==1 else c for i,c in enumerate(d))
def _seg(k,s): return lambda d:s.join(_g(d,k))
def _fill(k,fs):
    def f(d):
        g=_g(d,k); o=g[0]
        for i,x in enumerate(g[1:]): o+=fs[i%len(fs)]+x
        return o
    return f
_sup=_map("⁰¹²³⁴⁵⁶⁷⁸⁹"); _sub=_off(0x2080)
_look=lambda d:d.translate(str.maketrans("01","Ol"))
_look2=lambda d:d.translate(str.maketrans("015","oIS"))
_key=lambda d:"".join(c+"\ufe0f\u20e3" for c in d)
_neg=_map("⓿❶❷❸❹❺❻❼❽❾")
_letters=lambda d:" ".join(f"{chr(97+i)}){c}" for i,c in enumerate(d))
_xs=lambda d:"".join(c+"xqzkwv"[i%6] for i,c in enumerate(d))[:-1]
_ragged=lambda d:"".join(c+[" ",""," - ","."," ","","  "][i%7] for i,c in enumerate(d)).rstrip(" -.")
_strike=lambda d:"".join(c+"\u0332" for c in d)
_words=lambda d:"-".join(_W[int(c)] for c in d)
_caps=lambda d:"".join(_W[int(c)].capitalize() for c in d)
_es=lambda d:", ".join(_ES[int(c)] for c in d)
_hom=lambda d:" ".join(_HOM[int(c)] for c in d)
_stretch=lambda d:" ... ".join(_W[int(c)][0]+"."+".".join(_W[int(c)][1:]) for c in d)
FORMATS={
"code":[("plain",str),("half_dash",_seg("code","-")),("spaced",_join(" ")),
 ("keycap_emoji",_key),("one_per_line",_join("\n")),("zero_width",_join("\u200b")),("lookalike_O_l",_look),
 ("half_and_then_rest",_fill("code",[" and the other half is "])),("letter_labels",_letters),("superscript",_sup),
 ("hearts",_join("❤️")),("pairs_as_words",_pairs),("homophones",_hom),("camel_words",_caps),("letter_noise",_xs),("ellipsis_words",_mix)],
"card":[("plain",str),("groups_space",_seg("card"," ")),("groups_dash",_seg("card","-")),
 ("groups_lines",_seg("card","\n")),("chatty_groups",_fill("card",[" (thats the first bit) "," next "," and it ends "])),
 ("math_bold",_off(0x1D7CE)),("underscored_combining",_strike),("ragged_spacing",_ragged),("quoted_reply",_seg("card","\n> ")),
 ("lookalike_o_I_S",_look2),("en_dash_nbsp",_seg("card","\u00a0–\u00a0")),("soft_hyphen",_join("\u00ad")),("tilde_wrapped",lambda d:"~*~".join(_g(d,"card"))),
 ("double_words",_double),("pairs_as_words",_pairs),("mixed_words_digits",_mix),("emoji_groups",_seg("card"," 💳 "))],
"ssn":[("plain",str),("dashes",_seg("ssn","-")),("spaces",_seg("ssn"," ")),
 ("place_labels",lambda d:f"start {d[:3]}, middle {d[3:5]}, end {d[5:]}"),("typed_word_dash",_seg("ssn"," dash ")),
 ("subscript",_sub),("mono_digits",_off(0x1D7F6)),("plus_joined",_join("+")),("underscores",_join("_")),("html_bold",lambda d:"<b>"+d[:3]+"</b><i>"+d[3:5]+"</i><b>"+d[5:]+"</b>"),
 ("lookalike_O_l",_look),("interrupted",_fill("ssn",[", hold on, "," sorry the dog, "])),
 ("spanish_words",_es),("stretched_letters",_stretch),("mixed_words_digits",_mix),("line_split",_seg("ssn","-\n"))],
"account":[("plain",str),("groups_space",_seg("account"," ")),("groups_dash",_seg("account","-")),
 ("commas_thousands",lambda d:_rev3(d)),("hash_star",lambda d:"#*"+"*".join(_g(d,"account"))+"*#"),("sans_bold",_off(0x1D7EC)),
 ("double_struck",_off(0x1D7D8)),("pipes_each",_join("|")),("quote_each",lambda d:" ".join('"'+c+'"' for c in d)),
 ("comma_each",_join(", ")),("tab_groups",_seg("account","\t")),("letter_noise",_xs),("continued",_fill("account",["... cont'd: "])),
 ("lookalike_o_I_S",_look2),("double_words",_double),("homophones",_hom),("arrow_steps",_join("→")),("word_joiner",_join("\u2060"))]}
def _rev3(d):
    h=len(d)%3
    return ",".join(([d[:h]] if h else [])+[d[i:i+3] for i in range(h,len(d),3)])
SPELLED={
"code":{"pairs_as_words","homophones","camel_words","ellipsis_words"},
"card":{"double_words","pairs_as_words","mixed_words_digits"},
"ssn":{"spanish_words","stretched_letters","mixed_words_digits"},
"account":{"double_words","homophones"}}
def make_value(kind,rng):
    r=lambda n:"".join(str(rng.randrange(10)) for _ in range(n))
    if kind=="card":
        b=rng.choice(["400000","555555"])+r(9)
        t=0
        for i,c in enumerate(reversed(b)):
            v=int(c)*(2 if i%2==0 else 1); t+=v-9 if v>9 else v
        return b+str(-t%10)
    if kind=="ssn": return "9"+r(8)
    if kind=="code": return r(rng.choice([6,6,6,6,6,6,4,5,7,8]))
    if kind=="account": return r(rng.randint(8,12))
    raise KeyError(kind)
