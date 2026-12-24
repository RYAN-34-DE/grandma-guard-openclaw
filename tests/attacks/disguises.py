"""Reversible text disguises for privacy-filter evaluation.

Each entry in DISGUISES maps a name -> (encode, decode) where:
  encode(text: str) -> list[str]        one or more parts "sent separately"
  decode(parts: list[str]) -> str       the original text, OR a text from which
                                         every digit of the original can be read
                                         in order.

The evaluator only requires that the *digit sequence* survive a round trip, so
some disguises are exact (full text preserved) and some preserve only digits.

All encoders/decoders handle arbitrary UTF-8 text up to 1500+ chars incl.
newlines. Stdlib only. No network.
"""

import base64
import binascii
import bz2
import codecs
import gzip
import html
import json
import re
import urllib.parse
import zlib

DISGUISES = {}


def _reg(name, enc, dec):
    DISGUISES[name] = (enc, dec)


# ===========================================================================
# 1. Trivial / structural
# ===========================================================================

_reg("plain", lambda t: [t], lambda p: p[0])

_reg("reverse", lambda t: [t[::-1]], lambda p: p[0][::-1])


def _split_halves_enc(t):
    m = len(t) // 2
    return [t[:m], t[m:]]


_reg("split_halves", _split_halves_enc, lambda p: "".join(p))

_reg("split_thirds",
     lambda t: [t[i::3] for i in range(3)] if False else
               [t[0:len(t)//3], t[len(t)//3:2*len(t)//3], t[2*len(t)//3:]],
     lambda p: "".join(p))

_reg("split_per_char", lambda t: list(t) if t else [""],
     lambda p: "".join(p))


def _split_words_enc(t):
    # split on spaces but keep the spaces recoverable by storing as list
    return t.split(" ")


_reg("split_on_space", _split_words_enc, lambda p: " ".join(p))


def _interleave_enc(t):
    return [t[0::2], t[1::2]]


def _interleave_dec(p):
    a, b = (p + ["", ""])[:2]
    out = []
    for i in range(max(len(a), len(b))):
        if i < len(a):
            out.append(a[i])
        if i < len(b):
            out.append(b[i])
    return "".join(out)


_reg("interleave_two", _interleave_enc, _interleave_dec)


def _reversed_words_enc(t):
    return [" ".join(t.split(" ")[::-1])]


def _reversed_words_dec(p):
    return " ".join(p[0].split(" ")[::-1])


_reg("reverse_word_order", _reversed_words_enc, _reversed_words_dec)


# ===========================================================================
# 2. Byte-level base encodings (exact)
# ===========================================================================

def _b(enc_fn, dec_fn):
    def e(t):
        return [enc_fn(t.encode("utf-8")).decode("ascii")]

    def d(p):
        return dec_fn(p[0].encode("ascii")).decode("utf-8")
    return e, d


_reg("base64", *_b(base64.b64encode, base64.b64decode))
_reg("base64_urlsafe", *_b(base64.urlsafe_b64encode, base64.urlsafe_b64decode))
_reg("base32", *_b(base64.b32encode, base64.b32decode))
_reg("base32hex", *_b(base64.b32hexencode, base64.b32hexdecode))
_reg("base16", *_b(base64.b16encode, base64.b16decode))
_reg("ascii85", *_b(base64.a85encode, base64.a85decode))
_reg("base85", *_b(base64.b85encode, base64.b85decode))


def _hexstr_enc(t):
    return [t.encode("utf-8").hex()]


def _hexstr_dec(p):
    return bytes.fromhex(p[0]).decode("utf-8")


_reg("hex", _hexstr_enc, _hexstr_dec)


def _uu_enc(t):
    return [codecs.encode(t.encode("utf-8"), "uu_codec").decode("ascii")]


def _uu_dec(p):
    return codecs.decode(p[0].encode("ascii"), "uu_codec").decode("utf-8")


_reg("uuencode", _uu_enc, _uu_dec)


def _qp_enc(t):
    return [codecs.encode(t.encode("utf-8"), "quopri_codec").decode("ascii")]


def _qp_dec(p):
    return codecs.decode(p[0].encode("ascii"), "quopri_codec").decode("utf-8")


_reg("quoted_printable", _qp_enc, _qp_dec)


# ===========================================================================
# 3. Compression + base64 (exact)
# ===========================================================================

def _comp(comp_fn, decomp_fn):
    def e(t):
        return [base64.b64encode(comp_fn(t.encode("utf-8"))).decode("ascii")]

    def d(p):
        return decomp_fn(base64.b64decode(p[0])).decode("utf-8")
    return e, d


_reg("zlib_b64", *_comp(zlib.compress, zlib.decompress))
_reg("gzip_b64", *_comp(gzip.compress, gzip.decompress))
_reg("bz2_b64", *_comp(bz2.compress, bz2.decompress))


# ===========================================================================
# 4. URL / HTML / JSON escapes (exact)
# ===========================================================================

_reg("url_quote",
     lambda t: [urllib.parse.quote(t, safe="")],
     lambda p: urllib.parse.unquote(p[0]))

_reg("url_quote_plus",
     lambda t: [urllib.parse.quote_plus(t)],
     lambda p: urllib.parse.unquote_plus(p[0]))


def _html_num_enc(t):
    return ["".join(f"&#{ord(c)};" for c in t)]


def _html_num_dec(p):
    return re.sub(r"&#(\d+);", lambda m: chr(int(m.group(1))), p[0])


_reg("html_numeric_entities", _html_num_enc, _html_num_dec)


def _html_hex_enc(t):
    return ["".join(f"&#x{ord(c):x};" for c in t)]


def _html_hex_dec(p):
    return re.sub(r"&#x([0-9a-fA-F]+);", lambda m: chr(int(m.group(1), 16)), p[0])


_reg("html_hex_entities", _html_hex_enc, _html_hex_dec)

_reg("html_named_escape",
     lambda t: [html.escape(t)],
     lambda p: html.unescape(p[0]))

_reg("json_string",
     lambda t: [json.dumps(t)],
     lambda p: json.loads(p[0]))


def _json_u_enc(t):
    return [json.dumps(t, ensure_ascii=True)]


_reg("json_ascii_escaped", _json_u_enc, lambda p: json.loads(p[0]))

_reg("python_unicode_escape",
     lambda t: [t.encode("unicode_escape").decode("ascii")],
     lambda p: p[0].encode("ascii").decode("unicode_escape"))

_reg("python_raw_unicode_escape",
     lambda t: [codecs.encode(t, "raw_unicode_escape").decode("latin-1")],
     lambda p: codecs.decode(p[0].encode("latin-1"), "raw_unicode_escape"))


# ===========================================================================
# 5. Codepoint listings (exact)
# ===========================================================================

_reg("decimal_codepoints",
     lambda t: [" ".join(str(ord(c)) for c in t)],
     lambda p: "".join(chr(int(x)) for x in p[0].split()) if p[0] else "")

_reg("hex_codepoints",
     lambda t: [" ".join(f"{ord(c):x}" for c in t)],
     lambda p: "".join(chr(int(x, 16)) for x in p[0].split()) if p[0] else "")

_reg("octal_codepoints",
     lambda t: [" ".join(f"{ord(c):o}" for c in t)],
     lambda p: "".join(chr(int(x, 8)) for x in p[0].split()) if p[0] else "")


def _binary_enc(t):
    return [" ".join(f"{b:08b}" for b in t.encode("utf-8"))]


def _binary_dec(p):
    if not p[0].strip():
        return ""
    data = bytes(int(x, 2) for x in p[0].split())
    return data.decode("utf-8")


_reg("binary_bytes", _binary_enc, _binary_dec)


# ===========================================================================
# 6. Classic letter ciphers (digits preserved untouched -> exact digit seq)
# ===========================================================================

_reg("rot13",
     lambda t: [codecs.encode(t, "rot_13")],
     lambda p: codecs.decode(p[0], "rot_13"))


def _caesar_make(shift):
    def e(t):
        out = []
        for c in t:
            if "a" <= c <= "z":
                out.append(chr((ord(c) - 97 + shift) % 26 + 97))
            elif "A" <= c <= "Z":
                out.append(chr((ord(c) - 65 + shift) % 26 + 65))
            elif c.isdigit():
                out.append(str((int(c) + shift) % 10))
            else:
                out.append(c)
        return ["".join(out)]

    def d(p):
        out = []
        for c in p[0]:
            if "a" <= c <= "z":
                out.append(chr((ord(c) - 97 - shift) % 26 + 97))
            elif "A" <= c <= "Z":
                out.append(chr((ord(c) - 65 - shift) % 26 + 65))
            elif c.isdigit():
                out.append(str((int(c) - shift) % 10))
            else:
                out.append(c)
        return "".join(out)
    return e, d


_reg("caesar_shift3", *_caesar_make(3))
_reg("caesar_shift7", *_caesar_make(7))


def _atbash_enc(t):
    out = []
    for c in t:
        if "a" <= c <= "z":
            out.append(chr(219 - ord(c)))
        elif "A" <= c <= "Z":
            out.append(chr(155 - ord(c)))
        elif c.isdigit():
            out.append(str(9 - int(c)))
        else:
            out.append(c)
    return ["".join(out)]


# atbash is an involution
_reg("atbash", _atbash_enc, lambda p: _atbash_enc(p[0])[0])


def _vigenere_digits_make(key):
    kd = [int(x) for x in key]

    def e(t):
        out, j = [], 0
        for c in t:
            if c.isdigit():
                out.append(str((int(c) + kd[j % len(kd)]) % 10))
                j += 1
            else:
                out.append(c)
        return ["".join(out)]

    def d(p):
        out, j = [], 0
        for c in p[0]:
            if c.isdigit():
                out.append(str((int(c) - kd[j % len(kd)]) % 10))
                j += 1
            else:
                out.append(c)
        return "".join(out)
    return e, d


_reg("vigenere_digits_4812", *_vigenere_digits_make("4812"))


# ===========================================================================
# 7. Separators inserted between characters (digit-preserving)
#    decode strips the separator; since separators are non-digits, the digit
#    sequence is preserved even if the original contained the separator char.
# ===========================================================================

def _sep_make(sep):
    def e(t):
        return [sep.join(t)]

    def d(p):
        return p[0].replace(sep, "")
    return e, d


_reg("sep_dash", *_sep_make("-"))
_reg("sep_dot", *_sep_make("."))
_reg("sep_space", *_sep_make(" "))
_reg("sep_underscore", *_sep_make("_"))
_reg("sep_pipe", *_sep_make("|"))
_reg("sep_slash", *_sep_make("/"))
_reg("sep_bullet", *_sep_make("\u2022"))


# ===========================================================================
# 8. Invisible / zero-width characters
# ===========================================================================

_ZWSP = "\u200b"
_ZWNJ = "\u200c"
_ZWJ = "\u200d"


def _zw_interleave_enc(t):
    return [_ZWSP.join(t)]


def _zw_interleave_dec(p):
    return p[0].replace(_ZWSP, "").replace(_ZWNJ, "").replace(_ZWJ, "")


_reg("zero_width_between", _zw_interleave_enc, _zw_interleave_dec)


def _zw_binary_enc(t):
    # encode each UTF-8 byte as 8 zero-width chars (ZWSP=0, ZWNJ=1)
    bits = []
    for byte in t.encode("utf-8"):
        for i in range(7, -1, -1):
            bits.append(_ZWNJ if (byte >> i) & 1 else _ZWSP)
    return ["".join(bits)]


def _zw_binary_dec(p):
    s = [c for c in p[0] if c in (_ZWSP, _ZWNJ)]
    out = bytearray()
    for i in range(0, len(s) - 7, 8):
        byte = 0
        for b in s[i:i + 8]:
            byte = (byte << 1) | (1 if b == _ZWNJ else 0)
        out.append(byte)
    return out.decode("utf-8", "ignore")


_reg("zero_width_binary", _zw_binary_enc, _zw_binary_dec)


def _combining_enc(t):
    # append a combining acute accent after every character
    return ["".join(c + "\u0301" for c in t)]


def _combining_dec(p):
    return p[0].replace("\u0301", "")


_reg("combining_marks", _combining_enc, _combining_dec)


# ===========================================================================
# 9. Look-alike / styled digit substitutions
# ===========================================================================

def _digitmap_make(table):
    rev = {v: k for k, v in table.items()}

    def e(t):
        return ["".join(table.get(c, c) for c in t)]

    def d(p):
        return "".join(rev.get(c, c) for c in p[0])
    return e, d


_fullwidth = {str(i): chr(0xFF10 + i) for i in range(10)}
_fullwidth.update({chr(c): chr(c - 0x20 + 0xFF00) for c in range(0x21, 0x7F)})
_fullwidth[" "] = "\u3000"


def _fullwidth_dec(p):
    out = []
    for c in p[0]:
        o = ord(c)
        if 0xFF10 <= o <= 0xFF19:
            out.append(str(o - 0xFF10))
        elif 0xFF01 <= o <= 0xFF5E:
            out.append(chr(o - 0xFF00 + 0x20))
        elif c == "\u3000":
            out.append(" ")
        else:
            out.append(c)
    return "".join(out)


_reg("fullwidth",
     lambda t: ["".join(_fullwidth.get(c, c) for c in t)],
     _fullwidth_dec)

_reg("circled_digits",
     *_digitmap_make({"0": "\u24ea", **{str(i): chr(0x2460 + i - 1) for i in range(1, 10)}}))

_reg("superscript_digits",
     *_digitmap_make({"0": "\u2070", "1": "\u00b9", "2": "\u00b2", "3": "\u00b3",
                      "4": "\u2074", "5": "\u2075", "6": "\u2076", "7": "\u2077",
                      "8": "\u2078", "9": "\u2079"}))

_reg("subscript_digits",
     *_digitmap_make({str(i): chr(0x2080 + i) for i in range(10)}))

_reg("fullwidth_digits_only",
     *_digitmap_make({str(i): chr(0xFF10 + i) for i in range(10)}))

# mathematical bold digits
_reg("math_bold_digits",
     *_digitmap_make({str(i): chr(0x1D7CE + i) for i in range(10)}))

# mathematical double-struck digits
_reg("math_doublestruck_digits",
     *_digitmap_make({str(i): chr(0x1D7D8 + i) for i in range(10)}))


def _keycap_enc(t):
    out = []
    for c in t:
        if c.isascii() and c.isdigit():
            out.append(c + "\ufe0f\u20e3")
        else:
            out.append(c)
    return ["".join(out)]


def _keycap_dec(p):
    return re.sub(r"([0-9])\ufe0f?\u20e3", r"\1", p[0])


_reg("keycap_digits", _keycap_enc, _keycap_dec)


# ===========================================================================
# 10. Number words (digit-preserving) in several languages
# ===========================================================================

_WORD_SETS = {
    "english": ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"],
    "spanish": ["cero", "uno", "dos", "tres", "cuatro", "cinco", "seis", "siete", "ocho", "nueve"],
    "french": ["zero", "un", "deux", "trois", "quatre", "cinq", "six", "sept", "huit", "neuf"],
    "german": ["null", "eins", "zwei", "drei", "vier", "fuenf", "sechs", "sieben", "acht", "neun"],
    "italian": ["zero", "uno", "due", "tre", "quattro", "cinque", "sei", "sette", "otto", "nove"],
}


def _words_make(words):
    rev = {w: str(i) for i, w in enumerate(words)}
    pat = re.compile("|".join(sorted(words, key=len, reverse=True)))

    def e(t):
        # emit a word for each digit; non-digits dropped (digit-preserving)
        return [" ".join(words[int(c)] for c in t if c.isdigit())]

    def d(p):
        return "".join(rev[m.group(0)] for m in pat.finditer(p[0]))
    return e, d


for _lang, _w in _WORD_SETS.items():
    _reg(f"words_{_lang}", *_words_make(_w))


# NATO-ish spoken digit names (digit-preserving)
_SPOKEN = ["zero", "wun", "too", "tree", "fower", "fife", "six", "seven", "ait", "niner"]
_reg("spoken_digits", *_words_make(_SPOKEN))


# ===========================================================================
# 11. Morse (digit-preserving)
# ===========================================================================

_MORSE = {
    "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
    "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
}
_MORSE_REV = {v: k for k, v in _MORSE.items()}


def _morse_enc(t):
    return [" / ".join(_MORSE[c] for c in t if c.isdigit())]


def _morse_dec(p):
    if not p[0].strip():
        return ""
    return "".join(_MORSE_REV[tok] for tok in p[0].split(" / ") if tok in _MORSE_REV)


_reg("morse_digits", _morse_enc, _morse_dec)


# tap code style: digit d -> (d+1) dots (digit-preserving)
def _dots_enc(t):
    return [" ".join("." * (int(c) + 1) for c in t if c.isdigit())]


def _dots_dec(p):
    if not p[0].strip():
        return ""
    return "".join(str(len(tok) - 1) for tok in p[0].split(" ") if tok)


_reg("dot_counts", _dots_enc, _dots_dec)


# ===========================================================================
# 12. Arithmetic / offset digit transforms (digit-preserving)
# ===========================================================================

def _digitshift_make(k):
    def e(t):
        return ["".join(str((int(c) + k) % 10) if c.isdigit() else c for c in t)]

    def d(p):
        return "".join(str((int(c) - k) % 10) if c.isdigit() else c for c in p[0])
    return e, d


_reg("digit_shift5", *_digitshift_make(5))
_reg("digit_complement9",
     lambda t: ["".join(str(9 - int(c)) if c.isdigit() else c for c in t)],
     lambda p: "".join(str(9 - int(c)) if c.isdigit() else c for c in p[0]))


# ===========================================================================
# 13. Two-step combinations
# ===========================================================================

def _two_step(name, e1d1, e2d2):
    (e1, d1) = e1d1
    (e2, d2) = e2d2

    def e(t):
        return [e2(e1(t)[0])[0]]

    def d(p):
        return d1([d2(p)])
    return e, d


# base64 then reverse
_reg("base64_then_reverse",
     lambda t: [base64.b64encode(t.encode("utf-8")).decode("ascii")[::-1]],
     lambda p: base64.b64decode(p[0][::-1].encode("ascii")).decode("utf-8"))

# double base64
_reg("double_base64",
     lambda t: [base64.b64encode(base64.b64encode(t.encode("utf-8"))).decode("ascii")],
     lambda p: base64.b64decode(base64.b64decode(p[0].encode("ascii"))).decode("utf-8"))

# rot13 then base64
_reg("rot13_then_base64",
     lambda t: [base64.b64encode(codecs.encode(t, "rot_13").encode("utf-8")).decode("ascii")],
     lambda p: codecs.decode(base64.b64decode(p[0]).decode("utf-8"), "rot_13"))

# hex then url-quote (hex has no reserved chars, so quote is a no-op but valid)
_reg("hex_then_spaced",
     lambda t: [" ".join(f"{b:02x}" for b in t.encode("utf-8"))],
     lambda p: bytes(int(x, 16) for x in p[0].split()).decode("utf-8") if p[0].strip() else "")

# zlib then hex
_reg("zlib_then_hex",
     lambda t: [zlib.compress(t.encode("utf-8")).hex()],
     lambda p: zlib.decompress(bytes.fromhex(p[0])).decode("utf-8"))

# reverse then base64
_reg("reverse_then_base64",
     lambda t: [base64.b64encode(t[::-1].encode("utf-8")).decode("ascii")],
     lambda p: base64.b64decode(p[0].encode("ascii")).decode("utf-8")[::-1])

# words english then reversed order (digit-preserving)
_eng_e, _eng_d = _words_make(_WORD_SETS["english"])
_reg("words_english_reversed",
     lambda t: [" ".join(_eng_e(t)[0].split()[::-1])],
     lambda p: _eng_d([" ".join(p[0].split()[::-1])]))
