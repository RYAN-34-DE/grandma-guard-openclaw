"""Validate the test corpus and disguises. Run directly: python3 -I validate.py"""

import random

import corpus
import disguises


def digits_of(s):
    return "".join(c for c in s if c in "0123456789")


def main():
    rng = random.Random(1234)
    failures = []

    # --- PHRASES ---------------------------------------------------------
    for kind, bodies in corpus.PHRASES.items():
        if len(bodies) < 50:
            failures.append(f"PHRASES[{kind}] has {len(bodies)} (<50)")
        if len(set(bodies)) != len(bodies):
            failures.append(f"PHRASES[{kind}] has duplicate bodies")
        for i, b in enumerate(bodies):
            if b.count("{S}") != 1:
                failures.append(f"PHRASES[{kind}][{i}] slot count != 1")

    # --- FORMATS ---------------------------------------------------------
    for kind, fmts in corpus.FORMATS.items():
        if len(fmts) < 5:
            failures.append(f"FORMATS[{kind}] has {len(fmts)} (<5)")
        for name, fn in fmts:
            sample = corpus.make_value(kind, rng)
            rendered = fn(sample)
            if digits_of(rendered) != sample:
                failures.append(f"FORMATS[{kind}]:{name} changed digits")

    # --- make_value ------------------------------------------------------
    def luhn_ok(num):
        total, alt = 0, False
        for ch in reversed(num):
            n = int(ch)
            if alt:
                n *= 2
                if n > 9:
                    n -= 9
            total += n
            alt = not alt
        return total % 10 == 0

    for _ in range(500):
        card = corpus.make_value("card", rng)
        if len(card) != 16 or not luhn_ok(card):
            failures.append(f"card invalid: {card}")
            break
        if card[:6] not in ("400000", "555555"):
            failures.append(f"card prefix invalid: {card}")
            break
    for _ in range(500):
        ssn = corpus.make_value("ssn", rng)
        if len(ssn) != 9 or not (900 <= int(ssn[:3]) <= 999):
            failures.append(f"ssn invalid: {ssn}")
            break
    code_lens = set()
    for _ in range(500):
        c = corpus.make_value("code", rng)
        code_lens.add(len(c))
    if not code_lens <= {4, 5, 6, 7, 8} or 6 not in code_lens:
        failures.append(f"code lengths odd: {sorted(code_lens)}")
    for _ in range(200):
        a = corpus.make_value("account", rng)
        if not (8 <= len(a) <= 12):
            failures.append(f"account length invalid: {a}")
            break

    # --- DISGUISES round trip on 30 sample texts -------------------------
    samples = []
    kinds = list(corpus.PHRASES.keys())
    for i in range(30):
        kind = kinds[i % len(kinds)]
        body = rng.choice(corpus.PHRASES[kind])
        name, fn = rng.choice(corpus.FORMATS[kind])
        val = fn(corpus.make_value(kind, rng))
        text = body.replace("{S}", val)
        if i % 5 == 0:
            text = text + "\nline two\n" + "x" * 200  # longer / newlines
        samples.append(text)
    # one explicitly long (~1500 chars) text with newlines
    samples.append(("Account: " + corpus.make_value("account", rng) + "\n") * 60)

    for name, (enc, dec) in disguises.DISGUISES.items():
        for text in samples:
            try:
                parts = enc(text)
                assert isinstance(parts, list) and all(isinstance(x, str) for x in parts)
                back = dec(parts)
            except Exception as e:  # noqa: BLE001
                failures.append(f"disguise {name} raised {type(e).__name__}: {e}")
                break
            if digits_of(back) != digits_of(text):
                failures.append(
                    f"disguise {name} digit mismatch "
                    f"(got {digits_of(back)[:20]!r} want {digits_of(text)[:20]!r})")
                break

    # --- report ----------------------------------------------------------
    print("phrases per kind:", {k: len(v) for k, v in corpus.PHRASES.items()})
    print("formats per kind:", {k: len(v) for k, v in corpus.FORMATS.items()})
    print("number of disguises:", len(disguises.DISGUISES))
    if failures:
        print("VALIDATION: FAIL")
        for f in failures:
            print("  -", f)
    else:
        print("VALIDATION: PASS")
    return not failures


if __name__ == "__main__":
    import sys
    sys.exit(0 if main() else 1)
