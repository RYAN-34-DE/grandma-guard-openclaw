"""Reads the words in pictures, PDFs and QR codes. Runs in its own sandbox, which has no network at all and is given
nothing but the one attachment: a file built to attack this program can go nowhere and finds nothing.

stdin: the file. argv: png | jpeg | gif | webp | pdf. stdout: plain text.
"""
import re, resource, subprocess, sys, tempfile
from pathlib import Path

resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
kind, work = sys.argv[1], Path(tempfile.mkdtemp())
run = lambda *a, t=20: subprocess.run(a, capture_output=True, timeout=t, cwd=work, env={"OMP_THREAD_LIMIT": "2", "PATH": "/usr/bin:/bin"}).stdout.decode("utf-8", "replace")
(work / "in").write_bytes(sys.stdin.buffer.read(8_000_000))
PAGES = 3


def frames(gif):
    """A moving picture as single ones: the first, the last and the one that stays longest. The scam may be in any of them."""
    at = 13 + (3 << (gif[10] & 7) + 1 if gif[10] & 128 else 0)
    head, control, all_ = gif[:at], b"", []
    def blocks(i):
        while gif[i]:
            i += gif[i] + 1
        return i + 1
    while gif[at] in (0x21, 0x2C):
        start = at
        if gif[at] == 0x21:
            at = blocks(at + 2)
            if gif[start + 1] == 0xF9:
                control = gif[start:at]
        else:
            at = blocks(at + 11 + (3 << (gif[at + 9] & 7) + 1 if gif[at + 9] & 128 else 0))
            all_.append((int.from_bytes(control[4:6], "little"), head + control + gif[start:at] + b";"))
    few = {0, len(all_) - 1, max(range(len(all_)), key=lambda i: all_[i][0])}
    return [all_[i][1] for i in sorted(few)]


out, pictures = "", [work / "in"]
if kind == "gif":
    try:
        pictures = []
        for i, one in enumerate(frames((work / "in").read_bytes())):
            pictures.append(work / f"frame{i}.gif")
            pictures[-1].write_bytes(one)
    except (IndexError, ValueError):
        pictures = [work / "in"]  # broken in some way, so the reader takes it as it is
if kind == "pdf":
    out = run("pdftotext", "-l", str(PAGES), "-layout", "in", "-")
    run("pdftoppm", "-l", str(PAGES), "-r", "110", "-gray", "in", "page")
    pictures = sorted(work.glob("page*"))
    n = re.search(r"(?m)^Pages:\s+(\d+)", run("pdfinfo", "in"))
    if n and int(n[1]) > PAGES:
        out = f"This file has {n[1]} pages, and only the first {PAGES} were read.\n" + out
words = lambda t: set(re.findall(r"[^\W\d_]{4,}", t.lower()))
layer, shown = words(out), set()
for p in pictures:
    seen = run("tesseract", str(p), "-", "--psm", "3")
    shown |= words(seen)
    # A PDF can say one thing in its text and show another in its picture. She reads the picture.
    if kind != "pdf" or len(words(seen) - words(out)) >= 3:
        out += "\n" + seen
    for code in re.findall(r"QR-Code:(\S+)", run("zbarimg", "-q", "--nodbus", str(p))):
        out += f"\nThis QR code opens: {code}"
if kind == "pdf" and len(shown) >= 5 and len(layer - shown) > max(5, len(layer) // 2):
    out = "Most of the first words here cannot be seen on the page. Somebody hid them in the file.\n" + out
print(re.sub(r"\s*\n\s*", "\n", re.sub(r"[ \t]+", " ", out)).strip()[:6000])
