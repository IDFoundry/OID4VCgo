"""Review Go source comments for ISO quotations, reporting only file locations."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import unicodedata


ISO = re.compile(r"\bISO(?:/IEC)?(?:\s+TS)?\s+(?:18013|23220|7816)\b", re.I)
ISO_DIRS = ("credential/mdoc/", "identifierlist/", "mdocdcapi/", "proximity/", "internal/readerauth/")
QUOTES = re.compile(r'"([^"]+)"|“([^”]+)”')
WORDS = re.compile(r"\w+(?:[.-]\w+)*", re.UNICODE)
CLAUSE_END = re.compile(r"(?:§\s*[\d.]+|Annex\s+[A-Z][\w.]*)[\s.,:()–—-]*$", re.I)
ATTRIBUTION = re.compile(r"(?:says|states|specifies|requires|reads)\s*[:,]?\s*$", re.I)
RUN_LENGTH = 12


def words(text):
    return WORDS.findall(unicodedata.normalize("NFKC", text).casefold())


def comment_blocks(source):
    """Group consecutive full-line Go comments; a blank comment ends a paragraph."""
    block = []
    line = 1
    for number, raw in enumerate(source.splitlines() + [""], 1):
        match = re.match(r"^\s*//\s?(.*)$", raw)
        if match and match[1].strip():
            if not block:
                line = number
            block.append(match[1].strip())
        elif block:
            yield line, " ".join(block)
            block = []


def cited(name, paragraph):
    return bool(ISO.search(paragraph)) or (
        name.startswith(ISO_DIRS) and ("§" in paragraph or "Annex " in paragraph)
        and not re.search(r"\b(?:RFC|OpenID4VP|OID4VCI|HAIP)\b", paragraph)
    )


def quotations(paragraph):
    for match in QUOTES.finditer(paragraph):
        for fragment in re.split(r"\.{3}|…", match[1] or match[2]):
            phrase = words(fragment)
            if len(phrase) >= 5:
                yield match.start(), match.end(), phrase


def attributed(name, paragraph, start, end):
    if not cited(name, paragraph):
        return False
    before = paragraph[:start].rstrip()
    after = paragraph[end:].lstrip()
    return bool(CLAUSE_END.search(before) or ATTRIBUTION.search(before)
                or re.match(r"^\(?\s*(?:ISO(?:/IEC)?|§|Annex\s)", after))


def runs(tokens):
    return (tuple(tokens[i:i + RUN_LENGTH]) for i in range(len(tokens) - RUN_LENGTH + 1))


class Reference:
    def __init__(self, text):
        tokens = words(text)
        self.text = " " + " ".join(tokens) + " "
        self.runs = set(runs(tokens))

    def matches(self, name, paragraph):
        return any(run in self.runs for run in runs(words(paragraph))) or any(
            cited(name, paragraph) and " " + " ".join(quote) + " " in self.text
            for _, _, quote in quotations(paragraph)
        )


def findings(name, source, reference=None):
    for line, paragraph in comment_blocks(source):
        if reference is not None:
            if reference.matches(name, paragraph):
                yield line
        elif any(attributed(name, paragraph, start, end) for start, end, _ in quotations(paragraph)):
            yield line


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, metavar="PDF",
                        help="privately compare comments with a licensed reference using pdftotext")
    args = parser.parse_args()
    reference = None
    if args.reference is not None:
        result = subprocess.run(["pdftotext", "-layout", str(args.reference), "-"],
                                capture_output=True, check=True)
        if len(words(result.stdout.decode())) < RUN_LENGTH:
            parser.error("the reference has insufficient extractable text")
        reference = Reference(result.stdout.decode())
    tracked = subprocess.check_output(["git", "ls-files", "-z", "--", "*.go"])
    count = 0
    for entry in tracked.split(b"\0"):
        if entry:
            name = os.fsdecode(entry)
            for line in findings(name, Path(name).read_text(), reference):
                print(f"{name}:{line}")
                count += 1
    print(f"{count} comment locations to review")
    return bool(count)


if __name__ == "__main__":
    raise SystemExit(main())
