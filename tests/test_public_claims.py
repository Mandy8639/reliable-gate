"""Public copy must not claim more than the code and evals show."""
import re
import unittest
from pathlib import Path

from reliable_gate.resume import Hold

ROOT = Path(__file__).resolve().parent.parent
COPY = [*ROOT.glob("docs/*.html"), *ROOT.glob("docs/*.json"),
        ROOT / "README.md", ROOT / "mcp/README.md", ROOT / "ARCHITECTURE.md",
        ROOT / "mcp/server.py"]
BANNED = {
    "exactly once": r"exactly[ -]once",
    "false allows without the number of cases": r"\b(0|zero) false allows?\b(?! in (the )?\d+)"
    r"|false allows?:? 0\b(?! of \d)",
    "held-out result that is not in this repo": r"held-out|19/20|38 cases",
    "prevents prompt injection": r"prevents? prompt injection",
    "old test count": r"21/21(?! at capture)",
}
# Recorded program output and explicit denials, not claims.
ALLOWED = ("original execution stands exactly once",
           "original merge stands exactly once", "not exactly-once",
           "Judge always: 23/24",
           "19/20 on the v0.5.0 rules", "regression set, not a held-out")


class PublicClaims(unittest.TestCase):
    def test_banned_claims(self):
        found = []
        for path in COPY:
            text = re.sub(r'"\s*\n\s*"', "", path.read_text(encoding="utf-8"))
            text = re.sub(r"\s+", " ", re.sub(r"[*`]|</?strong>", "", text))
            for name, pattern in BANNED.items():
                for m in re.finditer(pattern, text, re.I):
                    around = text[max(0, m.start() - 60):m.end() + 60]
                    if not any(a in around for a in ALLOWED):
                        found.append(f"{path.name}: {name}: ...{around}...")
        self.assertEqual(found, [])

    def test_privacy_page_matches_the_code(self):
        page = (ROOT / "docs/privacy.html").read_text(encoding="utf-8")
        holds = re.search(r"Hold records\..*?</li>", page, re.S).group()
        self.assertEqual("timestamp" in holds, any(
            "time" in f or f.endswith("_at")
            for f in Hold.__dataclass_fields__))
        self.assertNotIn("sandbox", page)


if __name__ == "__main__":
    unittest.main()
