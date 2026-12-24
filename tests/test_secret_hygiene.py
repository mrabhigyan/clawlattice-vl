"""Ironclad secret-hygiene guardrail test.

Fails immediately if any Nebius API token, private key, or raw credential pattern
appears in any non-gitignored file inside the repository, or if `.env` is not
ignored by `.gitignore`.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_PATTERNS = [
    re.compile(r"v1\.Cm[A-Za-z0-9_\-\.]{20,}"),
    re.compile(r"NEBIUS_API_KEY\s*=\s*v1\."),
    re.compile(r"Bearer\s+v1\.[A-Za-z0-9_\-\.]+"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PRIVATE )?PRIVATE KEY-----"),
    re.compile(r"velmask", re.IGNORECASE),
]

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv"}
SKIP_FILES = {".env"}


class TestSecretHygiene(unittest.TestCase):
    def test_gitignore_protects_dotenv(self) -> None:
        gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        lines = {line.strip() for line in gitignore.splitlines() if line.strip() and not line.startswith("#")}
        self.assertIn(".env", lines, ".gitignore MUST explicitly exclude .env")
        self.assertIn(".env.*", lines, ".gitignore MUST explicitly exclude .env.*")

    def test_zero_secrets_or_wrong_identity_in_repo_files(self) -> None:
        violations: list[str] = []
        for path in REPO_ROOT.rglob("*"):
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            if not path.is_file() or path.name in SKIP_FILES:
                continue
            if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp", ".mp4", ".m4a", ".wav", ".ico"}:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for pat in FORBIDDEN_PATTERNS:
                if pat.search(text):
                    # Allow the literal regex definition inside this test file only
                    if path.resolve() == Path(__file__).resolve() and "FORBIDDEN_PATTERNS" in text:
                        # Ensure no actual long token >= 35 chars after v1.Cm exists even in this file
                        if re.search(r"v1\.Cm[A-Za-z0-9_\-\.]{35,}", text):
                            violations.append(f"{path.relative_to(REPO_ROOT)} matched live token")
                        continue
                    violations.append(f"{path.relative_to(REPO_ROOT)} matched forbidden pattern {pat.pattern!r}")
        self.assertEqual(violations, [], f"Secret / identity hygiene violation(s): {violations}")


if __name__ == "__main__":
    unittest.main()
