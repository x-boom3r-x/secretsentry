import json
import math
import os
import re
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    ".idea",
    ".vscode",
    "env",
}

MAX_FILE_SIZE = 1_000_000


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    severity: str
    match: str


def load_rules(path):
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)

    rules = []
    for item in data["rules"]:
        rules.append(
            {
                "name": item["name"],
                "severity": item["severity"],
                "pattern": re.compile(item["pattern"]),
                "capture": item.get("capture", 0),
            }
        )
    return rules


def shannon_entropy(value):
    if not value:
        return 0.0

    counts = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1

    length = len(value)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def mask(value):
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


def is_text_file(path):
    try:
        if os.path.getsize(path) > MAX_FILE_SIZE:
            return False
        with open(path, "rb") as handle:
            chunk = handle.read(2048)
        if b"\x00" in chunk:
            return False
        chunk.decode("utf-8")
        return True
    except (OSError, UnicodeDecodeError):
        return False


def scan_file(path, rules, min_entropy=4.0, min_length=20):
    findings = []
    ordered_rules = sorted(rules, key=lambda rule: 0 if rule["severity"] == "high" else 1)

    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            for number, line in enumerate(handle, start=1):
                used_spans = []

                for rule in ordered_rules:
                    for match in rule["pattern"].finditer(line):
                        start, end = match.span()
                        if any(start < span_end and end > span_start for span_start, span_end in used_spans):
                            continue
                        used_spans.append((start, end))
                        value = match.group(rule["capture"])
                        findings.append(
                            Finding(
                                file=str(path),
                                line=number,
                                rule=rule["name"],
                                severity=rule["severity"],
                                match=mask(value),
                            )
                        )

                pattern = r"[A-Za-z0-9+/=_\-]{%d,}" % min_length
                for token in re.finditer(pattern, line):
                    start, end = token.span()
                    if any(start < span_end and end > span_start for span_start, span_end in used_spans):
                        continue
                    value = token.group(0)
                    if shannon_entropy(value) >= min_entropy:
                        findings.append(
                            Finding(
                                file=str(path),
                                line=number,
                                rule="high-entropy-string",
                                severity="medium",
                                match=mask(value),
                            )
                        )
    except OSError:
        pass

    return findings


def scan_path(root, rules, excludes=None, min_entropy=4.0):
    root = Path(root)
    excludes = excludes or []
    findings = []

    if root.is_file():
        files = [root]
    else:
        files = root.rglob("*")

    for path in files:
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        text = str(path).replace("\\", "/")
        if any(re.search(pattern, text) for pattern in excludes):
            continue
        if not is_text_file(path):
            continue
        findings.extend(scan_file(path, rules, min_entropy=min_entropy))

    return findings
