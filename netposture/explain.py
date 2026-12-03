"""Optional LLM explanations (`--explain`). Off by default; the tool works fully without it.

Only the finding and its evidence snippet are sent, and they are REDACTED first:
passwords, secrets, keys, SNMP communities and public IP addresses are replaced by
placeholders. Private (RFC 1918) addresses are kept because they carry the meaning
of the finding and identify nothing outside the organisation.

Configure with environment variables (or a .env file):
    NETPOSTURE_LLM_PROVIDER = gemini | groq
    NETPOSTURE_LLM_API_KEY  = <your key>
    NETPOSTURE_LLM_MODEL    = optional model name (provider defaults below)
"""

import os
import re
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import requests

from netposture.models import Finding

DEFAULT_MODELS = {"gemini": "gemini-2.5-flash", "groq": "llama-3.3-70b-versatile"}
KEEP_NETWORKS = [IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")]

# (pattern, replacement). Group 1 is the part we keep (the keyword), the value is replaced.
SECRET_PATTERNS = [
    # ip ospf message-digest-key 1 md5 [7] <key>  (must run before the generic "key" rule)
    (re.compile(r"\b(message-digest-key\s+\d+\s+md5(?:\s+\d)?)\s+\S+", re.IGNORECASE), r"\1 <REDACTED>"),
    # enable secret 5 <hash> / username x secret 5 <hash> / password 7 <x> / password <x>
    (re.compile(r"\b((?:secret|password)(?:\s+\d)?)\s+\S+", re.IGNORECASE), r"\1 <REDACTED>"),
    # snmp-server community <string> ...
    (re.compile(r"\b(snmp-server community)\s+\S+", re.IGNORECASE), r"\1 <REDACTED>"),
    # key-string 7 <x> / authentication-key <x> / tacacs-server key <x> / crypto isakmp key <x>
    (re.compile(r"\b((?:key-string|authentication-key|key)(?:\s+\d)?)\s+(?!md5\b|<REDACTED>)\S+", re.IGNORECASE),
     r"\1 <REDACTED>"),
]
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def redact(text: str) -> str:
    """Remove secrets and public IP addresses from config text before it leaves the machine."""
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    public_ids: dict[str, str] = {}

    def replace_ip(match: re.Match) -> str:
        value = match.group(1)
        try:
            ip = IPv4Address(value)
        except ValueError:
            return value  # not a real address (e.g. 999.1.1.1)
        if _is_mask(ip) or any(ip in net for net in KEEP_NETWORKS):
            return value
        public_ids.setdefault(value, f"<PUBLIC-IP-{len(public_ids) + 1}>")
        return public_ids[value]  # the same address always gets the same placeholder

    return IP_RE.sub(replace_ip, text)


def _is_mask(ip: IPv4Address) -> bool:
    """True for netmasks (255.255.255.0) and wildcard masks (0.0.0.255): not addresses."""
    bits = format(int(ip), "032b")
    return "01" not in bits or "10" not in bits


def build_prompt(finding: Finding) -> str:
    """The exact text sent to the LLM: redacted finding + evidence, nothing else."""
    return redact(
        "You are a network security engineer. Explain this Cisco configuration finding to a "
        "junior admin in 2-3 plain-English sentences, then give the exact IOS commands to fix it.\n\n"
        f"Finding: {finding.check_id} {finding.title} (severity {finding.severity.name})\n"
        f"Device: {finding.device or 'network-wide'}  Location: {finding.location or '-'}\n"
        f"Evidence:\n{finding.evidence}\n"
    )


def load_dotenv(path: Path = Path(".env")) -> None:
    """Minimal .env reader: KEY=VALUE lines, without overriding real environment variables."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"'))


def explain_finding(finding: Finding, provider: str, api_key: str, model: str | None = None) -> str:
    """Ask the configured LLM provider for an explanation of one finding."""
    prompt = build_prompt(finding)
    model = model or DEFAULT_MODELS[provider]
    if provider == "gemini":
        response = requests.post(
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
            headers={"x-goog-api-key": api_key},
            json={"contents": [{"parts": [{"text": prompt}]}]},
            timeout=60,
        )
        response.raise_for_status()
        return response.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
    if provider == "groq":
        response = requests.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}"},
            json={"model": model, "messages": [{"role": "user", "content": prompt}]},
            timeout=60,
        )
        response.raise_for_status()
        return response.json()["choices"][0]["message"]["content"].strip()
    raise ValueError(f"unknown LLM provider '{provider}' (use gemini or groq)")


def explain_findings(findings: list[Finding], min_severity) -> str | None:
    """Fill `ai_explanation` on findings at or above min_severity. Returns an error message or None."""
    load_dotenv()
    provider = os.environ.get("NETPOSTURE_LLM_PROVIDER", "").lower()
    api_key = os.environ.get("NETPOSTURE_LLM_API_KEY", "")
    if not provider or not api_key:
        return "Set NETPOSTURE_LLM_PROVIDER and NETPOSTURE_LLM_API_KEY (see .env.example) to use --explain."
    for finding in findings:
        if finding.severity >= min_severity:
            try:
                finding.ai_explanation = explain_finding(
                    finding, provider, api_key, os.environ.get("NETPOSTURE_LLM_MODEL") or None
                )
            except (requests.RequestException, KeyError, IndexError, ValueError) as exc:
                return f"LLM request failed: {exc}"
    return None
