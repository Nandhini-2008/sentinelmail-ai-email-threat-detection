import difflib
import re
from urllib.parse import urlparse

from app.services.email_parser import ParsedEmail, ParsedURLItem

FREE_WEBMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "aol.com", "icloud.com", "proton.me", "protonmail.com", "yandex.ru",
    "mail.ru", "gmx.com", "zoho.com",
}

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".loan",
    ".work", ".icu", ".buzz", ".cam", ".rest", ".monster", ".surf", ".zip", ".mov",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rb.gy", "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc",
}

PROTECTED_BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "office.com", "live.com", "outlook.com", "office365.com"},
    "office 365": {"microsoft.com", "office.com", "office365.com"},
    "apple": {"apple.com", "icloud.com"},
    "google": {"google.com", "accounts.google.com", "gmail.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.in"},
    "docusign": {"docusign.com", "docusign.net"},
    "netflix": {"netflix.com"},
    "stripe": {"stripe.com"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com"},
    "chase": {"chase.com"},
    "bank of america": {"bankofamerica.com"},
    "dropbox": {"dropbox.com"},
    "linkedin": {"linkedin.com"},
}

URGENCY_PATTERNS = [
    r"\bwithin\s+\d+\s+hours?\b",
    r"\bimmediately\b",
    r"\burgent\s+action\s+required\b",
    r"\baccount\s+(?:has\s+been\s+)?(?:suspended|locked|restricted|disabled|compromised)\b",
    r"\bunauthorized\s+(?:login|access|activity|transaction)\b",
    r"\bfinal\s+(?:notice|warning|reminder)\b",
    r"\bwill\s+be\s+(?:closed|terminated|deactivated|suspended)\b",
    r"\bexpire[sd]?\s+(?:today|soon|in\s+\d+)\b",
    r"\bfailure\s+to\s+(?:verify|comply|respond)\b",
]

CREDENTIAL_LURE_PATTERNS = [
    r"\bverify\s+your\s+(?:account|identity|email|password|billing|wallet)\b",
    r"\bconfirm\s+your\s+(?:password|credentials|identity|payment|details)\b",
    r"\breset\s+your\s+password\b",
    r"\bupdate\s+(?:your\s+)?(?:payment|billing|card|bank)\s+(?:method|info|information|details)\b",
    r"\b(?:one[- ]time\s+password|otp|2fa\s+code|verification\s+code)\b",
    r"\b(?:social\s+security|ssn|credit\s+card|cvv|pin\s+number|routing\s+number)\b",
    r"\b(?:wire\s+transfer|gift\s+cards?|crypto\s+wallet|seed\s+phrase|recovery\s+phrase)\b",
    r"\binvoice\s+attached\b",
    r"\boverdue\s+(?:invoice|payment)\b",
]

URL_PHISH_PATH_TOKENS = {
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "update", "billing", "suspend", "suspended", "wallet", "webscr",
    "password", "reset", "oauth", "token", "confirm", "unlock",
}

IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
EMAIL_IN_TEXT_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
URL_LIKE_TEXT_RE = re.compile(r"(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})", re.IGNORECASE)


def _domains_related(domain_a: str | None, domain_b: str | None) -> bool:
    if not domain_a or not domain_b:
        return False
    a = domain_a.lower().strip(".")
    b = domain_b.lower().strip(".")
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _find_lookalike_brand(domain: str | None) -> tuple[str, str] | None:
    if not domain:
        return None
    d = domain.lower()
    base_label = d.split(".")[0]
    normalized = (
        base_label.replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("@", "a")
        .replace("-", "")
    )
    for brand, official_domains in PROTECTED_BRANDS.items():
        if any(_domains_related(d, off) for off in official_domains):
            continue
        brand_clean = brand.replace(" ", "")
        if brand_clean in normalized and len(base_label) <= len(brand_clean) + 10:
            return brand, sorted(official_domains)[0]
        ratio = difflib.SequenceMatcher(None, normalized, brand_clean).ratio()
        if ratio >= 0.80 and abs(len(normalized) - len(brand_clean)) <= 3:
            return brand, sorted(official_domains)[0]
    return None


def analyze_url(item: ParsedURLItem) -> dict:
    """Analyze an extracted URL for phishing and obfuscation indicators."""
    flags: list[str] = []
    risk = 0
    parsed = urlparse(item.url)
    host = (parsed.hostname or "").lower()
    path_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()

    if IP_HOST_RE.match(host) or (":" in host and not host.startswith("localhost")):
        flags.append("Uses raw IP address instead of domain name")
        risk += 35

    if "@" in (parsed.netloc or ""):
        flags.append("Contains '@' credential-masking obfuscation in URL authority")
        risk += 40

    if "xn--" in host:
        flags.append("Uses Punycode/IDN domain encoding (homograph risk)")
        risk += 30

    if host in URL_SHORTENERS:
        flags.append("Uses URL shortening service hiding final destination")
        risk += 20

    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            flags.append(f"Uses high-risk/commonly abused TLD ({tld})")
            risk += 20
            break

    labels = [lbl for lbl in host.split(".") if lbl]
    if len(labels) >= 4:
        flags.append(f"Excessive subdomain depth ({len(labels)} labels)")
        risk += 15

    matched_tokens = [tok for tok in URL_PHISH_PATH_TOKENS if tok in path_query or tok in host]
    if matched_tokens:
        flags.append(f"Suspicious action/credential keywords in URL ({', '.join(matched_tokens[:4])})")
        risk += min(20, 8 + 4 * len(matched_tokens))

    if item.scheme == "http" and matched_tokens:
        flags.append("Unencrypted HTTP used on credential/account path")
        risk += 15

    if "redirect=" in path_query or "url=" in path_query or "next=" in path_query:
        flags.append("Contains open-redirect style query parameter")
        risk += 12

    lookalike = _find_lookalike_brand(host)
    if lookalike:
        brand_name, official = lookalike
        flags.append(f"Domain resembles protected brand '{brand_name}' (official: {official})")
        risk += 35

    if item.anchor_text:
        anchor_match = URL_LIKE_TEXT_RE.search(item.anchor_text.strip())
        if anchor_match:
            anchor_host = anchor_match.group(1).lower()
            if "." in anchor_host and not _domains_related(anchor_host, host):
                flags.append(f"Link anchor displays '{anchor_host}' but points to '{host}'")
                risk += 35

    risk = min(100, risk)
    return {
        "url": item.url,
        "domain": host or item.domain,
        "scheme": item.scheme,
        "anchor_text": item.anchor_text,
        "risk_score": risk,
        "is_suspicious": risk >= 20,
        "flags": flags,
    }


def evaluate_heuristics(parsed: ParsedEmail) -> dict:
    """Run explainable rule-based email threat heuristics."""
    reasons: list[dict] = []
    total_points = 0

    def add_reason(category: str, severity: str, points: int, title: str, detail: str, evidence: str | None = None):
        nonlocal total_points
        total_points += points
        reasons.append(
            {
                "category": category,
                "severity": severity,
                "points": points,
                "title": title,
                "detail": detail,
                "evidence": evidence,
            }
        )

    # 1. Authentication headers (SPF / DKIM / DMARC)
    auth = parsed.auth_results or {}
    spf = auth.get("spf", "unknown")
    dkim = auth.get("dkim", "unknown")
    dmarc = auth.get("dmarc", "unknown")

    if spf == "fail":
        add_reason(
            "Header Authentication",
            "HIGH",
            18,
            "SPF Verification Failed",
            "Sender Policy Framework (SPF) failed, indicating the sending server is not authorized by the domain.",
            f"SPF={spf}",
        )
    elif spf in {"softfail", "permerror"}:
        add_reason(
            "Header Authentication",
            "MEDIUM",
            10,
            f"SPF Check Returned {spf.upper()}",
            "SPF validation did not pass cleanly, which is common in spoofed or misconfigured senders.",
            f"SPF={spf}",
        )

    if dkim == "fail":
        add_reason(
            "Header Authentication",
            "HIGH",
            18,
            "DKIM Signature Failed",
            "DKIM cryptographic verification failed; message integrity or sender authenticity cannot be trusted.",
            f"DKIM={dkim}",
        )

    if dmarc == "fail":
        add_reason(
            "Header Authentication",
            "CRITICAL",
            20,
            "DMARC Alignment Failed",
            "DMARC policy check failed, indicating a domain alignment or spoofing issue.",
            f"DMARC={dmarc}",
        )

    # 2. Header alignment & spoofing checks
    if parsed.sender_domain and parsed.return_path_domain:
        if not _domains_related(parsed.sender_domain, parsed.return_path_domain):
            add_reason(
                "Header Consistency",
                "MEDIUM",
                12,
                "From vs Return-Path Domain Mismatch",
                f"Header From domain ({parsed.sender_domain}) differs from bounce Return-Path domain ({parsed.return_path_domain}).",
                f"From={parsed.sender_email} | Return-Path={parsed.return_path}",
            )

    if parsed.sender_domain and parsed.reply_to_domain:
        if not _domains_related(parsed.sender_domain, parsed.reply_to_domain):
            add_reason(
                "Header Consistency",
                "HIGH",
                15,
                "From vs Reply-To Domain Mismatch",
                f"Replies are routed to '{parsed.reply_to_domain}' instead of sender domain '{parsed.sender_domain}'.",
                f"From={parsed.sender_email} | Reply-To={parsed.reply_to}",
            )

    # Display name spoofing checks
    if parsed.sender_name and parsed.sender_domain:
        embedded_emails = EMAIL_IN_TEXT_RE.findall(parsed.sender_name)
        for embedded_dom in embedded_emails:
            if not _domains_related(embedded_dom, parsed.sender_domain):
                add_reason(
                    "Identity Spoofing",
                    "CRITICAL",
                    24,
                    "Display Name Email Spoofing",
                    f"Sender display name contains an address on '{embedded_dom}', while actual sender domain is '{parsed.sender_domain}'.",
                    f"Display Name='{parsed.sender_name}' <{parsed.sender_email}>",
                )
                break

        display_lower = parsed.sender_name.lower()
        for brand, official_domains in PROTECTED_BRANDS.items():
            if brand in display_lower and not any(_domains_related(parsed.sender_domain, d) for d in official_domains):
                add_reason(
                    "Identity Spoofing",
                    "HIGH",
                    20,
                    f"Brand Impersonation in Display Name ({brand.title()})",
                    f"Display name references '{brand.title()}' but sender domain '{parsed.sender_domain}' is not an official {brand.title()} domain.",
                    f"{parsed.sender_name} <{parsed.sender_email}>",
                )
                break

    # 3. Sender domain checks
    if parsed.sender_domain:
        if "xn--" in parsed.sender_domain:
            add_reason(
                "Domain Intelligence",
                "HIGH",
                20,
                "Punycode / Homograph Sender Domain",
                "Sender domain uses IDN punycode ('xn--'), often used for visual lookalike spoofing.",
                parsed.sender_domain,
            )

        lookalike = _find_lookalike_brand(parsed.sender_domain)
        if lookalike:
            brand_name, official = lookalike
            add_reason(
                "Domain Intelligence",
                "CRITICAL",
                24,
                f"Lookalike Domain Impersonating {brand_name.title()}",
                f"Sender domain '{parsed.sender_domain}' closely mimics official domain '{official}'.",
                parsed.sender_domain,
            )

        for tld in SUSPICIOUS_TLDS:
            if parsed.sender_domain.endswith(tld):
                add_reason(
                    "Domain Intelligence",
                    "MEDIUM",
                    12,
                    "High-Risk Sender TLD",
                    f"Sender domain ends with '{tld}', frequently observed in disposable phishing infrastructure.",
                    parsed.sender_domain,
                )
                break

    # 4. URL Forensics
    analyzed_urls = [analyze_url(u) for u in parsed.urls]
    suspicious_urls = [u for u in analyzed_urls if u["is_suspicious"]]
    if suspicious_urls:
        max_url_risk = max(u["risk_score"] for u in suspicious_urls)
        url_points = min(35, round(max_url_risk * 0.45) + max(0, (len(suspicious_urls) - 1) * 4))
        top_url = max(suspicious_urls, key=lambda x: x["risk_score"])
        add_reason(
            "URL Analysis",
            "HIGH" if max_url_risk >= 40 else "MEDIUM",
            url_points,
            f"Detected {len(suspicious_urls)} Suspicious URL(s)",
            f"Highest-risk URL scored {max_url_risk}/100: {'; '.join(top_url['flags'][:3])}.",
            top_url["url"][:200],
        )

    # 5. Content & Social Engineering Analysis
    combined_text = f"{parsed.subject or ''}\n{parsed.body_text or ''}".lower()

    urgency_hits = []
    for pat in URGENCY_PATTERNS:
        m = re.search(pat, combined_text, re.IGNORECASE)
        if m:
            urgency_hits.append(m.group(0))

    if urgency_hits:
        pts = min(18, 8 + 4 * len(urgency_hits))
        add_reason(
            "Social Engineering",
            "MEDIUM" if len(urgency_hits) == 1 else "HIGH",
            pts,
            "Coercive Urgency / Threat Language",
            "Message uses time-pressure or account-suspension threats typical of phishing lures.",
            ", ".join(urgency_hits[:4]),
        )

    lure_hits = []
    for pat in CREDENTIAL_LURE_PATTERNS:
        m = re.search(pat, combined_text, re.IGNORECASE)
        if m:
            lure_hits.append(m.group(0))

    if lure_hits:
        pts = min(24, 10 + 5 * len(lure_hits))
        add_reason(
            "Phishing Content",
            "HIGH",
            pts,
            "Credential or Financial Harvesting Pattern",
            "Email requests sensitive authentication, payment, or identity verification actions.",
            ", ".join(lure_hits[:4]),
        )

    if parsed.sender_domain in FREE_WEBMAIL_DOMAINS and (lure_hits or urgency_hits):
        add_reason(
            "Domain Intelligence",
            "MEDIUM",
            10,
            "Free Webmail Used for Security/Financial Lure",
            f"Consumer webmail domain ({parsed.sender_domain}) is sending urgent account or payment directives.",
            parsed.sender_email,
        )

    # HTML evasion / active content
    if parsed.body_html:
        html_lower = parsed.body_html.lower()
        html_flags = []
        if "display:none" in html_lower or "visibility:hidden" in html_lower:
            html_flags.append("hidden CSS elements")
        if "<form" in html_lower:
            html_flags.append("embedded HTML <form>")
        if "<script" in html_lower:
            html_flags.append("embedded <script> tag")
        if "data:text/html" in html_lower:
            html_flags.append("data:text/html payload URI")
        if html_flags:
            add_reason(
                "Payload / HTML Evasion",
                "HIGH",
                16,
                "Suspicious HTML Constructs Detected",
                f"HTML body contains potentially evasive or credential-capturing markup: {', '.join(html_flags)}.",
                ", ".join(html_flags),
            )

    # 6. Attachment Risks
    high_risk_atts = [a for a in parsed.attachments if a.get("is_high_risk")]
    suspicious_atts = [a for a in parsed.attachments if a.get("is_suspicious_type")]
    if high_risk_atts:
        names = ", ".join(a["filename"] for a in high_risk_atts[:3])
        add_reason(
            "Attachment Forensics",
            "CRITICAL",
            30,
            "High-Risk Executable or Script Attachment",
            "Email carries executable or script attachment types frequently used for malware delivery.",
            names,
        )
    elif suspicious_atts:
        names = ", ".join(a["filename"] for a in suspicious_atts[:3])
        add_reason(
            "Attachment Forensics",
            "MEDIUM",
            14,
            "Macro-Enabled, Archive, or HTML Smuggling Attachment",
            "Email carries attachment types requiring sandbox inspection before opening.",
            names,
        )

    heuristic_score = min(100, total_points)
    return {
        "heuristic_score": heuristic_score,
        "reasons": reasons,
        "analyzed_urls": analyzed_urls,
        "suspicious_url_count": len(suspicious_urls),
    }


def classify_score(score: int) -> str:
    if score >= 65:
        return "MALICIOUS"
    if score >= 30:
        return "SUSPICIOUS"
    return "SAFE"


def build_recommended_actions(
    classification: str,
    reasons: list[dict],
    parsed: ParsedEmail,
    suspicious_url_count: int,
) -> list[str]:
    actions: list[str] = []
    categories = {r["category"] for r in reasons}

    if classification == "MALICIOUS":
        actions.append("Quarantine the message immediately and purge matching copies across user mailboxes.")
        actions.append("Do NOT click embedded links, reply to the sender, or open any attachments.")
        if parsed.sender_domain:
            actions.append(f"Consider blocking or monitoring inbound traffic from sender domain '{parsed.sender_domain}' at the email gateway.")
    elif classification == "SUSPICIOUS":
        actions.append("Hold message for analyst verification and verify sender legitimacy via an independent out-of-band channel.")
        actions.append("Advise recipient not to enter credentials or approve financial requests until verified.")
    else:
        actions.append("No high-risk heuristic indicators triggered; standard user caution still applies for unexpected requests.")

    if suspicious_url_count > 0:
        actions.append("Inspect flagged URLs in an isolated URL sandbox and add confirmed malicious domains to DNS/web proxy blocklists.")

    if "Header Authentication" in categories or "Identity Spoofing" in categories:
        actions.append("Review SPF/DKIM/DMARC enforcement rules and quarantine policies on your mail gateway.")

    if "Attachment Forensics" in categories:
        actions.append("Detonate attachments in an isolated malware sandbox before any user interaction.")

    if classification in {"MALICIOUS", "SUSPICIOUS"}:
        actions.append("If any recipient interacted with links or attachments, force password/MFA reset and audit session logs.")

    return actions


def build_evidence_summary(
    investigation_id: str,
    classification: str,
    threat_score: int,
    heuristic_score: int,
    ml_probability: float | None,
    parsed: ParsedEmail,
    reasons: list[dict],
    analyzed_urls: list[dict],
    ip_records: list[dict],
) -> str:
    sender_desc = parsed.sender_email or "Unspecified sender"
    subject_desc = parsed.subject or "(No subject)"
    susp_urls = sum(1 for u in analyzed_urls if u["is_suspicious"])
    public_ips = [ip for ip in ip_records if ip.get("is_public")]
    resolved_ips = [ip for ip in public_ips if ip.get("lookup_status") == "resolved"]

    parts = [
        f"Case {investigation_id} classified '{subject_desc}' from {sender_desc} as {classification} "
        f"(Composite Threat Score: {threat_score}/100; Heuristic Score: {heuristic_score}/100"
        + (f"; ML Phishing Probability: {round(ml_probability * 100, 1)}%" if ml_probability is not None else "")
        + ")."
    ]

    if reasons:
        top_titles = ", ".join(r["title"] for r in reasons[:3])
        parts.append(f"Primary detection drivers: {top_titles}.")
    else:
        parts.append("No heuristic threat indicators were triggered during header, URL, or content inspection.")

    parts.append(
        f"Extracted {len(analyzed_urls)} URL(s) ({susp_urls} suspicious) and {len(ip_records)} header IP(s) "
        f"({len(public_ips)} public, {len(resolved_ips)} GeoIP-resolved)."
    )
    return " ".join(parts)
