import ipaddress
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import urlparse
from bs4 import BeautifulSoup

HEADER_LINE_RE = re.compile(r"^[A-Za-z0-9-]{2,40}:\s+.*")
URL_RE = re.compile(r"(https?://[^\s<>'\"`\]\)]+)", re.IGNORECASE)
IPV4_CANDIDATE_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
IPV6_BRACKET_RE = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:]{3,45})\]", re.IGNORECASE)
IPV6_FIELD_RE = re.compile(
    r"(?:client-ip|sender-ip|ip|from)\s*=?\s*([0-9a-fA-F:]*:[0-9a-fA-F:]+)",
    re.IGNORECASE,
)

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".hta", ".msi", ".dll", ".iso", ".img", ".lnk", ".reg",
}
MACRO_OR_SCRIPT_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".html", ".htm", ".svg", ".zip", ".rar", ".7z"}


@dataclass
class ParsedURLItem:
    url: str
    domain: str | None
    scheme: str | None
    anchor_text: str | None = None


@dataclass
class ParsedIPItem:
    ip_address: str
    ip_version: int
    source_header: str


@dataclass
class ParsedEmail:
    sender_name: str | None = None
    sender_email: str | None = None
    sender_domain: str | None = None
    receiver_email: str | None = None
    reply_to: str | None = None
    reply_to_domain: str | None = None
    return_path: str | None = None
    return_path_domain: str | None = None
    subject: str | None = None
    email_date: str | None = None
    message_id: str | None = None
    body_text: str = ""
    body_html: str = ""
    raw_headers: str = ""
    parsed_headers: dict = field(default_factory=dict)
    auth_results: dict = field(default_factory=dict)
    attachments: list[dict] = field(default_factory=list)
    urls: list[ParsedURLItem] = field(default_factory=list)
    ips: list[ParsedIPItem] = field(default_factory=list)


def _extract_domain(email_addr: str | None) -> str | None:
    if not email_addr or "@" not in email_addr:
        return None
    domain = email_addr.rsplit("@", 1)[-1].strip().strip("<>").lower()
    return domain or None


def _looks_like_rfc822(raw_text: str) -> bool:
    lines = raw_text.lstrip("\r\n").splitlines()
    if not lines:
        return False
    header_hits = 0
    for line in lines[:15]:
        if line.strip() == "":
            break
        if HEADER_LINE_RE.match(line):
            header_hits += 1
        elif line.startswith((" ", "\t")) and header_hits > 0:
            continue
        else:
            break
    return header_hits >= 1


def _parse_auth_results(msg: EmailMessage) -> dict:
    auth_headers = msg.get_all("Authentication-Results", []) + msg.get_all(
        "ARC-Authentication-Results", []
    )
    spf_headers = msg.get_all("Received-SPF", [])
    dkim_sigs = msg.get_all("DKIM-Signature", [])

    combined = " ; ".join(auth_headers).lower()
    spf_combined = " ; ".join(spf_headers).lower()

    def _extract_mechanism(text: str, mech: str) -> str:
        match = re.search(rf"\b{mech}\s*=\s*(pass|fail|softfail|neutral|temperror|permerror|none)\b", text)
        return match.group(1) if match else "unknown"

    spf = _extract_mechanism(combined, "spf")
    if spf == "unknown" and spf_combined:
        for state in ("pass", "fail", "softfail", "neutral", "none"):
            if spf_combined.strip().startswith(state) or f" {state} " in spf_combined:
                spf = state
                break

    dkim = _extract_mechanism(combined, "dkim")
    if dkim == "unknown" and dkim_sigs:
        dkim = "present_unverified"

    dmarc = _extract_mechanism(combined, "dmarc")

    return {
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
        "has_dkim_signature": bool(dkim_sigs),
        "raw_authentication_results": auth_headers,
        "raw_received_spf": spf_headers,
    }


def _extract_ips_from_headers(header_pairs: list[tuple[str, str]]) -> list[ParsedIPItem]:
    target_headers = {
        "received",
        "x-originating-ip",
        "x-sender-ip",
        "x-real-ip",
        "x-forwarded-for",
        "authentication-results",
        "received-spf",
        "arc-authentication-results",
    }
    seen: set[str] = set()
    results: list[ParsedIPItem] = []

    for name, value in header_pairs:
        if name.lower() not in target_headers:
            continue
        candidates: list[str] = []
        candidates.extend(IPV4_CANDIDATE_RE.findall(value))
        candidates.extend(IPV6_BRACKET_RE.findall(value))
        candidates.extend(IPV6_FIELD_RE.findall(value))

        for candidate in candidates:
            cleaned = candidate.strip("[]() ,;")
            try:
                ip_obj = ipaddress.ip_address(cleaned)
            except ValueError:
                continue
            normalized = str(ip_obj)
            if normalized not in seen:
                seen.add(normalized)
                results.append(
                    ParsedIPItem(
                        ip_address=normalized,
                        ip_version=ip_obj.version,
                        source_header=name,
                    )
                )
    return results


def _extract_urls(body_text_plain: str, body_html: str) -> list[ParsedURLItem]:
    url_map: dict[str, ParsedURLItem] = {}

    if body_html:
        soup = BeautifulSoup(body_html, "html.parser")
        for tag in soup.find_all("a", href=True):
            href = (tag.get("href") or "").strip()
            if not href.lower().startswith(("http://", "https://")):
                continue
            anchor = tag.get_text(" ", strip=True)[:500] or None
            parsed = urlparse(href)
            if href not in url_map:
                url_map[href] = ParsedURLItem(
                    url=href,
                    domain=parsed.hostname.lower() if parsed.hostname else None,
                    scheme=parsed.scheme.lower() if parsed.scheme else None,
                    anchor_text=anchor,
                )
            tag.decompose()
        remaining_html_text = soup.get_text(" ", strip=True)
    else:
        remaining_html_text = ""

    for source in (body_text_plain, remaining_html_text):
        if not source:
            continue
        for match in URL_RE.findall(source):
            clean_url = match.rstrip(".,;:!?\"'")
            if clean_url not in url_map:
                parsed = urlparse(clean_url)
                url_map[clean_url] = ParsedURLItem(
                    url=clean_url,
                    domain=parsed.hostname.lower() if parsed.hostname else None,
                    scheme=parsed.scheme.lower() if parsed.scheme else None,
                    anchor_text=None,
                )

    return list(url_map.values())


def parse_email_input(
    raw_bytes: bytes | None = None,
    raw_text: str | None = None,
    sender_override: str | None = None,
    recipient_override: str | None = None,
    subject_override: str | None = None,
) -> ParsedEmail:
    """Parse an .eml payload or pasted email text into structured forensic fields."""
    if raw_bytes is not None:
        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
        is_rfc = True
    else:
        text_input = (raw_text or "").strip()
        is_rfc = _looks_like_rfc822(text_input)
        if is_rfc:
            msg = BytesParser(policy=policy.default).parsebytes(text_input.encode("utf-8", errors="replace"))
        else:
            msg = EmailMessage()
            msg.set_content(text_input)

    header_pairs: list[tuple[str, str]] = [(k, str(v)) for k, v in msg.items()]
    raw_headers = "\n".join(f"{k}: {v}" for k, v in header_pairs) if is_rfc else ""

    from_raw = sender_override.strip() if sender_override and sender_override.strip() else str(msg.get("From", "") or "")
    sender_name, sender_email = parseaddr(from_raw)
    sender_name = sender_name.strip() or None
    sender_email = sender_email.strip().lower() or None
    if not sender_email and "@" in from_raw:
        sender_email = from_raw.strip().lower()
    sender_domain = _extract_domain(sender_email)

    to_raw = recipient_override.strip() if recipient_override and recipient_override.strip() else ", ".join(
        [str(v) for v in (msg.get_all("To", []) + msg.get_all("Cc", [])) if v]
    )
    receiver_email = to_raw.strip() or None

    _, reply_to_addr = parseaddr(str(msg.get("Reply-To", "") or ""))
    reply_to = reply_to_addr.strip().lower() or None

    _, return_path_addr = parseaddr(str(msg.get("Return-Path", "") or ""))
    return_path = return_path_addr.strip().lower() or None

    subject = (
        subject_override.strip()
        if subject_override and subject_override.strip()
        else (str(msg.get("Subject", "")).strip() or None)
    )
    email_date = str(msg.get("Date", "")).strip() or None
    message_id = str(msg.get("Message-ID", "")).strip() or None

    body_text_parts: list[str] = []
    body_html_parts: list[str] = []
    attachments: list[dict] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = str(part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            ctype = part.get_content_type()
            payload = part.get_payload(decode=True) or b""

            if disp == "attachment" or filename:
                ext = ""
                if filename and "." in filename:
                    ext = "." + filename.rsplit(".", 1)[-1].lower()
                attachments.append(
                    {
                        "filename": filename or "unnamed_attachment",
                        "content_type": ctype,
                        "size_bytes": len(payload),
                        "extension": ext,
                        "is_high_risk": ext in DANGEROUS_EXTENSIONS,
                        "is_suspicious_type": ext in MACRO_OR_SCRIPT_EXTENSIONS,
                    }
                )
                continue

            try:
                content = part.get_content()
                if isinstance(content, bytes):
                    content = content.decode("utf-8", errors="replace")
            except Exception:
                content = payload.decode("utf-8", errors="replace")

            if ctype == "text/plain":
                body_text_parts.append(str(content))
            elif ctype == "text/html":
                body_html_parts.append(str(content))
    else:
        ctype = msg.get_content_type()
        try:
            content = msg.get_content()
            if isinstance(content, bytes):
                content = content.decode("utf-8", errors="replace")
        except Exception:
            payload = msg.get_payload(decode=True) or b""
            content = payload.decode("utf-8", errors="replace")
        if ctype == "text/html":
            body_html_parts.append(str(content))
        else:
            body_text_parts.append(str(content))

    body_html = "\n".join(body_html_parts).strip()
    body_text_plain = "\n".join(body_text_parts).strip()
    body_text = body_text_plain
    if not body_text and body_html:
        body_text = BeautifulSoup(body_html, "html.parser").get_text("\n", strip=True)

    received_hops = [str(v) for v in msg.get_all("Received", [])]
    parsed_headers = {
        "received_hops": received_hops,
        "hop_count": len(received_hops),
        "x_mailer": str(msg.get("X-Mailer", "")).strip() or None,
        "user_agent": str(msg.get("User-Agent", "")).strip() or None,
        "x_originating_ip": str(msg.get("X-Originating-IP", "")).strip() or None,
        "mime_version": str(msg.get("MIME-Version", "")).strip() or None,
        "content_type": str(msg.get_content_type() or ""),
        "all_headers": [{"name": k, "value": v} for k, v in header_pairs],
    }

    auth_results = _parse_auth_results(msg)
    urls = _extract_urls(body_text_plain, body_html)
    ips = _extract_ips_from_headers(header_pairs)

    return ParsedEmail(
        sender_name=sender_name,
        sender_email=sender_email,
        sender_domain=sender_domain,
        receiver_email=receiver_email,
        reply_to=reply_to,
        reply_to_domain=_extract_domain(reply_to),
        return_path=return_path,
        return_path_domain=_extract_domain(return_path),
        subject=subject,
        email_date=email_date,
        message_id=message_id,
        body_text=body_text,
        body_html=body_html,
        raw_headers=raw_headers,
        parsed_headers=parsed_headers,
        auth_results=auth_results,
        attachments=attachments,
        urls=urls,
        ips=ips,
    )
