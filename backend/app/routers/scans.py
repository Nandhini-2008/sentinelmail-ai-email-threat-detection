from datetime import datetime, timezone
import secrets
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy.orm import Session, selectinload

from app.database import get_db
from app.models import EmailScan, ExtractedIP, ExtractedURL, SecurityAlert, User
from app.schemas import (
    EmailScanTextRequest,
    ExtractedIPResponse,
    ExtractedURLResponse,
    ScanDetailResponse,
    ScanSummaryResponse,
)
from app.security import get_current_user
from app.services.email_parser import parse_email_input
from app.services.geoip_service import lookup_ip_geoip
from app.services.ml_classifier import combine_scores, predict_email_text
from app.services.threat_detector import (
    build_evidence_summary,
    build_recommended_actions,
    classify_score,
    evaluate_heuristics,
)

router = APIRouter(prefix="/api/scans", tags=["Email Threat Detection"])

SAMPLE_EMAILS = [
    {
        "id": "safe-github-ci",
        "label": "Safe: Engineering CI Notification",
        "description": "Legitimate automated build status email with passing SPF/DKIM/DMARC.",
        "raw_email": (
            "From: GitHub Actions <notifications@github.com>\n"
            "To: dev-team@acme-corp.com\n"
            "Subject: [acme/platform] Run passed: Backend Test Suite (#412)\n"
            "Date: Sun, 13 Dec 2026 14:20:00 +0000\n"
            "Message-ID: <ci-412-pass@github.com>\n"
            "Authentication-Results: mx.acme-corp.com; spf=pass; dkim=pass; dmarc=pass\n"
            "Received: from out-smtp.github.com ([140.82.112.25]) by mx.acme-corp.com with ESMTPS; Sun, 13 Dec 2026 14:20:02 +0000\n"
            "MIME-Version: 1.0\n"
            "Content-Type: text/plain; charset=utf-8\n\n"
            "Hello team,\n\n"
            "Workflow 'Backend Test Suite' succeeded on branch main (commit 9a81f2c).\n"
            "All 48 unit and integration checks passed.\n\n"
            "View details at https://github.com/acme/platform/actions\n"
        ),
    },
    {
        "id": "suspicious-invoice",
        "label": "Suspicious: Vendor Invoice Reply-To Mismatch",
        "description": "Free webmail + mismatched Reply-To + urgent payment request.",
        "raw_email": (
            "From: Billing Department <billing-updates@gmail.com>\n"
            "Reply-To: settlement-desk@invoice-remit.xyz\n"
            "Return-Path: <bounce@mailer-relay.xyz>\n"
            "To: ap@acme-corp.com\n"
            "Subject: Overdue Invoice #INV-8841 - Immediate Payment Required\n"
            "Date: Sun, 13 Dec 2026 16:05:00 +0000\n"
            "Message-ID: <inv8841@mailer-relay.xyz>\n"
            "Authentication-Results: mx.acme-corp.com; spf=softfail; dkim=none; dmarc=none\n"
            "Received: from relay1.mailer-relay.xyz ([198.51.100.42]) by mx.acme-corp.com with ESMTP; Sun, 13 Dec 2026 16:05:03 +0000\n"
            "MIME-Version: 1.0\n"
            "Content-Type: text/plain; charset=utf-8\n\n"
            "Dear Accounts Payable,\n\n"
            "This is a final notice regarding overdue invoice #INV-8841. Failure to process the wire transfer within 24 hours will result in account suspension.\n"
            "Review the updated remittance portal here: https://bit.ly/3xRemitDemo\n"
        ),
    },
    {
        "id": "malicious-phish",
        "label": "Malicious: Credential Phishing & Spoofed Brand",
        "description": "Failed SPF/DKIM/DMARC, PayPal display-name spoof, lookalike URL, urgency lure.",
        "raw_email": (
            "From: \"PayPal Security <security@paypal.com>\" <alerts@paypa1-support-verify.xyz>\n"
            "Reply-To: harvest-box@proton.me\n"
            "Return-Path: <bounces@unknown-sender.tk>\n"
            "To: victim@acme-corp.com\n"
            "Subject: URGENT: Your Account Has Been Suspended - Verify Identity Immediately\n"
            "Date: Sun, 13 Dec 2026 18:10:00 +0000\n"
            "Message-ID: <alert-9921@unknown-sender.tk>\n"
            "Authentication-Results: mx.acme-corp.com; spf=fail; dkim=fail; dmarc=fail\n"
            "X-Originating-IP: [1.1.1.1]\n"
            "Received: from unknown-host ([8.8.8.8]) by mail.unknown-sender.tk ([10.24.8.15]) with SMTP; Sun, 13 Dec 2026 18:09:55 +0000\n"
            "MIME-Version: 1.0\n"
            "Content-Type: text/html; charset=utf-8\n\n"
            "<html><body>\n"
            "<p>We detected unauthorized login activity on your PayPal account. Your account will be permanently closed within 24 hours unless you verify your identity and confirm your password and credit card details immediately.</p>\n"
            "<p><a href=\"http://login.secure.paypa1-verify.tk/webscr/confirm?redirect=evil\">https://www.paypal.com/signin</a></p>\n"
            "<form action=\"http://198.51.100.77/capture\"></form>\n"
            "</body></html>\n"
        ),
    },
]


def _clip(value: str | None, max_len: int) -> str | None:
    if value is None:
        return None
    return value[:max_len]


def _generate_investigation_id() -> str:
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    rand_part = secrets.token_hex(3).upper()
    return f"INV-{date_part}-{rand_part}"


def serialize_scan_summary(scan: EmailScan) -> ScanSummaryResponse:
    url_count = len(scan.urls)
    susp_url_count = sum(1 for u in scan.urls if u.is_suspicious)
    return ScanSummaryResponse(
        id=scan.id,
        investigation_id=scan.investigation_id,
        input_source=scan.input_source,
        filename=scan.filename,
        sender_name=scan.sender_name,
        sender_email=scan.sender_email,
        sender_domain=scan.sender_domain,
        receiver_email=scan.receiver_email,
        subject=scan.subject,
        threat_score=scan.threat_score,
        heuristic_score=scan.heuristic_score,
        ml_probability=scan.ml_probability,
        classification=scan.classification,
        case_status=scan.case_status,
        url_count=url_count,
        suspicious_url_count=susp_url_count,
        ip_count=len(scan.ips),
        scanned_at=scan.scanned_at,
    )


def serialize_scan_detail(scan: EmailScan) -> ScanDetailResponse:
    return ScanDetailResponse(
        id=scan.id,
        investigation_id=scan.investigation_id,
        input_source=scan.input_source,
        filename=scan.filename,
        sender_name=scan.sender_name,
        sender_email=scan.sender_email,
        sender_domain=scan.sender_domain,
        receiver_email=scan.receiver_email,
        reply_to=scan.reply_to,
        return_path=scan.return_path,
        subject=scan.subject,
        email_date=scan.email_date,
        message_id=scan.message_id,
        body_text=scan.body_text,
        body_html=scan.body_html,
        raw_headers=scan.raw_headers,
        parsed_headers=scan.parsed_headers_json or {},
        auth_results=scan.auth_results_json or {},
        attachments=scan.attachments_json or [],
        threat_score=scan.threat_score,
        heuristic_score=scan.heuristic_score,
        ml_probability=scan.ml_probability,
        ml_explanation=scan.ml_explanation_json or {},
        classification=scan.classification,
        detection_reasons=scan.detection_reasons_json or [],
        recommended_actions=scan.recommended_actions_json or [],
        evidence_summary=scan.evidence_summary,
        analyst_notes=scan.analyst_notes,
        case_status=scan.case_status,
        scanned_at=scan.scanned_at,
        urls=[
            ExtractedURLResponse(
                id=u.id,
                url=u.url,
                domain=u.domain,
                scheme=u.scheme,
                is_suspicious=u.is_suspicious,
                risk_score=u.risk_score,
                flags=u.flags_json or [],
                anchor_text=u.anchor_text,
            )
            for u in scan.urls
        ],
        ips=[
            ExtractedIPResponse(
                id=ip.id,
                ip_address=ip.ip_address,
                ip_version=ip.ip_version,
                source_header=ip.source_header,
                is_public=ip.is_public,
                is_private=ip.is_private,
                is_reserved=ip.is_reserved,
                lookup_status=ip.lookup_status,
                country=ip.country,
                country_code=ip.country_code,
                region=ip.region,
                city=ip.city,
                latitude=ip.latitude,
                longitude=ip.longitude,
                isp=ip.isp,
                asn=ip.asn,
                lookup_message=ip.lookup_message,
            )
            for ip in scan.ips
        ],
    )


def _execute_and_persist_scan(
    db: Session,
    user: User,
    input_source: str,
    filename: str | None,
    raw_bytes: bytes | None = None,
    raw_text: str | None = None,
    sender_override: str | None = None,
    recipient_override: str | None = None,
    subject_override: str | None = None,
) -> EmailScan:
    parsed = parse_email_input(
        raw_bytes=raw_bytes,
        raw_text=raw_text,
        sender_override=sender_override,
        recipient_override=recipient_override,
        subject_override=subject_override,
    )

    heuristic_res = evaluate_heuristics(parsed)
    ml_res = predict_email_text(parsed.subject, parsed.body_text)
    composite_score, ml_reasons = combine_scores(heuristic_res["heuristic_score"], ml_res)

    all_reasons = heuristic_res["reasons"] + ml_reasons
    all_reasons.sort(key=lambda r: r.get("points", 0), reverse=True)

    classification = classify_score(composite_score)
    recommended_actions = build_recommended_actions(
        classification=classification,
        reasons=all_reasons,
        parsed=parsed,
        suspicious_url_count=heuristic_res["suspicious_url_count"],
    )

    ip_records: list[dict] = []
    for ip_item in parsed.ips:
        geo = lookup_ip_geoip(ip_item.ip_address, db=db)
        ip_records.append(
            {
                "ip_address": geo["ip_address"],
                "ip_version": geo["ip_version"] or ip_item.ip_version,
                "source_header": ip_item.source_header,
                "is_public": geo["is_public"],
                "is_private": geo["is_private"],
                "is_reserved": geo["is_reserved"],
                "lookup_status": geo["lookup_status"],
                "country": geo.get("country"),
                "country_code": geo.get("country_code"),
                "region": geo.get("region"),
                "city": geo.get("city"),
                "latitude": geo.get("latitude"),
                "longitude": geo.get("longitude"),
                "isp": geo.get("isp"),
                "asn": geo.get("asn"),
                "lookup_message": geo.get("lookup_message"),
            }
        )

    investigation_id = _generate_investigation_id()
    evidence_summary = build_evidence_summary(
        investigation_id=investigation_id,
        classification=classification,
        threat_score=composite_score,
        heuristic_score=heuristic_res["heuristic_score"],
        ml_probability=ml_res.get("probability"),
        parsed=parsed,
        reasons=all_reasons,
        analyzed_urls=heuristic_res["analyzed_urls"],
        ip_records=ip_records,
    )

    scan = EmailScan(
        investigation_id=investigation_id,
        user_id=user.id,
        input_source=input_source,
        filename=_clip(filename, 255),
        sender_name=_clip(parsed.sender_name, 255),
        sender_email=_clip(parsed.sender_email, 255),
        sender_domain=_clip(parsed.sender_domain, 255),
        receiver_email=parsed.receiver_email,
        reply_to=_clip(parsed.reply_to, 255),
        return_path=_clip(parsed.return_path, 255),
        subject=_clip(parsed.subject, 500),
        email_date=_clip(parsed.email_date, 120),
        message_id=_clip(parsed.message_id, 255),
        body_text=parsed.body_text,
        body_html=parsed.body_html,
        raw_headers=parsed.raw_headers,
        parsed_headers_json=parsed.parsed_headers,
        auth_results_json=parsed.auth_results,
        attachments_json=parsed.attachments,
        threat_score=composite_score,
        heuristic_score=heuristic_res["heuristic_score"],
        ml_probability=ml_res.get("probability"),
        ml_explanation_json=ml_res,
        classification=classification,
        detection_reasons_json=all_reasons,
        recommended_actions_json=recommended_actions,
        evidence_summary=evidence_summary,
        case_status="Open",
    )
    db.add(scan)
    db.flush()

    for url_item in heuristic_res["analyzed_urls"]:
        db.add(
            ExtractedURL(
                scan_id=scan.id,
                url=url_item["url"],
                domain=_clip(url_item["domain"], 255),
                scheme=_clip(url_item["scheme"], 20),
                is_suspicious=url_item["is_suspicious"],
                risk_score=url_item["risk_score"],
                flags_json=url_item["flags"],
                anchor_text=_clip(url_item["anchor_text"], 500),
            )
        )

    for ip_rec in ip_records:
        db.add(
            ExtractedIP(
                scan_id=scan.id,
                ip_address=ip_rec["ip_address"][:64],
                ip_version=ip_rec["ip_version"],
                source_header=ip_rec["source_header"][:120],
                is_public=ip_rec["is_public"],
                is_private=ip_rec["is_private"],
                is_reserved=ip_rec["is_reserved"],
                lookup_status=ip_rec["lookup_status"][:40],
                country=_clip(ip_rec.get("country"), 120),
                country_code=_clip(ip_rec.get("country_code"), 10),
                region=_clip(ip_rec.get("region"), 120),
                city=_clip(ip_rec.get("city"), 120),
                latitude=ip_rec.get("latitude"),
                longitude=ip_rec.get("longitude"),
                isp=_clip(ip_rec.get("isp"), 255),
                asn=_clip(ip_rec.get("asn"), 120),
                lookup_message=_clip(ip_rec.get("lookup_message"), 255),
            )
        )

    if classification in {"SUSPICIOUS", "MALICIOUS"}:
        severity = (
            "CRITICAL"
            if composite_score >= 80
            else ("HIGH" if classification == "MALICIOUS" else "MEDIUM")
        )
        top_reason = all_reasons[0]["title"] if all_reasons else "Threat Indicators Detected"
        db.add(
            SecurityAlert(
                user_id=user.id,
                scan_id=scan.id,
                investigation_id=investigation_id,
                severity=severity,
                title=f"{classification} Email Detected: {parsed.subject or '(No subject)'}"[:250],
                description=f"Score {composite_score}/100 from {parsed.sender_email or 'unknown sender'}. Primary trigger: {top_reason}.",
            )
        )

    db.commit()
    loaded = (
        db.query(EmailScan)
        .options(selectinload(EmailScan.urls), selectinload(EmailScan.ips))
        .filter(EmailScan.id == scan.id)
        .first()
    )
    return loaded


@router.get("/samples")
def list_sample_emails(current_user: User = Depends(get_current_user)):
    return {"samples": SAMPLE_EMAILS}


@router.post("/text", response_model=ScanDetailResponse, status_code=status.HTTP_201_CREATED)
def scan_email_text(
    payload: EmailScanTextRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = _execute_and_persist_scan(
        db=db,
        user=current_user,
        input_source="paste",
        filename=None,
        raw_text=payload.raw_email,
        sender_override=payload.sender_override,
        recipient_override=payload.recipient_override,
        subject_override=payload.subject_override,
    )
    return serialize_scan_detail(scan)


@router.post("/eml", response_model=ScanDetailResponse, status_code=status.HTTP_201_CREATED)
async def scan_eml_file(
    file: UploadFile = File(...),
    sender_override: str | None = Form(default=None),
    recipient_override: str | None = Form(default=None),
    subject_override: str | None = Form(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not file.filename or not file.filename.lower().endswith((".eml", ".txt", ".msg")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please upload a valid .eml email file.",
        )
    content = await file.read()
    if not content:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="File size exceeds 10 MB limit.",
        )

    scan = _execute_and_persist_scan(
        db=db,
        user=current_user,
        input_source="eml_file",
        filename=file.filename,
        raw_bytes=content,
        sender_override=sender_override,
        recipient_override=recipient_override,
        subject_override=subject_override,
    )
    return serialize_scan_detail(scan)


@router.get("", response_model=list[ScanSummaryResponse])
def list_user_scans(
    classification: str | None = None,
    search: str | None = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = (
        db.query(EmailScan)
        .options(selectinload(EmailScan.urls), selectinload(EmailScan.ips))
        .filter(EmailScan.user_id == current_user.id)
    )
    if classification and classification.upper() in {"SAFE", "SUSPICIOUS", "MALICIOUS"}:
        query = query.filter(EmailScan.classification == classification.upper())
    if search and search.strip():
        like = f"%{search.strip()}%"
        query = query.filter(
            (EmailScan.investigation_id.ilike(like))
            | (EmailScan.subject.ilike(like))
            | (EmailScan.sender_email.ilike(like))
            | (EmailScan.sender_domain.ilike(like))
        )
    scans = query.order_by(EmailScan.scanned_at.desc()).limit(200).all()
    return [serialize_scan_summary(s) for s in scans]


@router.get("/{scan_id}", response_model=ScanDetailResponse)
def get_scan_detail(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = (
        db.query(EmailScan)
        .options(selectinload(EmailScan.urls), selectinload(EmailScan.ips))
        .filter(EmailScan.id == scan_id, EmailScan.user_id == current_user.id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    return serialize_scan_detail(scan)


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = (
        db.query(EmailScan)
        .filter(EmailScan.id == scan_id, EmailScan.user_id == current_user.id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    db.delete(scan)
    db.commit()
    return None
