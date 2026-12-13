from collections import Counter, defaultdict
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session, selectinload

from app.database import get_db
from app.models import EmailScan, ExtractedIP, ExtractedURL, SecurityAlert, User
from app.routers.scans import serialize_scan_summary
from app.schemas import SecurityAlertResponse
from app.security import get_current_user
from app.services.ml_classifier import get_model_metrics

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard & Telemetry"])


@router.get("/stats")
def get_dashboard_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scans = (
        db.query(EmailScan)
        .options(selectinload(EmailScan.urls), selectinload(EmailScan.ips))
        .filter(EmailScan.user_id == current_user.id)
        .order_by(EmailScan.scanned_at.desc())
        .all()
    )

    total_scans = len(scans)
    safe_count = sum(1 for s in scans if s.classification == "SAFE")
    suspicious_count = sum(1 for s in scans if s.classification == "SUSPICIOUS")
    malicious_count = sum(1 for s in scans if s.classification == "MALICIOUS")
    high_risk_count = sum(1 for s in scans if s.threat_score >= 70)
    avg_threat_score = round(sum(s.threat_score for s in scans) / total_scans, 1) if total_scans else 0.0

    total_urls = sum(len(s.urls) for s in scans)
    suspicious_urls = sum(1 for s in scans for u in s.urls if u.is_suspicious)
    public_ips = len({ip.ip_address for s in scans for ip in s.ips if ip.is_public})

    # Threat trends grouped by scan date (YYYY-MM-DD)
    by_date: dict[str, dict[str, int]] = defaultdict(
        lambda: {"safe": 0, "suspicious": 0, "malicious": 0, "total": 0}
    )
    for s in scans:
        day_key = s.scanned_at.strftime("%Y-%m-%d")
        by_date[day_key]["total"] += 1
        by_date[day_key][s.classification.lower()] += 1

    threat_trends = [
        {"date": day, **counts} for day, counts in sorted(by_date.items())
    ]

    # Risk score distribution buckets
    score_buckets = [
        {"range": "0-29 (Safe)", "count": sum(1 for s in scans if s.threat_score < 30)},
        {"range": "30-49 (Low Susp.)", "count": sum(1 for s in scans if 30 <= s.threat_score < 50)},
        {"range": "50-64 (Mod Susp.)", "count": sum(1 for s in scans if 50 <= s.threat_score < 65)},
        {"range": "65-79 (Malicious)", "count": sum(1 for s in scans if 65 <= s.threat_score < 80)},
        {"range": "80-100 (Critical)", "count": sum(1 for s in scans if s.threat_score >= 80)},
    ]

    risk_distribution = [
        {"name": "SAFE", "value": safe_count},
        {"name": "SUSPICIOUS", "value": suspicious_count},
        {"name": "MALICIOUS", "value": malicious_count},
    ]

    indicator_counter: Counter[str] = Counter()
    for s in scans:
        for reason in s.detection_reasons_json or []:
            title = reason.get("title")
            if title:
                indicator_counter[title] += 1

    top_indicators = [
        {"indicator": name, "count": count}
        for name, count in indicator_counter.most_common(6)
    ]

    alerts = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.user_id == current_user.id)
        .order_by(SecurityAlert.created_at.desc())
        .limit(12)
        .all()
    )
    unacknowledged_alerts = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.user_id == current_user.id, SecurityAlert.is_acknowledged.is_(False))
        .count()
    )

    return {
        "summary": {
            "total_scans": total_scans,
            "safe_count": safe_count,
            "suspicious_count": suspicious_count,
            "malicious_count": malicious_count,
            "high_risk_count": high_risk_count,
            "avg_threat_score": avg_threat_score,
            "total_urls": total_urls,
            "suspicious_urls": suspicious_urls,
            "public_ips_detected": public_ips,
            "unacknowledged_alerts": unacknowledged_alerts,
        },
        "threat_trends": threat_trends,
        "risk_distribution": risk_distribution,
        "score_buckets": score_buckets,
        "top_indicators": top_indicators,
        "recent_scans": [serialize_scan_summary(s) for s in scans[:8]],
        "recent_alerts": [SecurityAlertResponse.model_validate(a) for a in alerts],
    }


@router.post("/alerts/{alert_id}/acknowledge", response_model=SecurityAlertResponse)
def acknowledge_alert(
    alert_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.id == alert_id, SecurityAlert.user_id == current_user.id)
        .first()
    )
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    alert.is_acknowledged = True
    alert.acknowledged_at = datetime.now(timezone.utc).replace(tzinfo=None)
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return SecurityAlertResponse.model_validate(alert)


@router.get("/model-info")
def get_ml_model_info(current_user: User = Depends(get_current_user)):
    return get_model_metrics()
