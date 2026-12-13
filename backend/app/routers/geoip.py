from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import EmailScan, ExtractedIP, User
from app.schemas import GeoIPLookupRequest, GeoIPLookupResponse
from app.security import get_current_user
from app.services.geoip_service import GEOIP_DISCLAIMER, lookup_ip_geoip

router = APIRouter(prefix="/api/geoip", tags=["Geolocation Intelligence"])


@router.get("/records")
def list_user_ip_intelligence(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(ExtractedIP, EmailScan)
        .join(EmailScan, ExtractedIP.scan_id == EmailScan.id)
        .filter(EmailScan.user_id == current_user.id)
        .order_by(EmailScan.scanned_at.desc())
        .limit(300)
        .all()
    )

    records = []
    for ip, scan in rows:
        records.append(
            {
                "id": ip.id,
                "scan_id": scan.id,
                "investigation_id": scan.investigation_id,
                "classification": scan.classification,
                "threat_score": scan.threat_score,
                "sender_email": scan.sender_email,
                "subject": scan.subject,
                "scanned_at": scan.scanned_at,
                "ip_address": ip.ip_address,
                "ip_version": ip.ip_version,
                "source_header": ip.source_header,
                "is_public": ip.is_public,
                "is_private": ip.is_private,
                "is_reserved": ip.is_reserved,
                "lookup_status": ip.lookup_status,
                "country": ip.country,
                "country_code": ip.country_code,
                "region": ip.region,
                "city": ip.city,
                "latitude": ip.latitude,
                "longitude": ip.longitude,
                "isp": ip.isp,
                "asn": ip.asn,
                "lookup_message": ip.lookup_message,
            }
        )

    return {
        "disclaimer": GEOIP_DISCLAIMER,
        "records": records,
    }


@router.post("/lookup", response_model=GeoIPLookupResponse)
def manual_ip_lookup(
    payload: GeoIPLookupRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    result = lookup_ip_geoip(payload.ip_address, db=db)
    return GeoIPLookupResponse(**result)
