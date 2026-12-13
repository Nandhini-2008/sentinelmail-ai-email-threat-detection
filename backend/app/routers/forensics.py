from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session, selectinload

from app.database import get_db
from app.models import EmailScan, User
from app.routers.scans import serialize_scan_detail, serialize_scan_summary
from app.schemas import ForensicUpdateRequest, ScanDetailResponse, ScanSummaryResponse
from app.security import get_current_user
from app.services.pdf_report import generate_forensic_pdf

router = APIRouter(prefix="/api/forensics", tags=["Forensic Intelligence"])


@router.get("", response_model=list[ScanSummaryResponse])
def list_forensic_cases(
    classification: str | None = None,
    case_status: str | None = None,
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
    if case_status and case_status in {"Open", "Under Review", "Closed"}:
        query = query.filter(EmailScan.case_status == case_status)
    if search and search.strip():
        like = f"%{search.strip()}%"
        query = query.filter(
            (EmailScan.investigation_id.ilike(like))
            | (EmailScan.subject.ilike(like))
            | (EmailScan.sender_email.ilike(like))
            | (EmailScan.evidence_summary.ilike(like))
        )
    cases = query.order_by(EmailScan.scanned_at.desc()).limit(200).all()
    return [serialize_scan_summary(c) for c in cases]


@router.get("/{investigation_id}", response_model=ScanDetailResponse)
def get_forensic_case(
    investigation_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = (
        db.query(EmailScan)
        .options(selectinload(EmailScan.urls), selectinload(EmailScan.ips))
        .filter(
            EmailScan.investigation_id == investigation_id,
            EmailScan.user_id == current_user.id,
        )
        .first()
    )
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Forensic investigation not found.",
        )
    return serialize_scan_detail(scan)


@router.patch("/{investigation_id}", response_model=ScanDetailResponse)
def update_forensic_case(
    investigation_id: str,
    payload: ForensicUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = (
        db.query(EmailScan)
        .options(selectinload(EmailScan.urls), selectinload(EmailScan.ips))
        .filter(
            EmailScan.investigation_id == investigation_id,
            EmailScan.user_id == current_user.id,
        )
        .first()
    )
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Forensic investigation not found.",
        )
    if payload.case_status is not None:
        scan.case_status = payload.case_status
    if payload.analyst_notes is not None:
        scan.analyst_notes = payload.analyst_notes
    if payload.evidence_summary is not None and payload.evidence_summary.strip():
        scan.evidence_summary = payload.evidence_summary.strip()

    db.add(scan)
    db.commit()
    db.refresh(scan)
    return serialize_scan_detail(scan)


@router.get("/{investigation_id}/pdf")
def download_forensic_pdf(
    investigation_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = (
        db.query(EmailScan)
        .options(selectinload(EmailScan.urls), selectinload(EmailScan.ips))
        .filter(
            EmailScan.investigation_id == investigation_id,
            EmailScan.user_id == current_user.id,
        )
        .first()
    )
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Forensic investigation not found.",
        )
    pdf_bytes = generate_forensic_pdf(scan)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{scan.investigation_id}_forensic_report.pdf"'
        },
    )
