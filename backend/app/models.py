from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.dialects import mysql
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


MediumText = Text().with_variant(mysql.MEDIUMTEXT(), "mysql")


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    organization: Mapped[str | None] = mapped_column(String(150), nullable=True)
    role: Mapped[str] = mapped_column(String(60), default="SOC Analyst", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, onupdate=utcnow, nullable=False
    )

    scans: Mapped[list["EmailScan"]] = relationship(
        "EmailScan", back_populates="user", cascade="all, delete-orphan"
    )
    alerts: Mapped[list["SecurityAlert"]] = relationship(
        "SecurityAlert", back_populates="user", cascade="all, delete-orphan"
    )


class EmailScan(Base):
    __tablename__ = "email_scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[str] = mapped_column(
        String(40), unique=True, index=True, nullable=False
    )
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    input_source: Mapped[str] = mapped_column(String(30), default="paste", nullable=False)
    filename: Mapped[str | None] = mapped_column(String(255), nullable=True)

    sender_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sender_email: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    sender_domain: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    receiver_email: Mapped[str | None] = mapped_column(Text, nullable=True)
    reply_to: Mapped[str | None] = mapped_column(String(255), nullable=True)
    return_path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    subject: Mapped[str | None] = mapped_column(String(500), nullable=True)
    email_date: Mapped[str | None] = mapped_column(String(120), nullable=True)
    message_id: Mapped[str | None] = mapped_column(String(255), nullable=True)

    body_text: Mapped[str | None] = mapped_column(MediumText, nullable=True)
    body_html: Mapped[str | None] = mapped_column(MediumText, nullable=True)
    raw_headers: Mapped[str | None] = mapped_column(MediumText, nullable=True)
    parsed_headers_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    auth_results_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    attachments_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)

    threat_score: Mapped[int] = mapped_column(Integer, nullable=False)
    heuristic_score: Mapped[int] = mapped_column(Integer, nullable=False)
    ml_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    ml_explanation_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    classification: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    detection_reasons_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    recommended_actions_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)

    evidence_summary: Mapped[str] = mapped_column(Text, nullable=False)
    analyst_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    case_status: Mapped[str] = mapped_column(String(30), default="Open", nullable=False)
    scanned_at: Mapped[datetime] = mapped_column(DateTime, index=True, default=utcnow, nullable=False)

    user: Mapped["User"] = relationship("User", back_populates="scans")
    urls: Mapped[list["ExtractedURL"]] = relationship(
        "ExtractedURL", back_populates="scan", cascade="all, delete-orphan"
    )
    ips: Mapped[list["ExtractedIP"]] = relationship(
        "ExtractedIP", back_populates="scan", cascade="all, delete-orphan"
    )
    alert: Mapped["SecurityAlert | None"] = relationship(
        "SecurityAlert", back_populates="scan", uselist=False, cascade="all, delete-orphan"
    )


class ExtractedURL(Base):
    __tablename__ = "extracted_urls"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("email_scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    url: Mapped[str] = mapped_column(Text, nullable=False)
    domain: Mapped[str | None] = mapped_column(String(255), nullable=True)
    scheme: Mapped[str | None] = mapped_column(String(20), nullable=True)
    is_suspicious: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    flags_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    anchor_text: Mapped[str | None] = mapped_column(String(500), nullable=True)

    scan: Mapped["EmailScan"] = relationship("EmailScan", back_populates="urls")


class ExtractedIP(Base):
    __tablename__ = "extracted_ips"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("email_scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    ip_address: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    ip_version: Mapped[int] = mapped_column(Integer, nullable=False)
    source_header: Mapped[str] = mapped_column(String(120), nullable=False)
    is_public: Mapped[bool] = mapped_column(Boolean, nullable=False)
    is_private: Mapped[bool] = mapped_column(Boolean, nullable=False)
    is_reserved: Mapped[bool] = mapped_column(Boolean, nullable=False)
    lookup_status: Mapped[str] = mapped_column(String(40), nullable=False)
    country: Mapped[str | None] = mapped_column(String(120), nullable=True)
    country_code: Mapped[str | None] = mapped_column(String(10), nullable=True)
    region: Mapped[str | None] = mapped_column(String(120), nullable=True)
    city: Mapped[str | None] = mapped_column(String(120), nullable=True)
    latitude: Mapped[float | None] = mapped_column(Float, nullable=True)
    longitude: Mapped[float | None] = mapped_column(Float, nullable=True)
    isp: Mapped[str | None] = mapped_column(String(255), nullable=True)
    asn: Mapped[str | None] = mapped_column(String(120), nullable=True)
    lookup_message: Mapped[str | None] = mapped_column(String(255), nullable=True)

    scan: Mapped["EmailScan"] = relationship("EmailScan", back_populates="ips")


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    scan_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("email_scans.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    investigation_id: Mapped[str] = mapped_column(String(40), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    is_acknowledged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, index=True, default=utcnow, nullable=False)

    user: Mapped["User"] = relationship("User", back_populates="alerts")
    scan: Mapped["EmailScan"] = relationship("EmailScan", back_populates="alert")


class GeoIPCache(Base):
    __tablename__ = "geoip_cache"

    ip_address: Mapped[str] = mapped_column(String(64), primary_key=True)
    lookup_status: Mapped[str] = mapped_column(String(40), nullable=False)
    country: Mapped[str | None] = mapped_column(String(120), nullable=True)
    country_code: Mapped[str | None] = mapped_column(String(10), nullable=True)
    region: Mapped[str | None] = mapped_column(String(120), nullable=True)
    city: Mapped[str | None] = mapped_column(String(120), nullable=True)
    latitude: Mapped[float | None] = mapped_column(Float, nullable=True)
    longitude: Mapped[float | None] = mapped_column(Float, nullable=True)
    isp: Mapped[str | None] = mapped_column(String(255), nullable=True)
    asn: Mapped[str | None] = mapped_column(String(120), nullable=True)
    lookup_message: Mapped[str | None] = mapped_column(String(255), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, onupdate=utcnow, nullable=False
    )
