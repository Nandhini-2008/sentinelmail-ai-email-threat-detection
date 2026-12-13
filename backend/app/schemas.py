from datetime import datetime
from typing import Any
from pydantic import BaseModel, EmailStr, Field, field_validator


class UserRegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    organization: str | None = Field(default=None, max_length=150)
    role: str = Field(default="SOC Analyst", max_length=60)

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        if not any(c.isalpha() for c in v) or not any(c.isdigit() for c in v):
            raise ValueError("Password must contain at least one letter and one number.")
        return v


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)


class UserProfileUpdate(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    organization: str | None = Field(default=None, max_length=150)
    role: str = Field(default="SOC Analyst", max_length=60)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, v: str) -> str:
        if not any(c.isalpha() for c in v) or not any(c.isdigit() for c in v):
            raise ValueError("New password must contain at least one letter and one number.")
        return v


class UserResponse(BaseModel):
    id: int
    full_name: str
    email: EmailStr
    organization: str | None
    role: str
    created_at: datetime

    model_config = {"from_attributes": True}


class AuthTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse


class EmailScanTextRequest(BaseModel):
    raw_email: str = Field(..., min_length=5)
    sender_override: str | None = Field(default=None, max_length=255)
    recipient_override: str | None = Field(default=None, max_length=255)
    subject_override: str | None = Field(default=None, max_length=500)


class ExtractedURLResponse(BaseModel):
    id: int
    url: str
    domain: str | None
    scheme: str | None
    is_suspicious: bool
    risk_score: int
    flags: list[str]
    anchor_text: str | None


class ExtractedIPResponse(BaseModel):
    id: int
    ip_address: str
    ip_version: int
    source_header: str
    is_public: bool
    is_private: bool
    is_reserved: bool
    lookup_status: str
    country: str | None
    country_code: str | None
    region: str | None
    city: str | None
    latitude: float | None
    longitude: float | None
    isp: str | None
    asn: str | None
    lookup_message: str | None


class DetectionReasonItem(BaseModel):
    category: str
    severity: str
    points: int
    title: str
    detail: str
    evidence: str | None = None


class ScanSummaryResponse(BaseModel):
    id: int
    investigation_id: str
    input_source: str
    filename: str | None
    sender_name: str | None
    sender_email: str | None
    sender_domain: str | None
    receiver_email: str | None
    subject: str | None
    threat_score: int
    heuristic_score: int
    ml_probability: float | None
    classification: str
    case_status: str
    url_count: int
    suspicious_url_count: int
    ip_count: int
    scanned_at: datetime


class ScanDetailResponse(BaseModel):
    id: int
    investigation_id: str
    input_source: str
    filename: str | None
    sender_name: str | None
    sender_email: str | None
    sender_domain: str | None
    receiver_email: str | None
    reply_to: str | None
    return_path: str | None
    subject: str | None
    email_date: str | None
    message_id: str | None
    body_text: str | None
    body_html: str | None
    raw_headers: str | None
    parsed_headers: dict[str, Any]
    auth_results: dict[str, Any]
    attachments: list[dict[str, Any]]
    threat_score: int
    heuristic_score: int
    ml_probability: float | None
    ml_explanation: dict[str, Any]
    classification: str
    detection_reasons: list[DetectionReasonItem]
    recommended_actions: list[str]
    evidence_summary: str
    analyst_notes: str | None
    case_status: str
    scanned_at: datetime
    urls: list[ExtractedURLResponse]
    ips: list[ExtractedIPResponse]


class ForensicUpdateRequest(BaseModel):
    case_status: str | None = Field(default=None, pattern="^(Open|Under Review|Closed)$")
    analyst_notes: str | None = Field(default=None, max_length=10000)
    evidence_summary: str | None = Field(default=None, max_length=10000)


class SecurityAlertResponse(BaseModel):
    id: int
    scan_id: int
    investigation_id: str
    severity: str
    title: str
    description: str
    is_acknowledged: bool
    acknowledged_at: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class GeoIPLookupRequest(BaseModel):
    ip_address: str = Field(..., min_length=3, max_length=64)


class GeoIPLookupResponse(BaseModel):
    ip_address: str
    is_valid: bool
    ip_version: int | None
    is_public: bool
    is_private: bool
    is_reserved: bool
    lookup_status: str
    country: str | None
    country_code: str | None
    region: str | None
    city: str | None
    latitude: float | None
    longitude: float | None
    isp: str | None
    asn: str | None
    lookup_message: str | None
    disclaimer: str
