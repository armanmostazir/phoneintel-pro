import asyncio
import hashlib
import hmac
import json
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import httpx
import phonenumbers
import redis.asyncio as redis
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from phonenumbers import PhoneNumberFormat, PhoneNumberType, carrier, geocoder, number_type, timezone as tz
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import DateTime, Integer, String
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


# ================= 1. CONFIGURATION =================
class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "PhoneIntel Pro"
    api_keys: str = "analyst1:secret123,admin:admin123"
    hmac_secret: str = "change-this-secret-key-in-production"

    redis_url: str = "redis://localhost:6379/0"
    database_url: str = "sqlite+aiosqlite:///./phoneintel.db"

    rate_limit_per_min: int = 30
    rate_limit_per_day: int = 500
    cache_ttl_seconds: int = 86400
    provider_timeout: float = 6.0

    twilio_account_sid: str = ""
    twilio_auth_token: str = ""
    numverify_api_key: str = ""
    ipqs_api_key: str = ""

    def parsed_keys(self) -> dict[str, str]:
        out = {}
        for pair in self.api_keys.split(","):
            if ":" in pair:
                k_id, secret = pair.strip().split(":", 1)
                out[secret.strip()] = k_id.strip()
        return out


settings = Settings()


# ================= 2. DATABASE MODEL =================
class Base(DeclarativeBase):
    pass


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(36), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    key_id: Mapped[str] = mapped_column(String(64), index=True)
    phone_hmac: Mapped[str] = mapped_column(String(64), index=True)
    region_code: Mapped[str | None] = mapped_column(String(8), nullable=True)
    purpose: Mapped[str] = mapped_column(String(120))
    consent_ref: Mapped[str] = mapped_column(String(80))
    risk_level: Mapped[str] = mapped_column(String(16))
    cached: Mapped[int] = mapped_column(Integer, default=0)


engine = create_async_engine(settings.database_url, future=True)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


# ================= 3. SCHEMAS =================
class LookupRequest(BaseModel):
    phone: str = Field(..., min_length=4, max_length=32)
    default_region: str | None = Field(default=None, min_length=2, max_length=2)
    purpose: str = Field(..., min_length=3, max_length=120)
    consent_ref: str = Field(..., min_length=2, max_length=80)
    use_cache: bool = True


class NormalizedPhone(BaseModel):
    input_raw: str
    e164: str
    international: str
    national: str
    country_code: int
    region_code: str | None
    is_valid: bool
    is_possible: bool
    line_type: str
    offline_carrier: str | None
    offline_location: str | None
    timezones: list[str]


class ProviderFinding(BaseModel):
    provider: str
    ok: bool
    latency_ms: int
    data: dict[str, Any] | None = None
    error: str | None = None


class RiskAssessment(BaseModel):
    score: int
    level: str
    flags: list[str]


class LookupResponse(BaseModel):
    request_id: str
    timestamp: datetime
    cached: bool
    normalized: NormalizedPhone
    consensus: dict[str, Any]
    risk: RiskAssessment
    providers: list[ProviderFinding]


# ================= 4. NORMALIZATION =================
LINE_TYPE_MAP = {
    PhoneNumberType.MOBILE: "mobile",
    PhoneNumberType.FIXED_LINE: "fixed_line",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed_line_or_mobile",
    PhoneNumberType.TOLL_FREE: "toll_free",
    PhoneNumberType.PREMIUM_RATE: "premium_rate",
    PhoneNumberType.VOIP: "voip",
    PhoneNumberType.SHARED_COST: "shared_cost",
    PhoneNumberType.PERSONAL_NUMBER: "personal_number",
    PhoneNumberType.PAGER: "pager",
    PhoneNumberType.UAN: "uan",
    PhoneNumberType.VOICEMAIL: "voicemail",
    PhoneNumberType.UNKNOWN: "unknown",
}


def normalize_phone(raw: str, default_region: str | None = None) -> NormalizedPhone:
    parsed = phonenumbers.parse(raw.strip(), default_region.upper() if default_region else None)
    return NormalizedPhone(
        input_raw=raw,
        e164=phonenumbers.format_number(parsed, PhoneNumberFormat.E164),
        international=phonenumbers.format_number(parsed, PhoneNumberFormat.INTERNATIONAL),
        national=phonenumbers.format_number(parsed, PhoneNumberFormat.NATIONAL),
        country_code=parsed.country_code or 0,
        region_code=phonenumbers.region_code_for_number(parsed),
        is_valid=phonenumbers.is_valid_number(parsed),
        is_possible=phonenumbers.is_possible_number(parsed),
        line_type=LINE_TYPE_MAP.get(number_type(parsed), "unknown"),
        offline_carrier=carrier.name_for_number(parsed, "en") or None,
        offline_location=geocoder.description_for_number(parsed, "en") or None,
        timezones=list(tz.time_zones_for_number(parsed)),
    )


# ================= 5. API PROVIDERS =================
async def query_twilio(phone: NormalizedPhone, client: httpx.AsyncClient) -> ProviderFinding:
    t0 = time.perf_counter()
    url = f"https://twilio.com{quote(phone.e164)}?Fields=line_type_intelligence"
    try:
        resp = await client.get(url, auth=(settings.twilio_account_sid, settings.twilio_auth_token))
        ms = int((time.perf_counter() - t0) * 1000)
        if resp.status_code != 200:
            return ProviderFinding(provider="twilio_lookup_v2", ok=False, latency_ms=ms, error=f"HTTP {resp.status_code}")
        body = resp.json()
        lti = body.get("line_type_intelligence") or {}
        return ProviderFinding(
            provider="twilio_lookup_v2",
            ok=True,
            latency_ms=ms,
            data={
                "valid": body.get("valid"),
                "carrier_name": lti.get("carrier_name"),
                "line_type": lti.get("type"),
            },
        )
    except Exception as exc:
        return ProviderFinding(provider="twilio_lookup_v2", ok=False, latency_ms=int((time.perf_counter() - t0) * 1000), error=type(exc).__name__)


async def query_numverify(phone: NormalizedPhone, client: httpx.AsyncClient) -> ProviderFinding:
    t0 = time.perf_counter()
    url = "https://apilayer.net"
    params = {"access_key": settings.numverify_api_key, "number": phone.e164.lstrip("+"), "format": 1}
    try:
        resp = await client.get(url, params=params)
        ms = int((time.perf_counter() - t0) * 1000)
        body = resp.json()
        if not body.get("valid", False) and "error" in body:
            return ProviderFinding(provider="numverify", ok=False, latency_ms=ms, error=str(body["error"].get("info")))
        return ProviderFinding(
            provider="numverify",
            ok=True,
            latency_ms=ms,
            data={"valid": body.get("valid"), "carrier_name": body.get("carrier"), "line_type": body.get("line_type")},
        )
    except Exception as exc:
        return ProviderFinding(provider="numverify", ok=False, latency_ms=int((time.perf_counter() - t0) * 1000), error=type(exc).__name__)


async def query_ipqs(phone: NormalizedPhone, client: httpx.AsyncClient) -> ProviderFinding:
    t0 = time.perf_counter()
    url = f"https://ipqualityscore.com{settings.ipqs_api_key}/{quote(phone.e164)}"
    try:
        resp = await client.get(url)
        ms = int((time.perf_counter() - t0) * 1000)
        body = resp.json()
        if not body.get("success", False):
            return ProviderFinding(provider="ipqualityscore", ok=False, latency_ms=ms, error=body.get("message", "error"))
        return ProviderFinding(
            provider="ipqualityscore",
            ok=True,
            latency_ms=ms,
            data={
                "active": body.get("active"),
                "fraud_score": body.get("fraud_score"),
                "voip": body.get("VOIP"),
                "recent_abuse": body.get("recent_abuse"),
                "carrier_name": body.get("carrier"),
                "line_type": body.get("line_type"),
            },
        )
    except Exception as exc:
        return ProviderFinding(provider="ipqualityscore", ok=False, latency_ms=int((time.perf_counter() - t0) * 1000), error=type(exc).__name__)


async def run_enrichment(phone: NormalizedPhone) -> tuple[list[ProviderFinding], dict, RiskAssessment]:
    tasks = []
    async with httpx.AsyncClient(timeout=settings.provider_timeout) as client:
        if settings.twilio_account_sid and settings.twilio_auth_token:
            tasks.append(query_twilio(phone, client))
        if settings.numverify_api_key:
            tasks.append(query_numverify(phone, client))
        if settings.ipqs_api_key:
            tasks.append(query_ipqs(phone, client))
        findings = list(await asyncio.gather(*tasks)) if tasks else []

    carriers, line_types, fraud_scores, flags = [], [], [], []
    if not phone.is_valid:
        flags.append("INVALID_NUMBERING_PLAN")
    if phone.line_type == "voip":
        flags.append("VOIP_RANGE")

    for f in findings:
        if not f.ok or not f.data:
            continue
        if f.data.get("carrier_name"):
            carriers.append(str(f.data["carrier_name"]))
        if f.data.get("line_type"):
            line_types.append(str(f.data["line_type"]).lower())
