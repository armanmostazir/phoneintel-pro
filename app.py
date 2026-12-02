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


async def query_twilio(phone: NormalizedPhone, client: httpx.AsyncClient) -> ProviderFinding:
    t0 = time.perf_counter()
    url = "https://lookups.twilio.com/v2/PhoneNumbers/" + quote(phone.e164) + "?Fields=line_type_intelligence"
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
    url = "https://apilayer.net" + "/api/validate"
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
    url = "https://www.ipqualityscore.com" + "/api/json/phone/" + settings.ipqs_api_key + "/" + quote(phone.e164)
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
        if f.data.get("voip") is True or str(f.data.get("line_type", "")).lower() == "voip":
            if "VOIP_DETECTED" not in flags:
                flags.append("VOIP_DETECTED")
        if f.data.get("recent_abuse") is True:
            flags.append("RECENT_ABUSE_SIGNAL")
        if f.data.get("active") is False:
            flags.append("INACTIVE_LINE")
        if isinstance(f.data.get("fraud_score"), int):
            fraud_scores.append(f.data["fraud_score"])

    score = 10
    if "INVALID_NUMBERING_PLAN" in flags:
        score += 50
    if "VOIP_RANGE" in flags or "VOIP_DETECTED" in flags:
        score += 25
    if "RECENT_ABUSE_SIGNAL" in flags:
        score += 35
    if "INACTIVE_LINE" in flags:
        score += 20
    if fraud_scores:
        score = max(score, max(fraud_scores))
    score = min(100, score)

    level = "high" if score >= 70 else ("medium" if score >= 35 else "low")
    consensus = {
        "carrier": carriers[0] if carriers else phone.offline_carrier,
        "carrier_source": "api" if carriers else "offline_prefix_db",
        "line_type": line_types[0] if line_types else phone.line_type,
        "region": phone.region_code,
    }
    return findings, consensus, RiskAssessment(score=score, level=level, flags=flags)


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    app.state.redis = redis.from_url(settings.redis_url, decode_responses=True)
    yield
    await app.state.redis.aclose()
    await engine.dispose()


app = FastAPI(title=settings.app_name, lifespan=lifespan)


async def require_api_key(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> str:
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Missing X-API-Key")
    for secret, key_id in settings.parsed_keys().items():
        if hmac.compare_digest(x_api_key, secret):
            return key_id
    raise HTTPException(status_code=401, detail="Invalid API key")


async def check_rate_limit(request: Request, key_id: str = Depends(require_api_key)) -> str:
    r: redis.Redis = request.app.state.redis
    now = int(time.time())
    min_key = f"rl:min:{key_id}:{now // 60}"
    day_key = f"rl:day:{key_id}:{now // 86400}"

    pipe = r.pipeline()
    pipe.incr(min_key)
    pipe.expire(min_key, 120)
    pipe.incr(day_key)
    pipe.expire(day_key, 172800)
    min_c, _, day_c, _ = await pipe.execute()

    if min_c > settings.rate_limit_per_min or day_c > settings.rate_limit_per_day:
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    return key_id


@app.get("/v1/health")
async def health():
    active = []
    if settings.twilio_account_sid:
        active.append("twilio")
    if settings.numverify_api_key:
        active.append("numverify")
    if settings.ipqs_api_key:
        active.append("ipqs")
    return {"status": "ok", "configured_providers": active}


@app.post("/v1/lookup", response_model=LookupResponse)
async def lookup(req: LookupRequest, request: Request, key_id: str = Depends(check_rate_limit)):
    try:
        normalized = normalize_phone(req.phone, req.default_region)
    except phonenumbers.NumberParseException as exc:
        raise HTTPException(status_code=422, detail=f"Invalid phone format: {exc}")

    r: redis.Redis = request.app.state.redis
    phone_hmac = hmac.new(settings.hmac_secret.encode(), normalized.e164.encode(), hashlib.sha256).hexdigest()
    cache_key = f"lookup:v1:{phone_hmac}"
    req_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)

    if req.use_cache:
        cached_raw = await r.get(cache_key)
        if cached_raw:
            data = json.loads(cached_raw)
            data["request_id"] = req_id
            data["timestamp"] = now.isoformat()
            data["cached"] = True
            resp_obj = LookupResponse(**data)
            async with SessionLocal() as db:
                db.add(AuditLog(request_id=req_id, key_id=key_id, phone_hmac=phone_hmac, region_code=normalized.region_code, purpose=req.purpose, consent_ref=req.consent_ref, risk_level=resp_obj.risk.level, cached=1))
                await db.commit()
            return resp_obj

    findings, consensus, risk = await run_enrichment(normalized)
    resp_obj = LookupResponse(request_id=req_id, timestamp=now, cached=False, normalized=normalized, consensus=consensus, risk=risk, providers=findings)

    await r.setex(cache_key, settings.cache_ttl_seconds, json.dumps(resp_obj.model_dump(mode="json")))
    async with SessionLocal() as db:
        db.add(AuditLog(request_id=req_id, key_id=key_id, phone_hmac=phone_hmac, region_code=normalized.region_code, purpose=req.purpose, consent_ref=req.consent_ref, risk_level=risk.level, cached=0))
        await db.commit()
    return resp_obj


DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>PhoneIntel Pro</title>
  <script src="https://tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen p-6">
  <div class="max-w-4xl mx-auto space-y-5">
    <h1 class="text-2xl font-bold text-cyan-400">PhoneIntel Pro — Single File Console</h1>
    <div class="bg-slate-900 p-4 rounded-xl border border-slate-800 grid grid-cols-1 md:grid-cols-2 gap-4">
      <input id="apiKey" type="password" value="secret123" placeholder="X-API-Key" class="bg-slate-950 border border-slate-700 rounded p-2 text-sm" />
      <input id="consentRef" value="CASE-101" placeholder="Case/Consent Ref" class="bg-slate-950 border border-slate-700 rounded p-2 text-sm" />
      <input id="phone" placeholder="+8801711000000" class="bg-slate-950 border border-slate-700 rounded p-2 text-sm font-mono" />
      <div class="flex gap-2">
        <input id="region" placeholder="BD" maxlength="2" class="w-20 bg-slate-950 border border-slate-700 rounded p-2 text-sm uppercase" />
        <button onclick="runLookup()" class="flex-1 bg-cyan-500 text-slate-950 font-bold rounded p-2 text-sm">Lookup</button>
      </div>
    </div>
    <pre id="output" class="bg-slate-900 p-4 rounded-xl border border-slate-800 text-xs font-mono overflow-x-auto hidden"></pre>
  </div>
  <script>
    async function runLookup() {
      const out = document.getElementById("output");
      const res = await fetch("/v1/lookup", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-API-Key": document.getElementById("apiKey").value },
        body: JSON.stringify({
          phone: document.getElementById("phone").value,
          default_region: document.getElementById("region").value || null,
          consent_ref: document.getElementById("consentRef").value,
          purpose: "SOC Dashboard Triage"
        })
      });
      const data = await res.json();
      out.textContent = JSON.stringify(data, null, 2);
      out.classList.remove("hidden");
    }
  </script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
async def serve_dashboard():
    return DASHBOARD_HTML
