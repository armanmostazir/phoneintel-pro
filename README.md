# PhoneIntel Pro

Authorized Telecom Validation, OSINT Enrichment & Risk Triage Platform (Web Dashboard + Kali Linux CLI).

## Features
- **E.164 Normalization & Validation** via `libphonenumber`
- **Carrier & Line Type Detection** (Mobile, Fixed Line, VoIP, Toll-Free)
- **Multi-Provider Enrichment** (Twilio Lookup, Numverify, IPQualityScore)
- **Privacy-First Audit Logging** (HMAC-SHA256 hashed records)
- **Kali Linux System-Wide CLI** with offline mode and batch CSV support

## Installation on Kali Linux

```bash
git clone https://github.com/armanmostazir/phoneintel-pro.git
cd phoneintel-pro
chmod 755 install.sh
./install.sh
```

## Usage

### 1. CLI Mode
**Offline validation (no API key required):**
```bash
phoneintel lookup +8801711000000 --offline
```

**Online enrichment (requires web service running):**
```bash
phoneintel lookup +8801711000000 --region BD --consent-ref CASE-101 --purpose "SOC Triage"
```

### 2. Web Console
```bash
phoneintel-web
```
Open **`http://localhost:8000`** in your browser (Default API Key: `secret123`).

## Disclaimer
Intended strictly for authorized cybersecurity triage, fraud prevention, and lawful OSINT analysis.
