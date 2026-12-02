#!/usr/bin/env python3
import argparse
import csv
import json
import os
import sys

import httpx
import phonenumbers
from phonenumbers import PhoneNumberFormat, PhoneNumberType, carrier, geocoder, number_type, timezone
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()

TYPE_NAMES = {
    PhoneNumberType.MOBILE: "mobile",
    PhoneNumberType.FIXED_LINE: "fixed_line",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed_line_or_mobile",
    PhoneNumberType.VOIP: "voip",
    PhoneNumberType.TOLL_FREE: "toll_free",
    PhoneNumberType.PREMIUM_RATE: "premium_rate",
}


def parse_offline(raw: str, region: str | None = None) -> dict:
    p = phonenumbers.parse(raw.strip(), region.upper() if region else None)
    return {
        "e164": phonenumbers.format_number(p, PhoneNumberFormat.E164),
        "international": phonenumbers.format_number(p, PhoneNumberFormat.INTERNATIONAL),
        "is_valid": phonenumbers.is_valid_number(p),
        "region_code": phonenumbers.region_code_for_number(p),
        "line_type": TYPE_NAMES.get(number_type(p), "unknown"),
        "offline_carrier": carrier.name_for_number(p, "en") or "Unknown",
        "offline_location": geocoder.description_for_number(p, "en") or "Unknown",
        "timezones": list(timezone.time_zones_for_number(p)),
    }


def api_lookup(url: str, key: str, phone: str, purpose: str, consent: str, region: str | None) -> dict:
    payload = {"phone": phone, "default_region": region, "purpose": purpose, "consent_ref": consent}
    with httpx.Client(timeout=15.0) as client:
        r = client.post(f"{url.rstrip('/')}/v1/lookup", headers={"X-API-Key": key}, json=payload)
        if r.status_code >= 400:
            raise RuntimeError(f"API Error ({r.status_code}): {r.text}")
        return r.json()


def cmd_lookup(args: argparse.Namespace) -> int:
    if args.offline:
        res = parse_offline(args.phone, args.region)
        console.print(Panel.fit(json.dumps(res, indent=2), title="Offline Numbering Plan"))
        return 0

    api_key = args.api_key or os.getenv("PHONEINTEL_API_KEY", "secret123")
    api_url = args.url or os.getenv("PHONEINTEL_API_URL", "http://localhost:8000")
    try:
        data = api_lookup(api_url, api_key, args.phone, args.purpose, args.consent_ref, args.region)
    except Exception:
        console.print("[yellow][!] Web server offline. Falling back to local offline database...[/yellow]")
        res = parse_offline(args.phone, args.region)
        console.print(Panel.fit(json.dumps(res, indent=2), title="Offline Numbering Plan"))
        return 0

    if args.json:
        print(json.dumps(data, indent=2))
        return 0

    norm, cons, risk = data["normalized"], data["consensus"], data["risk"]
    table = Table(title=f"PhoneIntel Pro • {norm['e164']}", header_style="bold cyan")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    table.add_row("Valid", f"{norm['is_valid']} ({norm['international']})")
    table.add_row("Region / TZ", f"{norm['region_code']} / {', '.join(norm['timezones']) or 'N/A'}")
    table.add_row("Carrier", f"{cons['carrier'] or 'Unknown'} [{cons['carrier_source']}]")
    table.add_row("Line Type", cons["line_type"])
    table.add_row("Risk", f"{risk['level'].upper()} ({risk['score']}/100)")
    table.add_row("Flags", ", ".join(risk["flags"]) or "None")
    console.print(table)
    return 0


def cmd_batch(args: argparse.Namespace) -> int:
    api_key = args.api_key or os.getenv("PHONEINTEL_API_KEY", "secret123")
    api_url = args.url or os.getenv("PHONEINTEL_API_URL", "http://localhost:8000")

    with open(args.input_csv, newline="", encoding="utf-8") as infile, open(args.output_csv, "w", newline="", encoding="utf-8") as outfile:
        reader = csv.DictReader(infile)
        if not reader.fieldnames or "phone" not in reader.fieldnames:
            raise ValueError("Input CSV must contain a 'phone' column.")
        writer = csv.DictWriter(outfile, fieldnames=["input", "e164", "valid", "carrier", "line_type", "risk_level", "risk_score", "flags"])
        writer.writeheader()
        for row in reader:
            raw = (row.get("phone") or "").strip()
            if not raw:
                continue
            try:
                res = api_lookup(api_url, api_key, raw, args.purpose, args.consent_ref, args.region)
                writer.writerow({
                    "input": raw,
                    "e164": res["normalized"]["e164"],
                    "valid": res["normalized"]["is_valid"],
                    "carrier": res["consensus"]["carrier"],
                    "line_type": res["consensus"]["line_type"],
                    "risk_level": res["risk"]["level"],
                    "risk_score": res["risk"]["score"],
                    "flags": "|".join(res["risk"]["flags"]),
                })
            except Exception as exc:
                writer.writerow({"input": raw, "e164": "ERROR", "flags": str(exc)})
    console.print(f"[green]Done:[/green] saved to {args.output_csv}")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="phoneintel", description="PhoneIntel Pro CLI")
    parser.add_argument("--url", default="http://localhost:8000")
    parser.add_argument("--api-key", default="secret123")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("lookup")
    p1.add_argument("phone")
    p1.add_argument("-r", "--region")
    p1.add_argument("--purpose", default="SOC Triage")
    p1.add_argument("--consent-ref", default="CLI-01")
    p1.add_argument("--offline", action="store_true")
    p1.add_argument("--json", action="store_true")
    p1.set_defaults(func=cmd_lookup)

    p2 = sub.add_parser("batch")
    p2.add_argument("input_csv")
    p2.add_argument("output_csv")
    p2.add_argument("-r", "--region")
    p2.add_argument("--purpose", required=True)
    p2.add_argument("--consent-ref", required=True)
    p2.set_defaults(func=cmd_batch)

    args = parser.parse_args()
    try:
        sys.exit(args.func(args))
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()

