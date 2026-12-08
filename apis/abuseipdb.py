import requests
import os
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("ABUSEIPDB_API_KEY")
BASE_URL = "https://api.abuseipdb.com/api/v2"

def query(ioc, ioc_type):
    if ioc_type not in ("ipv4", "ipv6"):
        return None

    headers = {
        "Key": API_KEY,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ioc,
        "maxAgeInDays": 90,
        "verbose": True
    }

    response = requests.get(BASE_URL + "/check", headers=headers, params=params)

    if response.status_code != 200:
        print(f"[AbuseIPDB] Error {response.status_code} for {ioc}")
        return None

    raw = response.json()
    data = raw["data"]

    abuse_score = data.get("abuseConfidenceScore", 0)
    total_reports = data.get("totalReports", 0)

    tags = []
    if abuse_score > 0:
        tags.append("abusive")
    if total_reports > 10:
        tags.append("high-report-count")
    if data.get("isTor", False):
        tags.append("tor-exit-node")

    return {
        "source":     "abuseipdb",
        "ioc":        ioc,
        "ioc_type":   ioc_type,
        "malicious":  abuse_score > 25,
        "confidence": abuse_score,
        "tags":       tags,
        "raw":        raw
    }