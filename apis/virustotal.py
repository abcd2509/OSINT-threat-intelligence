import requests
import os
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"

def query(ioc, ioc_type):
    headers = {"x-apikey": API_KEY}

    if ioc_type in ("ipv4", "ipv6"):
        url = f"{BASE_URL}/ip_addresses/{ioc}"
    elif ioc_type == "domain":
        url = f"{BASE_URL}/domains/{ioc}"
    elif ioc_type in ("md5", "sha1", "sha256"):
        url = f"{BASE_URL}/files/{ioc}"
    else:
        return None

    response = requests.get(url, headers=headers)

    if response.status_code != 200:
        print(f"[VirusTotal] Error {response.status_code} for {ioc}")
        return None

    raw = response.json()
    stats = raw["data"]["attributes"]["last_analysis_stats"]

    malicious_count = stats.get("malicious", 0)
    total_engines   = sum(stats.values())
    confidence      = int((malicious_count / total_engines) * 100) if total_engines > 0 else 0

    tags = []
    if malicious_count > 0:
        tags.append("malicious")
    if stats.get("suspicious", 0) > 0:
        tags.append("suspicious")

    return {
        "source":     "virustotal",
        "ioc":        ioc,
        "ioc_type":   ioc_type,
        "malicious":  malicious_count > 0,
        "confidence": confidence,
        "tags":       tags,
        "raw":        raw
    }