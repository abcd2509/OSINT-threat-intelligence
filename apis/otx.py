import requests
import os
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("OTX_API_KEY")
BASE_URL = "https://otx.alienvault.com/api/v1"

def query(ioc, ioc_type):
    headers = {"X-OTX-API-KEY": API_KEY}

    if ioc_type in ("ipv4", "ipv6"):
        url = f"{BASE_URL}/indicators/IPv4/{ioc}/general"
    elif ioc_type == "domain":
        url = f"{BASE_URL}/indicators/domain/{ioc}/general"
    elif ioc_type in ("md5", "sha1", "sha256"):
        url = f"{BASE_URL}/indicators/file/{ioc}/general"
    else:
        return None

    response = requests.get(url, headers=headers)

    if response.status_code != 200:
        print(f"[OTX] Error {response.status_code} for {ioc}")
        return None

    raw = response.json()

    pulse_count = raw.get("pulse_info", {}).get("count", 0)
    malware_families = raw.get("pulse_info", {}).get("related", {}).get("malware_families", [])

    tags = []
    if pulse_count > 0:
        tags.append("in-threat-feeds")
    for family in malware_families:
        tags.append(family.get("id", "").lower())

    confidence = min(pulse_count * 10, 100)

    return {
        "source":     "otx",
        "ioc":        ioc,
        "ioc_type":   ioc_type,
        "malicious":  pulse_count > 0,
        "confidence": confidence,
        "tags":       tags,
        "raw":        raw
    }