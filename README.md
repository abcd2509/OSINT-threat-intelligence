\# OSINT Threat Intelligence Aggregator



A CLI tool that takes IOCs (IPs, domains, file hashes) and queries multiple threat intel sources to produce a correlated verdict.



\## Sources

\- VirusTotal

\- AbuseIPDB

\- AlienVault OTX



\## Supported IOC Types

\- IPv4, IPv6

\- Domains

\- MD5, SHA1, SHA256 hashes



\## Setup



1\. Clone the repo

2\. Install dependencies

&#x20;  pip install -r requirements.txt

3\. Copy .env.example to .env and add your API keys

&#x20;  cp .env.example .env



\## Usage



Single IOC:

&#x20;  python main.py 8.8.8.8



Multiple IOCs:

&#x20;  python main.py 8.8.8.8 example.com d41d8cd98f00b204e9800998ecf8427e



\## Sample Output



```

\[\*] Querying: 8.8.8.8 (ipv4)

==================================================

IOC          : 8.8.8.8

Type         : ipv4

Verdict      : \[OK] CLEAN

Confidence   : 0%

Tags         : malicious, high-report-count

Flagged by   : none

\--------------------------------------------------

&#x20; virustotal      MALICIOUS  confidence: 1%

&#x20; abuseipdb       CLEAN      confidence: 0%

&#x20; otx             CLEAN      confidence: 0%

==================================================

```



\## Verdict Logic

\- MALICIOUS  — 2 or more sources flag the IOC with confidence >= 10%

\- SUSPICIOUS — exactly 1 source flags the IOC with confidence >= 10%

\- CLEAN      — no sources flag the IOC, or all detections are below 10% confidence



Note: detections below 10% confidence are treated as noise and ignored.

This prevents single low-confidence engine hits (e.g. 1/92 engines on VirusTotal)

from incorrectly flagging legitimate infrastructure like 8.8.8.8.

