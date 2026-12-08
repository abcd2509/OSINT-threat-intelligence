import sys
from classifier import classify_ioc
from normalizer import normalize_all
from correlator import correlate
from reporter import report
from apis import virustotal, abuseipdb, otx

def run(ioc):
    ioc_type = classify_ioc(ioc)

    if ioc_type == "unknown":
        print(f"[SKIP] Could not classify: {ioc}")
        return

    print(f"\n[*] Querying: {ioc} ({ioc_type})")

    raw_results = [
        virustotal.query(ioc, ioc_type),
        abuseipdb.query(ioc, ioc_type),
        otx.query(ioc, ioc_type)
    ]

    normalized = normalize_all(raw_results)
    correlated = correlate(normalized)
    report(correlated)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python main.py <ioc1> <ioc2> ...")
        sys.exit(1)

    for ioc in sys.argv[1:]:
        run(ioc)