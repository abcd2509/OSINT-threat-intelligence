def report(correlated):
    verdict = correlated["verdict"].upper()

    if verdict == "MALICIOUS":
        verdict_display = f"[!!!] MALICIOUS"
    elif verdict == "SUSPICIOUS":
        verdict_display = f"[!] SUSPICIOUS"
    else:
        verdict_display = f"[OK] CLEAN"

    print("=" * 50)
    print(f"IOC          : {correlated['ioc']}")
    print(f"Type         : {correlated['ioc_type']}")
    print(f"Verdict      : {verdict_display}")
    print(f"Confidence   : {correlated['overall_confidence']}%")
    print(f"Tags         : {', '.join(correlated['all_tags']) if correlated['all_tags'] else 'none'}")
    print(f"Flagged by   : {', '.join(correlated['malicious_sources']) if correlated['malicious_sources'] else 'none'}")
    print("-" * 50)
    for source in correlated["source_breakdown"]:
        status = "MALICIOUS" if source["malicious"] else "CLEAN"
        print(f"  {source['source']:<15} {status:<10} confidence: {source['confidence']}%")
    print("=" * 50)