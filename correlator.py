def correlate(normalized_results):
    if not normalized_results:
        return {
            "ioc": "unknown",
            "ioc_type": "unknown",
            "verdict": "clean",
            "overall_confidence": 0,
            "malicious_sources": [],
            "all_tags": [],
            "source_breakdown": []
        }

    ioc = normalized_results[0]["ioc"]
    ioc_type = normalized_results[0]["ioc_type"]

    malicious_sources = []
    all_tags = []
    total_confidence = 0
    source_breakdown = []

    for result in normalized_results:
        if result["malicious"] and result["confidence"] >= 10:
            malicious_sources.append(result["source"])

        for tag in result["tags"]:
            if tag not in all_tags:
                all_tags.append(tag)

        total_confidence += result["confidence"]

        source_breakdown.append({
            "source":     result["source"],
            "malicious":  result["malicious"],
            "confidence": result["confidence"],
            "tags":       result["tags"]
        })

    overall_confidence = int(total_confidence / len(normalized_results))

    if len(malicious_sources) >= 2:
        verdict = "malicious"
    elif len(malicious_sources) == 1:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return {
        "ioc":                ioc,
        "ioc_type":           ioc_type,
        "verdict":            verdict,
        "overall_confidence": overall_confidence,
        "malicious_sources":  malicious_sources,
        "all_tags":           all_tags,
        "source_breakdown":   source_breakdown
    }