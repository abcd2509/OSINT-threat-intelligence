def normalize(raw_result):
    if raw_result is None:
        return None

    return {
        "source":     raw_result["source"],
        "ioc":        raw_result["ioc"],
        "ioc_type":   raw_result["ioc_type"],
        "malicious":  raw_result["malicious"],
        "confidence": raw_result["confidence"],
        "tags":       raw_result["tags"]
    }

def normalize_all(results):
    normalized = []
    for result in results:
        n = normalize(result)
        if n is not None:
            normalized.append(n)
    return normalized
