def normalize_sherlock_results(results):
    seen = set()
    normalized = []

    for r in results:
        key = (r["platform"], r["profile_url"])
        if key in seen:
            continue
        seen.add(key)

        normalized.append({
            "type": "username_account",
            "platform": r["platform"],
            "value": r["username"],
            "url": r["profile_url"],
            "confidence": r["confidence"],
            "source": "Sherlock"
        })

    return normalized
