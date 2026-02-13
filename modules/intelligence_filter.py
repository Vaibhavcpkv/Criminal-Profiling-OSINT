# modules/intelligence_filter.py

"""
Intelligence Filtering System
Scores and filters OSINT findings by investigative value
"""

# Platform value scoring (0-100)
PLATFORM_SCORES = {
    # TIER 1: Critical Intelligence (90-100)
    "Twitter": 95,
    "LinkedIn": 95,
    "Instagram": 90,
    "Facebook": 90,
    
    # TIER 2: High Value (75-89)
    "GitHub": 85,
    "Reddit": 80,
    "YouTube": 80,
    "Medium": 75,
    "Stack Overflow": 75,
    
    # TIER 3: Moderate Value (50-74)
    "Discord": 70,
    "Telegram": 70,
    "Twitch": 65,
    "Pinterest": 60,
    "Tumblr": 55,
    "Blogger": 50,
    
    # TIER 4: Low Value (25-49)
    "Imgur": 40,
    "DeviantArt": 35,
    "SoundCloud": 30,
    
    # TIER 5: Minimal Value (<25)
    # Gaming, forums, obscure platforms
}

# Finding type value scores
FINDING_TYPE_SCORES = {
    # Critical personal data
    "email": 100,
    "phone": 100,
    "data_breach": 100,
    "dark_web_mention": 95,
    
    # Identity information
    "twitter_bio": 90,
    "github_bio": 85,
    "twitter_display_name": 80,
    "github_location": 85,
    
    # Social metrics
    "twitter_followers": 70,
    "github_followers": 70,
    "reddit_karma": 60,
    
    # Content
    "twitter_tweet": 50,
    "github_public_repos": 75,
    "reddit_post": 40,
    
    # Username presence (varies by platform)
    "username_presence": None,  # Will be scored by platform
}

def score_finding(finding) -> int:
    """
    Score a finding from 0-100 based on investigative value.
    
    Returns: int score (0-100)
    """
    score = 50  # Default medium value
    
    # Check finding type
    ftype = finding.type
    if ftype in FINDING_TYPE_SCORES:
        type_score = FINDING_TYPE_SCORES[ftype]
        if type_score is not None:
            score = type_score
    
    # For username_presence, use platform score
    if ftype == "username_presence":
        platform = finding.value  # Platform name is stored in value
        score = PLATFORM_SCORES.get(platform, 20)  # Default 20 for unknown
    
    # Boost based on confidence
    if finding.confidence == "high":
        score = min(100, score + 10)
    elif finding.confidence == "low":
        score = max(0, score - 15)
    
    # Boost for findings with URLs (verified)
    if finding.source_url:
        score = min(100, score + 5)
    
    return score


def filter_high_value(findings, threshold=60):
    """
    Filter findings to only high-value intelligence.
    
    Args:
        findings: list of Finding objects
        threshold: minimum score (default 60 = moderate value and above)
    
    Returns: list of (finding, score) tuples
    """
    scored = [(f, score_finding(f)) for f in findings]
    filtered = [(f, s) for f, s in scored if s >= threshold]
    
    # Sort by score descending
    filtered.sort(key=lambda x: x[1], reverse=True)
    
    return filtered


def categorize_findings(findings):
    """
    Categorize findings into intelligence buckets.
    
    Returns: dict of category -> list of findings
    """
    categories = {
        "Identity": [],
        "Social_Media": [],
        "Professional": [],
        "Contact": [],
        "Security": [],
        "Content": [],
        "Other": []
    }
    
    for f in findings:
        if f.type in ["email", "phone", "twitter_display_name", "github_name"]:
            categories["Identity"].append(f)
        elif f.source_name in ["Twitter", "Instagram", "Facebook", "Reddit"]:
            categories["Social_Media"].append(f)
        elif f.source_name in ["GitHub", "LinkedIn", "Stack Overflow"]:
            categories["Professional"].append(f)
        elif f.type in ["email", "phone", "phone_country", "phone_local"]:
            categories["Contact"].append(f)
        elif f.type in ["data_breach", "dark_web_mention"]:
            categories["Security"].append(f)
        elif "tweet" in f.type or "post" in f.type or "comment" in f.type:
            categories["Content"].append(f)
        else:
            categories["Other"].append(f)
    
    # Remove empty categories
    return {k: v for k, v in categories.items() if v}


# Test
if __name__ == "__main__":
    print("Platform Scores (High Value):")
    for platform, score in sorted(PLATFORM_SCORES.items(), key=lambda x: x[1], reverse=True)[:10]:
        print(f"  {platform}: {score}")
