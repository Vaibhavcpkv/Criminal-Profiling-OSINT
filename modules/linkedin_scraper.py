"""
LinkedIn OSINT scraper — Selenium (authenticated) + 4-layer requests fallback.

When LINKEDIN_SESSION_COOKIE (li_at) is configured AND Selenium is available:
  • Headless Chrome is launched, the li_at cookie is injected, and LinkedIn's
    fully JS-rendered authenticated pages are scraped — bypasses authwall and
    the JS-shell problem that requests-only mode hits.
  • Name search uses LinkedIn's own /search/results/people/ page.
  • Profile data is extracted from the rendered DOM via BeautifulSoup.
  • Falls back to requests mode if Selenium fails for any reason.

When no cookie is configured (or Selenium is not installed):
  • 4-layer requests-based extraction:
      Layer 1 — Direct profile fetch (OG/JSON-LD meta tags)
      Layer 2 — Bing Search API      (if BING_API_KEY set)
      Layer 3 — DuckDuckGo HTML search
      Layer 4 — Google cache
"""

from __future__ import annotations

import html as _html_lib
import json
import re
import time
from typing import Any
from urllib.parse import quote_plus, unquote

try:
    import requests
    from bs4 import BeautifulSoup

    from config.settings import BING_API_KEY, LINKEDIN_SESSION_COOKIE, REQUEST_TIMEOUT, USER_AGENT
except ImportError:
    USER_AGENT = "Mozilla/5.0"
    REQUEST_TIMEOUT = 30
    BING_API_KEY = ""
    LINKEDIN_SESSION_COOKIE = ""

# Selenium — optional, only used when cookie is configured
try:
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.chrome.service import Service
    from selenium.webdriver.common.by import By
    from webdriver_manager.chrome import ChromeDriverManager

    _SELENIUM_AVAILABLE = True
except ImportError:
    _SELENIUM_AVAILABLE = False


def reinit():
    """Re-read API keys after settings save."""
    global BING_API_KEY, LINKEDIN_SESSION_COOKIE
    try:
        from config.settings import BING_API_KEY as _b
        from config.settings import LINKEDIN_SESSION_COOKIE as _li

        BING_API_KEY = _b
        LINKEDIN_SESSION_COOKIE = _li
    except ImportError:
        pass


# ── Browser-mimic headers ─────────────────────────────────────────────────────
_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Cache-Control": "max-age=0",
    "DNT": "1",
}

# ── Not-found signals ─────────────────────────────────────────────────────────
_NOT_FOUND_SIGNALS = [
    "this page doesn't exist",
    "page not found",
    "profile not found",
    "this linkedin page doesn't exist",
    "that page doesn't exist",
    "the page you requested could not be found",
    "please check your url or return to linkedin home",
    "return to linkedin home",
    "this profile is not available",
    "account doesn't exist",
    "user not found",
    "/404",
    "authwall",  # login redirect path
]

_BOGUS_NAME_SIGNALS = (
    "this page doesn't exist",
    "page doesn't exist",
    "page not found",
    "profile not found",
    "please check your url",
    "return to linkedin",
    "sign in",
    "join linkedin",
    "security verification",
    "let's do a quick security check",
)


def _normalize_match_text(text: str) -> str:
    """Unescape HTML entities and normalize Unicode apostrophes/quotes for reliable matching."""
    if not text:
        return ""
    clean = _html_lib.unescape(text)
    clean = clean.replace("\u2019", "'").replace("\u2018", "'").replace("`", "'")
    return clean.lower()


def _is_not_found_page(html_or_text: str, final_url: str = "") -> bool:
    """Return True if the page URL or body indicates a 404, authwall, or missing profile."""
    url_l = (final_url or "").lower()
    if any(sig in url_l for sig in ("/404", "authwall", "/login", "/signup", "/checkpoint")):
        return True
    norm = _normalize_match_text(html_or_text)
    return any(sig in norm for sig in _NOT_FOUND_SIGNALS if sig not in ("/404", "authwall"))


def _is_bogus_profile(result: dict) -> bool:
    """Return True if extracted full_name/headline looks like an error or login page."""
    if not isinstance(result, dict):
        return True
    name_norm = _normalize_match_text(result.get("full_name") or "")
    head_norm = _normalize_match_text(result.get("headline") or "")
    combined = f"{name_norm} {head_norm}".strip()
    if not combined:
        return True
    return any(sig in combined for sig in _BOGUS_NAME_SIGNALS)


# ── Bing endpoint ─────────────────────────────────────────────────────────────
_BING_ENDPOINT = "https://api.bing.microsoft.com/v7.0/search"

# ── DuckDuckGo HTML endpoint ──────────────────────────────────────────────────
_DDG_ENDPOINT = "https://html.duckduckgo.com/html/"

# ── Google cache prefix ───────────────────────────────────────────────────────
_GCACHE_PREFIX = "https://webcache.googleusercontent.com/search?q=cache:linkedin.com/in/"


# ═══════════════════════════════════════════════════════════════════════════════
# SELENIUM LAYER — authenticated, JS-rendered scraping
# ═══════════════════════════════════════════════════════════════════════════════


def _make_driver():
    """Create a headless Chrome driver (same pattern as twitter_scraper)."""
    options = Options()
    options.add_argument("--headless=new")
    options.add_argument("--log-level=3")
    options.add_argument("--disable-gpu")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")
    options.add_argument("--window-size=1280,2400")
    options.add_argument(
        "--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    )
    service = Service(ChromeDriverManager().install())
    driver = webdriver.Chrome(service=service, options=options)
    driver.set_page_load_timeout(30)
    return driver


def _inject_cookie(driver, cookie_value: str) -> bool:
    """Navigate to LinkedIn and inject the li_at session cookie."""
    try:
        driver.get("https://www.linkedin.com")
        time.sleep(2)
        driver.add_cookie(
            {
                "name": "li_at",
                "value": cookie_value,
                "domain": ".linkedin.com",
                "path": "/",
                "secure": True,
            }
        )
        return True
    except Exception as e:
        print(f"[!] LinkedIn: cookie injection failed: {e}")
        return False


_SECTION_HEADERS = {
    "About",
    "Featured",
    "Activity",
    "Experience",
    "Education",
    "Licenses & certifications",
    "Skills",
    "Interests",
    "Recommendations",
    "Languages",
    "Volunteer experience",
    "Honors & awards",
    "Projects",
    "Publications",
    "Patents",
    "Courses",
    "Organizations",
    "People you may know",
    "You might like",
    "Ad Options",
    "Contact info",
    "More profiles for you",
    "Top skills",
    "Show all",
    "See all",
    "Connect",
    "Message",
    "Follow",
    "More",
    "Open to",
    "Services",
}
_UI_WORDS = {
    "More",
    "Message",
    "Connect",
    "Follow",
    "Open to",
    "Report",
    "Share",
    "Save",
    "Like",
    "Comment",
    "Send",
    "1st",
    "2nd",
    "3rd",
}


def _lines_from_soup(soup: BeautifulSoup) -> list[str]:
    """Extract non-empty text lines from the rendered page."""
    return [l.strip() for l in soup.get_text(separator="\n", strip=True).split("\n") if l.strip()]


def _section_slice(lines: list[str], header: str, max_lines: int = 40) -> list[str]:
    """
    Return lines between *header* and the next known section header,
    up to max_lines. Returns [] if header not found.
    """
    try:
        start = next(i for i, l in enumerate(lines) if l == header)
    except StopIteration:
        return []
    end = start + max_lines
    for i in range(start + 1, min(start + max_lines, len(lines))):
        if lines[i] in _SECTION_HEADERS:
            end = i
            break
    return [l for l in lines[start + 1 : end] if l not in _SECTION_HEADERS]


def _selenium_extract_profile(driver, profile_url: str, slug: str) -> dict:
    """
    Navigate to a LinkedIn profile URL and extract data from the rendered DOM.
    Uses text-line-based extraction — robust against LinkedIn's obfuscated CSS classes.
    Returns a profile dict, or {} if nothing useful was found.
    """
    result: dict = {
        "username": slug,
        "full_name": "",
        "headline": "",
        "location": "",
        "summary": "",
        "profile_pic_url": "",
        "connections": "",
        "is_premium": False,
        "is_verified": False,
        "experience": [],
        "education": [],
        "certifications": [],
        "skills": [],
        "languages": [],
        "volunteer": [],
        "honors": [],
        "projects": [],
        "recommendations": [],
        "profile_url": profile_url,
    }

    try:
        driver.get(profile_url)
        time.sleep(3)

        # Check for authwall / login redirect — cookie may have expired
        cur = driver.current_url
        if "authwall" in cur or "/login" in cur or "/signup" in cur:
            print("[!] LinkedIn: session cookie rejected — authwall detected")
            return {"_cookie_auth_error": True}

        # Check for 404 / "This page doesn't exist" before scrolling or parsing
        if _is_not_found_page(driver.page_source or "", cur):
            print(f"[!] LinkedIn (Selenium): profile '{slug}' does not exist (404 / not found)")
            return {}

        # Scroll to trigger lazy-loading of all sections
        for _ in range(5):
            driver.execute_script("window.scrollBy(0, 800);")
            time.sleep(0.7)

        soup = BeautifulSoup(driver.page_source, "html.parser")
        lines = _lines_from_soup(soup)

        if _is_not_found_page("\n".join(lines[:30]), cur):
            print(f"[!] LinkedIn (Selenium): profile '{slug}' not found in rendered text")
            return {}

        # ── Name — first h2 that isn't a section header ───────────────────────
        for h2 in soup.find_all("h2"):
            txt = h2.get_text(strip=True)
            if txt and txt not in _SECTION_HEADERS and "notification" not in txt.lower():
                result["full_name"] = txt
                break

        if not result["full_name"] or _is_bogus_profile(result):
            print(f"[!] LinkedIn (Selenium): rejected bogus/error profile name for '{slug}'")
            return {}

        # ── Headline, location, connections — text lines near the name ────────
        try:
            name_idx = next(i for i, l in enumerate(lines) if l == result["full_name"])

            # Headline: first meaningful line after name, skip UI buttons
            for line in lines[name_idx + 1 : name_idx + 8]:
                if line not in _UI_WORDS and line not in _SECTION_HEADERS and len(line) > 5:
                    result["headline"] = line
                    break

            # Location: short line with 2–3 comma-separated parts, no institution keywords
            _non_loc = {
                "university",
                "institute",
                "school",
                "college",
                "ltd",
                "inc",
                "pvt",
                "technologies",
                "solutions",
                "services",
            }
            for line in lines[name_idx : name_idx + 30]:
                parts = line.split(",")
                if (
                    2 <= len(parts) <= 3
                    and all(1 < len(p.strip()) < 50 for p in parts)
                    and len(line) < 70
                    and not any(kw in line.lower() for kw in _non_loc)
                ):
                    result["location"] = line
                    break

            # Connections: "500+" followed by "connections"
            for i, line in enumerate(lines[name_idx : name_idx + 35], name_idx):
                if re.match(r"^\d[\d,]*\+?$", line):
                    nxt = lines[i + 1] if i + 1 < len(lines) else ""
                    if "connection" in nxt.lower():
                        result["connections"] = line
                        break

        except StopIteration:
            pass

        # ── Profile picture — img whose alt matches the name ──────────────────
        for img in soup.find_all("img"):
            alt = img.get("alt", "")
            if result["full_name"] and result["full_name"].split()[0] in alt:
                src = img.get("src", "")
                if src and "static" not in src and "ghost" not in src:
                    result["profile_pic_url"] = src
                    break

        # ── About / Summary ───────────────────────────────────────────────────
        about_lines = _section_slice(lines, "About")
        # Skip "Top skills" sub-header and any short skill snippets
        summary_parts = [
            l
            for l in about_lines
            if l != "Top skills"
            and len(l) > 20
            and not re.match(r"^[A-Z][a-z]+(\s+[A-Z][a-z]+)*$", l)
        ]
        result["summary"] = " ".join(summary_parts)
        _s_low = result["summary"].lower()
        if "linkedin corporation" in _s_low or "help center" in _s_low:
            result["summary"] = ""

        # ── Experience ────────────────────────────────────────────────────────
        _skills_tag_re = re.compile(r"\band \+\d+ skills\b", re.I)
        exp_lines = _section_slice(lines, "Experience", max_lines=120)
        # Lines arrive as: title, company, duration, location (optional), repeat
        # Promotional / UI substrings that appear on sparse or unverified profiles:
        _exp_promo_kw = (
            "showcase your accomplishments",
            "add position",
            "add an experience",
            "add experience",
            "haven't added your experiences",
            "hire on linkedin",
            "get up to 2x",
            "job title",
            "organization",
        )

        def _is_exp_promo(line: str) -> bool:
            ll = line.lower()
            return any(kw in ll for kw in _exp_promo_kw)

        _loc_kw = {
            "pvt",
            "ltd",
            "inc",
            "llp",
            "corp",
            "engineer",
            "developer",
            "manager",
            "director",
            "analyst",
            "consultant",
            "lead",
            "head",
            "officer",
            "executive",
            "specialist",
            "associate",
            "senior",
            "junior",
            "intern",
        }

        def _is_loc_line(line: str) -> bool:
            """Detect LinkedIn location lines (e.g. 'Dubai, UAE' or 'Greater London Area')."""
            if re.search(r"·\s*(on-site|hybrid|remote)", line, re.I):
                return True
            if line.endswith(" Area"):
                return True
            if (
                re.match(r"^[A-Za-z][A-Za-z ,]+$", line)
                and 1 <= line.count(",") <= 2
                and len(line) < 60
                and not any(kw in line.lower() for kw in _loc_kw)
            ):
                return True
            return False

        _exp_ui = {"more", "…", "..."}  # UI expand-button text

        i = 0
        while i < len(exp_lines):
            title = exp_lines[i]
            if (
                title in _UI_WORDS
                or _is_exp_promo(title)
                or len(title) < 2
                or title.lower().startswith("www.")
                or title.lower().startswith("http")
                or title.startswith("- ")
                or _skills_tag_re.search(title)
                or "·" in title
                or title.lower() in _exp_ui
                or (title and title[0] in {"•", "▪", "▸"})
            ):
                i += 1
                continue
            entry = {"title": title, "company": "", "duration": "", "location": ""}
            i += 1  # consumed title
            if i < len(exp_lines):
                nxt = exp_lines[i]
                entry["company"] = (
                    ""
                    if (
                        _is_exp_promo(nxt)
                        or _skills_tag_re.search(nxt)
                        or nxt.startswith("- ")
                        or nxt.lower() in _exp_ui
                    )
                    else nxt
                )
                i += 1
            if i < len(exp_lines):
                nxt2 = exp_lines[i]
                entry["duration"] = (
                    ""
                    if (
                        _is_exp_promo(nxt2)
                        or _skills_tag_re.search(nxt2)
                        or nxt2.startswith("- ")
                        or nxt2.lower() in _exp_ui
                    )
                    else nxt2
                )
                i += 1
            # Capture optional location line (4th element) if present
            if i < len(exp_lines) and _is_loc_line(exp_lines[i]):
                entry["location"] = exp_lines[i]
                i += 1
            result["experience"].append(entry)

        # ── Education ─────────────────────────────────────────────────────────
        # Structure per entry: school → degree (optional) → date range → skill tags (skip)
        _date_re = re.compile(r"\b(19|20)\d{2}\b|Present", re.I)
        _skip_edu = {
            "Show all",
            "See all",
            "Activities and societies",
            "Grade",
            "Skills",
            "Honors & Awards",
        }
        edu_lines = _section_slice(lines, "Education", max_lines=100)
        i = 0
        while i < len(edu_lines):
            school = edu_lines[i]
            if (
                school in _UI_WORDS
                or school in _skip_edu
                or len(school) < 2
                or _skills_tag_re.search(school)
                or _date_re.search(school)
                or school.startswith("Activities and societies")
            ):
                i += 1
                continue
            entry = {
                "school": school,
                "degree": "",
                "years": "",
                "activities": "",
                "skills_studied": [],
            }
            i += 1
            while i < len(edu_lines):
                nl = edu_lines[i]
                if nl in _UI_WORDS or nl in _skip_edu:
                    i += 1
                    continue
                if _date_re.search(nl):  # date range line
                    entry["years"] = nl
                    i += 1
                    # Capture skill-tag lines after the date (e.g. "Python (Programming Language)")
                    while (
                        i < len(edu_lines)
                        and "(" in edu_lines[i]
                        and not _date_re.search(edu_lines[i])
                    ):
                        entry["skills_studied"].append(edu_lines[i])
                        i += 1
                    break
                elif nl.lower().startswith("activities and societies:"):
                    entry["activities"] = nl[len("activities and societies:") :].strip()
                    i += 1
                elif not entry["degree"] and not _skills_tag_re.search(nl):
                    entry["degree"] = nl
                    i += 1
                else:
                    i += 1
                    break
            result["education"].append(entry)

        # ── Skills ────────────────────────────────────────────────────────────
        # Structure: skill name → endorsement source (optional) → next skill …
        # Endorsement/source lines contain certification/simulation keywords.
        _source_kw = {
            "simulation",
            "assessment",
            "certification",
            "certificate",
            "course",
            "training",
            "workshop",
            "bootcamp",
            "nanodegree",
        }
        _skill_ui = {
            "Add skills",
            "Add a skill",
            "Show all skills",
            "endorsed",
            "endorsements",
            "Top skills",
            "Soft skills",
            "Technical Skills",
            "Profile language",
            "Public profile & URL",
            "Who your viewers also viewed",
            "Private to you",
            "View",
        }
        skills_lines = _section_slice(lines, "Skills", max_lines=150)
        for line in skills_lines:
            if (
                line not in _UI_WORDS
                and line not in _skill_ui
                and len(line) > 1
                and len(line) < 70
                and not re.match(r"^\d", line)
                and not line.lower().startswith("www.")
                and not line.lower().startswith("http")
                and not any(kw in line.lower() for kw in _source_kw)
                and not re.search(r"[A-Z]\w.* at [A-Z]", line)
                and not line.lower().startswith("endorsed by")
            ):
                result["skills"].append(line)

        # ── Certifications ────────────────────────────────────────────────────
        # Section header: "Licenses & certifications"
        # Structure per entry: cert name → issuer → issue date (optional)
        _skip_cert = {
            "Show all",
            "See all",
            "Credential ID",
            "Credential URL",
            "Show credential",
            "Show Credential",
        }
        cert_lines = _section_slice(lines, "Licenses & certifications", max_lines=120)
        i = 0
        while i < len(cert_lines):
            name = cert_lines[i]
            # Skip metadata lines: "Credential ID ABC123", "Show credential" etc.
            if (
                name in _UI_WORDS
                or name in _skip_cert
                or len(name) < 2
                or name.lower().startswith("credential")
            ):
                i += 1
                continue
            entry = {"name": name, "issuer": "", "date": ""}
            i += 1
            # Next line = issuer, line after = date (if it looks like a date)
            if (
                i < len(cert_lines)
                and cert_lines[i] not in _UI_WORDS
                and cert_lines[i] not in _skip_cert
            ):
                entry["issuer"] = cert_lines[i]
                i += 1
            if i < len(cert_lines) and re.search(
                r"\b(19|20)\d{2}\b|Issued|Expires", cert_lines[i], re.I
            ):
                entry["date"] = cert_lines[i]
                i += 1
            # Skip any remaining lines for this entry (credential ID, URL etc.)
            while i < len(cert_lines) and cert_lines[i] in _skip_cert:
                i += 1
            result["certifications"].append(entry)

        # ── Languages ─────────────────────────────────────────────────────────
        _skip_lang = {
            "Native or bilingual proficiency",
            "Full professional proficiency",
            "Professional working proficiency",
            "Limited working proficiency",
            "Elementary proficiency",
            "Add language",
        }
        lang_lines = _section_slice(lines, "Languages", max_lines=30)
        i = 0
        while i < len(lang_lines):
            lang = lang_lines[i]
            if lang in _UI_WORDS or lang in _skip_lang or len(lang) < 2:
                i += 1
                continue
            entry = {"language": lang, "proficiency": ""}
            i += 1
            if i < len(lang_lines) and lang_lines[i] in _skip_lang:
                entry["proficiency"] = lang_lines[i]
                i += 1
            result["languages"].append(entry)

        # ── Volunteer experience ───────────────────────────────────────────────
        _skip_vol = {"Show all", "See all", "Add volunteer experience"}
        vol_lines = _section_slice(lines, "Volunteer experience", max_lines=80)
        i = 0
        while i < len(vol_lines):
            role = vol_lines[i]
            if role in _UI_WORDS or role in _skip_vol or len(role) < 2 or "·" in role:
                i += 1
                continue
            entry = {"role": role, "org": "", "duration": "", "cause": ""}
            i += 1
            if (
                i < len(vol_lines)
                and vol_lines[i] not in _UI_WORDS
                and vol_lines[i] not in _skip_vol
            ):
                entry["org"] = vol_lines[i]
                i += 1
            if i < len(vol_lines) and ("·" in vol_lines[i] or _date_re.search(vol_lines[i])):
                entry["duration"] = vol_lines[i]
                i += 1
            if (
                i < len(vol_lines)
                and vol_lines[i] not in _UI_WORDS
                and vol_lines[i] not in _skip_vol
                and not _date_re.search(vol_lines[i])
            ):
                entry["cause"] = vol_lines[i]
                i += 1
            result["volunteer"].append(entry)

        # ── Honors & Awards ───────────────────────────────────────────────────
        _skip_hon = {"Show all", "See all", "Add honor or award"}
        hon_lines = _section_slice(lines, "Honors & awards", max_lines=60)
        i = 0
        while i < len(hon_lines):
            title_h = hon_lines[i]
            if title_h in _UI_WORDS or title_h in _skip_hon or len(title_h) < 2:
                i += 1
                continue
            entry = {"title": title_h, "issuer": "", "date": "", "description": ""}
            i += 1
            if (
                i < len(hon_lines)
                and hon_lines[i] not in _UI_WORDS
                and hon_lines[i] not in _skip_hon
            ):
                entry["issuer"] = hon_lines[i]
                i += 1
            if i < len(hon_lines) and _date_re.search(hon_lines[i]):
                entry["date"] = hon_lines[i]
                i += 1
            if (
                i < len(hon_lines)
                and hon_lines[i] not in _UI_WORDS
                and hon_lines[i] not in _skip_hon
                and not _date_re.search(hon_lines[i])
            ):
                entry["description"] = hon_lines[i]
                i += 1
            result["honors"].append(entry)

        # ── Projects ──────────────────────────────────────────────────────────
        _skip_proj = {"Show all", "See all", "Add project"}
        proj_lines = _section_slice(lines, "Projects", max_lines=80)
        i = 0
        while i < len(proj_lines):
            proj_name = proj_lines[i]
            if proj_name in _UI_WORDS or proj_name in _skip_proj or len(proj_name) < 2:
                i += 1
                continue
            entry = {"name": proj_name, "date": "", "description": ""}
            i += 1
            if i < len(proj_lines) and _date_re.search(proj_lines[i]):
                entry["date"] = proj_lines[i]
                i += 1
            desc_parts = []
            while (
                i < len(proj_lines)
                and proj_lines[i] not in _UI_WORDS
                and proj_lines[i] not in _skip_proj
                and not _date_re.search(proj_lines[i])
                and len(proj_lines[i]) > 10
            ):
                desc_parts.append(proj_lines[i])
                i += 1
            entry["description"] = " ".join(desc_parts)
            result["projects"].append(entry)

        # ── Recommendations ───────────────────────────────────────────────────
        _skip_rec = {"Show all", "See all", "Ask for a recommendation", "Received", "Given"}
        rec_lines = _section_slice(lines, "Recommendations", max_lines=100)
        i = 0
        while i < len(rec_lines):
            line_r = rec_lines[i]
            if line_r in _UI_WORDS or line_r in _skip_rec or len(line_r) < 2:
                i += 1
                continue
            # Recommender name → their title → recommendation text
            entry = {"recommender": line_r, "recommender_title": "", "text": ""}
            i += 1
            if (
                i < len(rec_lines)
                and rec_lines[i] not in _UI_WORDS
                and rec_lines[i] not in _skip_rec
                and len(rec_lines[i]) < 100
            ):
                entry["recommender_title"] = rec_lines[i]
                i += 1
            text_parts = []
            while (
                i < len(rec_lines)
                and rec_lines[i] not in _UI_WORDS
                and rec_lines[i] not in _skip_rec
                and len(rec_lines[i]) > 20
            ):
                text_parts.append(rec_lines[i])
                i += 1
            entry["text"] = " ".join(text_parts)
            if entry["text"]:
                result["recommendations"].append(entry)

        # ── Premium badge ─────────────────────────────────────────────────────
        page_src_lower = driver.page_source.lower()
        if "linkedin-premium" in page_src_lower or '"isPremium":true' in page_src_lower:
            result["is_premium"] = True

    except Exception as e:
        print(f"[!] LinkedIn Selenium profile error: {e}")

    has_data = result["full_name"] or result["headline"] or result["location"]
    return result if has_data else {}


def _selenium_search_profiles(driver, name: str) -> list[str]:
    """
    Use LinkedIn's /search/results/people/ page to find profile URLs for a name.
    Returns up to 5 profile URLs.
    """
    search_url = (
        f"https://www.linkedin.com/search/results/people/"
        f"?keywords={quote_plus(name)}&origin=GLOBAL_SEARCH_HEADER"
    )
    profile_urls: list[str] = []

    try:
        driver.get(search_url)
        time.sleep(3)

        # Scroll to load all result cards
        driver.execute_script("window.scrollBy(0, 1200);")
        time.sleep(1)

        soup = BeautifulSoup(driver.page_source, "html.parser")

        # Extract all unique /in/ profile links from search result cards
        seen: set[str] = set()
        for a in soup.find_all("a", href=True):
            href = a["href"]
            m = re.search(r"linkedin\.com/in/([^/?&#\s]+)", href)
            if m:
                slug = m.group(1).rstrip("/")
                url = f"https://www.linkedin.com/in/{slug}/"
                if url not in seen:
                    seen.add(url)
                    profile_urls.append(url)
                    if len(profile_urls) >= 10:
                        break

        print(f"[*] LinkedIn: {len(profile_urls)} profile(s) found in search")

    except Exception as e:
        print(f"[!] LinkedIn: Selenium search error: {e}")

    return profile_urls


def _scrape_selenium(username: str, context: dict) -> dict:
    """
    Full Selenium-based scrape — handles both slug and name-search modes.
    Returns a profile dict, or {} if Selenium failed (caller falls back to requests).
    """
    if not _SELENIUM_AVAILABLE:
        print("[!] LinkedIn: Selenium not installed — pip install selenium webdriver-manager")
        return {}

    driver = None
    try:
        print("[+] LinkedIn: launching headless Chrome (Selenium)...")
        driver = _make_driver()

        if not _inject_cookie(driver, LINKEDIN_SESSION_COOKIE):
            return {"_cookie_auth_error": True}

        # Verify the cookie is valid before doing real work
        driver.get("https://www.linkedin.com/feed/")
        time.sleep(2)
        cur = driver.current_url
        if "authwall" in cur or "/login" in cur or "/signup" in cur:
            print("[!] LinkedIn: session cookie is invalid or expired — update li_at in Settings")
            return {"_cookie_auth_error": True}
        print("[+] LinkedIn: authenticated successfully via session cookie")

        # ── Name-search mode ──────────────────────────────────────────────────
        if " " in username:
            print(f"[+] LinkedIn: searching for '{username}'...")
            profile_urls = _selenium_search_profiles(driver, username)

            if not profile_urls:
                print(f"[!] LinkedIn: no profiles found in search for '{username}'")
                return {}

            found: list[dict] = []
            for url in profile_urls[:10]:
                m = re.search(r"/in/([^/?&#\s]+)", url)
                slug = m.group(1) if m else url
                print(f"[*] LinkedIn: scraping -> {url}")
                result = _selenium_extract_profile(driver, url, slug)
                if result:
                    found.append(result)

            if not found:
                print(f"[!] LinkedIn: no data extracted for '{username}'")
                return {}

            # ── Rank by name match ────────────────────────────────────────────
            # Score each profile: exact name match scores highest, partial match
            # next, wrong name (e.g. Yogesh Jakhar for "vaibhav gupta") scores 0.
            query_parts = set(username.lower().split())

            def _name_score(profile: dict) -> int:
                full = profile.get("full_name", "").lower()
                if not full:
                    return 0
                profile_parts = set(full.split())
                matched = query_parts & profile_parts
                if full == username.lower():
                    return 100  # exact match
                if matched == query_parts:
                    return 90  # all query words present
                if matched:
                    return 50 + len(matched) * 10  # partial match
                return 0  # no overlap — wrong person

            # Filter out profiles with zero name match, then sort descending
            matched = [p for p in found if _name_score(p) > 0]
            if not matched:
                matched = found  # keep all if nothing matches (shouldn't happen)

            matched.sort(key=_name_score, reverse=True)

            # Log what was filtered
            filtered_out = [p["full_name"] for p in found if _name_score(p) == 0]
            if filtered_out:
                print(
                    f"[*] LinkedIn: filtered out {len(filtered_out)} non-matching profile(s): {filtered_out}"
                )
            print(f"[+] LinkedIn: {len(matched)} relevant profile(s) for '{username}'")

            best = matched[0]
            if len(matched) > 1:
                # Pass full profile dicts so worker.py can display all fields
                best["candidates"] = matched[1:]
            return best

        # ── Direct slug mode ──────────────────────────────────────────────────
        url = f"https://www.linkedin.com/in/{username}/"
        print(f"[*] LinkedIn: scraping -> {url}")
        result = _selenium_extract_profile(driver, url, username)
        if result:
            print(
                f"[+] LinkedIn: found '{result['full_name']}' — "
                f"{result['headline'] or 'no headline'}, "
                f"{result['location'] or 'no location'}"
            )
        else:
            print(f"[!] LinkedIn: user '{username}' not found or private.")
        return result

    except Exception as e:
        print(f"[X] LinkedIn Selenium error: {e}")
        return {}

    finally:
        if driver:
            try:
                driver.quit()
            except Exception:
                pass


# ═══════════════════════════════════════════════════════════════════════════════
# REQUESTS FALLBACK — 4-layer unauthenticated scraping
# ═══════════════════════════════════════════════════════════════════════════════

# ── Helpers ───────────────────────────────────────────────────────────────────


def _safe_int(val: Any) -> int | None:
    if val is None:
        return None
    try:
        return int(re.sub(r"[^\d]", "", str(val)))
    except (ValueError, TypeError):
        return None


def _deep_get(d: dict, *keys, default=None):
    for k in keys:
        if not isinstance(d, dict):
            return default
        d = d.get(k, default)
        if d is None:
            return default
    return d


def _get_meta(soup: BeautifulSoup, prop: str | None = None, name: str | None = None) -> str:
    tag = None
    if prop:
        tag = soup.find("meta", {"property": prop})
    if not tag and name:
        tag = soup.find("meta", {"name": name})
    return (tag.get("content") or "").strip() if tag else ""


def _parse_profile_html(html: str, result: dict) -> None:
    """
    Extract all available LinkedIn profile fields from raw HTML into *result*.
    Fills only fields that are still empty — never overwrites existing data.
    """
    soup = BeautifulSoup(html, "html.parser")

    # ── Open Graph / Twitter Card ─────────────────────────────────────────────
    og_title = _get_meta(soup, "og:title")
    og_desc = _get_meta(soup, "og:description")
    og_image = _get_meta(soup, "og:image")
    tw_title = _get_meta(soup, name="twitter:title")
    tw_desc = _get_meta(soup, name="twitter:description")
    tw_image = _get_meta(soup, name="twitter:image")

    if not result["full_name"]:
        raw = og_title or tw_title or ""
        result["full_name"] = raw.split(" - ")[0].split(" | ")[0].strip()

    if not result["headline"]:
        raw = og_title or tw_title or ""
        if " - " in raw:
            result["headline"] = raw.split(" - ", 1)[1].split(" | ")[0].strip()

    if not result["summary"]:
        desc = og_desc or tw_desc or ""
        if desc and "linkedin" not in desc.lower()[:20]:
            result["summary"] = desc

    if not result["profile_pic_url"]:
        result["profile_pic_url"] = og_image or tw_image or ""

    # ── JSON-LD structured data (Person schema) ───────────────────────────────
    for ld_tag in soup.find_all("script", {"type": "application/ld+json"}):
        try:
            ld = json.loads(ld_tag.string or "{}")
            if isinstance(ld, list):
                ld = ld[0] if ld else {}
            if not isinstance(ld, dict):
                continue
            if ld.get("@type") not in ("Person", "ProfilePage", None):
                continue

            person = ld if ld.get("@type") == "Person" else ld.get("mainEntity", ld)

            if not result["full_name"] and person.get("name"):
                result["full_name"] = str(person["name"]).strip()

            if not result["headline"] and person.get("jobTitle"):
                result["headline"] = str(person["jobTitle"]).strip()

            if not result["location"] and person.get("address"):
                addr = person["address"]
                if isinstance(addr, dict):
                    parts = filter(
                        None,
                        [
                            addr.get("addressLocality"),
                            addr.get("addressRegion"),
                            addr.get("addressCountry"),
                        ],
                    )
                    result["location"] = ", ".join(parts)
                else:
                    result["location"] = str(addr)

            if not result["summary"] and person.get("description"):
                result["summary"] = str(person["description"]).strip()

            if not result["profile_pic_url"]:
                img = person.get("image")
                if isinstance(img, str):
                    result["profile_pic_url"] = img
                elif isinstance(img, dict):
                    result["profile_pic_url"] = img.get("url") or img.get("contentUrl") or ""

            if not result["connections"]:
                for stat in person.get("interactionStatistic") or []:
                    if isinstance(stat, dict) and "Follow" in str(stat.get("interactionType", "")):
                        n = _safe_int(stat.get("userInteractionCount"))
                        if n:
                            result["connections"] = f"{n:,}+"
                            break

            if not result["experience"]:
                for item in person.get("hasOccupation") or []:
                    if isinstance(item, dict):
                        exp = {
                            "title": (item.get("name") or item.get("roleName") or ""),
                            "company": str(
                                _deep_get(item, "hiringOrganization", "name")
                                or item.get("occupationLocation")
                                or ""
                            ),
                            "duration": str(item.get("startDate") or ""),
                        }
                        if exp["title"] or exp["company"]:
                            result["experience"].append(exp)
                            if len(result["experience"]) >= 5:
                                break

            if not result["education"]:
                for item in person.get("alumniOf") or []:
                    if isinstance(item, dict):
                        edu = {
                            "school": (item.get("name") or ""),
                            "degree": (item.get("description") or ""),
                            "years": "",
                        }
                        if edu["school"]:
                            result["education"].append(edu)
                            if len(result["education"]) >= 3:
                                break

            if not result["skills"]:
                skills_raw = person.get("knowsAbout") or person.get("skills") or []
                if isinstance(skills_raw, list):
                    result["skills"] = [str(s).strip() for s in skills_raw[:10] if s]
                elif isinstance(skills_raw, str):
                    result["skills"] = [skills_raw.strip()]

        except (json.JSONDecodeError, AttributeError, TypeError):
            continue

    # ── Embedded script blobs ─────────────────────────────────────────────────
    for script in soup.find_all("script"):
        src = script.string or ""
        if not src or len(src) > 500_000:
            continue
        if not result["is_premium"] and (
            "premium" in src.lower() or "linkedin-premium" in src.lower()
        ):
            result["is_premium"] = True
        if not result["is_verified"] and ("verified" in src.lower() and "identityVerif" in src):
            result["is_verified"] = True

    # ── Location from meta ────────────────────────────────────────────────────
    if not result["location"]:
        desc = og_desc or ""
        parts = [p.strip() for p in desc.split(".") if p.strip()]
        for part in parts:
            if len(part) < 60 and re.search(r"[A-Z][a-z]", part):
                maybe_loc = part
                if not any(
                    w in maybe_loc.lower() for w in ("the ", "and ", "with ", "has ", "is ", "are ")
                ):
                    result["location"] = maybe_loc
                    break


def _extract_from_snippet(snippet: str, result: dict) -> None:
    if not snippet:
        return
    parts = [p.strip() for p in re.split(r"[·•|–\-]{1,2}", snippet) if p.strip()]
    if not result["full_name"] and parts:
        candidate = parts[0]
        if len(candidate.split()) >= 2 and re.match(r"^[A-Za-z\s''\-\.]+$", candidate):
            result["full_name"] = candidate
    if not result["headline"] and len(parts) >= 2:
        result["headline"] = parts[1]
    if not result["location"] and len(parts) >= 3:
        loc = parts[2]
        if len(loc) < 80:
            result["location"] = loc
    conn_m = re.search(r"(\d[\d,KkMm\+]*)\s*(?:\+\s*)?connections?", snippet, re.I)
    if conn_m and not result["connections"]:
        result["connections"] = conn_m.group(1).upper() + "+"


# ── Layer implementations ─────────────────────────────────────────────────────


def _layer1_direct(username: str, result: dict, session: requests.Session) -> bool:
    url = f"https://www.linkedin.com/in/{username}/"
    try:
        r = session.get(url, headers=_HEADERS, timeout=REQUEST_TIMEOUT, allow_redirects=True)
        print(f"[*] LinkedIn L1: {url} -> HTTP {r.status_code} (final: {r.url})")

        if r.status_code == 404:
            return False
        if r.status_code == 999:
            print(f"[!] LinkedIn L1: HTTP 999 (anti-bot block) for '{username}'")
            return None
        if r.status_code != 200:
            print(f"[!] LinkedIn L1: HTTP {r.status_code}")
            return None

        html = r.text
        if _is_not_found_page(html, r.url):
            return False

        _parse_profile_html(html, result)
        if _is_bogus_profile(result):
            result["full_name"] = ""
            result["headline"] = ""
            return False
        return bool(result["full_name"] or result["headline"])

    except requests.RequestException as e:
        print(f"[!] LinkedIn L1 error: {e}")
        return None


def _layer2_bing(username: str, result: dict, session: requests.Session) -> None:
    key = BING_API_KEY
    if not key:
        return
    try:
        query = f'site:linkedin.com/in "{username}"'
        r = session.get(
            _BING_ENDPOINT,
            params={"q": query, "count": 3, "mkt": "en-US"},
            headers={"Ocp-Apim-Subscription-Key": key},
            timeout=REQUEST_TIMEOUT,
        )
        if r.status_code != 200:
            return
        data = r.json()
        items = _deep_get(data, "webPages", "value", default=[]) or []
        for item in items:
            url = item.get("url") or ""
            if f"linkedin.com/in/{username}" not in url.lower():
                continue
            snippet = item.get("snippet") or item.get("name") or ""
            _extract_from_snippet(snippet, result)
            if not result["full_name"]:
                name_cand = item.get("name") or ""
                clean = name_cand.split(" - ")[0].split(" | ")[0].strip()
                if clean:
                    result["full_name"] = clean
            break
    except Exception as e:
        print(f"[!] LinkedIn L2 (Bing) error: {e}")


def _layer3_ddg(username: str, result: dict, session: requests.Session) -> None:
    try:
        query = f'site:linkedin.com/in "{username}"'
        r = session.post(
            _DDG_ENDPOINT,
            data={"q": query, "b": "", "kl": "us-en"},
            headers={
                **_HEADERS,
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": "https://duckduckgo.com/",
            },
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
        )
        if r.status_code != 200:
            return
        soup = BeautifulSoup(r.text, "html.parser")
        for res_div in soup.find_all("div", class_=re.compile(r"result__body|result__snippet")):
            link = res_div.find_previous("a", {"class": re.compile(r"result__url|result__a")})
            href = (link.get("href") or "") if link else ""
            if f"linkedin.com/in/{username}" not in href.lower():
                nearby = res_div.find_previous("a")
                if (
                    nearby
                    and f"linkedin.com/in/{username}" not in (nearby.get("href") or "").lower()
                ):
                    continue
            snippet = res_div.get_text(separator=" ", strip=True)
            _extract_from_snippet(snippet, result)
            if result["full_name"]:
                break
        if not result["full_name"]:
            for a_tag in soup.find_all("a", class_=re.compile(r"result__a")):
                if f"linkedin.com/in/{username}" in (a_tag.get("href") or "").lower():
                    title_text = a_tag.get_text(strip=True)
                    _extract_from_snippet(title_text, result)
                    break
    except Exception as e:
        print(f"[!] LinkedIn L3 (DDG) error: {e}")


def _layer4_gcache(username: str, result: dict, session: requests.Session) -> None:
    url = f"{_GCACHE_PREFIX}{username}/"
    try:
        r = session.get(url, headers=_HEADERS, timeout=REQUEST_TIMEOUT, allow_redirects=True)
        if r.status_code not in (200,):
            return
        html = r.text
        if "404" in html[:500] or "not found" in html[:500].lower():
            return
        _parse_profile_html(html, result)
    except Exception as e:
        print(f"[!] LinkedIn L4 (GCache) error: {e}")


# ── Name-search helpers ───────────────────────────────────────────────────────


def _extract_linkedin_slug(url: str) -> str | None:
    url = unquote(url)
    m = re.search(r"linkedin\.com/in/([^/?&#\s]+)", url, re.I)
    if m:
        slug = m.group(1).rstrip("/")
        return slug or None
    return None


def _derive_slugs(name: str) -> list[str]:
    parts = re.sub(r"[^a-zA-Z0-9\s]", "", name).lower().split()
    if not parts:
        return []
    first = parts[0]
    last = parts[-1] if len(parts) > 1 else ""
    mid = parts[1:-1]
    slugs: list[str] = []
    if last:
        slugs.append(f"{first}-{last}")
        if mid:
            slugs.append("-".join([first] + mid + [last]))
        slugs.append(f"{first}{last}")
        slugs.append(f"{first[0]}-{last}")
        slugs.append(f"{first[0]}{last}")
    else:
        slugs.append(first)
    seen: set[str] = set()
    out: list[str] = []
    for s in slugs:
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _search_name_for_slugs(name: str, context: dict, session: requests.Session) -> list[str]:
    slugs: list[str] = []
    q = f'site:linkedin.com/in/ "{name}"'
    if context.get("location"):
        q += f' "{context["location"]}"'
    elif context.get("company"):
        q += f' "{context["company"]}"'

    if BING_API_KEY:
        try:
            r = session.get(
                _BING_ENDPOINT,
                params={"q": q, "count": 5, "mkt": "en-US"},
                headers={"Ocp-Apim-Subscription-Key": BING_API_KEY},
                timeout=REQUEST_TIMEOUT,
            )
            if r.status_code == 200:
                items = _deep_get(r.json(), "webPages", "value", default=[]) or []
                for item in items:
                    slug = _extract_linkedin_slug(item.get("url", ""))
                    if slug and slug not in slugs:
                        slugs.append(slug)
        except Exception as e:
            print(f"[!] LinkedIn name-search (Bing) error: {e}")

    if len(slugs) < 3:
        try:
            r = session.post(
                _DDG_ENDPOINT,
                data={"q": q, "b": "", "kl": "us-en"},
                headers={
                    **_HEADERS,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Referer": "https://duckduckgo.com/",
                },
                timeout=REQUEST_TIMEOUT,
                allow_redirects=True,
            )
            if r.status_code == 200:
                soup = BeautifulSoup(r.text, "html.parser")
                for a in soup.find_all("a", href=True):
                    slug = _extract_linkedin_slug(a["href"])
                    if slug and slug not in slugs:
                        slugs.append(slug)
                        if len(slugs) >= 5:
                            break
        except Exception as e:
            print(f"[!] LinkedIn name-search (DDG) error: {e}")

    return slugs[:8]


def check_cookie_valid(cookie_value: str, timeout: int = 12) -> bool | None:
    """
    Quickly verify a LinkedIn li_at cookie without Selenium.
    Returns True (logged in), False (expired / rejected) or None (network problem).
    """
    if not cookie_value:
        return False
    s = requests.Session()
    s.cookies.set("li_at", cookie_value, domain=".linkedin.com")
    try:
        r = s.get(
            "https://www.linkedin.com/feed/",
            headers=_HEADERS,
            timeout=timeout,
            allow_redirects=False,
        )
    except requests.TooManyRedirects:
        return False
    except requests.RequestException:
        return None
    if r.status_code == 200:
        return True
    loc = (r.headers.get("Location") or "").lower()
    if r.status_code in (301, 302, 303, 307, 308):
        # Expired li_at cookies either redirect to /login|/authwall or self-loop back to /feed/
        if any(k in loc for k in ("login", "authwall", "signup", "checkpoint", "uas/", "/feed")):
            return False
    if r.status_code in (401, 403):
        return False
    return None


def _scrape_by_slug(username: str, session: requests.Session, status: dict | None = None) -> dict:
    profile_url = f"https://www.linkedin.com/in/{username}"
    result: dict = {
        "username": username,
        "full_name": "",
        "headline": "",
        "location": "",
        "summary": "",
        "profile_pic_url": "",
        "connections": "",
        "is_premium": False,
        "is_verified": False,
        "experience": [],
        "education": [],
        "skills": [],
        "profile_url": profile_url,
    }

    l1_found = _layer1_direct(username, result, session)
    if l1_found is False:
        return {}
    if l1_found is None and status is not None:
        status["blocked"] = True

    if not (result["full_name"] and result["headline"] and result["location"]):
        _layer2_bing(username, result, session)
    if not (result["full_name"] and result["headline"]):
        _layer3_ddg(username, result, session)
    if not result["full_name"]:
        _layer4_gcache(username, result, session)

    has_real_data = (
        result["full_name"] or result["headline"] or result["location"] or result["summary"]
    )
    if not has_real_data:
        return {}

    if not result["full_name"]:
        result["full_name"] = username

    return result


def _scrape_by_name_requests(name: str, context: dict, session: requests.Session) -> dict:
    print(f"[+] LinkedIn: name-search mode for '{name}' (requests fallback)")

    search_slugs = _search_name_for_slugs(name, context, session)
    derived_slugs = _derive_slugs(name)

    print(f"[*] LinkedIn: {len(search_slugs)} slug(s) from search, {len(derived_slugs)} derived")
    if search_slugs:
        print(f"[*] LinkedIn: search slugs  -> {search_slugs}")
    print(f"[*] LinkedIn: derived slugs -> {derived_slugs}")

    all_slugs = list(dict.fromkeys(search_slugs + derived_slugs))

    if not all_slugs:
        print(f"[!] LinkedIn: no slug candidates for '{name}'")
        return {}

    found: list[dict] = []
    for slug in all_slugs[:10]:
        print(f"[*] LinkedIn: trying slug -> {slug}")
        result = _scrape_by_slug(slug, session)
        if result:
            found.append(result)
            if len(found) >= 5:
                break
        else:
            print(f"[*] LinkedIn: slug '{slug}' — no data")

    if not found:
        print(f"[!] LinkedIn: no profiles found for name '{name}'")
        return {}

    best = found[0]
    if len(found) > 1:
        # Pass full profile dicts so worker.py can display all fields
        best["candidates"] = found[1:]

    print(f"[+] LinkedIn name-search: {len(found)} profile(s) found for '{name}'")
    return best


# ═══════════════════════════════════════════════════════════════════════════════
# PUBLIC ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════


def scrape_linkedin_user(username: str, context: dict | None = None) -> dict:
    """
    Scrape a LinkedIn profile. Accepts either:
      - A vanity slug  (e.g. "vaibhav-gupta")  -> direct lookup
      - A full name    (e.g. "Vaibhav Gupta")   -> search + scrape

    When LINKEDIN_SESSION_COOKIE is set:
      -> Uses Selenium (headless Chrome) with injected li_at cookie for full
        JS-rendered authenticated scraping. Falls back to requests on failure.

    When no cookie is set:
      -> Uses 4-layer requests-based extraction (limited by authwall).

    Optional `context` dict for common names:
      "location"  — e.g. "Mumbai"
      "company"   — fallback if no location

    Returns profile dict on success, {} if not found.
    """
    username = username.strip().lstrip("@").rstrip("/")
    context = context or {}

    # ── Fast cookie validity check (avoids a 50s+ Selenium run on a dead cookie) ──
    if LINKEDIN_SESSION_COOKIE:
        valid = check_cookie_valid(LINKEDIN_SESSION_COOKIE)
        if valid is False:
            print("[!] LinkedIn: li_at session cookie is expired or rejected")
            return {"_cookie_auth_error": True}

    # ── Selenium path (cookie configured) ─────────────────────────────────────
    if LINKEDIN_SESSION_COOKIE:
        if _SELENIUM_AVAILABLE:
            result = _scrape_selenium(username, context)
            if result:
                return result
            print("[!] LinkedIn: Selenium returned no data — falling back to requests mode")
        else:
            print(
                "[!] LinkedIn: cookie set but Selenium not installed — "
                "run: pip install selenium webdriver-manager"
            )

    # ── Requests fallback ──────────────────────────────────────────────────────
    session = requests.Session()
    if LINKEDIN_SESSION_COOKIE:
        session.cookies.set("li_at", LINKEDIN_SESSION_COOKIE, domain=".linkedin.com")
    else:
        print("[!] LinkedIn: no session cookie — results may be limited by authwall")

    try:
        session.get("https://www.linkedin.com/", headers=_HEADERS, timeout=max(REQUEST_TIMEOUT, 10))
    except Exception:
        pass

    if " " in username:
        return _scrape_by_name_requests(username, context, session)

    print(f"[+] Scraping LinkedIn: {username}")
    slug_status: dict = {}
    result = _scrape_by_slug(username, session, slug_status)
    if not result and slug_status.get("blocked"):
        print(f"[!] LinkedIn: access blocked for '{username}' — could not verify.")
        return {
            "_skipped": True,
            "_reason": (
                "LinkedIn blocked the request (HTTP 999 / authwall) — add a valid li_at cookie"
                if not LINKEDIN_SESSION_COOKIE
                else "LinkedIn blocked the request even with cookie — could not verify"
            ),
        }
    if result:
        print(
            f"[+] LinkedIn: found '{result['full_name']}' — "
            f"{result['headline'] or 'no headline'}, "
            f"{result['location'] or 'no location'}"
        )
    else:
        print(f"[!] LinkedIn: user '{username}' not found or private.")
    return result
