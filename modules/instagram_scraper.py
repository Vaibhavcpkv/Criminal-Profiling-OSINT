"""
Instagram OSINT scraper.
Uses Instagram's web_profile_info API with instaloader session for authentication.
Auto-prompts for login via GUI dialog when session is missing or expired.
"""

import configparser
import re
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = BASE_DIR / "config.ini"

# Callback for requesting credentials from the GUI.
# Set by main_window.py before scanning.
# Signature: credential_callback(reason: str) -> (username, password) or (None, None)
credential_callback = None


def _get_instagram_user() -> str:
    """Read Instagram session username from config.ini."""
    try:
        config = configparser.ConfigParser()
        if CONFIG_PATH.exists():
            config.read(CONFIG_PATH, encoding="utf-8")
            if config.has_section("INSTAGRAM_API"):
                return config.get("INSTAGRAM_API", "USERNAME", fallback="").strip()
    except Exception:
        pass
    return ""


def _save_instagram_user(username: str):
    """Save Instagram username to config.ini."""
    config = configparser.ConfigParser()
    if CONFIG_PATH.exists():
        config.read(CONFIG_PATH, encoding="utf-8")
    if not config.has_section("INSTAGRAM_API"):
        config.add_section("INSTAGRAM_API")
    config.set("INSTAGRAM_API", "USERNAME", username)
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        config.write(f)


def _request_login(reason: str):
    """Request credentials via GUI callback or terminal fallback.
    Returns (Instaloader_instance, logged_in: bool)."""
    try:
        import instaloader
    except ImportError:
        print("[!] instaloader not installed. Run: pip install instaloader")
        return None, False

    # Try GUI callback first
    username, password = None, None
    if credential_callback:
        try:
            username, password = credential_callback(reason)
        except Exception:
            pass
        # If GUI callback returned nothing (user clicked Skip), respect that
        if not username or not password:
            print("[!] Skipping Instagram (user cancelled).")
            return None, False
    else:
        # Terminal fallback only when there is no GUI callback at all
        import getpass

        print(f"\n[!] {reason}")
        username = input("  Instagram username: ").strip()
        if not username:
            print("[!] Skipping Instagram.")
            return None, False
        password = getpass.getpass("  Instagram password: ")
        if not password:
            print("[!] Skipping Instagram.")
            return None, False

    L = instaloader.Instaloader(
        download_pictures=False,
        download_videos=False,
        download_video_thumbnails=False,
        download_geotags=False,
        download_comments=False,
        save_metadata=False,
        quiet=True,
    )

    print(f"[*] Logging in as @{username}...")
    try:
        L.login(username, password)
    except instaloader.exceptions.BadCredentialsException:
        print("[!] Wrong username or password. Skipping Instagram.")
        return None, False
    except instaloader.exceptions.TwoFactorAuthRequiredException:
        # Request 2FA code via callback or terminal
        code = None
        if credential_callback:
            try:
                code, _ = credential_callback(
                    "Enter your Instagram 2FA code (put code in username field):"
                )
            except Exception:
                pass
        if not code:
            code = input("  Enter 2FA code: ").strip()
        if not code:
            print("[!] Skipping Instagram (no 2FA code).")
            return None, False
        try:
            L.two_factor_login(code)
        except Exception as e:
            print(f"[!] 2FA failed: {e}. Skipping Instagram.")
            return None, False
    except Exception as e:
        print(f"[!] Login failed: {e}. Skipping Instagram.")
        return None, False

    L.save_session_to_file()
    _save_instagram_user(username)
    print(f"[+] Session saved for @{username}")
    return L, True


def _get_session():
    """Load instaloader session. Auto-triggers login if missing/expired."""
    try:
        import instaloader
    except ImportError:
        print("[!] instaloader not installed. Run: pip install instaloader")
        return None, False

    L = instaloader.Instaloader(
        download_pictures=False,
        download_videos=False,
        download_video_thumbnails=False,
        download_geotags=False,
        download_comments=False,
        save_metadata=False,
        quiet=True,
    )

    session_user = _get_instagram_user()

    if not session_user:
        return _request_login("Instagram login required (first time setup).")

    try:
        L.load_session_from_file(session_user)
        if L.context.is_logged_in:
            print(f"[+] Instagram: session active for @{session_user}")
            return L, True
        else:
            return _request_login(
                f"Instagram session expired for @{session_user}. Please re-login."
            )
    except FileNotFoundError:
        return _request_login(
            f"Instagram session file missing for @{session_user}. Please login again."
        )
    except Exception as e:
        return _request_login(f"Instagram session error: {e}")


def _apply_post_stats(
    result: dict, posts: list, captions: list, hashtags: set, total_likes: int, total_comments: int
) -> None:
    """Write aggregated post stats into result dict. Shared by both extraction paths."""
    if captions:
        result["recent_captions"] = captions
    if hashtags:
        result["hashtags"] = list(hashtags)[:30]
    if posts:
        result["posts"] = posts
        result["avg_likes"] = round(total_likes / len(posts), 1)
        result["avg_comments"] = round(total_comments / len(posts), 1)
        result["total_likes"] = total_likes
        result["total_comments"] = total_comments
        all_tagged = set()
        for p in posts:
            all_tagged.update(p.get("tagged_users", []))
        if all_tagged:
            result["tagged_users"] = sorted(all_tagged)


def _try_web_profile_api(username: str, L, _retried: bool = False):
    """Use Instagram's web_profile_info API with the instaloader session.
    Returns (result_dict, loader) — loader may be a fresh instance after re-login."""
    try:
        session = L.context._session
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "X-IG-App-ID": "936619743392459",
        }
        url = f"https://www.instagram.com/api/v1/users/web_profile_info/?username={username}"
        resp = session.get(url, headers=headers, timeout=15)

        if resp.status_code in (401, 403):
            if _retried:
                print("[!] Instagram: still getting 401 after re-login. Web API blocked.")
                return {}, L
            print(f"[!] Instagram: session expired mid-scan (HTTP {resp.status_code}).")
            L_new, ok = _request_login("Instagram session expired during scan. Please re-login.")
            if ok:
                return _try_web_profile_api(username, L_new, _retried=True)
            return {}, L
        if resp.status_code == 404:
            print(f"[!] Instagram: profile '{username}' not found (HTTP 404).")
            return {"_confirmed_not_found": True}, L
        if resp.status_code != 200:
            print(f"[!] Instagram API: HTTP {resp.status_code}")
            return {}, L

        data = resp.json()
        user = data.get("data", {}).get("user")
        if not user:
            print(f"[!] Instagram: profile '{username}' not found.")
            return {"_confirmed_not_found": True}, L

        result = {
            "username": user.get("username", username),
            "full_name": user.get("full_name", ""),
            "bio": user.get("biography", ""),
            "followers": user.get("edge_followed_by", {}).get("count", 0),
            "following": user.get("edge_follow", {}).get("count", 0),
            "post_count": user.get("edge_owner_to_timeline_media", {}).get("count", 0),
            "is_private": user.get("is_private", False),
            "is_verified": user.get("is_verified", False),
            "external_url": user.get("external_url"),
            "profile_pic_url": user.get("profile_pic_url_hd") or user.get("profile_pic_url"),
            "profile_url": f"https://www.instagram.com/{user.get('username', username)}/",
            "category": user.get("category_name"),
        }

        # Extended profile fields
        if user.get("pronouns"):
            result["pronouns"] = user["pronouns"]
        if user.get("highlight_reel_count"):
            result["highlight_count"] = user["highlight_reel_count"]
        if user.get("is_business_account"):
            result["is_business"] = True
        if user.get("is_professional_account"):
            result["is_professional"] = True
        if user.get("business_email"):
            result["business_email"] = user["business_email"]
        if user.get("business_phone_number"):
            result["business_phone"] = user["business_phone_number"]
        if user.get("business_address_json"):
            try:
                import json

                addr = json.loads(user["business_address_json"])
                if addr and addr.get("city_name"):
                    result["business_location"] = addr["city_name"]
            except Exception:
                pass
        mutual = user.get("edge_mutual_followed_by", {})
        if mutual.get("count"):
            result["mutual_followers"] = mutual["count"]

        # Extract detailed post data (public profiles)
        if not user.get("is_private"):
            try:
                edges = user.get("edge_owner_to_timeline_media", {}).get("edges", [])
                captions = []
                hashtags = set()
                posts = []
                total_likes = 0
                total_comments = 0
                for edge in edges[:12]:
                    node = edge.get("node", {})
                    # Caption
                    cap_edges = node.get("edge_media_to_caption", {}).get("edges", [])
                    caption_text = ""
                    if cap_edges:
                        caption_text = cap_edges[0].get("node", {}).get("text", "")
                        if caption_text:
                            captions.append(caption_text[:200])
                            hashtags.update(re.findall(r"#(\w+)", caption_text))
                    # Likes & comments
                    likes = node.get("edge_liked_by", {}).get("count", 0)
                    comments = node.get("edge_media_to_comment", {}).get("count", 0)
                    total_likes += likes
                    total_comments += comments
                    # Timestamp
                    ts = node.get("taken_at_timestamp")
                    from datetime import datetime

                    date_str = (
                        datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M") if ts else None
                    )
                    # Tagged users
                    tagged = []
                    for te in node.get("edge_media_to_tagged_user", {}).get("edges", []):
                        tu = te.get("node", {}).get("user", {}).get("username")
                        if tu:
                            tagged.append(tu)
                    shortcode = node.get("shortcode", "")
                    post_data = {
                        "url": f"https://www.instagram.com/p/{shortcode}/" if shortcode else "",
                        "caption": caption_text[:300] if caption_text else "",
                        "likes": likes,
                        "comments": comments,
                        "date": date_str,
                        "is_video": node.get("is_video", False),
                    }
                    if node.get("is_video") and node.get("video_view_count"):
                        post_data["video_views"] = node["video_view_count"]
                    if tagged:
                        post_data["tagged_users"] = tagged
                    posts.append(post_data)

                _apply_post_stats(result, posts, captions, hashtags, total_likes, total_comments)
            except Exception:
                pass

        print(f"[+] Instagram: {result['followers']} followers, {result['post_count']} posts")
        return result, L

    except Exception as e:
        print(f"[X] Instagram API error: {e}")
        return {}, L


def _try_instaloader_direct(username: str, L, web_api_blocked: bool = False) -> dict:
    """Fallback: use instaloader's Profile.from_username."""
    try:
        import instaloader

        profile = instaloader.Profile.from_username(L.context, username)
    except instaloader.exceptions.ProfileNotExistsException:
        if web_api_blocked:
            print(
                f"[!] Instagram: access blocked for '{username}' "
                f"(profile likely exists but Instagram is restricting automated access)."
            )
            return {}
        print(f"[!] Instagram direct: profile '{username}' does not exist.")
        return {"_confirmed_not_found": True}
    except instaloader.exceptions.ConnectionException as e:
        print(f"[!] Instagram: connection blocked — {e}")
        return {}
    except instaloader.exceptions.LoginRequiredException:
        print(f"[!] Instagram: login required to view '{username}'.")
        return {}
    except Exception as e:
        print(f"[!] Instagram direct fallback failed: {e}")
        return {}

    result = {
        "username": profile.username,
        "full_name": profile.full_name,
        "bio": profile.biography,
        "followers": profile.followers,
        "following": profile.followees,
        "post_count": profile.mediacount,
        "is_private": profile.is_private,
        "is_verified": profile.is_verified,
        "external_url": profile.external_url,
        "profile_pic_url": profile.profile_pic_url,
        "profile_url": f"https://www.instagram.com/{profile.username}/",
        "category": getattr(profile, "business_category_name", None),
    }

    # Extended fields available via instaloader
    if getattr(profile, "biography_hashtags", None):
        result["bio_hashtags"] = list(profile.biography_hashtags)
    if getattr(profile, "biography_mentions", None):
        result["bio_mentions"] = list(profile.biography_mentions)
    if getattr(profile, "is_business_account", False):
        result["is_business"] = True
    if getattr(profile, "business_category_name", None):
        result["category"] = profile.business_category_name
    if getattr(profile, "highlight_reel_count", None):
        result["highlight_count"] = profile.highlight_reel_count

    if not profile.is_private:
        try:
            hashtags = set()
            captions = []
            posts = []
            total_likes = 0
            total_comments = 0
            for i, post in enumerate(profile.get_posts()):
                if i >= 12:
                    break
                if post.caption:
                    captions.append(post.caption[:200])
                    hashtags.update(re.findall(r"#(\w+)", post.caption))
                likes = post.likes or 0
                comments = post.comments or 0
                total_likes += likes
                total_comments += comments
                post_data = {
                    "url": f"https://www.instagram.com/p/{post.shortcode}/"
                    if post.shortcode
                    else "",
                    "caption": (post.caption or "")[:300],
                    "likes": likes,
                    "comments": comments,
                    "date": post.date_utc.strftime("%Y-%m-%d %H:%M") if post.date_utc else None,
                    "is_video": post.is_video,
                }
                if post.is_video and getattr(post, "video_view_count", None):
                    post_data["video_views"] = post.video_view_count
                tagged = list(post.tagged_users) if getattr(post, "tagged_users", None) else []
                if tagged:
                    post_data["tagged_users"] = tagged
                posts.append(post_data)
            _apply_post_stats(result, posts, captions, hashtags, total_likes, total_comments)
        except Exception:
            pass

    print(f"[+] Instagram: {profile.followers} followers, {profile.mediacount} posts")
    return result


def _try_public_html_fallback(username: str) -> dict:
    """Last-resort fallback: scrape public Instagram profile page meta tags.
    Works without authentication for public profiles."""
    import requests

    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept-Language": "en-US,en;q=0.9",
        }
        resp = requests.get(f"https://www.instagram.com/{username}/", headers=headers, timeout=15)
        if resp.status_code != 200:
            return {}
        html = resp.text

        result = {
            "username": username,
            "profile_url": f"https://www.instagram.com/{username}/",
        }

        # Extract from <meta> tags (og:description contains followers/following/posts)
        desc_match = re.search(
            r'<meta\s+(?:property="og:description"|name="description")\s+content="([^"]+)"', html
        )
        if desc_match:
            desc = desc_match.group(1)
            # Format: "123 Followers, 456 Following, 78 Posts - See Instagram photos and videos from Name (@user)"
            nums = re.findall(r"([\d,.]+[KkMm]?)\s+(Followers|Following|Posts)", desc)
            for raw_num, label in nums:
                val = _parse_count(raw_num)
                if label == "Followers":
                    result["followers"] = val
                elif label == "Following":
                    result["following"] = val
                elif label == "Posts":
                    result["post_count"] = val
            name_match = re.search(r"from\s+(.+?)\s*\(@", desc)
            if name_match:
                result["full_name"] = name_match.group(1).strip()

        # Title tag sometimes has the name
        title_match = re.search(r"<title>([^<]+)</title>", html)
        if title_match and not result.get("full_name"):
            t = title_match.group(1)
            name_match = re.search(r"^(.+?)\s*\(@", t)
            if name_match:
                result["full_name"] = name_match.group(1).strip()

        # Profile pic from og:image
        pic_match = re.search(r'<meta\s+property="og:image"\s+content="([^"]+)"', html)
        if pic_match:
            result["profile_pic_url"] = pic_match.group(1)

        if result.get("followers") is not None or result.get("full_name"):
            print(f"[+] Instagram (public HTML): {result.get('followers', '?')} followers")
            return result
        return {}
    except Exception as e:
        print(f"[!] Instagram public HTML fallback failed: {e}")
        return {}


def _parse_count(raw: str) -> int:
    """Parse '1,234' or '12.5K' or '1.2M' into int."""
    raw = raw.replace(",", "").strip()
    if raw.lower().endswith("k"):
        return int(float(raw[:-1]) * 1_000)
    elif raw.lower().endswith("m"):
        return int(float(raw[:-1]) * 1_000_000)
    try:
        return int(float(raw))
    except ValueError:
        return 0


def scrape_instagram_user(username: str) -> dict:
    """
    Scrape an Instagram profile.
    Auto-prompts for login via GUI popup if session is missing/expired.
    """
    print(f"[+] Scraping Instagram: {username}")

    try:
        L, logged_in = _get_session()
    except Exception as e:
        return {
            "_skipped": True,
            "_reason": f"Instagram login/session blocked ({e}) — refresh via API & Login Health",
        }
    if not L:
        return {
            "_skipped": True,
            "_reason": "Instagram login missing or expired — log in again (use a spare account)",
        }

    web_api_blocked = False
    if logged_in:
        result, L = _try_web_profile_api(username, L)
        if result.get("_confirmed_not_found"):
            return {}
        if result:
            return result
        # Web API failed — fall through to instaloader direct with latest session
        web_api_blocked = True
        print(
            "[*] Instagram: trying instaloader direct fallback (waiting 1s to avoid rate-limit)..."
        )
        time.sleep(1)

    result = _try_instaloader_direct(username, L, web_api_blocked=web_api_blocked)
    if result.get("_confirmed_not_found"):
        return {}
    if result:
        return result

    # Third fallback: public HTML meta tags (no auth needed)
    print("[*] Instagram: trying public HTML fallback...")
    result = _try_public_html_fallback(username)
    if result:
        return result

    print(
        f"[!] Instagram: could not verify profile '{username}' — access blocked / session invalid."
    )
    return {
        "_skipped": True,
        "_reason": "Instagram blocked the request (session expired or rate-limited) — could not verify",
    }
