# modules/reddit_scraper.py

from datetime import datetime

import praw
import pytz

# Import from centralized config (works in both dev and .exe)
from config.settings import REDDIT_CLIENT_ID, REDDIT_CLIENT_SECRET, REDDIT_USER_AGENT

# Initialize Reddit client safely
reddit = None

try:
    # Check if credentials are properly set
    if (
        REDDIT_CLIENT_ID
        and REDDIT_CLIENT_ID.strip()
        and REDDIT_CLIENT_SECRET
        and REDDIT_CLIENT_SECRET.strip()
        and REDDIT_CLIENT_ID != "YOUR_CLIENT_ID_HERE"
        and len(REDDIT_CLIENT_ID) > 10
    ):  # Valid Reddit client IDs are longer
        reddit = praw.Reddit(
            client_id=REDDIT_CLIENT_ID.strip(),
            client_secret=REDDIT_CLIENT_SECRET.strip(),
            user_agent=REDDIT_USER_AGENT.strip(),
            check_for_async=False,  # Important for PyInstaller compatibility
        )
        reddit.read_only = True  # We only read data
        print("[+] Reddit API initialized successfully")
    else:
        print("[!] Reddit API credentials not configured")
        reddit = None
except Exception as e:
    print(f"[X] Reddit API initialization failed: {e}")
    reddit = None


def reinit():
    """Re-initialize the Reddit client after API key changes (hot reload)."""
    global reddit
    from config.settings import REDDIT_CLIENT_ID, REDDIT_CLIENT_SECRET, REDDIT_USER_AGENT

    reddit = None
    try:
        if (
            REDDIT_CLIENT_ID
            and REDDIT_CLIENT_ID.strip()
            and REDDIT_CLIENT_SECRET
            and REDDIT_CLIENT_SECRET.strip()
            and len(REDDIT_CLIENT_ID) > 10
        ):
            reddit = praw.Reddit(
                client_id=REDDIT_CLIENT_ID.strip(),
                client_secret=REDDIT_CLIENT_SECRET.strip(),
                user_agent=REDDIT_USER_AGENT.strip(),
                check_for_async=False,
            )
            reddit.read_only = True
            print("[+] Reddit API re-initialized successfully")
    except Exception as e:
        print(f"[X] Reddit API re-init failed: {e}")
        reddit = None


def scrape_reddit_user(username):
    """
    Scrapes a Reddit user's profile and returns the data as a dictionary.
    """
    print(f"\n[+] Scraping Reddit user: u/{username}...")

    # Initialize dictionary
    scraped_data = {"posts": [], "comments": [], "total_karma": None, "creation_date": None}

    # Check if Reddit is available
    if reddit is None:
        print("[X] Reddit API not configured. Skipping Reddit scan.")
        scraped_data["error"] = "Reddit API not configured"
        return scraped_data

    try:
        redditor = reddit.redditor(username)

        # Scrape and store profile info — this triggers the actual API call
        scraped_data["total_karma"] = redditor.comment_karma + redditor.link_karma

        # Convert UTC timestamp to IST
        utc_timestamp = redditor.created_utc
        aware_utc_time = datetime.fromtimestamp(utc_timestamp, tz=pytz.utc)
        ist_creation_time = aware_utc_time.astimezone(pytz.timezone("Asia/Kolkata"))
        scraped_data["creation_date"] = ist_creation_time.strftime("%d-%m-%Y %H:%M:%S %Z")

        # Scrape and store recent posts (up to 25)
        for submission in redditor.submissions.new(limit=25):
            body = (submission.selftext or "").replace("\n", " ").strip()
            scraped_data["posts"].append(
                {
                    "subreddit": str(submission.subreddit),
                    "title": submission.title,
                    "body": body[:800] if body else "",
                    "score": submission.score,
                    "comments": submission.num_comments,
                    "created": datetime.fromtimestamp(submission.created_utc, tz=pytz.utc)
                    .astimezone(pytz.timezone("Asia/Kolkata"))
                    .strftime("%d-%m-%Y %H:%M"),
                    "url": f"https://reddit.com{submission.permalink}",
                    "is_link": not submission.is_self,
                    "link_url": submission.url if not submission.is_self else None,
                }
            )

        # Scrape and store recent comments (up to 25)
        for comment in redditor.comments.new(limit=25):
            comment_body = comment.body.replace("\n", " ").strip()
            scraped_data["comments"].append(
                {
                    "subreddit": str(comment.subreddit),
                    "text": comment_body[:800],
                    "score": comment.score,
                    "created": datetime.fromtimestamp(comment.created_utc, tz=pytz.utc)
                    .astimezone(pytz.timezone("Asia/Kolkata"))
                    .strftime("%d-%m-%Y %H:%M"),
                    "url": f"https://reddit.com{comment.permalink}",
                }
            )

        # Top subreddits the user is active in
        sub_counts = {}
        for p in scraped_data["posts"]:
            sub_counts[p["subreddit"]] = sub_counts.get(p["subreddit"], 0) + 1
        for c in scraped_data["comments"]:
            sub_counts[c["subreddit"]] = sub_counts.get(c["subreddit"], 0) + 1
        scraped_data["top_subreddits"] = sorted(sub_counts.items(), key=lambda x: -x[1])[:10]

        print("[*] Reddit scraping complete.")

    except Exception as e:
        err_str = str(e)
        if "404" in err_str or "Not Found" in err_str:
            print(f"[!] Reddit: user 'u/{username}' not found.")
            return {}
        elif "403" in err_str or "Forbidden" in err_str:
            print(
                f"[!] Reddit: access denied for 'u/{username}' (auth error or account suspended)."
            )
            scraped_data["error"] = "Access denied (auth error or suspended?)"
            scraped_data["_auth_error"] = True
        else:
            print(f"[X] Reddit error for '{username}': {e}")
            scraped_data["error"] = err_str

    return scraped_data
