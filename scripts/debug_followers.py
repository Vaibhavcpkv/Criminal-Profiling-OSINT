# scripts/debug_followers.py
import sys

from modules.twitter_scraper import (
    _followers_from_mobile_html,
    _followers_from_nitter,
    _followers_from_reader_proxy,
    _followers_from_syndication,
)


def main():
    if len(sys.argv) != 2:
        print("Usage: python -m scripts.debug_followers <username>")
        return
    u = sys.argv[1]
    print(f"Testing followers for: {u}")
    print("  syndication_json:", _followers_from_syndication(u))
    print("  mobile_html_requests:", _followers_from_mobile_html(u))
    print("  nitter_html:", _followers_from_nitter(u))
    print("  reader_proxy_mobile:", _followers_from_reader_proxy(f"https://mobile.twitter.com/{u}"))
    print("  reader_proxy_nitter:", _followers_from_reader_proxy(f"https://nitter.net/{u}"))


if __name__ == "__main__":
    main()
