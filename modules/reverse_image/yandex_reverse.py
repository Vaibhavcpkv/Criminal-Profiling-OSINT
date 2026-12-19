"""
modules/reverse_image/yandex_reverse.py
Automates Yandex Images reverse search via Selenium (undetected-chromedriver).
Supports both image URL and local file upload.
Yandex is the strongest free tool for facial recognition & similar-image matching.
Joins the existing Selenium semaphore (max 2 concurrent browser instances).
"""

from __future__ import annotations

import os
import threading
import time
import urllib.parse
from typing import Callable

# ── Selenium imports — same pattern as twitter_scraper.py ────────────────────
try:
    import undetected_chromedriver as uc
    from selenium.common.exceptions import NoSuchElementException, TimeoutException
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.support.ui import WebDriverWait

    _SELENIUM_OK = True
except ImportError:
    _SELENIUM_OK = False


_YANDEX_UPLOAD_URL = "https://yandex.com/images/"
_YANDEX_URL_TPL = "https://yandex.com/images/search?url={url}&rpt=imageview"

_WAIT_TIMEOUT = 18  # seconds to wait for results page to load
_SERPAPI_ENDPOINT = "https://serpapi.com/search"
_SERPAPI_TIMEOUT = 30


# ── SerpApi Yandex reverse image (primary — no browser required) ─────────────


def _serpapi_search_by_url(image_url: str, api_key: str, progress_cb=None) -> list[dict] | None:
    """
    Search Yandex reverse image via SerpApi (engine=yandex_images).
    Returns list of result dicts, or None if the call failed / no key.
    Falls back to Selenium when this returns None.
    """
    if not api_key or len(api_key) < 10:
        return None
    try:
        import requests

        if progress_cb:
            progress_cb("[*] Yandex (SerpApi): searching …")

        params = {
            "engine": "yandex_images",
            "image_url": image_url,
            "api_key": api_key,
        }
        resp = requests.get(_SERPAPI_ENDPOINT, params=params, timeout=_SERPAPI_TIMEOUT)

        if resp.status_code in (401, 403):
            return [
                {
                    "error": f"Yandex SerpApi auth failed (HTTP {resp.status_code})",
                    "_auth_error": True,
                }
            ]

        data = resp.json()
        if data.get("error"):
            return None

        results: list[dict] = []

        # Exact / "Other sizes" matches
        for item in data.get("other_sizes", [])[:20]:
            link = item.get("link") or item.get("url", "")
            title = item.get("title") or item.get("source", "")
            if link:
                results.append(
                    {
                        "type": "exact",
                        "url": link,
                        "title": str(title)[:300],
                        "confidence": "high",
                    }
                )

        # Sites containing this image
        for item in data.get("site_results", [])[:20]:
            link = item.get("link") or item.get("url", "")
            title = item.get("title", "")
            if link:
                results.append(
                    {
                        "type": "site_match",
                        "url": link,
                        "title": str(title)[:300],
                        "confidence": "high",
                    }
                )

        # Visually similar images
        for item in data.get("image_results", [])[:30]:
            link = item.get("link") or item.get("original", "")
            title = item.get("title") or item.get("snippet") or item.get("source", "")
            if link:
                results.append(
                    {
                        "type": "similar",
                        "url": link,
                        "title": str(title)[:300],
                        "confidence": "medium",
                    }
                )

        if progress_cb and results:
            progress_cb(f"[+] Yandex (SerpApi): {len(results)} results found.")

        # None means "call failed" — empty list means "call worked, no results"
        return results

    except requests.HTTPError as e:
        code = getattr(e.response, "status_code", 0)
        if code in (401, 403):
            return [
                {"error": f"Yandex SerpApi auth failed (HTTP {code}): {e}", "_auth_error": True}
            ]
        return None
    except Exception:
        return None


def reinit():
    """Hot-reload: called by worker after API key recovery dialog completes."""
    pass  # no module-level key to reload — key is read fresh on each call


def _upload_temp_for_yandex(image_path: str) -> str | None:
    """
    Upload a local image to a free temporary host and return its public URL.
    Tries litterbox.catbox.moe first, then tmpfiles.org as fallback.
    Identical strategy to google_lens_module._upload_temp().
    Returns public URL string or None on failure.
    """
    import requests as _req

    # ── 1. litterbox.catbox.moe (1-hour expiry, 1GB limit) ───────────────────
    try:
        with open(image_path, "rb") as f:
            resp = _req.post(
                "https://litterbox.catbox.moe/resources/internals/api.php",
                data={"reqtype": "fileupload", "time": "1h"},
                files={"fileToUpload": f},
                timeout=30,
            )
        url = resp.text.strip()
        if url.startswith("http"):
            return url
    except Exception:
        pass

    # ── 2. tmpfiles.org (24-hour expiry) ─────────────────────────────────────
    try:
        with open(image_path, "rb") as f:
            resp = _req.post(
                "https://tmpfiles.org/api/v1/upload",
                files={"file": f},
                timeout=30,
            )
        data = resp.json()
        raw = data.get("data", {}).get("url", "")
        # tmpfiles returns https://tmpfiles.org/XXXXX — convert to direct link
        url = raw.replace("tmpfiles.org/", "tmpfiles.org/dl/") if raw else ""
        if url.startswith("http"):
            return url
    except Exception:
        pass

    return None


# undetected-chromedriver uses global shared state during driver init —
# serialise creation so concurrent callers don't corrupt each other.
_UC_INIT_LOCK = threading.Lock()


def _get_chrome_major_version() -> int | None:
    """Detect the installed Chrome major version so we can pin ChromeDriver to match.
    Uses registry on Windows (--version flag opens a window instead of printing).
    """
    import re
    import subprocess

    # Windows: read from registry
    try:
        import winreg

        _REG_KEYS = [
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Google\Update\Clients\{8A69D345-D564-463c-AFF1-A69D9E530F96}",
            ),
            (
                winreg.HKEY_CURRENT_USER,
                r"SOFTWARE\Google\Update\Clients\{8A69D345-D564-463c-AFF1-A69D9E530F96}",
            ),
        ]
        for hive, path in _REG_KEYS:
            try:
                key = winreg.OpenKey(hive, path)
                version, _ = winreg.QueryValueEx(key, "pv")
                winreg.CloseKey(key)
                m = re.match(r"(\d+)\.", version)
                if m:
                    return int(m.group(1))
            except OSError:
                continue
    except ImportError:
        pass

    # Fallback: PowerShell file version info
    try:
        out = (
            subprocess.check_output(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    r"(Get-Item 'C:\Program Files\Google\Chrome\Application\chrome.exe')"
                    r".VersionInfo.FileVersion",
                ],
                stderr=subprocess.DEVNULL,
                timeout=8,
            )
            .decode()
            .strip()
        )
        m = re.match(r"(\d+)\.", out)
        if m:
            return int(m.group(1))
    except Exception:
        pass

    return None


def _make_driver() -> "uc.Chrome":
    opts = uc.ChromeOptions()
    opts.add_argument("--headless=chrome")  # legacy headless — more stable than =new on Chrome 146+
    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-dev-shm-usage")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--window-size=1280,900")
    major = _get_chrome_major_version()
    # Serialise creation: uc patches global Chrome state; concurrent calls corrupt each other.
    with _UC_INIT_LOCK:
        return uc.Chrome(options=opts, version_main=major)


def _safe_quit(driver) -> None:
    """Quit a Chrome driver without the __del__ OSError traceback.

    Root cause: uc.Chrome.quit() retries shutil.rmtree on the temp profile
    directory in a loop and calls time.sleep(0.1) between retries.  On Windows,
    that sleep uses an event handle that becomes invalid once the object is
    partially garbage-collected, producing:
        OSError: [WinError 6] The handle is invalid

    Setting keep_user_data_dir=True before quit() skips the rmtree+sleep
    block entirely, so the bad handle is never accessed again.
    Chrome cleans up its own temp profile when the browser process exits.
    """
    try:
        driver.keep_user_data_dir = True  # skip rmtree loop → no time.sleep → no WinError 6
    except Exception:
        pass
    try:
        driver.quit()
    except Exception:
        pass


def _scrape_results(driver) -> list[dict]:
    """Parse the Yandex image results page and return a list of result dicts.

    Uses partial class-name matching ([class*=...]) so results survive Yandex
    DOM updates that only change BEM modifier suffixes.  Each section tries
    multiple selectors in priority order and stops at the first that yields
    any elements.
    """
    results = []
    seen_urls: set = set()

    # ── Wait for ANY recognisable result element ──────────────────────────────
    _WAIT_SEL = (
        "[class*='CbirOtherSizes-Item'], [class*='CbirSites-Item'], "
        "[class*='ImgSerp-Item'], [class*='SerpItem'], "
        ".serp-item, [class*='serp-item'], [class*='cbir-section']"
    )
    try:
        WebDriverWait(driver, _WAIT_TIMEOUT).until(
            EC.presence_of_element_located((By.CSS_SELECTOR, _WAIT_SEL))
        )
    except TimeoutException:
        pass  # parse whatever loaded

    # ── "Other sizes" / exact matches ────────────────────────────────────────
    for sel in [
        "[class*='CbirOtherSizes-Item']",
        ".CbirOtherSizes-Item",
        "[class*='other-sizes__item']",
    ]:
        els = driver.find_elements(By.CSS_SELECTOR, sel)
        if not els:
            continue
        for el in els:
            try:
                link = el.find_element(By.TAG_NAME, "a").get_attribute("href") or ""
                title = el.get_attribute("title") or el.text or ""
                if link and link not in seen_urls:
                    seen_urls.add(link)
                    results.append(
                        {
                            "type": "exact",
                            "url": link,
                            "title": title.strip()[:300],
                            "confidence": "high",
                        }
                    )
            except Exception:
                continue
        break  # found elements with this selector — stop trying others

    # ── "Sites with this image" ───────────────────────────────────────────────
    for sel in [
        "[class*='CbirSites-Item']",
        ".CbirSites-Item",
        "[class*='sites-with-image__item']",
        "[class*='cbir-section__sites']",
    ]:
        els = driver.find_elements(By.CSS_SELECTOR, sel)
        if not els:
            continue
        for el in els:
            try:
                a = el.find_element(By.TAG_NAME, "a")
                url = a.get_attribute("href") or ""
                title = a.text.strip()[:300]
                if url and url not in seen_urls:
                    seen_urls.add(url)
                    results.append(
                        {
                            "type": "site_match",
                            "url": url,
                            "title": title,
                            "confidence": "high",
                        }
                    )
            except Exception:
                continue
        break

    # ── Visually similar images ───────────────────────────────────────────────
    for sel in [
        "[class*='ImgSerp-Item']",
        "[class*='SerpItem']",
        ".ImgSerp-Item",
        ".SerpItem",
        ".serp-item",
        "[class*='serp-item']",
        "[class*='ImgGrid-Item']",
        "[class*='img-serp-item']",
    ]:
        els = driver.find_elements(By.CSS_SELECTOR, sel)
        if not els:
            continue
        for el in els:
            try:
                a_tags = el.find_elements(By.TAG_NAME, "a")
                img_tags = el.find_elements(By.TAG_NAME, "img")
                url = a_tags[0].get_attribute("href") if a_tags else ""
                title = (
                    img_tags[0].get_attribute("alt")
                    if img_tags
                    else (a_tags[0].text if a_tags else "")
                )
                if not url or url in seen_urls:
                    continue
                seen_urls.add(url)
                results.append(
                    {
                        "type": "similar",
                        "url": url,
                        "title": (title or "").strip()[:300],
                        "confidence": "medium",
                    }
                )
                if len(results) >= 30:
                    break
            except Exception:
                continue
        if any(r["type"] == "similar" for r in results):
            break  # got similar results — no need to try more selectors

    return results


def search_by_url(image_url: str, progress_cb: Callable | None = None) -> list[dict]:
    """
    Reverse-search image_url on Yandex Images.
    Primary:  SerpApi (structured data, no browser, uses existing SERPAPI_API_KEY).
    Fallback: Selenium scraper (used when no SerpApi key or SerpApi call fails).
    Returns list of result dicts with keys: type, url, title, confidence.
    """
    # ── Primary: SerpApi ──────────────────────────────────────────────────────
    try:
        from config import settings as _s

        serpapi_key = getattr(_s, "SERPAPI_API_KEY", "") or ""
    except Exception:
        serpapi_key = ""

    if serpapi_key:
        result = _serpapi_search_by_url(image_url, serpapi_key, progress_cb)
        if result is not None:
            # Auth error → bubble up so the worker can trigger recovery dialog
            if len(result) == 1 and result[0].get("_auth_error"):
                return result
            return result
        if progress_cb:
            progress_cb("[!] Yandex SerpApi failed — falling back to Selenium …")

    # ── Fallback: Selenium scraper ────────────────────────────────────────────
    if not _SELENIUM_OK:
        return [{"error": "Yandex search failed: no SerpApi key and Selenium not installed"}]

    if progress_cb:
        progress_cb("[*] Yandex: searching by URL …")

    last_error = "unknown error"

    for attempt in range(1, 3):  # up to 2 attempts
        driver = None
        try:
            driver = _make_driver()
            driver.get(_YANDEX_UPLOAD_URL)
            time.sleep(2.5)

            # Step 1: open image-search dialog
            if not _click_camera_button(driver):
                # Fallback: navigate directly to the results URL
                driver.get(_YANDEX_URL_TPL.format(url=urllib.parse.quote(image_url, safe="")))
                time.sleep(2.5)
                results = _scrape_results(driver)
                if progress_cb:
                    progress_cb(f"[+] Yandex: {len(results)} results found.")
                return results

            time.sleep(1.5)

            # Step 2: switch to URL tab (first tab, or only tab if no file upload split)
            _activate_url_tab(driver)

            # Step 3: find the URL input and paste the image URL
            url_input = None
            for sel in [
                "input[type='text'].CbirUrlStrip-Input",
                ".CbirUrlStrip input[type='text']",
                "input[placeholder*='http']",
                "input[type='text']",
            ]:
                try:
                    el = WebDriverWait(driver, 5).until(
                        EC.presence_of_element_located((By.CSS_SELECTOR, sel))
                    )
                    url_input = el
                    break
                except Exception:
                    continue

            if url_input is None:
                # Final fallback: navigate directly
                driver.get(_YANDEX_URL_TPL.format(url=urllib.parse.quote(image_url, safe="")))
                time.sleep(2.5)
            else:
                url_input.clear()
                url_input.send_keys(image_url)
                url_input.send_keys("\n")
                time.sleep(3.5)

            results = _scrape_results(driver)
            if progress_cb:
                progress_cb(f"[+] Yandex: {len(results)} results found.")
            return results

        except Exception as e:
            last_error = str(e).split("\n")[0]
            if attempt < 2:
                time.sleep(3)
        finally:
            if driver:
                _safe_quit(driver)

    return [{"error": f"Yandex search failed: {last_error}"}]


def _click_camera_button(driver) -> bool:
    """Try multiple strategies to click the Yandex image-search (camera) button.
    Returns True on success. Logs which strategy worked for debugging."""
    # Strategy 1: CSS selectors from DOM inspection (2024-2025 Yandex layout)
    selectors = [
        ".HeaderDesktopActions-CbirButton",
        "button[aria-label='Image search']",
        "button[aria-label='Search by image']",
        "button[aria-label='Poisk po kartinke']",  # Transliterated Russian
        "button[aria-label='\u041f\u043e\u0438\u0441\u043a \u043f\u043e \u043a\u0430\u0440\u0442\u0438\u043d\u043a\u0435']",  # Russian label
        ".SearchField-ImageSearch",
    ]
    for sel in selectors:
        try:
            btn = WebDriverWait(driver, 3).until(EC.element_to_be_clickable((By.CSS_SELECTOR, sel)))
            btn.click()
            print(f"[+] Yandex: camera button found via CSS selector: {sel}")
            return True
        except Exception:
            continue

    # Strategy 2: XPATH — any button with image/Cbir/camera in attributes
    try:
        btn = driver.find_element(
            By.XPATH,
            "//button[contains(translate(@aria-label,'ABCDEFGHIJKLMNOPQRSTUVWXYZ',"
            "'abcdefghijklmnopqrstuvwxyz'),'image') or "
            "contains(@class,'Cbir') or contains(@class,'camera')]",
        )
        btn.click()
        print("[+] Yandex: camera button found via XPATH fallback")
        return True
    except Exception:
        pass

    # Strategy 3: JavaScript — scan header buttons for image-related labels
    try:
        driver.execute_script(
            "var btns = document.querySelectorAll('header button, .HeaderDesktop button');"
            "for(var i=0;i<btns.length;i++){"
            "  var lbl=(btns[i].getAttribute('aria-label')||'').toLowerCase();"
            "  if(lbl.includes('image')||lbl.includes('картинк')||btns[i].className.includes('Cbir')){"
            "    btns[i].click(); break;"
            "  }}"
        )
        time.sleep(0.5)
        print("[+] Yandex: camera button found via JavaScript fallback")
        return True
    except Exception:
        pass

    print("[!] Yandex: camera button NOT found — all strategies exhausted")
    return False


def _activate_url_tab(driver) -> bool:
    """After the image-search dialog opens, click the URL/link tab if present."""
    tab_selectors = [
        ".CbirUpload-Tab[data-type='url']",
        ".CbirUpload-Tab",  # any tab — URL is usually first
        ".Tabs-Tab[data-tab='url']",
        "button[data-id='url']",
    ]
    for sel in tab_selectors:
        try:
            tabs = driver.find_elements(By.CSS_SELECTOR, sel)
            if tabs:
                tabs[0].click()  # URL tab is usually the first
                time.sleep(0.5)
                return True
        except Exception:
            continue
    return False


def _activate_file_upload_tab(driver) -> bool:
    """After the image-search dialog opens, click the 'Upload file' tab if present.
    Yandex shows a two-tab panel: URL tab and File tab."""
    tab_selectors = [
        ".CbirUpload-Tab[data-type='upload']",
        ".CbirUpload-Tab",  # any tab — file upload is usually second
        ".Tabs-Tab[data-tab='upload']",
        "button[data-id='upload']",
        "button[data-type='upload']",
    ]
    for sel in tab_selectors:
        try:
            tabs = driver.find_elements(By.CSS_SELECTOR, sel)
            if tabs:
                # Click the last tab (Upload is usually the second/last)
                tabs[-1].click()
                time.sleep(0.5)
                return True
        except Exception:
            continue

    # XPATH fallback: any element whose text contains "upload" / "файл"
    try:
        tab = driver.find_element(
            By.XPATH,
            "//*[contains(translate(text(),'ABCDEFGHIJKLMNOPQRSTUVWXYZ',"
            "'abcdefghijklmnopqrstuvwxyz'),'upload') or "
            "contains(translate(text(),'АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ',"
            "'абвгдеёжзийклмнопрстуфхцчшщъыьэюя'),'файл')]",
        )
        tab.click()
        time.sleep(0.5)
        return True
    except Exception:
        pass

    # No tab visible — may already be on upload view; that's fine
    return False


def search_by_file(image_path: str, progress_cb: Callable | None = None) -> list[dict]:
    """
    Reverse-search a local image on Yandex Images.
    Primary:  Upload file to a free temp host → pass public URL to SerpApi.
              (Same temp-host strategy used by google_lens_module.py.)
    Fallback: Selenium file upload scraper.
    Returns list of result dicts.
    """
    if not os.path.isfile(image_path):
        return [{"error": f"File not found: {image_path}"}]

    # ── Primary: SerpApi via temp upload ─────────────────────────────────────
    try:
        from config import settings as _s

        serpapi_key = getattr(_s, "SERPAPI_API_KEY", "") or ""
    except Exception:
        serpapi_key = ""

    if serpapi_key:
        if progress_cb:
            progress_cb("[*] Yandex: uploading image to temp host for SerpApi …")
        public_url = _upload_temp_for_yandex(image_path)
        if public_url:
            result = _serpapi_search_by_url(public_url, serpapi_key, progress_cb)
            if result is not None:
                # Auth error → bubble up so the worker can trigger recovery dialog
                if len(result) == 1 and result[0].get("_auth_error"):
                    return result
                return result
            if progress_cb:
                progress_cb("[!] Yandex SerpApi failed — falling back to Selenium …")
        else:
            if progress_cb:
                progress_cb("[!] Yandex: temp upload failed — falling back to Selenium …")

    # ── Fallback: Selenium file upload ────────────────────────────────────────
    if not _SELENIUM_OK:
        return [{"error": "Yandex search failed: no SerpApi key and Selenium not installed"}]

    abs_path = os.path.abspath(image_path)

    if progress_cb:
        progress_cb("[*] Yandex: uploading image via Selenium …")

    last_error = "unknown error"
    for attempt in range(1, 3):  # up to 2 attempts
        driver = None
        try:
            driver = _make_driver()
            driver.get(_YANDEX_UPLOAD_URL)
            time.sleep(2.5)

            # Step 1: open the image-search dialog
            if not _click_camera_button(driver):
                last_error = "Could not locate Yandex image search button — DOM may have changed."
                break  # DOM issue — no point retrying

            time.sleep(1.5)

            # Step 2: switch to the file-upload tab (if the dialog has tabs)
            _activate_file_upload_tab(driver)

            # Step 3: locate the file input — it may be hidden; reveal it via JS first
            file_input = None
            for sel in ["input[type='file']", "input[name='upfile']", ".CbirUpload-Input"]:
                try:
                    el = WebDriverWait(driver, 5).until(
                        EC.presence_of_element_located((By.CSS_SELECTOR, sel))
                    )
                    # Make visible in case display:none
                    driver.execute_script(
                        "arguments[0].style.display='block';"
                        "arguments[0].style.opacity='1';"
                        "arguments[0].style.visibility='visible';",
                        el,
                    )
                    file_input = el
                    break
                except Exception:
                    continue

            if file_input is None:
                last_error = "Could not find Yandex file input — try URL-based search instead."
                break  # DOM issue — no point retrying

            file_input.send_keys(abs_path)
            time.sleep(4)  # wait for upload + redirect to results page

            results = _scrape_results(driver)
            if progress_cb:
                progress_cb(f"[+] Yandex: {len(results)} results found.")
            return results

        except Exception as e:
            last_error = str(e).split("\n")[0]  # first line only — keep it concise
            if attempt < 2:
                time.sleep(3)  # brief pause before retry
        finally:
            if driver:
                _safe_quit(driver)

    return [{"error": f"Yandex upload failed: {last_error}"}]
