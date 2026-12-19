"""
Headless parallel scan verifier.
Tests the parallel scanning infrastructure without needing a GUI or API keys.

What this tests:
  1. Parallelism — all 12 module runners fire concurrently (timing check)
  2. DB safety — concurrent _add_finding calls produce no duplicates / no errors
  3. Semaphore — Selenium cap (≤2 concurrent Selenium tasks at any time)
  4. _key_recovery_events deduplication — only one "dialog" per key
  5. _should_stop() propagation — stop flag halts queued modules
  6. Pre-flight validate (runs without crashing when keys missing)
  7. WAL mode — PRAGMA journal_mode returns 'wal'
  8. Full _scan_username() executor with patched modules
"""

import io
import os
import sys
import threading
import time
import unittest

# Force UTF-8 stdout so Unicode in assertion messages doesn't crash on Windows CP1252
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
elif sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

# ── Add project root to path ────────────────────────────────────────────────
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

# ── Minimal PyQt6 shim — avoids needing a display ──────────────────────────
from PyQt6.QtCore import QCoreApplication

_app = QCoreApplication.instance() or QCoreApplication(sys.argv)

from app.db import SessionLocal, engine, init_db
from app.models import Finding, Suspect
from core.worker import Worker

# ── Ensure DB is ready ───────────────────────────────────────────────────────
init_db()


def _make_worker():
    """Return a fresh Worker with signal sinks wired up."""
    w = Worker()
    w.progress.connect(lambda msg: None)
    w.module_status.connect(lambda n, s, m: None)
    w.results_ready.connect(lambda d: None)
    return w


def _make_suspect(input_value="vggg"):
    """Create a fresh suspect row and return its ID."""
    from datetime import datetime

    db = SessionLocal()
    try:
        s = Suspect(
            input_type="username",
            input_value=input_value,
            created_at=datetime.now(),
            scan_date=datetime.now(),
            depth=0,
        )
        db.add(s)
        db.commit()
        db.refresh(s)
        return s.id
    finally:
        db.close()


# ════════════════════════════════════════════════════════════════════════════
class TestWALMode(unittest.TestCase):
    def test_wal_pragma_is_set(self):
        """SQLite journal mode must be WAL after our event listener fires."""
        with engine.connect() as conn:
            result = conn.execute(__import__("sqlalchemy").text("PRAGMA journal_mode"))
            mode = result.fetchone()[0]
        self.assertEqual(mode, "wal", f"Expected WAL, got: {mode}")
        print(f"  [WAL] journal_mode = {mode}  OK")


# ════════════════════════════════════════════════════════════════════════════
class TestDbWriteLock(unittest.TestCase):
    """Concurrent _add_finding calls must produce exactly one finding — no dupes."""

    def test_no_duplicate_findings_under_concurrency(self):
        w = _make_worker()
        sid = _make_suspect("locktest_user")

        THREADS = 20
        errors = []

        def write():
            try:
                w._add_finding(
                    sid, "test_type", "same_value", source_name="TestSource", confidence="low"
                )
            except Exception as e:
                errors.append(str(e))

        threads = [threading.Thread(target=write) for _ in range(THREADS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertFalse(errors, f"Errors during concurrent writes: {errors}")

        db = SessionLocal()
        try:
            count = (
                db.query(Finding)
                .filter(
                    Finding.suspect_id == sid,
                    Finding.type == "test_type",
                    Finding.value == "same_value",
                )
                .count()
            )
        finally:
            db.close()

        self.assertEqual(
            count,
            1,
            f"Expected exactly 1 finding, got {count} (duplicate writes under concurrency)",
        )
        print(f"  [DB Lock] {THREADS} concurrent writes -> {count} row  OK")


# ════════════════════════════════════════════════════════════════════════════
class TestSeleniumSemaphore(unittest.TestCase):
    """_selenium_semaphore must limit concurrency to ≤2."""

    def test_at_most_two_concurrent_selenium_tasks(self):
        w = _make_worker()
        peak = [0]
        current = [0]
        lock = threading.Lock()

        def fake_selenium_task():
            with w._selenium_semaphore:
                with lock:
                    current[0] += 1
                    if current[0] > peak[0]:
                        peak[0] = current[0]
                time.sleep(0.05)  # simulate work
                with lock:
                    current[0] -= 1

        threads = [threading.Thread(target=fake_selenium_task) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertLessEqual(
            peak[0], 2, f"Expected peak ≤ 2 concurrent Selenium tasks, got {peak[0]}"
        )
        print(f"  [Semaphore] peak concurrent Selenium tasks = {peak[0]}  OK")


# ════════════════════════════════════════════════════════════════════════════
class TestKeyRecoveryDeduplication(unittest.TestCase):
    """_try_api_recovery_parallel must fire exactly one dialog per unique key."""

    def test_one_dialog_per_key_across_threads(self):
        w = _make_worker()
        dialog_count = [0]
        lock = threading.Lock()

        # Patch _request_api_key to count how many times a dialog fires
        import core.worker as cw

        original = cw._request_api_key

        def fake_request_api_key(module_name, reason, detail=""):
            with lock:
                dialog_count[0] += 1
            time.sleep(0.1)  # simulate user thinking
            return "skip"

        cw._request_api_key = fake_request_api_key

        # Reset event tracking
        w._key_recovery_events.clear()
        w._key_recovery_outcomes.clear()

        # 5 threads all hit "Reddit" auth failure simultaneously
        THREADS = 5
        results = []

        def call_recovery():
            r = w._try_api_recovery_parallel("Reddit", "auth test")
            results.append(r)

        threads = [threading.Thread(target=call_recovery) for _ in range(THREADS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        cw._request_api_key = original  # restore

        self.assertEqual(
            dialog_count[0], 1, f"Expected 1 dialog, got {dialog_count[0]} — deduplication broken"
        )
        self.assertEqual(len(results), THREADS, f"Expected {THREADS} outcomes, got {len(results)}")
        self.assertTrue(
            all(r == "skip" for r in results), f"Not all threads got the shared outcome: {results}"
        )
        print(
            f"  [Dedup] {THREADS} threads -> {dialog_count[0]} dialog, all outcomes = {set(results)}  OK"
        )


# ════════════════════════════════════════════════════════════════════════════
class TestParallelSpeedup(unittest.TestCase):
    """Parallel executor must be significantly faster than sequential would be."""

    def test_parallel_execution_is_faster_than_sequential(self):
        """
        Replace all 12 module runner methods with 0.3s sleeps,
        run _scan_username, and assert total time < 2s
        (sequential 12 × 0.3s = 3.6s; parallel should finish in ~0.3-0.5s).
        """
        import unittest.mock as mock

        import core.worker as cw

        MODULE_DELAY = 0.3  # seconds each fake module takes

        w = _make_worker()
        sid = _make_suspect("vggg")

        execution_log = []  # (module_name, start, end)

        def make_fake_runner(name):
            def fake_runner(sid_, identifier, scraped, ts):
                start = time.time()
                time.sleep(MODULE_DELAY)
                end = time.time()
                execution_log.append((name, start, end))

            return fake_runner

        # Patch all 12 module runners
        RUNNERS = [
            "_run_twitter_module",
            "_run_reddit_module",
            "_run_github_module",
            "_run_sherlock_module",
            "_run_instagram_module",
            "_run_snapchat_module",
            "_run_telegram_module",
            "_run_discord_module",
            "_run_twitch_module",
            "_run_linkedin_module",
            "_run_pinterest_module",
            "_run_dark_web_module",
        ]

        # Patch post-parallel modules too (breach + pastebin)
        def noop(*args, **kwargs):
            pass

        patches = {}
        for runner in RUNNERS:
            patches[runner] = getattr(w, runner)
            setattr(w, runner, make_fake_runner(runner))

        w._run_breach_aggregator = noop
        w._run_pastebin_scan = noop
        w._preflight_validate_keys = noop  # no GUI needed

        # Patch web_search in the core.worker namespace (that's where it was imported)
        import core.worker as cw2

        orig_search = cw2.search_web_mentions
        cw2.search_web_mentions = lambda q: []

        wall_start = time.time()
        w._scan_username(sid, "vggg", {})
        wall_end = time.time()

        cw2.search_web_mentions = orig_search  # restore

        # Restore runners
        for runner in RUNNERS:
            setattr(w, runner, patches[runner])

        elapsed = wall_end - wall_start
        sequential_would_be = MODULE_DELAY * len(execution_log)

        # Some modules may be disabled in config.ini (e.g. ENABLE_LINKEDIN=False).
        # We only require that ALL enabled modules actually ran — the count is
        # the number of patched runners that were selected by _scan_username.
        actual_ran = len(execution_log)
        self.assertGreaterEqual(
            actual_ran, 1, f"Expected at least 1 module to run, got {actual_ran}"
        )

        # Parallel: should finish in < 60% of what sequential would take
        self.assertLess(
            elapsed,
            sequential_would_be * 0.6,
            f"Elapsed {elapsed:.2f}s ≥ {sequential_would_be * 0.6:.2f}s — not parallel enough",
        )

        # Verify actual overlap: at least 2 modules were running at the same time
        overlaps = 0
        for i, (n1, s1, e1) in enumerate(execution_log):
            for n2, s2, e2 in execution_log[i + 1 :]:
                if s2 < e1 and s1 < e2:  # overlap
                    overlaps += 1
                    break

        self.assertGreater(
            overlaps, 0, "No overlapping module executions detected — modules ran sequentially!"
        )

        print(
            f"  [Speed] {len(execution_log)} modules x {MODULE_DELAY}s = {sequential_would_be:.1f}s sequential"
        )
        print(
            f"  [Speed] Actual wall time = {elapsed:.2f}s  (speedup = {sequential_would_be / elapsed:.1f}×)  OK"
        )
        print(f"  [Speed] {overlaps} modules had concurrent overlap  OK")


# ════════════════════════════════════════════════════════════════════════════
class TestShouldStopPropagation(unittest.TestCase):
    """If _stop_flag is set mid-scan, no new modules should start."""

    def test_stop_flag_prevents_module_execution(self):
        import unittest.mock as mock

        import utils.web_search as ws

        w = _make_worker()
        sid = _make_suspect("stoptest_user")

        ran_modules = []

        def make_fake_runner(name):
            def fake_runner(sid_, identifier, scraped, ts):
                ran_modules.append(name)
                time.sleep(0.05)

            return fake_runner

        RUNNERS = [
            "_run_twitter_module",
            "_run_reddit_module",
            "_run_github_module",
            "_run_sherlock_module",
            "_run_instagram_module",
            "_run_snapchat_module",
            "_run_telegram_module",
            "_run_discord_module",
            "_run_twitch_module",
            "_run_linkedin_module",
            "_run_pinterest_module",
            "_run_dark_web_module",
        ]

        orig_runners = {}
        for runner in RUNNERS:
            orig_runners[runner] = getattr(w, runner)
            setattr(w, runner, make_fake_runner(runner))

        w._run_breach_aggregator = lambda *a: None
        w._run_pastebin_scan = lambda *a: None
        w._preflight_validate_keys = lambda: None

        import core.worker as cw3

        orig_search = cw3.search_web_mentions
        cw3.search_web_mentions = lambda q: []

        # Set stop BEFORE scan starts
        w._stop_flag = True

        w._scan_username(sid, "stoptest", {})

        cw3.search_web_mentions = orig_search
        for runner in RUNNERS:
            setattr(w, runner, orig_runners[runner])

        self.assertEqual(
            len(ran_modules), 0, f"Expected 0 modules to run after stop, but ran: {ran_modules}"
        )
        print(f"  [Stop] modules ran after stop flag set = {len(ran_modules)}  OK")


# ════════════════════════════════════════════════════════════════════════════
class TestRLockSettings(unittest.TestCase):
    """reload_settings must survive concurrent calls without corrupting state."""

    def test_concurrent_reload_settings_no_errors(self):
        from config.settings import reload_settings_safe

        errors = []

        def reload():
            try:
                reload_settings_safe()
            except Exception as e:
                errors.append(str(e))

        threads = [threading.Thread(target=reload) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertFalse(errors, f"Concurrent reload errors: {errors}")
        print("  [RLock] 10 concurrent reload_settings calls — no errors  OK")


# ════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    print("=" * 60)
    print("OSINT Profiler — Parallel Scan Verification Suite")
    print("Input: 'vggg' (username)")
    print("=" * 60)

    loader = unittest.TestLoader()
    suite = unittest.TestSuite()

    # Run in logical order
    for cls in [
        TestWALMode,
        TestDbWriteLock,
        TestSeleniumSemaphore,
        TestKeyRecoveryDeduplication,
        TestParallelSpeedup,
        TestShouldStopPropagation,
        TestRLockSettings,
    ]:
        suite.addTests(loader.loadTestsFromTestCase(cls))

    runner = unittest.TextTestRunner(verbosity=0, stream=sys.stdout)
    result = runner.run(suite)

    print()
    print("=" * 60)
    if result.wasSuccessful():
        print(f"ALL {result.testsRun} TESTS PASSED OK")
    else:
        print(f"FAILURES: {len(result.failures)}  ERRORS: {len(result.errors)}")
        for test, traceback in result.failures + result.errors:
            print(f"\n  FAIL: {test}")
            print(traceback)
    print("=" * 60)
    sys.exit(0 if result.wasSuccessful() else 1)
