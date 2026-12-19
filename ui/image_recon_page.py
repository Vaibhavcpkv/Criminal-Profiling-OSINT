"""
ui/image_recon_page.py
Image Reconnaissance page — reverse image search, EXIF analysis, face detection,
perceptual hashing, and multi-engine web matching.
Accessed via the "Img Recon" nav button in the header bar.
Theme: Frosted Cream & Sage — mirrors main_window.py exactly.
"""

from __future__ import annotations

import importlib
import os
import threading
import time
import traceback
import urllib.parse
import webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import qtawesome as qta
from PyQt6.QtCore import QMimeData, QSize, Qt, QThread, pyqtSignal
from PyQt6.QtGui import QColor, QCursor, QDragEnterEvent, QDropEvent, QFont, QPixmap
from PyQt6.QtWidgets import (
    QFileDialog,
    QFrame,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QScrollBar,
    QSizePolicy,
    QSplitter,
    QTabBar,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.db import SessionLocal
from app.models import Finding, Suspect
from app.save import add_finding
from ui.widgets.cyber_card import CyberCard

# ── Palette — mirrors main_window.py ─────────────────────────────────────────
BG = "#E0DCD1"
PANEL = "#7B68AE"
CARD = "#F5F4F0"
SURFACE = "#97A396"
HOVER = "#D5D0C5"
SKY = "#97A396"
INDIGO = "#BFAEDF"
GREEN = "#97A396"
AMBER = "#E0AC73"
ORANGE = "#C58C5A"
RED = "#A04848"
TEAL = "#4A90A4"  # Image Recon accent colour
PINK = "#C18991"
CYAN = "#C58C5A"
VALNUM = "#A8BAC7"
T1 = "#2A2A2A"
T2 = "#3A3A3A"
T3 = "#606060"
BORDER = "#C5C0B5"


def _lighter(hex_color: str, factor: float = 0.35) -> str:
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    r = min(255, int(r + (255 - r) * factor))
    g = min(255, int(g + (255 - g) * factor))
    b = min(255, int(b + (255 - b) * factor))
    return f"#{r:02X}{g:02X}{b:02X}"


def _darker(hex_color: str, factor: float = 0.30) -> str:
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    r = max(0, int(r * (1 - factor)))
    g = max(0, int(g * (1 - factor)))
    b = max(0, int(b * (1 - factor)))
    return f"#{r:02X}{g:02X}{b:02X}"


def _shadow(widget, blur: int = 20, offset: int = 5, alpha: int = 95):
    eff = QGraphicsDropShadowEffect(widget)
    eff.setBlurRadius(blur)
    eff.setOffset(offset, offset)
    eff.setColor(QColor(0, 0, 0, alpha))
    widget.setGraphicsEffect(eff)


_BTN_SCAN_CSS = f"""
QPushButton {{
    background: #B07035; color: #2A2A2A; font-weight: 900; font-size: 14px;
    border-top: 4px solid {_lighter("#B07035", 0.62)}; border-left: 4px solid {_lighter("#B07035", 0.55)};
    border-bottom: 4px solid {_darker("#B07035", 0.55)}; border-right: 4px solid {_darker("#B07035", 0.48)};
    border-radius: 10px; padding: 9px 20px;
}}
QPushButton:hover {{
    background: {ORANGE};
    border-top: 4px solid {_lighter(ORANGE, 0.72)}; border-left: 4px solid {_lighter(ORANGE, 0.65)};
    border-bottom: 4px solid {_darker(ORANGE, 0.60)}; border-right: 4px solid {_darker(ORANGE, 0.52)};
}}
QPushButton:pressed {{
    border-top: 4px solid {_darker(ORANGE, 0.60)}; border-left: 4px solid {_darker(ORANGE, 0.52)};
    border-bottom: 4px solid {_lighter(ORANGE, 0.72)}; border-right: 4px solid {_lighter(ORANGE, 0.65)};
}}
QPushButton:disabled {{ background: {HOVER}; color: {T3}; border: 2px solid {BORDER}; }}
"""

_BTN_TOOL_CSS = f"""
QPushButton {{
    background: {HOVER}; color: {T1};
    border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
    border-bottom: 4px solid {_darker(SKY, 0.52)}; border-right: 4px solid {_darker(SKY, 0.44)};
    border-radius: 10px; font-size: 12px; font-weight: 900; padding: 6px 12px;
}}
QPushButton:hover {{
    background: {CARD};
    border-bottom: 4px solid {_darker(BORDER, 0.52)}; border-right: 4px solid {_darker(BORDER, 0.44)};
}}
QPushButton:pressed {{
    border-top: 4px solid {_darker(BORDER, 0.52)}; border-left: 4px solid {_darker(BORDER, 0.44)};
    border-bottom: 4px solid #FFFFFF; border-right: 4px solid #F8F8F6;
}}
"""

_BTN_TEAL_CSS = f"""
QPushButton {{
    background: {_lighter(TEAL, 0.55)}; color: {_darker(TEAL, 0.40)};
    border-top: 4px solid {_lighter(TEAL, 0.72)}; border-left: 4px solid {_lighter(TEAL, 0.65)};
    border-bottom: 4px solid {_darker(TEAL, 0.58)}; border-right: 4px solid {_darker(TEAL, 0.50)};
    border-radius: 10px; font-size: 12px; font-weight: 900; padding: 6px 12px;
}}
QPushButton:hover {{
    background: {_lighter(TEAL, 0.65)};
}}
QPushButton:pressed {{
    border-top: 4px solid {_darker(TEAL, 0.58)}; border-left: 4px solid {_darker(TEAL, 0.50)};
    border-bottom: 4px solid {_lighter(TEAL, 0.72)}; border-right: 4px solid {_lighter(TEAL, 0.65)};
}}
"""

_BTN_STOP_CSS = f"""
QPushButton {{
    background: {_lighter(RED, 0.55)}; color: {RED};
    border-top: 4px solid {_lighter(RED, 0.72)}; border-left: 4px solid {_lighter(RED, 0.65)};
    border-bottom: 4px solid {_darker(RED, 0.58)}; border-right: 4px solid {_darker(RED, 0.50)};
    border-radius: 10px; font-size: 12px; font-weight: 900; padding: 6px 12px;
}}
QPushButton:hover {{ background: {_lighter(RED, 0.65)}; }}
QPushButton:pressed {{
    border-top: 4px solid {_darker(RED, 0.58)}; border-left: 4px solid {_darker(RED, 0.50)};
    border-bottom: 4px solid {_lighter(RED, 0.72)}; border-right: 4px solid {_lighter(RED, 0.65)};
}}
"""

# ── Engine meta: (icon, brand colour) ────────────────────────────────────────
_ENGINE_META: dict[str, tuple[str, str]] = {
    # Row 1 — existing engines
    "EXIF & Hash": ("fa5s.file-image", TEAL),
    "Yandex Images": ("fa5s.search", "#FFCC00"),
    "Google Lens": ("fa5b.google", "#4285F4"),
    "Google Vision": ("fa5s.eye", "#34A853"),
    "TinEye": ("fa5s.fingerprint", "#FF6B35"),
    "Face Analysis": ("fa5s.user-circle", INDIGO),
    # Row 2 — local-analysis engines
    "ELA": ("fa5s.layer-group", ORANGE),
    "OCR": ("fa5s.font", "#5B8DB8"),
    "AI Detection": ("fa5s.robot", "#9B59B6"),
    "Steganography": ("fa5s.user-secret", "#2ECC71"),
    "Geolocation": ("fa5s.map-marker-alt", RED),
    "Face Match": ("fa5s.user-friends", "#E91E8C"),
}


# ── Mock Finding-like object (passed to CyberCard without DB overhead) ────────
class _FindingData:
    """Lightweight immutable Finding proxy — accepted by CyberCard."""

    __slots__ = ("type", "value", "source_name", "source_url", "confidence", "extra_json")

    def __init__(
        self,
        ftype: str,
        value: str,
        source_name: str,
        source_url: str = "",
        confidence: str = "low",
        extra_json: dict | None = None,
    ):
        self.type = ftype
        self.value = value
        self.source_name = source_name
        self.source_url = source_url
        self.confidence = confidence
        self.extra_json = extra_json or {}


# ── Drop Zone ─────────────────────────────────────────────────────────────────
class _DropZone(QFrame):
    """
    Drag-and-drop area / image thumbnail container.
    Emits file_dropped(path) when a local image is dropped.
    """

    file_dropped = pyqtSignal(str)
    _thumbnail_ready = pyqtSignal(str)  # internal: fired from bg download thread

    _SUPPORTED_EXTS = {
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".webp",
        ".bmp",
        ".tiff",
        ".tif",
        ".heic",
        ".heif",
    }

    def __init__(self, parent=None):
        super().__init__(parent)
        self._url_download_cancelled = False  # guards stale thumbnail delivery
        self.setAcceptDrops(True)
        self.setMinimumHeight(0)
        self.setStyleSheet(f"""
            QFrame {{
                background: {BG};
                border: 2px dashed {BORDER};
                border-radius: 12px;
            }}
        """)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 12, 12, 12)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)

        icon_lbl = QLabel()
        icon_lbl.setPixmap(qta.icon("fa5s.image", color=T3).pixmap(QSize(40, 40)))
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_lbl.setStyleSheet("background: transparent; border: none;")
        lay.addWidget(icon_lbl)
        self._icon_lbl = icon_lbl

        self._placeholder = QLabel("Drop image here\nor browse / paste URL")
        self._placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._placeholder.setStyleSheet(
            f"color: {T3}; font-size: 13px; font-weight: 700; "
            "background: transparent; border: none;"
        )
        lay.addWidget(self._placeholder)

        self._img_lbl = QLabel()
        self._img_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._img_lbl.setStyleSheet("background: transparent; border: none;")
        self._img_lbl.setVisible(False)
        lay.addWidget(self._img_lbl)

        # Wire internal signal so bg thread can safely update the thumbnail
        self._thumbnail_ready.connect(self.set_thumbnail)

    def set_thumbnail(self, image_path: str):
        """Load and display a scaled thumbnail from a local file path."""
        try:
            pix = QPixmap(image_path)
            if not pix.isNull():
                scaled = pix.scaled(
                    260,
                    200,
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                )
                self._img_lbl.setPixmap(scaled)
                self._img_lbl.setVisible(True)
                self._placeholder.setVisible(False)
                self._icon_lbl.setVisible(False)
                self.setStyleSheet(f"""
                    QFrame {{
                        background: {BG};
                        border: 2px solid {_lighter(TEAL, 0.40)};
                        border-radius: 12px;
                    }}
                """)
        except Exception:
            pass

    def set_url_thumbnail(self, url: str):
        """Try to load thumbnail from URL — download runs on a background thread to avoid UI freeze."""
        self._url_download_cancelled = False  # new URL load — allow delivery
        # Show placeholder immediately so the UI feels responsive
        self._placeholder.setText(
            f"🌐  URL loaded\n{url[:60]}…" if len(url) > 60 else f"🌐  URL loaded\n{url}"
        )
        self._placeholder.setStyleSheet(
            f"color: {TEAL}; font-size: 12px; font-weight: 700; "
            "background: transparent; border: none;"
        )
        self._placeholder.setVisible(True)
        self._icon_lbl.setVisible(False)

        def _download():
            try:
                import tempfile
                import urllib.request

                suffix = os.path.splitext(urllib.parse.urlparse(url).path)[1] or ".jpg"
                tmp = tempfile.mktemp(suffix=suffix)
                urllib.request.urlretrieve(url, tmp)
                if not self._url_download_cancelled:
                    # Emit signal — Qt automatically delivers it on the main thread
                    self._thumbnail_ready.emit(tmp)
            except Exception:
                pass  # placeholder already shown — silently ignore

        threading.Thread(target=_download, daemon=True).start()

    def clear(self):
        self._url_download_cancelled = True  # discard any in-flight thumbnail
        self._img_lbl.setPixmap(QPixmap())
        self._img_lbl.setVisible(False)
        self._placeholder.setText("Drop image here\nor browse / paste URL")
        self._placeholder.setStyleSheet(
            f"color: {T3}; font-size: 13px; font-weight: 700; "
            "background: transparent; border: none;"
        )
        self._placeholder.setVisible(True)
        self._icon_lbl.setPixmap(qta.icon("fa5s.image", color=T3).pixmap(QSize(40, 40)))
        self._icon_lbl.setVisible(True)
        self.setStyleSheet(f"""
            QFrame {{
                background: {BG};
                border: 2px dashed {BORDER};
                border-radius: 12px;
            }}
        """)

    # ── Drag-and-drop ─────────────────────────────────────────────────────────
    def dragEnterEvent(self, event: QDragEnterEvent):
        if event.mimeData().hasUrls():
            urls = event.mimeData().urls()
            if urls and self._is_image_url(urls[0]):
                event.acceptProposedAction()
                self.setStyleSheet(f"""
                    QFrame {{
                        background: {_lighter(TEAL, 0.80)};
                        border: 2px dashed {TEAL};
                        border-radius: 12px;
                    }}
                """)
                return
        event.ignore()

    def dragLeaveEvent(self, event):
        self.setStyleSheet(f"""
            QFrame {{
                background: {BG};
                border: 2px dashed {BORDER};
                border-radius: 12px;
            }}
        """)

    def dropEvent(self, event: QDropEvent):
        urls = event.mimeData().urls()
        if urls:
            path = urls[0].toLocalFile()
            if path and os.path.isfile(path):
                ext = os.path.splitext(path)[1].lower()
                if ext in self._SUPPORTED_EXTS:
                    self.file_dropped.emit(path)
                    event.acceptProposedAction()
                    return
        event.ignore()

    def _is_image_url(self, qurl) -> bool:
        path = qurl.toLocalFile()
        if path:
            return os.path.splitext(path)[1].lower() in self._SUPPORTED_EXTS
        return True  # for network URLs, optimistically accept


# ── Engine Status Tile ────────────────────────────────────────────────────────
class _EngineTile(QFrame):
    """Single engine status tile — mirrors _ModuleTile in main_window.py."""

    def __init__(self, name: str, parent=None):
        super().__init__(parent)
        self._name = name
        self._fa, self._brand = _ENGINE_META.get(name, ("fa5s.circle", T2))

        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 7, 10, 7)
        lay.setSpacing(2)

        top = QWidget()
        top.setStyleSheet("background: transparent; border: none;")
        row = QHBoxLayout(top)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)

        self._icon = QLabel()
        self._icon.setFixedSize(24, 24)
        self._icon.setStyleSheet("background: transparent; border: none;")
        row.addWidget(self._icon, 0, Qt.AlignmentFlag.AlignVCenter)

        self._lbl = QLabel(name)
        self._lbl.setStyleSheet(
            f"font-size: 12px; color: {T1}; background: transparent; border: none; font-weight: 700;"
        )
        row.addWidget(self._lbl, 1)
        lay.addWidget(top)

        self._apply("pending", "")
        _shadow(self, blur=24, offset=5, alpha=110)

    def _set_icon(self, fa: str, color: str):
        self._icon.setPixmap(qta.icon(fa, color=color).pixmap(QSize(22, 22)))

    def _apply(self, status: str, msg: str):
        b = self._brand
        if status == "pending":
            bg, left = _lighter(b, 0.82), b
            self._set_icon(self._fa, b)
        elif status == "running":
            bg, left = _lighter(b, 0.72), b
            self._set_icon("fa5s.bolt", b)
        elif status == "done":
            bg, left = _lighter(GREEN, 0.78), GREEN
            self._set_icon("fa5s.check", GREEN)
        elif status == "api_error":
            bg, left = _lighter(AMBER, 0.78), AMBER
            self._set_icon("fa5s.exclamation-triangle", AMBER)
        elif status == "skipped":
            bg, left = _lighter(T3, 0.82), T3
            self._set_icon("fa5s.minus-circle", T3)
        elif status == "not_found":
            bg, left = _lighter(AMBER, 0.85), AMBER
            self._set_icon("fa5s.search-minus", AMBER)
        else:  # failed
            bg, left = _lighter(RED, 0.78), RED
            self._set_icon("fa5s.times", RED)

        hi = _lighter(left, 0.70)
        lo = _darker(left, 0.52)
        self.setStyleSheet(f"""
            QFrame {{
                background: {bg};
                border-top: 4px solid {hi};
                border-left: 5px solid {left};
                border-bottom: 4px solid {lo};
                border-right: 4px solid {lo};
                border-radius: 6px;
            }}
            QToolTip {{
                background: {CARD}; color: {T1};
                border-top: 2px solid {_lighter(PANEL, 0.40)};
                border-left: 3px solid {PANEL};
                border-bottom: 3px solid {_darker(PANEL, 0.45)};
                border-right: 2px solid {_darker(PANEL, 0.35)};
                font-size: 13px; font-weight: 900; padding: 6px 10px; border-radius: 8px;
            }}
        """)
        # Show full message as tooltip on hover (matches _ModuleTile in main_window.py)
        show_msg = bool(msg) and status not in ("pending", "running", "skipped")
        if show_msg:
            clean = msg.strip()
            for pfx in ("[+] ", "[X] ", "[!] ", "[*] "):
                if clean.startswith(pfx):
                    clean = clean[len(pfx) :]
                    break
            self.setToolTip(clean)
        else:
            self.setToolTip("")

    def set_status(self, status: str, msg: str = ""):
        self._apply(status, msg)


# ── Engine Status Bar ─────────────────────────────────────────────────────────
class _ImageEngineStatusBar(QWidget):
    """Two rows of status tiles — row 1: API engines, row 2: local-analysis engines."""

    ENGINES_ROW1 = [
        "EXIF & Hash",
        "Yandex Images",
        "Google Lens",
        "Google Vision",
        "TinEye",
        "Face Analysis",
    ]
    ENGINES_ROW2 = ["ELA", "OCR", "AI Detection", "Steganography", "Geolocation", "Face Match"]
    ENGINES = ENGINES_ROW1 + ENGINES_ROW2

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background: transparent;")
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 6, 12, 6)
        root.setSpacing(4)

        self._tiles: dict[str, _EngineTile] = {}
        for row_engines in (self.ENGINES_ROW1, self.ENGINES_ROW2):
            row_w = QWidget()
            row_w.setStyleSheet("background: transparent;")
            row_lay = QHBoxLayout(row_w)
            row_lay.setContentsMargins(0, 0, 0, 0)
            row_lay.setSpacing(6)
            for name in row_engines:
                tile = _EngineTile(name)
                tile.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
                self._tiles[name] = tile
                row_lay.addWidget(tile)
            root.addWidget(row_w)

        self.setMaximumHeight(170)

    def set_engine(self, name: str, status: str, msg: str = ""):
        if name in self._tiles:
            self._tiles[name].set_status(status, msg)

    def reset_all(self):
        for t in self._tiles.values():
            t.set_status("pending")


# ── Background Worker ─────────────────────────────────────────────────────────
class _ImageReconWorker(QThread):
    """
    Runs all image analysis engines in parallel (ThreadPoolExecutor).
    Emits signals back to the UI thread for live updates.
    """

    engine_status = pyqtSignal(str, str, str)  # (engine_name, status, msg)
    finding_ready = pyqtSignal(object)  # _FindingData or Finding
    image_info = pyqtSignal(dict)  # EXIF extraction result
    progress = pyqtSignal(str)  # general log line
    finished = pyqtSignal(str)  # completion message
    suspect_created = pyqtSignal(int)  # suspect_id for this image

    def __init__(
        self,
        image_path: str,
        is_url: bool,
        serpapi_key: str = "",
        vision_creds: str = "",
        tineye_key: str = "",
        enable_face: bool = False,
        enable_ela: bool = True,
        enable_ocr: bool = True,
        enable_ai_detection: bool = True,
        enable_stegano: bool = True,
        enable_geo: bool = True,
        enable_face_match: bool = False,
        reference_image: str = "",
        parent=None,
    ):
        super().__init__(parent)
        self._image_path = image_path
        self._is_url = is_url
        self._serpapi_key = serpapi_key
        self._vision_creds = vision_creds
        self._tineye_key = tineye_key
        self._enable_face = enable_face
        self._enable_ela = enable_ela
        self._enable_ocr = enable_ocr
        self._enable_ai = enable_ai_detection
        self._enable_stegano = enable_stegano
        self._enable_geo = enable_geo
        self._enable_face_match = enable_face_match
        self._reference_image = reference_image
        self._stop_flag = False
        self._suspect_id = None
        # Deferred auth failures: collected during parallel engine run,
        # processed after the executor exits (clean QThread context).
        self._deferred_auth_failures: list = []  # [(engine, err, sid, ts), ...]
        # Serialise check-then-insert in _emit_finding to prevent duplicate
        # findings when multiple engine threads write concurrently
        # (mirrors _db_write_lock in core/worker.py)
        self._db_write_lock = threading.Lock()
        # Thread-safe API key recovery state (mirrors core/worker.py pattern)
        self._key_event_lock = threading.Lock()
        self._key_recovery_events: dict = {}
        self._key_recovery_outcomes: dict = {}

    def run(self):
        try:
            self._execute()
        except Exception as e:
            self.progress.emit(f"[!] Worker crashed: {e}")
            self.finished.emit("Analysis failed — see log.")

    def _execute(self):
        from modules.reverse_image import (
            ai_detection_module,
            ela_module,
            exif_extractor,
            face_analysis_module,
            face_match_module,
            geo_module,
            google_lens_module,
            google_vision_module,
            ocr_module,
            stegano_module,
            tineye_module,
            yandex_reverse,
        )

        path = self._image_path
        is_url = self._is_url

        # ── Create Suspect record for this image ──────────────────────────────
        # Always create a NEW suspect so each scan run gets its own history entry,
        # even if the same image/URL is scanned multiple times.
        input_type = "image_url" if is_url else "image"
        input_value = (path[:255]) if not is_url else path[:255]
        try:
            db = SessionLocal()
            try:
                s = Suspect(
                    input_type=input_type,
                    input_value=input_value,
                    created_at=datetime.now(),
                    scan_date=datetime.now(),
                    depth=0,
                )
                db.add(s)
                db.commit()
                db.refresh(s)
                sid = s.id
            finally:
                db.close()
            self._suspect_id = sid
            self.suspect_created.emit(sid)
        except Exception as e:
            self.progress.emit(f"[!] DB: could not create suspect record: {e}")
            self.finished.emit("Analysis failed — could not initialise database record.")
            return

        ts = datetime.now()

        # ── Phase 1: EXIF (always, local, immediate) ──────────────────────────
        self.engine_status.emit("EXIF & Hash", "running", "")
        try:
            if not is_url:
                info = exif_extractor.extract(path)
                self.image_info.emit(info)
                self._emit_exif_findings(info, sid, ts)
                n_fields = sum(
                    1
                    for v in [
                        info.get("gps"),
                        info.get("device"),
                        info.get("timestamp"),
                        info.get("hashes"),
                    ]
                    if v
                )
                self.engine_status.emit(
                    "EXIF & Hash", "done", f"{n_fields} metadata groups extracted"
                )
            else:
                self.engine_status.emit("EXIF & Hash", "skipped", "URL input — EXIF not available")
                self.image_info.emit({})
        except Exception as e:
            self.engine_status.emit("EXIF & Hash", "failed", str(e))

        if self._stop_flag:
            self.finished.emit("Stopped.")
            return

        # Brief rate limit between EXIF phase and parallel engine dispatch
        time.sleep(0.3)

        # ── Phase 2: Parallel engine dispatch ────────────────────────────────
        tasks: dict[str, callable] = {}

        # Yandex — always try (free via Selenium)
        if is_url:
            tasks["Yandex Images"] = lambda: yandex_reverse.search_by_url(
                path, progress_cb=lambda m: self.progress.emit(m)
            )
        else:
            tasks["Yandex Images"] = lambda: yandex_reverse.search_by_file(
                path, progress_cb=lambda m: self.progress.emit(m)
            )

        # Google Lens — requires SerpApi key
        if self._serpapi_key:
            if is_url:
                tasks["Google Lens"] = lambda: google_lens_module.search_by_url(
                    path, self._serpapi_key, lambda m: self.progress.emit(m)
                )
            else:
                tasks["Google Lens"] = lambda: google_lens_module.search_by_file(
                    path, self._serpapi_key, lambda m: self.progress.emit(m)
                )
        else:
            self.engine_status.emit("Google Lens", "skipped", "No SerpApi key")

        # Google Vision — requires credentials
        if not is_url and (self._vision_creds or os.getenv("GOOGLE_VISION_API_KEY")):
            tasks["Google Vision"] = lambda: google_vision_module.analyze(
                path, self._vision_creds, lambda m: self.progress.emit(m)
            )
        else:
            self.engine_status.emit(
                "Google Vision",
                "skipped",
                "No credentials" if not is_url else "URL input — file required",
            )

        # TinEye — always attempt (browser fallback if no key)
        if is_url:
            tasks["TinEye"] = lambda: tineye_module.search_by_url(
                path, self._tineye_key, lambda m: self.progress.emit(m)
            )
        else:
            tasks["TinEye"] = lambda: tineye_module.search_by_file(
                path, self._tineye_key, lambda m: self.progress.emit(m)
            )

        # Face Analysis — optional, requires deepface; only works on local files
        if not is_url and self._enable_face:
            tasks["Face Analysis"] = lambda: face_analysis_module.analyze(
                path, lambda m: self.progress.emit(m)
            )
        elif not self._enable_face:
            self.engine_status.emit("Face Analysis", "skipped", "Disabled in settings")
        else:
            # is_url=True and face enabled — can't run on remote URL
            self.engine_status.emit("Face Analysis", "skipped", "URL input — local file required")

        # ── New local-analysis engines (local file only) ──────────────────────

        # ELA — Error Level Analysis (local file only; JPEG most accurate)
        if not is_url and self._enable_ela:
            tasks["ELA"] = lambda: ela_module.analyze(path, lambda m: self.progress.emit(m))
        elif not self._enable_ela:
            self.engine_status.emit("ELA", "skipped", "Disabled in settings")
        else:
            self.engine_status.emit("ELA", "skipped", "URL input — local file required")

        # OCR — text extraction
        if not is_url and self._enable_ocr:
            tasks["OCR"] = lambda: ocr_module.extract(path, lambda m: self.progress.emit(m))
        elif not self._enable_ocr:
            self.engine_status.emit("OCR", "skipped", "Disabled in settings")
        else:
            self.engine_status.emit("OCR", "skipped", "URL input — local file required")

        # AI Detection — heuristic analysis
        if not is_url and self._enable_ai:
            tasks["AI Detection"] = lambda: ai_detection_module.analyze(
                path, lambda m: self.progress.emit(m)
            )
        elif not self._enable_ai:
            self.engine_status.emit("AI Detection", "skipped", "Disabled in settings")
        else:
            self.engine_status.emit("AI Detection", "skipped", "URL input — local file required")

        # Steganography detection
        if not is_url and self._enable_stegano:
            tasks["Steganography"] = lambda: stegano_module.analyze(
                path, lambda m: self.progress.emit(m)
            )
        elif not self._enable_stegano:
            self.engine_status.emit("Steganography", "skipped", "Disabled in settings")
        else:
            self.engine_status.emit("Steganography", "skipped", "URL input — local file required")

        # Geolocation (EXIF GPS + GeoCLIP visual fallback)
        if not is_url and self._enable_geo:
            tasks["Geolocation"] = lambda: geo_module.analyze(path, lambda m: self.progress.emit(m))
        elif not self._enable_geo:
            self.engine_status.emit("Geolocation", "skipped", "Disabled in settings")
        else:
            self.engine_status.emit("Geolocation", "skipped", "URL input — local file required")

        # Face Match — requires a reference image (local file only)
        ref = self._reference_image
        if not is_url and self._enable_face_match and ref and os.path.isfile(ref):
            _ref = ref  # capture for lambda
            tasks["Face Match"] = lambda: face_match_module.match(
                path, _ref, lambda m: self.progress.emit(m)
            )
        elif not self._enable_face_match:
            self.engine_status.emit("Face Match", "skipped", "Disabled in settings")
        elif is_url:
            self.engine_status.emit("Face Match", "skipped", "URL input — local file required")
        elif not ref:
            self.engine_status.emit("Face Match", "skipped", "No reference image provided")
        elif not os.path.isfile(ref):
            self.engine_status.emit("Face Match", "skipped", "Reference image file not found")

        # Mark all active engines as running
        for engine in tasks:
            self.engine_status.emit(engine, "running", "")

        # Run them in parallel (max 5 concurrent; new local engines are lightweight)
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = {executor.submit(fn): name for name, fn in tasks.items()}
            for future in as_completed(futures):
                engine = futures[future]
                if self._stop_flag:
                    break
                try:
                    results = future.result()
                    self._handle_engine_results(engine, results, sid, ts)
                except Exception as e:
                    self.engine_status.emit(engine, "failed", str(e))
                    self.progress.emit(f"[X] {engine}: {e}")

        # ── Deferred auth recovery (all engines done, executor shut down) ───────
        # Now the QThread is in a clean state — BlockingQueuedConnection dialog
        # works properly here without freeze or disappear issues.
        if self._deferred_auth_failures and not self._stop_flag:
            for engine, err, _sid, _ts in self._deferred_auth_failures:
                self.progress.emit(f"[!] {engine}: auth error — prompting for key fix.")
                if self._try_api_recovery_parallel(engine, err) == "retry":
                    self.progress.emit(f"[*] {engine}: retrying with new credentials …")
                    self._retry_engine(engine, _sid, _ts)
            self._deferred_auth_failures.clear()

        # Post-analysis: upgrade findings corroborated by 2+ engines
        if not self._stop_flag:
            self._upgrade_image_confidence(sid)

        self.finished.emit(f"Analysis complete — {datetime.now().strftime('%H:%M:%S')}")

    # ── Finding emission helpers ──────────────────────────────────────────────

    def _emit_finding(
        self,
        ftype: str,
        value: str,
        source_name: str,
        source_url: str = "",
        confidence: str = "low",
        extra_json: dict | None = None,
        suspect_id=None,
        ts=None,
    ):
        fd = _FindingData(ftype, value, source_name, source_url, confidence, extra_json)
        self.finding_ready.emit(fd)
        if suspect_id:
            # _db_write_lock serialises the exists-check + insert inside
            # add_finding() so two parallel engine threads cannot both pass
            # the duplicate check and both insert the same finding.
            with self._db_write_lock:
                try:
                    add_finding(
                        suspect_id,
                        ftype,
                        value,
                        source_url,
                        source_name,
                        confidence,
                        extra_json,
                        ts,
                    )
                except Exception:
                    pass

    def _emit_exif_findings(self, info: dict, sid, ts):
        from modules.reverse_image.exif_extractor import format_summary

        # Full summary finding
        summary = format_summary(info)
        self._emit_finding(
            "image_metadata",
            summary,
            "EXIF",
            confidence="medium",
            extra_json=info.get("basic"),
            suspect_id=sid,
            ts=ts,
        )

        # GPS — separate high-confidence finding
        gps = info.get("gps", {})
        if gps.get("latitude") is not None:
            lat, lon = gps["latitude"], gps["longitude"]
            val = f"{lat:.6f}°, {lon:.6f}°"
            if gps.get("altitude_m") is not None:
                val += f"  |  Altitude: {gps['altitude_m']} m"
            if gps.get("gps_timestamp"):
                val += f"  |  GPS Time: {gps['gps_timestamp']}"
            self._emit_finding(
                "image_exif_gps",
                val,
                "EXIF",
                source_url=gps.get("map_url", ""),
                confidence="high",
                extra_json=gps,
                suspect_id=sid,
                ts=ts,
            )

        # Device / camera
        dev = info.get("device", {})
        if dev:
            parts = [dev.get("Make", ""), dev.get("Model", "")]
            cam = " ".join(p for p in parts if p).strip()
            if cam:
                extras = {k: v for k, v in dev.items() if k not in ("Make", "Model") and v}
                self._emit_finding(
                    "image_exif_device",
                    cam,
                    "EXIF",
                    confidence="high",
                    extra_json=extras,
                    suspect_id=sid,
                    ts=ts,
                )

        # Timestamp
        tss = info.get("timestamp", {})
        if tss.get("DateTimeOriginal"):
            self._emit_finding(
                "image_exif_timestamp",
                tss["DateTimeOriginal"],
                "EXIF",
                confidence="high",
                extra_json=tss,
                suspect_id=sid,
                ts=ts,
            )

        # Perceptual hash
        h = info.get("hashes", {})
        if h.get("phash"):
            val = f"pHash: {h['phash']}  |  dHash: {h.get('dhash', 'n/a')}  |  aHash: {h.get('average_hash', 'n/a')}"
            self._emit_finding(
                "image_hash",
                val,
                "Image Hash",
                confidence="medium",
                extra_json=h,
                suspect_id=sid,
                ts=ts,
            )

    # ── API Key Recovery (mirrors core/worker.py _try_api_recovery_parallel) ──

    def _try_api_recovery_parallel(self, engine: str, reason: str) -> str:
        """Thread-safe API key recovery for image engines.

        Guarantees exactly ONE dialog per unique key even when multiple engines
        fail auth simultaneously.  First thread shows the popup; subsequent threads
        for the same key wait on a threading.Event, then read the shared outcome.
        """
        from core.worker import API_KEY_REGISTRY, _request_api_key

        # Map engine tile name → registry key name
        _REGISTRY_NAME = {
            "Google Lens": "Google Lens (SerpApi)",
            "Google Vision": "Google Vision",
            "TinEye": "TinEye",
            "Yandex Images": "Yandex Images (SerpApi)",
        }
        registry_name = _REGISTRY_NAME.get(engine, engine)
        reg = API_KEY_REGISTRY.get(registry_name, [])
        if not reg:
            return "skip"

        primary_attr = reg[0][3]  # settings_attr of first key entry

        with self._key_event_lock:
            if primary_attr in self._key_recovery_events:
                event = self._key_recovery_events[primary_attr]
                is_first = False
            else:
                event = threading.Event()
                self._key_recovery_events[primary_attr] = event
                is_first = True

        if is_first:
            action = _request_api_key(registry_name, reason)
            if action == "retry":
                _REINIT_MAP = {
                    "Google Lens (SerpApi)": "modules.reverse_image.google_lens_module",
                    "Google Vision": "modules.reverse_image.google_vision_module",
                    "TinEye": "modules.reverse_image.tineye_module",
                    "Yandex Images (SerpApi)": "modules.reverse_image.yandex_reverse",
                }
                mod_path = _REINIT_MAP.get(registry_name)
                if mod_path:
                    try:
                        mod = importlib.import_module(mod_path)
                        if hasattr(mod, "reinit"):
                            mod.reinit()
                    except Exception as e:
                        self.progress.emit(f"[!] reinit failed for {engine}: {e}")
                        action = "skip"
            try:
                self._key_recovery_outcomes[primary_attr] = action
            finally:
                event.set()  # always fire — waiting threads must not hang
            return action
        else:
            event.wait(timeout=300)  # 5-minute safety timeout
            return self._key_recovery_outcomes.get(primary_attr, "skip")

    def _retry_engine(self, engine: str, sid, ts) -> bool:
        """Reload credentials from config and re-run a single engine synchronously.
        Returns True if the retry was attempted (success or failure), False if unknown engine.
        """
        from config import settings as _s
        from config.settings import reload_settings

        reload_settings()

        # Reload keys into worker state
        self._serpapi_key = getattr(_s, "SERPAPI_API_KEY", "") or ""
        self._vision_creds = getattr(_s, "GOOGLE_VISION_CREDENTIALS_PATH", "") or ""
        self._tineye_key = getattr(_s, "TINEYE_API_KEY", "") or ""

        try:
            from modules.reverse_image import (
                google_lens_module,
                google_vision_module,
                tineye_module,
                yandex_reverse,
            )

            path = self._image_path
            is_url = self._is_url

            if engine == "Google Lens":
                if not self._serpapi_key:
                    self.engine_status.emit(
                        engine, "skipped", "SerpApi key still missing after recovery"
                    )
                    return True
                fn = (
                    google_lens_module.search_by_url
                    if is_url
                    else google_lens_module.search_by_file
                )
                results = fn(path, self._serpapi_key, lambda m: self.progress.emit(m))

            elif engine == "Google Vision":
                if not (self._vision_creds or os.getenv("GOOGLE_VISION_API_KEY")):
                    self.engine_status.emit(
                        engine, "skipped", "Credentials still missing after recovery"
                    )
                    return True
                results = google_vision_module.analyze(
                    path, self._vision_creds, lambda m: self.progress.emit(m)
                )

            elif engine == "TinEye":
                fn = tineye_module.search_by_url if is_url else tineye_module.search_by_file
                results = fn(path, self._tineye_key, lambda m: self.progress.emit(m))

            elif engine == "Yandex Images":
                if not self._serpapi_key:
                    self.engine_status.emit(
                        engine, "skipped", "SerpApi key still missing after recovery"
                    )
                    return True
                fn = yandex_reverse.search_by_url if is_url else yandex_reverse.search_by_file
                results = fn(path, progress_cb=lambda m: self.progress.emit(m))

            else:
                return False

            self._handle_engine_results(engine, results, sid, ts, _from_retry=True)
            return True

        except Exception as e:
            self.engine_status.emit(engine, "failed", str(e))
            self.progress.emit(f"[X] {engine} retry failed: {e}")
            return True

    # ── Corroboration upgrade ─────────────────────────────────────────────────

    def _upgrade_image_confidence(self, suspect_id: int) -> None:
        """Post-analysis pass: findings confirmed by 2+ independent engines
        are upgraded to confidence='high', mirroring the main worker's
        _upgrade_corroborated_confidence() pattern.
        """
        # These must match the actual "type" values stored by each engine module
        # (from item.get("type", ftype_base) — ftype_base is never stored because
        # all modules always include an explicit "type" key in their result dicts)
        _CORROBORATE_TYPES = {
            # Yandex: exact, site, visually similar
            "exact",
            "site_match",
            "similar",
            # Google Lens: knowledge graph, visual/exact matches, image sources
            "knowledge_graph",
            "visual_match",
            "exact_match",
            "image_source",
            # TinEye: match rows
            "tineye_match",
            # Google Vision: web detection
            "web_entity",
            "web_page_match",
            "full_image_match",
            # New local engines
            "geo_coordinates",
            "geo_address",
            "geo_place",
            "geo_visual",
            "ocr_email",
            "ocr_url",
            "ocr_phone",
            "face_match_positive",
            "face_match_negative",
        }
        try:
            with SessionLocal() as db:
                findings = (
                    db.query(Finding)
                    .filter(
                        Finding.suspect_id == suspect_id,
                        Finding.type.in_(_CORROBORATE_TYPES),
                    )
                    .all()
                )

                # Group by normalised value → set of distinct source_names
                groups: dict[str, set] = {}
                id_map: dict[str, list[int]] = {}
                for f in findings:
                    norm = (f.value or "").strip().lower()[:200]
                    groups.setdefault(norm, set()).add(f.source_name or "")
                    id_map.setdefault(norm, []).append(f.id)

                upgrade_ids: list[int] = []
                for norm, sources in groups.items():
                    real = {s for s in sources if s}
                    if len(real) >= 2:
                        upgrade_ids.extend(id_map[norm])

                if upgrade_ids:
                    db.query(Finding).filter(
                        Finding.id.in_(upgrade_ids),
                        Finding.confidence != "high",
                    ).update({"confidence": "high"}, synchronize_session=False)
                    db.commit()
                    self.progress.emit(
                        f"[+] {len(upgrade_ids)} finding(s) upgraded to high confidence "
                        f"(corroborated by 2+ engines)"
                    )
        except Exception as e:
            self.progress.emit(f"[!] Corroboration upgrade skipped: {e}")

    # ── Engine result processing ──────────────────────────────────────────────

    def _handle_engine_results(
        self, engine: str, results: list[dict], sid, ts, _from_retry: bool = False
    ):
        if not results:
            self.engine_status.emit(engine, "not_found", "No results")
            return

        # Check for hard error
        if len(results) == 1 and results[0].get("error"):
            err = results[0]["error"]

            # Detect auth-related errors via explicit sentinel key from the
            # module (mirrors the _*_auth_error sentinel pattern in core/worker.py).
            is_auth_err = results[0].get("_auth_error", False)

            if (
                is_auth_err
                and not _from_retry
                and engine in ("Google Lens", "Google Vision", "TinEye", "Yandex Images")
            ):
                # Defer recovery until after the executor exits — showing a
                # BlockingQueuedConnection dialog from inside as_completed()
                # causes freeze/disappear. We'll handle it cleanly on the
                # QThread once all engines have finished.
                self.engine_status.emit(
                    engine, "api_error", "Auth failed — will prompt after engines finish"
                )
                self._deferred_auth_failures.append((engine, err, sid, ts))
                return

            self.engine_status.emit(engine, "api_error", err[:120])
            self._emit_finding(
                "image_engine_error",
                err,
                engine,
                confidence="low",
                extra_json={"engine": engine},
                suspect_id=sid,
                ts=ts,
            )
            return

        # Map engine → finding type and source_name
        type_map = {
            "Yandex Images": "image_reverse_match",
            "Google Lens": "image_visual_match",
            "Google Vision": "image_web_entity",
            "TinEye": "image_tineye_match",
            "Face Analysis": "image_face_attribute",
            "ELA": "image_ela_analysis",
            "OCR": "image_ocr_text",
            "AI Detection": "image_ai_detection",
            "Steganography": "image_stegano",
            "Geolocation": "image_geolocation",
            "Face Match": "image_face_match",
        }
        ftype_base = type_map.get(engine, "image_match")

        good = 0
        for item in results:
            if item.get("error") or item.get("info"):
                continue
            ftype = item.get("type", ftype_base)
            # Build display value
            title = item.get("title") or item.get("value") or item.get("summary") or ""
            url = item.get("url", "")
            conf = item.get("confidence", "low")

            if not title and not url:
                continue

            display = title or url
            if url and title and url != title:
                display = f"{title}  →  {url}"

            # Engine-specific display overrides
            if engine == "Face Analysis":
                display = item.get("summary", title)
                ftype = "image_face_attribute"
            elif engine in (
                "ELA",
                "OCR",
                "AI Detection",
                "Steganography",
                "Geolocation",
                "Face Match",
            ):
                # These modules set explicit "type" and "value" keys — use as-is
                display = item.get("value", title)
                ftype = item.get("type", type_map.get(engine, "image_analysis"))

            self._emit_finding(
                ftype, display[:600], engine, url, conf, extra_json=item, suspect_id=sid, ts=ts
            )
            good += 1

        msg = f"{good} result{'s' if good != 1 else ''} found"
        self.engine_status.emit(engine, "done" if good else "not_found", msg)


# ── Info Panel Rows ───────────────────────────────────────────────────────────
def _info_row(label: str, value: str, accent: str = SKY) -> QWidget:
    w = QWidget()
    w.setStyleSheet("background: transparent;")
    row = QHBoxLayout(w)
    row.setContentsMargins(0, 2, 0, 2)
    row.setSpacing(8)
    lbl = QLabel(label + ":")
    lbl.setFixedWidth(110)
    lbl.setStyleSheet(
        f"color: {T3}; font-size: 12px; font-weight: 700; font-family: Consolas; background: transparent;"
    )
    row.addWidget(lbl)
    val = QLabel(value)
    val.setWordWrap(True)
    val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    val.setStyleSheet(
        f"color: {T1}; font-size: 12px; font-weight: 900; font-family: Consolas; background: transparent;"
    )
    row.addWidget(val, 1)
    return w


# ── Section Header ────────────────────────────────────────────────────────────
def _section_header(title: str, accent: str = TEAL) -> QLabel:
    lbl = QLabel(title.upper())
    lbl.setStyleSheet(
        f"color: {accent}; font-size: 15px; font-weight: 900; letter-spacing: 2px; "
        f"font-family: Consolas; background: transparent; padding-bottom: 4px;"
    )
    return lbl


# ── Scroll area helper ────────────────────────────────────────────────────────
def _make_scroll() -> tuple[QScrollArea, QVBoxLayout]:
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setStyleSheet("QScrollArea { border: none; background: #E0DCD1; }")
    container = QWidget()
    container.setStyleSheet("background: #E0DCD1;")
    lay = QVBoxLayout(container)
    lay.setContentsMargins(12, 8, 12, 8)
    lay.setSpacing(8)
    lay.addStretch()
    scroll.setWidget(container)
    return scroll, lay


# ── Tab bar with embedded scrollbar (mirrors main_window.py) ─────────────────
class _TabBarWithScroll(QTabBar):
    """QTabBar with a 3-D purple horizontal scrollbar embedded at its bottom."""

    _SB_H = 14
    _SMOOTH = 20

    _SB_STYLE = (
        f"QScrollBar:horizontal {{"
        f"  background: {_lighter(PANEL, 0.15)}; height: 14px; border-radius: 6px;"
        f"  border-top: 2px solid {_lighter(PANEL, 0.35)}; border-left: 2px solid {_lighter(PANEL, 0.30)};"
        f"  border-bottom: 2px solid {_darker(PANEL, 0.28)}; border-right: 2px solid {_darker(PANEL, 0.22)};"
        f"  margin: 0px; }}"
        f"QScrollBar::handle:horizontal {{"
        f"  background: qlineargradient(x1:0,y1:0,x2:0,y2:1,"
        f"    stop:0.00 {_lighter(INDIGO, 0.38)}, stop:0.40 {INDIGO}, stop:1.00 {_darker(INDIGO, 0.32)});"
        f"  border-radius: 5px; min-width: 48px;"
        f"  border-top: 2px solid {_lighter(INDIGO, 0.62)}; border-left: 2px solid {_lighter(INDIGO, 0.55)};"
        f"  border-bottom: 2px solid {_darker(INDIGO, 0.40)}; border-right: 2px solid {_darker(INDIGO, 0.34)}; }}"
        f"QScrollBar::handle:horizontal:hover {{"
        f"  background: qlineargradient(x1:0,y1:0,x2:0,y2:1,"
        f"    stop:0.00 {_lighter(INDIGO, 0.55)}, stop:0.45 {_lighter(INDIGO, 0.18)}, stop:1.00 {_darker(INDIGO, 0.22)}); }}"
        f"QScrollBar::handle:horizontal:pressed {{"
        f"  background: qlineargradient(x1:0,y1:0,x2:0,y2:1,"
        f"    stop:0.00 {_darker(INDIGO, 0.32)}, stop:0.55 {INDIGO}, stop:1.00 {_lighter(INDIGO, 0.38)});"
        f"  border-top: 2px solid {_darker(INDIGO, 0.40)}; border-left: 2px solid {_darker(INDIGO, 0.34)};"
        f"  border-bottom: 2px solid {_lighter(INDIGO, 0.62)}; border-right: 2px solid {_lighter(INDIGO, 0.55)}; }}"
        f"QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal"
        f"  {{ width:0; height:0; background:transparent; border:none; }}"
        f"QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{ background:transparent; }}"
    )

    def __init__(self, parent=None):
        super().__init__(parent)
        self._sb = QScrollBar(Qt.Orientation.Horizontal, self)
        self._sb.setSingleStep(1)
        self._sb.setPageStep(self._SMOOTH * 2)
        self._sb.setFixedHeight(self._SB_H)
        self._sb.setStyleSheet(self._SB_STYLE)
        self._sb.hide()
        self._sb.valueChanged.connect(self._on_sb_changed)
        self._syncing = False

    def sizeHint(self):
        sh = super().sizeHint()
        return QSize(sh.width(), sh.height() + self._SB_H)

    def minimumSizeHint(self):
        sh = super().minimumSizeHint()
        return QSize(sh.width(), sh.height() + self._SB_H)

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._reposition_sb()
        self._update_sb()

    def tabLayoutChange(self):
        super().tabLayoutChange()
        self._update_sb()

    def _reposition_sb(self):
        base_h = super().sizeHint().height()
        self._sb.setGeometry(0, base_h, self.width(), self._SB_H)

    def _update_sb(self):
        n = self.count()
        if n == 0:
            self._sb.hide()
            return
        total_w = sum(self.tabRect(i).width() for i in range(n))
        if total_w > self.width():
            self._sb.setRange(0, (n - 1) * self._SMOOTH)
            self._sb.setPageStep(self._SMOOTH * 2)
            self._sb.setSingleStep(1)
            self._sb.show()
        else:
            self._sb.setValue(0)
            self._sb.hide()

    def _on_sb_changed(self, value: int):
        if self._syncing:
            return
        self._syncing = True
        tab_idx = round(value / self._SMOOTH)
        tw = self.parent()
        if tw is not None and hasattr(tw, "setCurrentIndex"):
            tw.setCurrentIndex(tab_idx)
        self._syncing = False

    def sync_from_tab_widget(self, index: int):
        if self._syncing:
            return
        self._syncing = True
        self._sb.setValue(index * self._SMOOTH)
        self._syncing = False


# ── Conclusion widget — All Findings tab ──────────────────────────────────────
class _ImgConclusionWidget(QFrame):
    """Styled summary card at the top of the All Findings tab."""

    _COLOR_MAP = {"green": "#4A6A4E", "amber": AMBER, "red": RED, "neutral": T1}

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("img_conclusion_card")
        self.setStyleSheet(f"""
            QFrame#img_conclusion_card {{
                background: {CARD};
                border-top: 4px solid {_lighter(TEAL, 0.72)};
                border-left: 6px solid {TEAL};
                border-bottom: 4px solid {_darker(TEAL, 0.52)};
                border-right: 4px solid {_darker(TEAL, 0.44)};
                border-radius: 14px; margin-bottom: 10px;
            }}
        """)
        _shadow(self, blur=32, offset=8, alpha=140)
        self._lay = QVBoxLayout(self)
        self._lay.setContentsMargins(18, 14, 18, 14)
        self._lay.setSpacing(6)

        hdr = QLabel("CONCLUSION")
        hdr.setStyleSheet(
            f"color: {T1}; font-size: 15px; font-weight: 900; letter-spacing: 3px;"
            f" background: transparent; border: none; padding-bottom: 4px;"
        )
        self._lay.addWidget(hdr)

        sep = QFrame()
        sep.setFixedHeight(2)
        sep.setStyleSheet(f"background: {_lighter(TEAL, 0.55)}; border: none; border-radius: 1px;")
        self._lay.addWidget(sep)

        # Placeholder line shown while scan runs
        self._placeholder = QLabel("Scan in progress…")
        self._placeholder.setStyleSheet(
            f"color: {T3}; font-size: 13px; font-weight: 600;"
            f" font-family: Consolas; background: transparent; border: none; padding: 2px 0px;"
        )
        self._lay.addWidget(self._placeholder)

    def set_lines(self, lines: list):
        """Replace body lines with final summary. lines = [(text, color_key), ...]"""
        # Remove everything after the separator (items 2+)
        while self._lay.count() > 2:
            item = self._lay.takeAt(2)
            if item.widget():
                item.widget().deleteLater()
        for text, color_key in lines:
            color = self._COLOR_MAP.get(color_key, T1)
            lbl = QLabel(text)
            lbl.setWordWrap(True)
            weight = "800" if color_key in ("red", "amber") else "600"
            lbl.setStyleSheet(
                f"color: {color}; font-size: 14px; font-weight: {weight};"
                f" font-family: Consolas; background: transparent; border: none; padding: 2px 0px;"
            )
            self._lay.addWidget(lbl)


# ── Per-engine tab summary card ───────────────────────────────────────────────
class _EngineTabSummary(QFrame):
    """Summary card at the top of each per-engine results tab."""

    def __init__(self, engine_name: str, accent_color: str, parent=None):
        super().__init__(parent)
        self.setObjectName("engine_tab_summary")
        self.setStyleSheet(f"""
            QFrame#engine_tab_summary {{
                background: {CARD};
                border-top: 4px solid {_lighter(accent_color, 0.72)};
                border-left: 6px solid {accent_color};
                border-bottom: 4px solid {_darker(accent_color, 0.52)};
                border-right: 4px solid {_darker(accent_color, 0.44)};
                border-radius: 14px; margin-bottom: 10px;
            }}
        """)
        _shadow(self, blur=32, offset=8, alpha=140)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 14, 18, 14)
        lay.setSpacing(5)

        hdr = QLabel(engine_name.upper())
        hdr.setStyleSheet(
            f"color: {T1}; font-size: 14px; font-weight: 900; letter-spacing: 2px;"
            f" background: transparent; border: none; padding-bottom: 4px;"
        )
        lay.addWidget(hdr)

        sep = QFrame()
        sep.setFixedHeight(2)
        sep.setStyleSheet(
            f"background: {_lighter(accent_color, 0.55)}; border: none; border-radius: 1px;"
        )
        lay.addWidget(sep)

        self._count_lbl = QLabel("Scanning…")
        self._count_lbl.setStyleSheet(
            f"color: {T3}; font-size: 13px; font-weight: 600;"
            f" font-family: Consolas; background: transparent; border: none; padding: 1px 0px;"
        )
        lay.addWidget(self._count_lbl)

    def set_count(self, count: int, status: str = "done"):
        _colors = {"done": "#4A6A4E", "api_error": AMBER, "not_found": T3, "failed": RED}
        color = _colors.get(status, T2)
        noun = "result" if count == 1 else "results"
        msg = f"{count} {noun} found." if status == "done" else f"{count} {noun}."
        self._count_lbl.setStyleSheet(
            f"color: {color}; font-size: 13px; font-weight: 600;"
            f" font-family: Consolas; background: transparent; border: none; padding: 1px 0px;"
        )
        self._count_lbl.setText(msg)


# ── Main Page Widget ──────────────────────────────────────────────────────────
class ImageReconPage(QWidget):
    """
    Full Reverse Image Reconnaissance page.
    Plugs into main_window._stack like ScanPage, HistoryPage, etc.
    """

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet(f"background: {BG};")
        self._current_image: str = ""
        self._is_url: bool = False
        self._reference_image: str = ""  # for Face Match engine
        self._worker: _ImageReconWorker | None = None
        self._suspect_id: int | None = None
        self._browser_links: dict = {}
        # Tab + results state (initialised by _setup_ui / _clear_results)
        self._engine_tabs: dict = {}  # engine_name → (scroll, lay, summary, count)
        self._all_findings_count: int = 0
        self._conclusion: _ImgConclusionWidget | None = None
        self._all_findings_lay = None  # set by _clear_results / _setup_ui
        self._setup_ui()

    # ── UI construction ───────────────────────────────────────────────────────

    def _setup_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        _splitter_css = f"""
            QSplitter::handle {{
                background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                    stop:0 {_lighter(BORDER, 0.45)},
                    stop:0.5 {BORDER},
                    stop:1 {_darker(BORDER, 0.35)});
                border-top: 2px solid {_lighter(BORDER, 0.60)};
                border-bottom: 2px solid {_darker(BORDER, 0.45)};
                image: url(none); margin: 0px 4px; border-radius: 4px;
            }}
            QSplitter::handle:hover {{
                background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                    stop:0 {_lighter(PANEL, 0.50)},
                    stop:0.5 {PANEL},
                    stop:1 {_darker(PANEL, 0.35)});
                border-top: 2px solid {_lighter(PANEL, 0.65)};
                border-bottom: 2px solid {_darker(PANEL, 0.45)};
            }}
            QSplitter::handle:pressed {{
                background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                    stop:0 {_darker(PANEL, 0.35)},
                    stop:0.5 {PANEL},
                    stop:1 {_lighter(PANEL, 0.50)});
                border-top: 2px solid {_darker(PANEL, 0.45)};
                border-bottom: 2px solid {_lighter(PANEL, 0.65)};
            }}
        """

        # ── Splitter: top pane (all controls) + bottom pane (results tabs) ────
        self._splitter = QSplitter(Qt.Orientation.Vertical)
        self._splitter.setHandleWidth(6)
        self._splitter.setOpaqueResize(True)
        self._splitter.setStyleSheet(_splitter_css)

        # Splitter top pane — input panels + engine bar + progress + browser + status
        _top_pane = QWidget()
        _top_pane.setMinimumHeight(0)
        _top_pane.setMaximumHeight(680)
        _top_pane.setStyleSheet(f"background: {BG};")
        _tp_lay = QVBoxLayout(_top_pane)
        _tp_lay.setContentsMargins(0, 0, 0, 0)
        _tp_lay.setSpacing(0)

        # Input + info panels — wrapped in a scroll area so the top pane can
        # shrink freely when the splitter is dragged up
        _panels = QWidget()
        _panels.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        _panels.setStyleSheet(f"background: {BG};")
        _panels_lay = QHBoxLayout(_panels)
        _panels_lay.setContentsMargins(14, 12, 14, 8)
        _panels_lay.setSpacing(14)
        _panels_lay.addWidget(self._make_input_panel(), 2)
        _panels_lay.addWidget(self._make_info_panel(), 3)

        _panels_scroll = QScrollArea()
        _panels_scroll.setMinimumHeight(0)
        _panels_scroll.setWidgetResizable(True)
        _panels_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        _panels_scroll.setStyleSheet("QScrollArea { border: none; background: transparent; }")
        _panels_scroll.setWidget(_panels)
        _tp_lay.addWidget(_panels_scroll, 1)

        # Engine status bar
        self._engine_bar = _ImageEngineStatusBar()
        _tp_lay.addWidget(self._engine_bar)

        # Progress bar
        self._progress = QProgressBar()
        self._progress.setRange(0, 0)
        self._progress.setFixedHeight(9)
        self._progress.setTextVisible(False)
        self._progress.setVisible(False)
        self._progress.setStyleSheet(f"""
            QProgressBar {{
                background: {_darker(HOVER, 0.12)};
                border-top:    3px solid {_darker(HOVER, 0.45)};
                border-left:   2px solid {_darker(HOVER, 0.35)};
                border-bottom: 3px solid {_lighter(HOVER, 0.50)};
                border-right:  2px solid {_lighter(HOVER, 0.40)};
                border-radius: 4px;
            }}
            QProgressBar::chunk {{
                background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                    stop:0 {_lighter(PANEL, 0.35)},
                    stop:0.5 {PANEL},
                    stop:1  {_darker(PANEL, 0.35)});
                border-radius: 4px;
            }}
        """)
        _tp_lay.addWidget(self._progress)

        # Browser links bar
        _tp_lay.addWidget(self._make_browser_bar())

        # Status strip
        self._status_lbl = QLabel("  Load an image or paste a URL to begin.")
        self._status_lbl.setStyleSheet(
            f"background: {SURFACE}; color: #1A1A1A; "
            f"font-size: 13px; font-weight: 900; padding: 6px 14px;"
        )
        _tp_lay.addWidget(self._status_lbl)

        self._splitter.addWidget(_top_pane)

        # Splitter bottom pane — tab widget
        _tab_frame = QFrame()
        _tab_frame.setObjectName("tabWrapper")
        _tab_frame.setStyleSheet(f"""
            QFrame#tabWrapper {{
                background: {BG};
                border-top: 1px solid {BORDER};
            }}
        """)
        _tf_lay = QVBoxLayout(_tab_frame)
        _tf_lay.setContentsMargins(0, 0, 0, 0)
        _tf_lay.setSpacing(0)

        self._tabs = QTabWidget()
        self._tabs.setDocumentMode(True)
        _tab_bar = _TabBarWithScroll()
        self._tabs.setTabBar(_tab_bar)
        self._tabs.setUsesScrollButtons(False)
        self._tabs.tabBar().setExpanding(False)
        self._tabs.currentChanged.connect(_tab_bar.sync_from_tab_widget)
        self._tabs.setStyleSheet(f"""
            QTabWidget::pane {{ background: transparent; border: none; padding: 2px; }}
            QTabWidget > QStackedWidget {{ background: transparent; }}
            QTabWidget > QStackedWidget > QWidget {{ background: transparent; }}
            QTabBar {{ qproperty-drawBase: 0; }}
            QTabBar::tab {{
                background: #889B8B; color: #FFFFFF;
                padding: 10px 22px; margin-right: 2px;
                border-top: 4px solid {_lighter("#889B8B", 0.65)};
                border-left: 4px solid {_lighter("#889B8B", 0.58)};
                border-bottom: none;
                border-right: 4px solid {_darker("#889B8B", 0.52)};
                border-radius: 8px 8px 0 0;
                font-size: 14px; font-weight: 900;
            }}
            QTabBar::tab:selected {{
                background: {CARD}; color: {T1};
                border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
                border-bottom: 4px solid {SKY};
                border-right: 4px solid {_darker(BORDER, 0.48)};
                font-weight: 900;
            }}
            QTabBar::tab:hover:!selected {{
                background: {SKY}; color: #FFFFFF;
                border-top: 4px solid {_lighter(SKY, 0.70)};
                border-left: 4px solid {_lighter(SKY, 0.62)};
                border-right: 4px solid {_darker(SKY, 0.52)};
            }}
            QTabBar QToolButton {{
                max-width:0px; min-width:0px; width:0px;
                max-height:0px; min-height:0px; height:0px;
                padding:0px; margin:0px; border:none; background:transparent;
            }}
        """)
        _tf_lay.addWidget(self._tabs)
        self._splitter.addWidget(_tab_frame)

        self._splitter.setStretchFactor(0, 0)
        self._splitter.setStretchFactor(1, 1)
        self._splitter.setSizes([560, 320])
        self._splitter.setCollapsible(0, True)
        self._splitter.setCollapsible(1, False)
        root.addWidget(self._splitter, 1)

        # Initial "All Findings" tab
        self._all_scroll, self._all_findings_lay = _make_scroll()
        self._conclusion = _ImgConclusionWidget()
        self._all_findings_lay.insertWidget(0, self._conclusion)
        self._tabs.addTab(self._all_scroll, "📋  All Findings")

    def _make_input_panel(self) -> QFrame:
        frame = QFrame()
        frame.setStyleSheet(f"""
            QFrame {{
                background: {CARD};
                border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
                border-bottom: 4px solid {_darker(BORDER, 0.52)};
                border-right: 4px solid {_darker(BORDER, 0.44)};
                border-radius: 14px;
            }}
        """)
        _shadow(frame, blur=20, offset=5, alpha=90)

        lay = QVBoxLayout(frame)
        lay.setContentsMargins(14, 8, 14, 12)
        lay.setSpacing(6)

        lay.addWidget(_section_header("Image Input", TEAL))

        # Drop zone
        self._drop_zone = _DropZone()
        self._drop_zone.file_dropped.connect(self._on_file_dropped)
        lay.addWidget(self._drop_zone, 1)

        # URL row
        url_row = QHBoxLayout()
        url_row.setSpacing(8)
        self._url_input = QLineEdit()
        self._url_input.setPlaceholderText("https://example.com/image.jpg")
        self._url_input.setStyleSheet(f"""
            QLineEdit {{
                background: {BG}; color: {T1};
                border-top: 2px solid {BORDER}; border-left: 2px solid {BORDER};
                border-bottom: 2px solid #FFFFFF; border-right: 2px solid #FFFFFF;
                border-radius: 8px; padding: 7px 10px;
                font-size: 12px; font-weight: 700;
            }}
            QLineEdit:focus {{
                border-top: 2px solid {_darker(PANEL, 0.10)};
                border-left: 2px solid {_darker(PANEL, 0.10)};
                border-bottom: 2px solid {_lighter(PANEL, 0.30)};
                border-right: 2px solid {_lighter(PANEL, 0.30)};
            }}
        """)
        self._url_input.returnPressed.connect(self._on_url_entered)
        url_row.addWidget(self._url_input, 1)

        browse_btn = QPushButton()
        browse_btn.setIcon(qta.icon("fa5s.folder-open", color=ORANGE))
        browse_btn.setIconSize(QSize(14, 14))
        browse_btn.setToolTip("Browse local image file")
        browse_btn.setStyleSheet(_BTN_TOOL_CSS)
        browse_btn.setFixedSize(36, 36)
        browse_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        browse_btn.clicked.connect(self._browse_file)
        url_row.addWidget(browse_btn)

        lay.addLayout(url_row)

        # ── Reference Image (Face Match) ──────────────────────────────────────
        ref_sep = QFrame()
        ref_sep.setFixedHeight(1)
        ref_sep.setStyleSheet(f"background: {_lighter(BORDER, 0.30)}; border: none;")
        lay.addWidget(ref_sep)

        ref_hdr = QLabel("  Reference Face  (for Face Match)")
        ref_hdr.setStyleSheet(
            "color: #E91E8C; font-size: 11px; font-weight: 900; "
            "letter-spacing: 1px; background: transparent; padding: 2px 0px;"
        )
        lay.addWidget(ref_hdr)

        ref_row = QHBoxLayout()
        ref_row.setSpacing(6)

        self._ref_input = QLineEdit()
        self._ref_input.setPlaceholderText("Reference image path (optional — for Face Match only)")
        self._ref_input.setStyleSheet(f"""
            QLineEdit {{
                background: {_lighter("#E91E8C", 0.92)}; color: {T1};
                border-top: 2px solid {_lighter("#E91E8C", 0.55)};
                border-left: 2px solid {_lighter("#E91E8C", 0.55)};
                border-bottom: 2px solid {_lighter("#E91E8C", 0.80)};
                border-right: 2px solid {_lighter("#E91E8C", 0.80)};
                border-radius: 8px; padding: 6px 10px;
                font-size: 11px; font-weight: 700;
            }}
            QLineEdit:focus {{
                border-top: 2px solid #E91E8C; border-left: 2px solid #E91E8C;
                border-bottom: 2px solid {_lighter("#E91E8C", 0.55)};
                border-right: 2px solid {_lighter("#E91E8C", 0.55)};
            }}
        """)
        self._ref_input.textChanged.connect(self._on_ref_changed)
        ref_row.addWidget(self._ref_input, 1)

        ref_browse_btn = QPushButton()
        ref_browse_btn.setIcon(qta.icon("fa5s.user-friends", color="#E91E8C"))
        ref_browse_btn.setIconSize(QSize(13, 13))
        ref_browse_btn.setToolTip("Browse reference face image")
        ref_browse_btn.setStyleSheet(_BTN_TOOL_CSS)
        ref_browse_btn.setFixedSize(32, 32)
        ref_browse_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        ref_browse_btn.clicked.connect(self._browse_reference)
        ref_row.addWidget(ref_browse_btn)

        ref_clear_btn = QPushButton()
        ref_clear_btn.setIcon(qta.icon("fa5s.times", color=T3))
        ref_clear_btn.setIconSize(QSize(11, 11))
        ref_clear_btn.setToolTip("Clear reference image")
        ref_clear_btn.setStyleSheet(_BTN_TOOL_CSS)
        ref_clear_btn.setFixedSize(32, 32)
        ref_clear_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        ref_clear_btn.clicked.connect(self._clear_reference)
        ref_row.addWidget(ref_clear_btn)

        lay.addLayout(ref_row)

        # Analyze + Stop + Clear row
        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        self._analyze_btn = QPushButton("  Analyze Image")
        self._analyze_btn.setIcon(qta.icon("fa5s.search", color="#2A2A2A"))
        self._analyze_btn.setIconSize(QSize(14, 14))
        self._analyze_btn.setStyleSheet(_BTN_SCAN_CSS)
        self._analyze_btn.setMinimumHeight(40)
        self._analyze_btn.setEnabled(False)
        self._analyze_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._analyze_btn.clicked.connect(self._start_analysis)
        btn_row.addWidget(self._analyze_btn, 2)

        self._stop_btn = QPushButton("  Stop")
        self._stop_btn.setIcon(qta.icon("fa5s.stop", color=RED))
        self._stop_btn.setIconSize(QSize(12, 12))
        self._stop_btn.setStyleSheet(_BTN_STOP_CSS)
        self._stop_btn.setMinimumHeight(40)
        self._stop_btn.setEnabled(False)
        self._stop_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._stop_btn.clicked.connect(self._stop_analysis)
        btn_row.addWidget(self._stop_btn, 1)

        self._clear_btn = QPushButton("  Clear")
        self._clear_btn.setIcon(qta.icon("fa5s.times", color=T3))
        self._clear_btn.setIconSize(QSize(12, 12))
        self._clear_btn.setStyleSheet(_BTN_TOOL_CSS)
        self._clear_btn.setMinimumHeight(40)
        self._clear_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._clear_btn.clicked.connect(self._clear_all)
        btn_row.addWidget(self._clear_btn, 1)

        lay.addLayout(btn_row)
        return frame

    def _make_info_panel(self) -> QFrame:
        frame = QFrame()
        frame.setStyleSheet(f"""
            QFrame {{
                background: {CARD};
                border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
                border-bottom: 4px solid {_darker(BORDER, 0.52)};
                border-right: 4px solid {_darker(BORDER, 0.44)};
                border-radius: 14px;
            }}
        """)
        _shadow(frame, blur=20, offset=5, alpha=90)

        lay = QVBoxLayout(frame)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(6)

        lay.addWidget(_section_header("Image Metadata", TEAL))

        sep = QFrame()
        sep.setFixedHeight(2)
        sep.setStyleSheet(f"background: {_lighter(TEAL, 0.55)}; border: none;")
        lay.addWidget(sep)

        # Placeholder rows (updated when image is loaded)
        self._info_widgets: dict[str, QLabel] = {}
        fields = [
            ("Format", "—"),
            ("Dimensions", "—"),
            ("File Size", "—"),
            ("pHash", "—"),
            ("GPS", "—"),
            ("Camera", "—"),
            ("Lens", "—"),
            ("Captured", "—"),
            ("Software", "—"),
        ]
        for label, default in fields:
            row_w = QWidget()
            row_w.setStyleSheet("background: transparent;")
            row_w.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
            row_lay = QHBoxLayout(row_w)
            row_lay.setContentsMargins(0, 2, 0, 2)
            row_lay.setSpacing(8)

            lbl = QLabel(f"{label}:")
            lbl.setFixedWidth(100)
            lbl.setStyleSheet(
                f"color: {T1}; font-size: 13px; font-weight: 900; "
                "font-family: Consolas; background: transparent;"
            )
            row_lay.addWidget(lbl)

            val = QLabel(default)
            val.setWordWrap(True)
            val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            val.setStyleSheet(
                "color: #1A1A1A; font-size: 13px; font-weight: 900; "
                "font-family: Consolas; background: transparent;"
            )
            row_lay.addWidget(val, 1)
            lay.addWidget(row_w)
            self._info_widgets[label] = val

        # GPS map link
        self._map_btn = QPushButton("  Open in Google Maps")
        self._map_btn.setIcon(qta.icon("fa5s.map-marker-alt", color=RED))
        self._map_btn.setIconSize(QSize(12, 12))
        self._map_btn.setStyleSheet(_BTN_TEAL_CSS)
        self._map_btn.setVisible(False)
        self._map_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        lay.addWidget(self._map_btn)

        return frame

    def _make_browser_bar(self) -> QWidget:
        w = QWidget()
        w.setStyleSheet(f"background: {BG};")
        lay = QHBoxLayout(w)
        lay.setContentsMargins(14, 4, 14, 6)
        lay.setSpacing(8)

        lbl = QLabel("Open in browser:")
        lbl.setStyleSheet(
            f"color: {T3}; font-size: 11px; font-weight: 700; background: transparent;"
        )
        lay.addWidget(lbl)

        engines = [
            ("Google Lens", "fa5b.google", "#4285F4"),
            ("Google Images", "fa5s.images", "#EA4335"),
            ("Yandex Images", "fa5s.search", "#FFCC00"),
            ("TinEye", "fa5s.fingerprint", "#FF6B35"),
            ("Bing Visual", "fa5s.microsoft", "#00A4EF"),
        ]
        self._browser_btns: dict[str, QPushButton] = {}
        for label, icon_name, icon_color in engines:
            btn = QPushButton(f"  {label}")
            try:
                btn.setIcon(qta.icon(icon_name, color=icon_color))
            except Exception:
                pass
            btn.setIconSize(QSize(13, 13))
            btn.setStyleSheet(_BTN_TOOL_CSS)
            btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            btn.setEnabled(False)
            btn.clicked.connect(lambda _, lbl=label: self._open_browser(lbl))
            lay.addWidget(btn)
            self._browser_btns[label] = btn

        lay.addStretch()
        return w

    # ── Event handlers ────────────────────────────────────────────────────────

    def _browse_reference(self):
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Reference Face Image",
            os.path.expanduser("~"),
            "Images (*.jpg *.jpeg *.png *.gif *.webp *.bmp *.tiff *.tif)",
        )
        if path:
            self._ref_input.setText(path)
            self._reference_image = path

    def _on_ref_changed(self, text: str):
        self._reference_image = text.strip()
        self._update_face_match_tile()

    def _clear_reference(self):
        self._ref_input.clear()
        self._reference_image = ""
        self._update_face_match_tile()

    def _update_face_match_tile(self):
        """Update Face Match tile to indicate whether reference image is ready."""
        tile = self._engine_bar._tiles.get("Face Match")
        if tile is None:
            return
        if self._reference_image and os.path.isfile(self._reference_image):
            tile.set_status("pending", "")
            tile.setToolTip("Reference image loaded — ready for scan")
        elif self._reference_image:
            tile.set_status("api_error", "Reference file not found")
        else:
            tile.set_status("skipped", "Set a reference image to enable")
            tile.setToolTip("Provide a reference face image to enable Face Match")

    def _browse_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Image",
            os.path.expanduser("~"),
            "Images (*.jpg *.jpeg *.png *.gif *.webp *.bmp *.tiff *.tif *.heic *.heif)",
        )
        if path:
            self._load_local_file(path)

    def _on_file_dropped(self, path: str):
        self._load_local_file(path)

    def _on_url_entered(self):
        url = self._url_input.text().strip()
        if url:
            self._load_url(url)

    def _load_local_file(self, path: str):
        self._current_image = path
        self._is_url = False
        self._url_input.setText(path)
        self._drop_zone.set_thumbnail(path)

        # Immediate lightweight metadata
        self._populate_basic_info(path)
        self._update_browser_links_for_url("")  # local — no URL links
        self._analyze_btn.setEnabled(True)
        self._status_lbl.setText(f"  Loaded: {os.path.basename(path)}")

    def _load_url(self, url: str):
        self._current_image = url
        self._is_url = True
        self._drop_zone.set_url_thumbnail(url)
        self._update_browser_links_for_url(url)
        self._analyze_btn.setEnabled(True)
        self._status_lbl.setText(f"  URL loaded: {url[:80]}")

    def _populate_basic_info(self, path: str):
        """Fill the info panel with basic image data (no EXIF yet — that comes from worker)."""
        try:
            from PIL import Image as PILImage

            img = PILImage.open(path)
            size_kb = os.path.getsize(path) / 1024
            size_str = f"{size_kb:.1f} KB" if size_kb < 1024 else f"{size_kb / 1024:.2f} MB"
            self._set_info("Format", img.format or "Unknown")
            self._set_info("Dimensions", f"{img.width} × {img.height} px")
            self._set_info("File Size", size_str)
        except Exception:
            pass

    def _set_info(self, key: str, value: str):
        if key in self._info_widgets:
            self._info_widgets[key].setText(value[:120])

    def _update_browser_links_for_url(self, image_url: str):
        from modules.reverse_image.browser_links import get_browser_links, get_upload_links

        if image_url:
            self._browser_links = get_browser_links(image_url)
        else:
            self._browser_links = get_upload_links()

        for label, btn in self._browser_btns.items():
            btn.setEnabled(True)
            if image_url:
                tip = self._browser_links.get(label, "")
                btn.setToolTip(tip[:120] if tip else label)
            else:
                btn.setToolTip("Upload your image manually on this site")

    def _open_browser(self, engine_label: str):
        url = self._browser_links.get(engine_label, "")
        if url:
            webbrowser.open(url)

    # ── Analysis ──────────────────────────────────────────────────────────────

    def _start_analysis(self):
        if not self._current_image:
            return

        self._clear_results()
        self._engine_bar.reset_all()
        self._analyze_btn.setEnabled(False)
        self._stop_btn.setEnabled(True)
        self._progress.setVisible(True)
        self._status_lbl.setText("  Analysis running …")

        # Load settings
        from config import settings

        serpapi_key = getattr(settings, "SERPAPI_API_KEY", "")
        vision_creds = getattr(settings, "GOOGLE_VISION_CREDENTIALS_PATH", "")
        tineye_key = getattr(settings, "TINEYE_API_KEY", "")
        enable_face = getattr(settings, "ENABLE_FACE_ANALYSIS", False)
        enable_ela = getattr(settings, "ENABLE_ELA", True)
        enable_ocr = getattr(settings, "ENABLE_OCR", True)
        enable_ai = getattr(settings, "ENABLE_AI_DETECTION", True)
        enable_stegano = getattr(settings, "ENABLE_STEGANO", True)
        enable_geo = getattr(settings, "ENABLE_GEO", True)
        enable_face_match = getattr(settings, "ENABLE_FACE_MATCH", False)

        self._worker = _ImageReconWorker(
            image_path=self._current_image,
            is_url=self._is_url,
            serpapi_key=serpapi_key,
            vision_creds=vision_creds,
            tineye_key=tineye_key,
            enable_face=enable_face,
            enable_ela=enable_ela,
            enable_ocr=enable_ocr,
            enable_ai_detection=enable_ai,
            enable_stegano=enable_stegano,
            enable_geo=enable_geo,
            enable_face_match=enable_face_match,
            reference_image=self._reference_image,
        )
        self._worker.engine_status.connect(self._on_engine_status)
        self._worker.finding_ready.connect(self._on_finding)
        self._worker.image_info.connect(self._on_image_info)
        self._worker.progress.connect(lambda m: self._status_lbl.setText(f"  {m}"))
        self._worker.suspect_created.connect(self._on_suspect_created)
        self._worker.finished.connect(self._on_finished)
        self._worker.start()

    def _stop_analysis(self):
        if self._worker:
            self._worker._stop_flag = True
        self._stop_btn.setEnabled(False)
        self._status_lbl.setText("  Stopping …")

    def _clear_all(self):
        self._stop_analysis()
        # Disconnect ALL worker signals before clearing UI so any queued emissions
        # from the still-running thread don't re-populate the results or corrupt state.
        if self._worker:
            try:
                self._worker.finding_ready.disconnect(self._on_finding)
                self._worker.engine_status.disconnect(self._on_engine_status)
                self._worker.image_info.disconnect(self._on_image_info)
                self._worker.finished.disconnect(self._on_finished)
                self._worker.suspect_created.disconnect(self._on_suspect_created)
                self._worker.progress.disconnect()
            except Exception:
                pass
            self._worker = None
        self._current_image = ""
        self._is_url = False
        self._reference_image = ""
        self._url_input.clear()
        self._ref_input.clear()
        self._drop_zone.clear()
        self._engine_bar.reset_all()
        self._clear_results()
        for key in self._info_widgets:
            self._info_widgets[key].setText("—")
        self._map_btn.setVisible(False)
        self._analyze_btn.setEnabled(False)
        self._stop_btn.setEnabled(False)
        self._progress.setVisible(False)
        self._browser_links = {}
        for btn in self._browser_btns.values():
            btn.setEnabled(False)
        self._status_lbl.setText("  Load an image or paste a URL to begin.")

    def _clear_results(self):
        """Clear all tabs and reset results state for a fresh scan."""
        self._tabs.clear()
        self._engine_tabs = {}
        self._all_findings_count = 0
        self._conclusion = None
        # Re-create All Findings tab with conclusion widget
        self._all_scroll, self._all_findings_lay = _make_scroll()
        self._conclusion = _ImgConclusionWidget()
        self._all_findings_lay.insertWidget(0, self._conclusion)
        self._tabs.addTab(self._all_scroll, "📋  All Findings")

    # ── Signal handlers ───────────────────────────────────────────────────────

    def _on_engine_status(self, engine: str, status: str, msg: str):
        self._engine_bar.set_engine(engine, status, msg)

    def _on_finding(self, fd):
        """Receive one finding — add card to All Findings tab and per-engine tab."""
        try:
            if self._all_findings_lay is None:
                return

            # ── All Findings tab ──────────────────────────────────────────────
            card_all = CyberCard(fd)
            # Insert before the trailing stretch (lay.count()-1 is the stretch)
            self._all_findings_lay.insertWidget(
                max(1, self._all_findings_lay.count() - 1), card_all
            )
            self._all_findings_count += 1
            self._tabs.setTabText(0, f"📋  All Findings ({self._all_findings_count})")

            # ── Per-engine tab ────────────────────────────────────────────────
            engine = fd.source_name or "Other"
            if engine not in self._engine_tabs:
                scroll, lay = _make_scroll()
                _, brand = _ENGINE_META.get(engine, ("fa5s.circle", SKY))
                summary = _EngineTabSummary(engine, brand)
                lay.insertWidget(0, summary)
                self._engine_tabs[engine] = [scroll, lay, summary, 1]
                try:
                    icon_name, color = _ENGINE_META.get(engine, ("fa5s.circle", SKY))
                    self._tabs.addTab(scroll, qta.icon(icon_name, color=color), f"  {engine} (1)")
                except Exception:
                    self._tabs.addTab(scroll, f"  {engine} (1)")
            else:
                entry = self._engine_tabs[engine]
                entry[3] += 1
                count = entry[3]
                scroll = entry[0]
                lay = entry[1]
                for i in range(1, self._tabs.count()):
                    if self._tabs.widget(i) is scroll:
                        self._tabs.setTabText(i, f"  {engine} ({count})")
                        break

            eng_lay = self._engine_tabs[engine][1]
            card_eng = CyberCard(fd)
            eng_lay.insertWidget(max(1, eng_lay.count() - 1), card_eng)

        except Exception:
            pass

    def _on_image_info(self, info: dict):
        """Populate the metadata panel from EXIF extraction results."""
        if not info:
            return

        b = info.get("basic", {})
        if b:
            size_b = b.get("file_size_bytes", 0)
            size_str = (
                f"{size_b / 1024:.1f} KB" if size_b < 1_048_576 else f"{size_b / 1_048_576:.2f} MB"
            )
            self._set_info("Format", b.get("format", "?"))
            self._set_info("Dimensions", f"{b.get('width')} × {b.get('height')} px")
            self._set_info("File Size", size_str)

        h = info.get("hashes", {})
        if h.get("phash"):
            self._set_info("pHash", h["phash"])

        gps = info.get("gps", {})
        if gps.get("latitude") is not None:
            lat, lon = gps["latitude"], gps["longitude"]
            self._set_info("GPS", f"{lat:.5f}°, {lon:.5f}°")
            map_url = gps.get("map_url", "")
            if map_url:
                self._map_btn.setVisible(True)
                try:
                    self._map_btn.clicked.disconnect()
                except RuntimeError:
                    pass  # no connections yet — harmless
                self._map_btn.clicked.connect(lambda _, u=map_url: webbrowser.open(u))

        dev = info.get("device", {})
        cam = f"{dev.get('Make', '')} {dev.get('Model', '')}".strip()
        if cam:
            self._set_info("Camera", cam)
        if dev.get("LensModel"):
            self._set_info("Lens", dev["LensModel"])
        if dev.get("Software"):
            self._set_info("Software", dev["Software"])

        ts = info.get("timestamp", {})
        dt = ts.get("DateTimeOriginal") or ts.get("DateTime") or ""
        if dt:
            self._set_info("Captured", str(dt))

    def _on_suspect_created(self, sid: int):
        self._suspect_id = sid

    def _on_finished(self, msg: str):
        self._status_lbl.setText(f"  {msg}")
        self._progress.setVisible(False)
        self._analyze_btn.setEnabled(True)
        self._stop_btn.setEnabled(False)
        # Update conclusion widget with final summary
        if self._conclusion is not None:
            self._conclusion.set_lines(self._build_conclusion_lines())
        # Update each engine tab summary with final count
        for entry in self._engine_tabs.values():
            entry[2].set_count(entry[3], "done")
        if self._worker:
            self._worker = None

    def load_from_db(self, suspect, findings: list):
        """Restore a previously saved image scan from DB objects into the UI."""
        import os

        from modules.reverse_image import exif_extractor

        self._clear_results()
        self._suspect_id = suspect.id
        # Restore drop-zone label and input field
        self._current_image = suspect.input_value
        self._is_url = suspect.input_type == "image_url"
        if self._is_url:
            self._drop_zone.set_url_thumbnail(suspect.input_value)
            self._url_input.setText(suspect.input_value)
        else:
            self._drop_zone.set_thumbnail(suspect.input_value)
            self._url_input.setText("")
        # Re-populate metadata panel for local files that still exist on disk
        if not self._is_url and os.path.isfile(suspect.input_value):
            try:
                info = exif_extractor.extract(suspect.input_value)
                self._on_image_info(info)
            except Exception:
                pass
        # Re-enable Analyze only if the file still exists on disk (URLs always re-enable)
        can_rerun = self._is_url or os.path.isfile(suspect.input_value)
        self._analyze_btn.setEnabled(can_rerun)
        self._stop_btn.setEnabled(False)
        self._progress.setVisible(False)
        self._status_lbl.setText(
            f"  [ID: {suspect.id}]  Restored: {suspect.input_value} — {len(findings)} findings"
        )
        # Feed each finding through _on_finding via a _FindingData proxy
        for f in findings:
            fd = _FindingData(
                ftype=f.type,
                value=f.value,
                source_name=f.source_name or "",
                source_url=f.source_url or "",
                confidence=f.confidence or "low",
                extra_json=f.extra_json or {},
            )
            self._on_finding(fd)
        # Build conclusion now that all findings are loaded
        if self._conclusion is not None:
            self._conclusion.set_lines(self._build_conclusion_lines())
        for entry in self._engine_tabs.values():
            entry[2].set_count(entry[3], "done")

    def _build_conclusion_lines(self) -> list:
        """Build summary lines for the conclusion widget after scan completes."""
        lines = []
        total = self._all_findings_count
        n_engines = len(self._engine_tabs)
        lines.append(
            (
                f"Analysed image across {n_engines} engine{'s' if n_engines != 1 else ''}.  "
                f"{total} finding{'s' if total != 1 else ''} total.",
                "neutral",
            )
        )
        for engine, entry in self._engine_tabs.items():
            count = entry[3]
            lines.append((f"  {engine}:  {count} result{'s' if count != 1 else ''}.", "neutral"))
        if not self._engine_tabs:
            lines.append(("No results returned by any engine.", "amber"))
        return lines
