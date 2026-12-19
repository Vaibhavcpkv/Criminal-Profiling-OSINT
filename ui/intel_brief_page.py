"""
OSINT Profiler v2.0 — Intel Brief Page
Synthesises raw findings into a scored, ranked intelligence summary.

Palette constants are re-declared locally — never import from main_window.py
(circular import rule enforced by CLAUDE.md).
"""

from __future__ import annotations

import qtawesome as qta
from PyQt6.QtCore import QSize, Qt, pyqtSignal
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QFrame,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

# ── Palette (re-declared locally) ─────────────────────────────────────────────
BG = "#E0DCD1"
PANEL = "#7B68AE"
CARD = "#F5F4F0"
SURFACE = "#97A396"
HOVER = "#D5D0C5"
INDIGO = "#BFAEDF"
GREEN = "#97A396"
AMBER = "#E0AC73"
ORANGE = "#C58C5A"
RED = "#A04848"
PINK = "#C18991"
T1 = "#2A2A2A"
T2 = "#3A3A3A"
T3 = "#606060"
BORDER = "#C5C0B5"
TEAL = "#4A90A4"
VALNUM = "#A8BAC7"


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


def _shadow(widget, blur: int = 20, offset: int = 4, alpha: int = 100):
    eff = QGraphicsDropShadowEffect(widget)
    eff.setBlurRadius(blur)
    eff.setOffset(0, offset)
    eff.setColor(QColor(0, 0, 0, alpha))
    widget.setGraphicsEffect(eff)


# ── Severity / chip colour maps ───────────────────────────────────────────────
_SEV_COLORS = {
    "critical": RED,
    "high": AMBER,
    "medium": ORANGE,
    "low": GREEN,
    "minimal": GREEN,
}

_SEV_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "minimal": "MINIMAL",
}

_RISK_SCORE_COLORS = {
    "Critical": "#E53935",  # vivid red
    "High": "#F4A435",  # vivid amber
    "Medium": "#E07820",  # vivid orange
    "Low": "#4A90A4",  # TEAL — visible on sage green, matches GUI accent
    "Minimal": "#7B68AE",  # PANEL purple — matches GUI theme
}

_CHIP_COLORS = {
    "emails": "#80A1DB",
    "phones": "#98C7A2",
    "names": INDIGO,
    "locations": GREEN,
    "usernames": VALNUM,
}

_CHIP_LABELS = {
    "emails": "Email",
    "phones": "Phone",
    "names": "Name",
    "locations": "Location",
    "usernames": "Username",
}

_CAT_LABELS = {
    "social": "Social",
    "breach": "Breach DBs",
    "darkweb": "Dark Web",
    "infra": "Infrastructure",
    "professional": "Professional",
    "image_recon": "Image Recon",
    "other": "Other",
}


# ── Shared widget helpers ─────────────────────────────────────────────────────


def _section_frame() -> QFrame:
    """Styled card frame used for every content section."""
    f = QFrame()
    f.setObjectName("briefSection")
    f.setStyleSheet(f"""
        QFrame#briefSection {{
            background: {CARD};
            border-radius: 10px;
            border-top:    3px solid {_lighter(CARD, 0.30)};
            border-left:   3px solid {_lighter(CARD, 0.25)};
            border-bottom: 3px solid {_darker(CARD, 0.18)};
            border-right:  3px solid {_darker(CARD, 0.14)};
        }}
    """)
    _shadow(f, blur=18, offset=4, alpha=80)
    return f


def _section_title(text: str) -> QLabel:
    lbl = QLabel(text)
    lbl.setStyleSheet(
        f"color: {T1}; font-size: 12px; font-weight: 900; letter-spacing: 2px; "
        f"background: transparent; border: none; "
        f"border-bottom: 2px solid {_lighter(PANEL, 0.25)}; "
        f"padding-bottom: 6px; margin-bottom: 4px;"
    )
    return lbl


# ── Risk Score Widget ─────────────────────────────────────────────────────────


class _RiskScoreWidget(QWidget):
    """Large numeric score + progress bar + risk level label."""

    def __init__(self, score: int, level: str, parent=None):
        super().__init__(parent)
        color = _RISK_SCORE_COLORS.get(level, ORANGE)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)

        # Shared light-purple pill background — dark black text regardless of risk level
        _SCORE_PILL = (
            f"color: #1A1035; font-weight: 900; "
            f"background: {_lighter(PANEL, 0.62)}; "
            f"border-radius: 6px; "
            f"border-top:    2px solid {_lighter(PANEL, 0.80)}; "
            f"border-left:   2px solid {_lighter(PANEL, 0.75)}; "
            f"border-bottom: 2px solid {_darker(PANEL, 0.20)}; "
            f"border-right:  2px solid {_darker(PANEL, 0.15)};"
        )

        # Big score number
        score_lbl = QLabel(str(score))
        score_lbl.setStyleSheet(
            _SCORE_PILL + "font-size: 40px; font-family: Consolas; padding: 2px 10px;"
        )
        score_lbl.setAlignment(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(score_lbl)

        # Progress bar + level label stacked vertically
        right = QVBoxLayout()
        right.setSpacing(4)
        right.setContentsMargins(0, 4, 0, 4)

        bar = QProgressBar()
        bar.setRange(0, 100)
        bar.setValue(score)
        bar.setTextVisible(False)
        bar.setFixedHeight(10)
        bar.setMinimumWidth(260)
        bar.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        bar.setStyleSheet(f"""
            QProgressBar {{
                background: {_lighter(BG, 0.40)};
                border-radius: 5px;
                border: 1px solid {_darker(BG, 0.08)};
            }}
            QProgressBar::chunk {{
                background: {color};
                border-radius: 5px;
            }}
        """)
        right.addWidget(bar)

        level_lbl = QLabel(f"{level.upper()} RISK")
        level_lbl.setStyleSheet(
            _SCORE_PILL + "font-size: 13px; letter-spacing: 1px; padding: 2px 10px;"
        )
        right.addWidget(level_lbl)
        right.addStretch()

        layout.addLayout(right, stretch=1)


# ── Risk Card ─────────────────────────────────────────────────────────────────


class _RiskCard(QFrame):
    """One entry in the Top Risk Indicators section."""

    def __init__(self, item: dict, parent=None):
        super().__init__(parent)
        sev = item.get("severity", "low")
        color = _SEV_COLORS.get(sev, ORANGE)

        self.setObjectName("riskCard")
        self.setStyleSheet(f"""
            QFrame#riskCard {{
                background: {CARD};
                border-radius: 8px;
                border-left:   5px solid {color};
                border-top:    1px solid {_lighter(CARD, 0.20)};
                border-bottom: 1px solid {_darker(CARD, 0.12)};
                border-right:  1px solid {_darker(CARD, 0.08)};
                margin: 3px 0;
            }}
        """)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 8, 12, 8)
        lay.setSpacing(10)

        # Severity badge
        badge = QLabel(_SEV_LABEL.get(sev, sev.upper()))
        badge.setFixedWidth(72)
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        badge.setStyleSheet(
            f"background: {color}; color: #FFFFFF; font-size: 10px; "
            f"font-weight: 900; border-radius: 4px; padding: 3px 6px; "
            f"letter-spacing: 1px;"
        )
        lay.addWidget(badge)

        # Headline + detail
        content = QVBoxLayout()
        content.setSpacing(2)
        content.setContentsMargins(0, 0, 0, 0)

        headline = QLabel(item.get("headline", ""))
        headline.setStyleSheet(
            f"color: {T1}; font-size: 13px; font-weight: 900; "
            f"background: transparent; border: none;"
        )
        headline.setWordWrap(True)
        content.addWidget(headline)

        detail = QLabel(item.get("detail", ""))
        detail.setStyleSheet(
            f"color: {T2}; font-size: 12px; font-weight: 700; "
            f"background: transparent; border: none;"
        )
        detail.setWordWrap(True)
        content.addWidget(detail)

        lay.addLayout(content, stretch=1)

        # Source badge (right-aligned)
        src_lbl = QLabel(item.get("source", ""))
        src_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        src_lbl.setStyleSheet(
            f"color: {T3}; font-size: 11px; font-weight: 700; "
            f"background: {_lighter(BG, 0.10)}; border-radius: 4px; "
            f"padding: 2px 8px; border: 1px solid {BORDER};"
        )
        src_lbl.setMaximumWidth(140)
        src_lbl.setWordWrap(True)
        lay.addWidget(src_lbl)


# ── Corroboration Row ─────────────────────────────────────────────────────────


class _CorrRow(QFrame):
    """One row in the Cross-Source Corroborations section."""

    def __init__(self, item: dict, parent=None):
        super().__init__(parent)
        self.setObjectName("corrRow")
        self.setStyleSheet(f"""
            QFrame#corrRow {{
                background: {_lighter(CARD, 0.06)};
                border-radius: 6px;
                border-left:   4px solid {INDIGO};
                border-top:    1px solid {_lighter(CARD, 0.15)};
                border-bottom: 1px solid {_darker(CARD, 0.10)};
                border-right:  1px solid {_darker(CARD, 0.06)};
                margin: 2px 0;
            }}
        """)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 7, 12, 7)
        lay.setSpacing(8)

        # Type badge
        type_text = (item.get("finding_type") or "").replace("_", " ").upper()
        type_badge = QLabel(type_text)
        type_badge.setFixedWidth(110)
        type_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        type_badge.setStyleSheet(
            f"background: {INDIGO}; color: {T1}; font-size: 10px; "
            f"font-weight: 900; border-radius: 4px; padding: 2px 7px; "
            f"letter-spacing: 1px;"
        )
        lay.addWidget(type_badge)

        # Value (monospace)
        val_lbl = QLabel(f'"{item.get("value", "")}"')
        val_lbl.setStyleSheet(
            f"color: {T1}; font-size: 12px; font-weight: 900; "
            f"font-family: Consolas; background: transparent; border: none;"
        )
        lay.addWidget(val_lbl, stretch=1)

        # Confirmed-by (right-aligned)
        confirmed_text = "  ·  ".join(item.get("confirmed_by", []))
        conf_lbl = QLabel(f"confirmed by: {confirmed_text}")
        conf_lbl.setStyleSheet(
            f"color: {T3}; font-size: 11px; font-weight: 700; "
            f"background: transparent; border: none;"
        )
        conf_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        lay.addWidget(conf_lbl)


# ── Main Page ─────────────────────────────────────────────────────────────────


class IntelBriefPage(QWidget):
    """Intelligence Brief page — synthesised, scored summary of a completed scan."""

    go_to_full_results = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._setup_ui()

    # ── Layout ────────────────────────────────────────────────────────────────

    def _setup_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # ── Banner ─────────────────────────────────────────────────────────
        self._banner = QFrame()
        self._banner.setObjectName("briefBanner")
        self._banner.setStyleSheet(f"""
            QFrame#briefBanner {{
                background: {SURFACE};
                border-bottom: 2px solid {_darker(SURFACE, 0.25)};
            }}
        """)
        # Single-row banner: [verdict LEFT] [subject CENTRE] [stats RIGHT]
        banner_lay = QHBoxLayout(self._banner)
        banner_lay.setContentsMargins(16, 8, 16, 8)
        banner_lay.setSpacing(0)

        # Shared pill style for all banner labels (dark text on light-purple bg)
        _PILL = (
            f"background: {_lighter(PANEL, 0.62)}; color: #1A1035; "
            f"font-weight: 900; border-radius: 5px; padding: 3px 10px; "
            f"border-top: 2px solid {_lighter(PANEL, 0.80)}; "
            f"border-left: 2px solid {_lighter(PANEL, 0.75)}; "
            f"border-bottom: 2px solid {_darker(PANEL, 0.20)}; "
            f"border-right: 2px solid {_darker(PANEL, 0.15)};"
        )

        # ── LEFT: risk score verdict ────────────────────────────────────────
        self._risk_row = QHBoxLayout()
        self._risk_row.setContentsMargins(0, 0, 0, 0)
        self._risk_row.setSpacing(0)
        banner_lay.addLayout(self._risk_row)  # fixed-width, left-anchored

        # ── CENTRE: target · type · scan date ──────────────────────────────
        banner_lay.addStretch(1)

        centre = QHBoxLayout()
        centre.setSpacing(8)

        self._target_lbl = QLabel("—")
        self._target_lbl.setStyleSheet(_PILL + "font-size: 17px; letter-spacing: 1px;")
        centre.addWidget(self._target_lbl)

        self._type_lbl = QLabel()
        self._type_lbl.setStyleSheet(
            _PILL + "font-size: 14px; font-family: Consolas; letter-spacing: 1px;"
        )
        centre.addWidget(self._type_lbl)

        self._date_lbl = QLabel()
        self._date_lbl.setStyleSheet(_PILL + "font-size: 14px; font-family: Consolas;")
        centre.addWidget(self._date_lbl)

        banner_lay.addLayout(centre)

        banner_lay.addStretch(1)

        # ── RIGHT: findings & sources count ────────────────────────────────
        self._findings_badge = QLabel()
        self._findings_badge.setStyleSheet(_PILL + "font-size: 14px; letter-spacing: 0.5px;")
        banner_lay.addWidget(self._findings_badge)

        root.addWidget(self._banner)

        # ── Scrollable content ─────────────────────────────────────────────
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setStyleSheet(f"QScrollArea {{ background: {BG}; border: none; }}")

        self._content_widget = QWidget()
        self._content_widget.setStyleSheet(f"background: {BG};")
        self._content_layout = QVBoxLayout(self._content_widget)
        self._content_layout.setContentsMargins(20, 20, 20, 20)
        self._content_layout.setSpacing(16)

        # Initial empty state
        self._content_layout.addWidget(self._make_empty_state())
        self._content_layout.addStretch()

        scroll.setWidget(self._content_widget)
        root.addWidget(scroll, stretch=1)
        self._scroll = scroll

    def _make_empty_state(self) -> QWidget:
        w = QWidget()
        w.setStyleSheet("background: transparent;")
        lay = QVBoxLayout(w)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.setSpacing(14)
        lay.setContentsMargins(0, 80, 0, 80)

        icon_lbl = QLabel()
        icon_lbl.setPixmap(qta.icon("fa5s.bolt", color=T3).pixmap(QSize(48, 48)))
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_lbl.setStyleSheet("background: transparent; border: none;")
        lay.addWidget(icon_lbl)

        msg = QLabel("Run a scan to generate an Intelligence Brief")
        msg.setAlignment(Qt.AlignmentFlag.AlignCenter)
        msg.setStyleSheet(
            f"color: {T3}; font-size: 15px; font-weight: 700; "
            f"background: transparent; border: none;"
        )
        lay.addWidget(msg)
        return w

    # ── Public API ────────────────────────────────────────────────────────────

    def clear(self):
        """Reset page to empty state."""
        self._target_lbl.setText("—")
        self._type_lbl.setText("")
        self._date_lbl.setText("")
        self._findings_badge.setText("")
        self._clear_risk_row()
        self._clear_content()
        self._content_layout.insertWidget(0, self._make_empty_state())
        self._content_layout.addStretch()

    def load_brief(self, brief: dict):
        """Populate page from a build_intel_brief() result dict."""
        if not brief:
            return

        # ── Banner ─────────────────────────────────────────────────────────
        target = brief.get("target", "—")
        input_type = brief.get("input_type", "").upper()
        scan_date_raw = brief.get("scan_date", "")
        try:
            from datetime import datetime as _dt

            scan_date = _dt.fromisoformat(scan_date_raw).strftime("%Y-%m-%d  %H:%M")
        except Exception:
            scan_date = scan_date_raw

        fp = brief.get("digital_footprint", {})
        total = fp.get("total_findings", 0)
        sources = fp.get("total_platforms", 0)

        self._target_lbl.setText(f"  {target}")
        self._type_lbl.setText(f"  {input_type}  ")
        self._date_lbl.setText(f"Scan: {scan_date}")
        self._findings_badge.setText(f"  {total} findings  ·  {sources} sources  ")

        # Risk score widget
        self._clear_risk_row()
        risk_w = _RiskScoreWidget(brief.get("risk_score", 0), brief.get("risk_level", "Minimal"))
        self._risk_row.addWidget(risk_w)

        # ── Content sections ───────────────────────────────────────────────
        self._clear_content()

        cluster = brief.get("identity_cluster", {})
        if any(bool(v) for v in cluster.values()):
            self._content_layout.addWidget(self._build_identity_section(cluster))

        self._content_layout.addWidget(self._build_footprint_section(fp))

        top_risks = brief.get("top_risks", [])
        if top_risks:
            self._content_layout.addWidget(self._build_risks_section(top_risks))

        correlations = brief.get("correlations", [])
        if correlations:
            self._content_layout.addWidget(self._build_correlations_section(correlations))

        patterns = brief.get("notable_patterns", [])
        if patterns:
            self._content_layout.addWidget(self._build_patterns_section(patterns))

        self._content_layout.addWidget(self._build_actions_row(brief))
        self._content_layout.addStretch()

        # Scroll to top
        self._scroll.verticalScrollBar().setValue(0)

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _clear_risk_row(self):
        while self._risk_row.count():
            item = self._risk_row.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

    def _clear_content(self):
        while self._content_layout.count():
            item = self._content_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

    # ── Section builders ──────────────────────────────────────────────────────

    def _build_identity_section(self, cluster: dict) -> QWidget:
        frame = _section_frame()
        lay = QVBoxLayout(frame)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(10)
        lay.addWidget(_section_title("CONFIRMED IDENTITY CLUSTER"))

        for key in ("names", "emails", "phones", "usernames", "locations"):
            vals = cluster.get(key, [])
            if not vals:
                continue

            row = QHBoxLayout()
            row.setSpacing(8)
            row.setContentsMargins(0, 0, 0, 0)

            label = QLabel(f"{_CHIP_LABELS.get(key, key.title())}:")
            label.setFixedWidth(80)
            label.setStyleSheet(
                f"color: {T3}; font-size: 12px; font-weight: 900; "
                f"background: transparent; border: none;"
            )
            row.addWidget(label)

            chip_color = _CHIP_COLORS.get(key, VALNUM)
            for v in vals[:8]:
                chip = QLabel(v)
                chip.setStyleSheet(f"""
                    background: {chip_color}; color: {T1}; font-size: 12px;
                    font-weight: 900; border-radius: 10px; padding: 3px 12px;
                    border-top:    2px solid {_lighter(chip_color, 0.40)};
                    border-left:   2px solid {_lighter(chip_color, 0.35)};
                    border-bottom: 2px solid {_darker(chip_color, 0.30)};
                    border-right:  2px solid {_darker(chip_color, 0.25)};
                """)
                row.addWidget(chip)

            if len(vals) > 8:
                more = QLabel(f"+{len(vals) - 8} more")
                more.setStyleSheet(
                    f"color: {T3}; font-size: 11px; font-weight: 700; "
                    f"background: transparent; border: none;"
                )
                row.addWidget(more)

            row.addStretch()
            lay.addLayout(row)

        return frame

    def _build_footprint_section(self, fp: dict) -> QWidget:
        frame = _section_frame()
        lay = QVBoxLayout(frame)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(10)
        lay.addWidget(_section_title("DIGITAL FOOTPRINT"))

        total = fp.get("total_findings", 0)
        platforms = fp.get("total_platforms", 0)
        high_pct = fp.get("high_confidence_pct", 0.0)
        high_c = fp.get("high_confidence_count", 0)
        med_c = fp.get("medium_confidence_count", 0)
        low_c = fp.get("low_confidence_count", 0)

        # Stats tiles
        stats_row = QHBoxLayout()
        stats_row.setSpacing(12)
        for label, value in [
            ("Platforms", str(platforms)),
            ("Total Findings", str(total)),
            ("High Confidence", f"{high_c} ({high_pct}%)"),
            ("Medium", str(med_c)),
            ("Low", str(low_c)),
        ]:
            tile = QWidget()
            tile_lay = QVBoxLayout(tile)
            tile_lay.setSpacing(2)
            tile_lay.setContentsMargins(12, 8, 12, 8)
            tile.setStyleSheet(
                f"background: {_lighter(BG, 0.05)}; border-radius: 6px; border: 1px solid {BORDER};"
            )
            val_lbl = QLabel(value)
            val_lbl.setStyleSheet(
                f"color: {T1}; font-size: 18px; font-weight: 900; "
                f"font-family: Consolas; background: transparent; border: none;"
            )
            val_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            tile_lay.addWidget(val_lbl)
            lbl = QLabel(label)
            lbl.setStyleSheet(
                f"color: {T1}; font-size: 11px; font-weight: 900; "
                f"background: transparent; border: none;"
            )
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            tile_lay.addWidget(lbl)
            stats_row.addWidget(tile)

        stats_row.addStretch()
        lay.addLayout(stats_row)

        # Category chips
        cats = fp.get("categories", {})
        cat_row = QHBoxLayout()
        cat_row.setSpacing(8)
        for cat_key, cat_label in _CAT_LABELS.items():
            sources = cats.get(cat_key, [])
            if not sources:
                continue
            chip = QLabel(f"{cat_label}: {len(sources)}")
            chip.setStyleSheet(f"""
                background: {_lighter(PANEL, 0.20)}; color: {T1};
                font-size: 11px; font-weight: 900; border-radius: 8px;
                padding: 3px 10px;
                border-top:    1px solid {_lighter(PANEL, 0.40)};
                border-bottom: 1px solid {_darker(PANEL, 0.20)};
            """)
            chip.setToolTip(", ".join(sources))
            cat_row.addWidget(chip)
        cat_row.addStretch()
        lay.addLayout(cat_row)

        return frame

    def _build_risks_section(self, top_risks: list) -> QWidget:
        frame = _section_frame()
        lay = QVBoxLayout(frame)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(8)
        lay.addWidget(_section_title("TOP RISK INDICATORS"))
        for item in top_risks:
            lay.addWidget(_RiskCard(item))
        return frame

    def _build_correlations_section(self, correlations: list) -> QWidget:
        frame = _section_frame()
        lay = QVBoxLayout(frame)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(8)
        lay.addWidget(_section_title("CROSS-SOURCE CORROBORATIONS"))

        sub = QLabel("Data points confirmed by 2+ independent sources — highest reliability")
        sub.setStyleSheet(
            f"color: {T3}; font-size: 12px; font-weight: 700; "
            f"background: transparent; border: none; margin-bottom: 4px;"
        )
        lay.addWidget(sub)

        for item in correlations[:12]:
            lay.addWidget(_CorrRow(item))

        if len(correlations) > 12:
            more = QLabel(f"  + {len(correlations) - 12} more corroborations…")
            more.setStyleSheet(
                f"color: {T3}; font-size: 12px; background: transparent; border: none;"
            )
            lay.addWidget(more)

        return frame

    def _build_patterns_section(self, patterns: list) -> QWidget:
        frame = _section_frame()
        lay = QVBoxLayout(frame)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(8)
        lay.addWidget(_section_title("NOTABLE PATTERNS"))

        for p in patterns:
            row = QHBoxLayout()
            row.setSpacing(8)

            dot = QLabel("•")
            dot.setFixedWidth(14)
            dot.setStyleSheet(
                f"color: {PANEL}; font-size: 16px; font-weight: 900; "
                f"background: transparent; border: none;"
            )
            row.addWidget(dot)

            txt = QLabel(p)
            txt.setStyleSheet(
                f"color: {T1}; font-size: 13px; font-weight: 700; "
                f"background: transparent; border: none;"
            )
            txt.setWordWrap(True)
            row.addWidget(txt, stretch=1)
            lay.addLayout(row)

        return frame

    def _build_actions_row(self, brief: dict) -> QWidget:
        w = QWidget()
        w.setStyleSheet("background: transparent;")
        lay = QHBoxLayout(w)
        lay.setContentsMargins(0, 8, 0, 0)
        lay.setSpacing(12)

        total_findings = brief.get("data_quality", {}).get("total_findings", 0)
        shown_in_brief = len(brief.get("top_risks", []))
        not_shown = max(0, total_findings - shown_in_brief)
        if not_shown > 0:
            notice = QLabel(
                f"  {not_shown} findings not shown above — see Full Results for complete data  "
            )
            notice.setStyleSheet(f"""
                background: {_lighter(AMBER, 0.30)}; color: {T1};
                font-size: 12px; font-weight: 700; border-radius: 6px;
                padding: 6px 12px; border: 1px solid {AMBER};
            """)
            lay.addWidget(notice)

        lay.addStretch()

        view_btn = QPushButton("  View Full Results")
        view_btn.setIcon(qta.icon("fa5s.arrow-left", color="#2C2C2C"))
        view_btn.setIconSize(QSize(14, 14))
        view_btn.setStyleSheet(f"""
            QPushButton {{
                background: {PANEL}; color: {T1}; font-size: 13px;
                font-weight: 900; border-radius: 8px; padding: 10px 20px;
                border-top:    3px solid {_lighter(PANEL, 0.50)};
                border-left:   3px solid {_lighter(PANEL, 0.45)};
                border-bottom: 3px solid {_darker(PANEL, 0.45)};
                border-right:  3px solid {_darker(PANEL, 0.40)};
            }}
            QPushButton:hover {{
                background: {_lighter(PANEL, 0.15)};
            }}
        """)
        view_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        view_btn.clicked.connect(self.go_to_full_results.emit)
        lay.addWidget(view_btn)

        return w
