"""
GUI smoke tests using pytest-qt.

Strategy:
- Test that windows open and critical widgets exist
- Test user interactions: typing, clicking, toggling
- Mock app.auth to avoid real DB dependency in LoginWindow
- Test BatchInputDialog parser logic (no DB needed)
- Keeps tests fast: no actual scan, no network, no DB

Run with: pytest tests/test_gui_smoke.py -v
"""

from unittest.mock import MagicMock, patch

import pytest
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QLineEdit

# ─── LoginWindow ──────────────────────────────────────────────────────────────


class TestLoginWindow:
    @pytest.fixture()
    def win(self, qtbot):
        """LoginWindow with auth mocked out."""
        from ui.login_window import LoginWindow

        w = LoginWindow()
        qtbot.addWidget(w)
        return w

    def test_window_opens(self, win):
        assert win is not None

    def test_window_title(self, win):
        assert "OSINT" in win.windowTitle()

    def test_username_field_exists(self, win):
        assert win._username is not None
        assert isinstance(win._username, QLineEdit)

    def test_password_field_exists(self, win):
        assert win._password is not None

    def test_password_hidden_by_default(self, win):
        assert win._password.echoMode() == QLineEdit.EchoMode.Password

    def test_sign_in_button_exists(self, win):
        assert win._sign_in_btn is not None
        assert "SIGN IN" in win._sign_in_btn.text()

    def test_totp_container_hidden_initially(self, win):
        assert win._totp_container.maximumHeight() == 0

    def test_status_label_hidden_initially(self, win):
        assert not win._status.isVisible()

    def test_type_username(self, win, qtbot):
        win._username.clear()
        qtbot.keyClicks(win._username, "testuser")
        assert win._username.text() == "testuser"

    def test_type_password(self, win, qtbot):
        qtbot.keyClicks(win._password, "secret123")
        assert win._password.text() == "secret123"

    def test_password_toggle_shows_text(self, win, qtbot):
        qtbot.keyClicks(win._password, "mypassword")
        # Click the toggle button
        qtbot.mouseClick(win._pw_toggle, Qt.MouseButton.LeftButton)
        assert win._password.echoMode() == QLineEdit.EchoMode.Normal

    def test_password_toggle_hides_again(self, win, qtbot):
        qtbot.mouseClick(win._pw_toggle, Qt.MouseButton.LeftButton)  # show
        qtbot.mouseClick(win._pw_toggle, Qt.MouseButton.LeftButton)  # hide
        assert win._password.echoMode() == QLineEdit.EchoMode.Password

    def test_empty_fields_show_error(self, win, qtbot):
        # Clear fields and click sign in
        win._username.clear()
        win._password.clear()
        qtbot.mouseClick(win._sign_in_btn, Qt.MouseButton.LeftButton)
        # isHidden() is False when show() was called, even if parent window isn't shown
        assert not win._status.isHidden()

    def test_sign_in_with_wrong_credentials(self, win, qtbot):
        """Failed auth shows error and re-enables button."""
        from dataclasses import dataclass

        @dataclass
        class FakeResult:
            success: bool = False
            needs_totp: bool = False
            error: str = "Invalid username or password."
            user = None

        with patch("ui.login_window.auth.authenticate", return_value=FakeResult()):
            qtbot.keyClicks(win._username, "baduser")
            qtbot.keyClicks(win._password, "badpass")
            qtbot.mouseClick(win._sign_in_btn, Qt.MouseButton.LeftButton)

        assert not win._status.isHidden()
        assert win._sign_in_btn.isEnabled()

    def test_successful_login_emits_signal(self, win, qtbot):
        """Successful auth emits login_success signal."""
        from dataclasses import dataclass

        @dataclass
        class FakeResult:
            success: bool = True
            needs_totp: bool = False
            error: str = None
            user = MagicMock(role="analyst")

        signal_received = []
        win.login_success.connect(lambda: signal_received.append(True))

        with patch("ui.login_window.auth.authenticate", return_value=FakeResult()):
            with patch.object(win, "_save_remembered_username"):
                qtbot.keyClicks(win._username, "gooduser")
                qtbot.keyClicks(win._password, "goodpass")
                qtbot.mouseClick(win._sign_in_btn, Qt.MouseButton.LeftButton)

        assert signal_received, "login_success signal was not emitted"

    def test_clear_password_resets_state(self, win, qtbot):
        qtbot.keyClicks(win._password, "somepassword")
        win.clear_password()
        assert win._password.text() == ""
        assert win._sign_in_btn.isEnabled()
        assert "SIGN IN" in win._sign_in_btn.text()

    def test_remember_checkbox_exists(self, win):
        assert win._remember is not None

    def test_forgot_label_exists(self, win):
        assert win._forgot_lbl is not None


# ─── BatchInputDialog ─────────────────────────────────────────────────────────


class TestBatchInputDialog:
    @pytest.fixture()
    def dlg(self, qtbot, monkeypatch):
        from PyQt6.QtWidgets import QMessageBox

        from ui.batch_input_dialog import BatchInputDialog

        monkeypatch.setattr(
            QMessageBox, "warning", staticmethod(lambda *a, **kw: QMessageBox.StandardButton.Ok)
        )
        monkeypatch.setattr(
            QMessageBox, "critical", staticmethod(lambda *a, **kw: QMessageBox.StandardButton.Ok)
        )
        monkeypatch.setattr(
            QMessageBox, "information", staticmethod(lambda *a, **kw: QMessageBox.StandardButton.Ok)
        )

        d = BatchInputDialog()
        qtbot.addWidget(d)
        return d

    def test_dialog_opens(self, dlg):
        assert dlg is not None

    def test_title(self, dlg):
        assert "Batch" in dlg.windowTitle()

    def test_parse_button_exists(self, dlg):
        assert dlg.parse_btn is not None

    def test_start_button_disabled_initially(self, dlg):
        # Start button should be disabled until identifiers are parsed
        assert not dlg.start_btn.isEnabled()

    def test_input_area_exists(self, dlg):
        assert dlg.input_text is not None

    def test_preview_area_is_readonly(self, dlg):
        assert dlg.preview_text.isReadOnly()

    def test_parse_email_identifier(self, dlg, qtbot):
        dlg.input_text.setPlainText("email: test@example.com")
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        assert len(dlg.identifiers) == 1
        assert dlg.identifiers[0]["type"] == "email"
        assert dlg.identifiers[0]["value"] == "test@example.com"

    def test_parse_phone_identifier(self, dlg, qtbot):
        dlg.input_text.setPlainText("phone: +919876543210")
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        assert dlg.identifiers[0]["type"] == "phone"
        assert dlg.identifiers[0]["value"] == "+919876543210"

    def test_parse_username_identifier(self, dlg, qtbot):
        dlg.input_text.setPlainText("username: johndoe")
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        assert dlg.identifiers[0]["type"] == "username"
        assert dlg.identifiers[0]["value"] == "johndoe"
        assert dlg.identifiers[0]["platforms"] is None

    def test_parse_username_with_platforms(self, dlg, qtbot):
        dlg.input_text.setPlainText("username: johndoe [Twitter, Reddit]")
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        assert dlg.identifiers[0]["platforms"] == ["Twitter", "Reddit"]
        assert dlg.identifiers[0]["value"] == "johndoe"

    def test_parse_domain_identifier(self, dlg, qtbot):
        dlg.input_text.setPlainText("domain: example.com")
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        assert dlg.identifiers[0]["type"] == "domain"

    def test_parse_ip_identifier(self, dlg, qtbot):
        dlg.input_text.setPlainText("ip: 8.8.8.8")
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        assert dlg.identifiers[0]["type"] == "ip"

    def test_parse_multiple_identifiers(self, dlg, qtbot):
        dlg.input_text.setPlainText(
            "email: alice@example.com\nphone: +919876543210\nusername: alicehacks"
        )
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        assert len(dlg.identifiers) == 3

    def test_parse_skips_comments(self, dlg, qtbot):
        dlg.input_text.setPlainText("# this is a comment\nemail: real@example.com")
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        assert len(dlg.identifiers) == 1

    def test_parse_skips_empty_lines(self, dlg, qtbot):
        dlg.input_text.setPlainText("\nemail: real@example.com\n\n")
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        assert len(dlg.identifiers) == 1

    def test_invalid_type_produces_no_identifier(self, dlg, qtbot):
        dlg.input_text.setPlainText("twitter: johndoe")
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        assert len(dlg.identifiers) == 0

    def test_missing_colon_produces_no_identifier(self, dlg, qtbot):
        dlg.input_text.setPlainText("email test@example.com")
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        assert len(dlg.identifiers) == 0

    def test_start_button_enabled_after_valid_parse(self, dlg, qtbot):
        dlg.input_text.setPlainText("email: test@example.com")
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        assert dlg.start_btn.isEnabled()

    def test_preview_text_updated_after_parse(self, dlg, qtbot):
        dlg.input_text.setPlainText("email: test@example.com")
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        preview = dlg.preview_text.toPlainText()
        assert "EMAIL" in preview or "email" in preview.lower()

    def test_cancel_button_rejects_dialog(self, dlg, qtbot):
        # Cancel should close the dialog
        with qtbot.waitSignal(dlg.rejected, timeout=2000):
            qtbot.mouseClick(dlg.cancel_btn, Qt.MouseButton.LeftButton)

    def test_platform_case_insensitive(self, dlg, qtbot):
        """Platform names in brackets should be case-insensitive."""
        dlg.input_text.setPlainText("username: johndoe [twitter, REDDIT]")
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        platforms = dlg.identifiers[0]["platforms"]
        assert "Twitter" in platforms
        assert "Reddit" in platforms

    def test_unknown_platform_ignored_but_valid_kept(self, dlg, qtbot):
        """Unknown platform in brackets is ignored; known ones are kept."""
        dlg.input_text.setPlainText("username: johndoe [Twitter, FakePlatform]")
        qtbot.mouseClick(dlg.parse_btn, Qt.MouseButton.LeftButton)
        platforms = dlg.identifiers[0]["platforms"]
        assert "Twitter" in platforms
        assert "FakePlatform" not in platforms


# ─── SmartBatchEdit (autocomplete widget) ─────────────────────────────────────


class TestSmartBatchEdit:
    @pytest.fixture()
    def edit(self, qtbot):
        from ui.batch_input_dialog import SmartBatchEdit

        w = SmartBatchEdit()
        qtbot.addWidget(w)
        w.show()
        return w

    def test_widget_creates(self, edit):
        assert edit is not None

    def test_popup_hidden_by_default(self, edit):
        assert not edit._popup.isVisible()

    def test_accepts_text_input(self, edit, qtbot):
        qtbot.keyClicks(edit, "username: johndoe")
        assert "johndoe" in edit.toPlainText()

    def test_popup_hidden_after_focus_lost(self, edit, qtbot):
        edit.setFocus()
        edit._popup.show()
        edit.clearFocus()
        # After focusOut, popup should hide
        assert not edit._popup.isVisible()
