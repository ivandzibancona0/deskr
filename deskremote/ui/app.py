"""Main DeskRemote minimalist modern application window (CustomTkinter) with Security v2 UI."""

from __future__ import annotations

import os
import platform
import subprocess
import threading
import time
from tkinter import messagebox
from typing import Any, Callable

import customtkinter as ctk
import pyperclip

from deskremote.config import (
    APP_NAME,
    APP_VERSION,
    AUDIT_LOG_DIR,
    BORE_CONTROL_PORT,
    BORE_DEFAULT_SERVER,
    COLORS,
    FONT_FAMILY,
    MAX_AUTH_FAILURES,
    MONO_FONT,
    get_app_icon_path,
)
from deskremote.crypto.e2ee import (
    ROLE_GUEST,
    ROLE_HOST,
    DeviceIdentity,
    SecureChannel,
    SessionInfo,
)
from deskremote.crypto.trust_store import TrustEvaluation, TrustStatus, TrustStore
from deskremote.i18n import get_language, set_language, t
from deskremote.network.protocol import PacketType, send_json
from deskremote.network.server import (
    ActiveServerInfo,
    TemporarySessionServer,
    connect_to_session,
)
from deskremote.remote.guest_agent import GuestAgent, GuestPermissions
from deskremote.security.audit import get_audit_logger
from deskremote.ui.icons import IconLibrary
from deskremote.ui.remote_window import RemoteControlWindow

TUNNEL_MODE_KEYS: tuple[str, ...] = (
    "auto",
    "bore",
    "ssh_pinggy",
    "ssh_serveo",
    "upnp",
    "lan",
)


def _tunnel_options_map() -> dict[str, str]:
    return {t(f"tunnel.{mode}"): mode for mode in TUNNEL_MODE_KEYS}


def _tunnel_label(mode: str) -> str:
    return t(f"tunnel.{mode}")


class SessionApprovalDialog(ctk.CTkToplevel):
    """Minimalist interactive confirmation dialog with TOFU identity verification."""

    def __init__(
        self,
        master: ctk.CTk,
        icons: IconLibrary,
        session_info: SessionInfo,
        trust_eval: TrustEvaluation,
        remote_ip: str,
        direction_label: str,
    ) -> None:
        super().__init__(master)
        self.title(t("approval.title"))
        self.geometry("490x400")
        self.resizable(False, False)
        self.configure(fg_color=COLORS["bg"])
        self.transient(master)
        self.grab_set()

        self.approved = False
        self.remember_peer = trust_eval.status != TrustStatus.KEY_CHANGED

        # Status banner styling based on TOFU result
        if trust_eval.status == TrustStatus.TRUSTED:
            badge_text = t("approval.badge_trusted")
            badge_bg = COLORS["success_soft"]
            badge_fg = COLORS["success"]
            ico_color = "#10B981"
        elif trust_eval.status == TrustStatus.KEY_CHANGED:
            badge_text = t("approval.badge_key_changed")
            badge_bg = COLORS["accent_soft"]
            badge_fg = COLORS["danger"]
            ico_color = "#EF4444"
        else:
            badge_text = t("approval.badge_new")
            badge_bg = COLORS["info_soft"]
            badge_fg = COLORS["info"]
            ico_color = "#3B82F6"

        card = ctk.CTkFrame(
            self,
            fg_color=COLORS["surface"],
            corner_radius=16,
            border_width=1,
            border_color=COLORS["danger"]
            if trust_eval.status == TrustStatus.KEY_CHANGED
            else COLORS["border"],
        )
        card.pack(fill="both", expand=True, padx=18, pady=18)

        banner = ctk.CTkFrame(card, fg_color=badge_bg, corner_radius=10)
        banner.pack(fill="x", padx=18, pady=(18, 12))

        ctk.CTkLabel(
            banner,
            text=f"  {badge_text}",
            image=icons.mono("shield_lock", 17, ico_color),
            compound="left",
            font=(FONT_FAMILY, 11, "bold"),
            text_color=badge_fg,
        ).pack(anchor="w", padx=12, pady=10)

        ctk.CTkLabel(
            card,
            text=direction_label,
            font=(FONT_FAMILY, 13, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w", padx=20, pady=(0, 8))

        # Verification details grid
        info_box = ctk.CTkFrame(
            card,
            fg_color=COLORS["surface_alt"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        info_box.pack(fill="x", padx=18, pady=(0, 12))

        rows: list[tuple[str, str, bool]] = [
            (t("approval.row_remote_device"), f"{session_info.peer_name} ({remote_ip})", False),
            (t("approval.row_identity"), session_info.peer_fingerprint, False),
            (t("approval.row_session_fp"), session_info.session_fingerprint, False),
            (t("approval.row_cipher"), "SPAKE2(P-256) + X25519 + AES-256-GCM", False),
        ]
        if trust_eval.status == TrustStatus.KEY_CHANGED and trust_eval.existing_record:
            rows.insert(
                2,
                (t("approval.row_prev_key"), trust_eval.existing_record.fingerprint, True),
            )

        for k, v, is_danger in rows:
            r = ctk.CTkFrame(info_box, fg_color="transparent")
            r.pack(fill="x", padx=12, pady=4)
            ctk.CTkLabel(
                r,
                text=k,
                width=125,
                anchor="w",
                font=(FONT_FAMILY, 11, "bold"),
                text_color=COLORS["text_secondary"],
            ).pack(side="left")
            ctk.CTkLabel(
                r,
                text=v,
                anchor="w",
                font=(MONO_FONT, 11),
                text_color=COLORS["danger"] if is_danger else COLORS["text"],
            ).pack(side="left", fill="x", expand=True)

        self._remember_var = ctk.BooleanVar(value=self.remember_peer)
        ctk.CTkCheckBox(
            card,
            text=t("approval.remember_peer"),
            variable=self._remember_var,
            font=(FONT_FAMILY, 12),
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
        ).pack(anchor="w", padx=20, pady=(2, 14))

        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", padx=18, pady=(0, 16))

        ctk.CTkButton(
            btn_row,
            text=t("approval.reject"),
            height=40,
            corner_radius=10,
            font=(FONT_FAMILY, 13, "bold"),
            fg_color=COLORS["surface_alt"],
            hover_color=COLORS["danger"],
            text_color=COLORS["text"],
            command=self._reject,
        ).pack(side="left", fill="x", expand=True, padx=(0, 8))

        ctk.CTkButton(
            btn_row,
            text=t("approval.accept"),
            height=40,
            corner_radius=10,
            font=(FONT_FAMILY, 13, "bold"),
            fg_color=COLORS["success"]
            if trust_eval.status != TrustStatus.KEY_CHANGED
            else COLORS["warning"],
            hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
            command=self._accept,
        ).pack(side="right", fill="x", expand=True, padx=(8, 0))

        self.protocol("WM_DELETE_WINDOW", self._reject)
        self.focus_force()

    def _accept(self) -> None:
        self.approved = True
        self.remember_peer = bool(self._remember_var.get())
        self.destroy()

    def _reject(self) -> None:
        self.approved = False
        self.remember_peer = False
        self.destroy()


class DeskRemoteApp(ctk.CTk):
    """Unified AnyDesk-inspired minimalist desktop application (Hardened v2)."""

    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title(t("app.title", app_name=APP_NAME))
        self.geometry("1060x700")
        self.minsize(940, 640)
        self.configure(fg_color=COLORS["bg"])
        self._apply_window_icon()

        self.identity = DeviceIdentity.load_or_create()
        self.trust_store = TrustStore()
        self.audit = get_audit_logger()
        self.icons = IconLibrary()
        self._is_dark = True
        self._i18n_bindings: list[Callable[[], None]] = []

        # UI state trackers for accurate live language refresh
        self._selected_tunnel_mode = "auto"
        self._host_state = "idle"
        self._guest_state = "idle"
        self._guest_peer_name: str | None = None
        self._guest_session_fp: str | None = None
        self._guest_listener_state = "idle"
        self._guest_listener_code = ""
        self._guest_listener_pin = ""
        self._guest_listener_info: ActiveServerInfo | None = None
        self._guest_copy_feedback_key: str | None = None
        self._guest_copy_reset_job: str | None = None
        self._direct_connecting = False

        # Active components
        self._host_server: TemporarySessionServer | None = None
        self._guest_server: TemporarySessionServer | None = None
        self._guest_agent: GuestAgent | None = None
        self._remote_windows: list[RemoteControlWindow] = []
        self._active_server_info: ActiveServerInfo | None = None

        # Custom bore settings
        self._custom_bore_host = BORE_DEFAULT_SERVER
        self._custom_bore_port = BORE_CONTROL_PORT
        self._custom_bore_secret: str | None = None

        self._build_layout()
        self.protocol("WM_DELETE_WINDOW", self._on_app_close)
        self._log_security(
            t("log.identity_loaded", fp=self.identity.fingerprint, node=platform.node())
        )

    def _bind_text(self, widget: Any, key: str, **kwargs: Any) -> Any:
        """Register a widget's text property for live in-place language updates."""
        self._i18n_bindings.append(lambda w=widget, k=key, kw=kwargs: w.configure(text=t(k, **kw)))
        return widget

    def _bind_placeholder(self, entry: ctk.CTkEntry, key: str) -> ctk.CTkEntry:
        """Register an entry's placeholder_text for live in-place language updates."""
        self._i18n_bindings.append(
            lambda e=entry, k=key: e.configure(placeholder_text=t(k))
        )
        return entry

    def _apply_window_icon(self) -> None:
        """Apply DeskR.ico to window titlebar & taskbar (re-applied after CTk's delayed default)."""
        ico = get_app_icon_path()
        if ico is None or os.name != "nt":
            return

        def _set() -> None:
            try:
                self.iconbitmap(default=str(ico))
            except Exception:
                pass

        _set()
        self.after(250, _set)

    # ------------------------------------------------------------------
    # Main Layout (Minimalist Navigation Rail + Views)
    # ------------------------------------------------------------------

    def _build_layout(self) -> None:
        self._sidebar = ctk.CTkFrame(
            self, width=232, corner_radius=0, fg_color=COLORS["sidebar"]
        )
        self._sidebar.pack(side="left", fill="y")
        self._sidebar.pack_propagate(False)

        brand = ctk.CTkFrame(self._sidebar, fg_color="transparent")
        brand.pack(fill="x", padx=20, pady=(24, 20))

        ctk.CTkLabel(
            brand,
            text="",
            image=self.icons.mono("logo", 30, "#F43F5E", stroke_width=2.1),
        ).pack(side="left")

        brand_txt = ctk.CTkFrame(brand, fg_color="transparent")
        brand_txt.pack(side="left", padx=(10, 0))
        ctk.CTkLabel(
            brand_txt,
            text=APP_NAME,
            font=(FONT_FAMILY, 18, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w")
        ctk.CTkLabel(
            brand_txt,
            text=f"E2EE v2 • v{APP_VERSION}",
            font=(FONT_FAMILY, 10),
            text_color=COLORS["text_muted"],
        ).pack(anchor="w")

        self._nav_buttons: dict[str, ctk.CTkButton] = {}
        nav_items = [
            ("host", "nav.host", "server"),
            ("guest", "nav.guest", "monitor"),
            ("direct", "nav.direct", "link"),
            ("security", "nav.security", "shield_lock"),
        ]
        for key, label_key, ico in nav_items:
            btn = ctk.CTkButton(
                self._sidebar,
                text=t(label_key),
                image=self.icons.get(ico, 18),
                compound="left",
                anchor="w",
                height=42,
                corner_radius=10,
                font=(FONT_FAMILY, 13, "bold"),
                fg_color="transparent",
                text_color=COLORS["text_secondary"],
                hover_color=COLORS["surface_hover"],
                command=lambda k=key: self._select_nav(k),
            )
            btn.pack(fill="x", padx=14, pady=4)
            self._bind_text(btn, label_key)
            self._nav_buttons[key] = btn

        bottom = ctk.CTkFrame(self._sidebar, fg_color="transparent")
        bottom.pack(side="bottom", fill="x", padx=14, pady=16)

        id_card = ctk.CTkFrame(
            bottom,
            fg_color=COLORS["surface_alt"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        id_card.pack(fill="x", pady=(0, 10))

        self._bind_text(
            ctk.CTkLabel(
                id_card,
                text=t("sidebar.identity_label"),
                font=(FONT_FAMILY, 9, "bold"),
                text_color=COLORS["text_muted"],
            ),
            "sidebar.identity_label",
        ).pack(anchor="w", padx=12, pady=(8, 1))

        ctk.CTkLabel(
            id_card,
            text=self.identity.fingerprint,
            font=(MONO_FONT, 11, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w", padx=12, pady=(0, 8))

        self._lang_btn = ctk.CTkFrame(
            bottom,
            height=36,
            corner_radius=9,
            fg_color=COLORS["surface_alt"],
            cursor="hand2",
        )
        self._lang_btn.pack(fill="x", pady=(0, 8))
        self._lang_btn.pack_propagate(False)

        lang_ico = ctk.CTkLabel(
            self._lang_btn,
            text="",
            image=self.icons.get("globe", 16),
            fg_color="transparent",
            cursor="hand2",
        )
        lang_ico.pack(side="left", padx=(12, 8))

        self._lang_es_lbl = ctk.CTkLabel(
            self._lang_btn,
            text="Español (ES)",
            font=(FONT_FAMILY, 11, "bold"),
            text_color=COLORS["accent"],
            fg_color="transparent",
            cursor="hand2",
        )
        self._lang_es_lbl.pack(side="left")

        lang_sep = ctk.CTkLabel(
            self._lang_btn,
            text=" | ",
            font=(FONT_FAMILY, 11),
            text_color=COLORS["text_muted"],
            fg_color="transparent",
            cursor="hand2",
        )
        lang_sep.pack(side="left")

        self._lang_en_lbl = ctk.CTkLabel(
            self._lang_btn,
            text="English (EN)",
            font=(FONT_FAMILY, 11),
            text_color=COLORS["text_muted"],
            fg_color="transparent",
            cursor="hand2",
        )
        self._lang_en_lbl.pack(side="left")

        def _lang_hover_in(_e: Any) -> None:
            self._lang_btn.configure(fg_color=COLORS["surface_hover"])

        def _lang_hover_out(_e: Any) -> None:
            px, py = self._lang_btn.winfo_pointerxy()
            rx, ry = self._lang_btn.winfo_rootx(), self._lang_btn.winfo_rooty()
            rw, rh = self._lang_btn.winfo_width(), self._lang_btn.winfo_height()
            if not (rx <= px <= rx + rw and ry <= py <= ry + rh):
                self._lang_btn.configure(fg_color=COLORS["surface_alt"])

        for w in (self._lang_btn, lang_ico, self._lang_es_lbl, lang_sep, self._lang_en_lbl):
            w.bind("<Button-1>", lambda _e: self._toggle_language())
            w.bind("<Enter>", _lang_hover_in)
            w.bind("<Leave>", _lang_hover_out)

        self._update_lang_indicator()

        self._theme_btn = ctk.CTkButton(
            bottom,
            text=t("sidebar.theme_light"),
            image=self.icons.get("sun", 16),
            compound="left",
            anchor="w",
            height=36,
            corner_radius=9,
            font=(FONT_FAMILY, 12),
            fg_color=COLORS["surface_alt"],
            hover_color=COLORS["surface_hover"],
            text_color=COLORS["text"],
            command=self._toggle_theme,
        )
        self._theme_btn.pack(fill="x")

        ctk.CTkFrame(self, width=1, fg_color=COLORS["border"]).pack(side="left", fill="y")

        self._content = ctk.CTkFrame(self, fg_color=COLORS["bg"], corner_radius=0)
        self._content.pack(side="left", fill="both", expand=True)

        self._pages: dict[str, ctk.CTkFrame] = {
            "host": self._build_host_page(self._content),
            "guest": self._build_guest_page(self._content),
            "direct": self._build_direct_page(self._content),
            "security": self._build_security_page(self._content),
        }

        self._select_nav("host")

    # ------------------------------------------------------------------
    # Page 1: Anfitrión — Servidor Temporal & Control Total
    # ------------------------------------------------------------------

    def _build_host_page(self, parent: ctk.CTkFrame) -> ctk.CTkFrame:
        page = ctk.CTkFrame(parent, fg_color=COLORS["bg"], corner_radius=0)

        hdr = ctk.CTkFrame(page, fg_color="transparent")
        hdr.pack(fill="x", padx=30, pady=(26, 14))

        self._bind_text(
            ctk.CTkLabel(
                hdr,
                text=t("host.title"),
                font=(FONT_FAMILY, 24, "bold"),
                text_color=COLORS["text"],
            ),
            "host.title",
        ).pack(anchor="w")

        self._bind_text(
            ctk.CTkLabel(
                hdr,
                text=t("host.subtitle"),
                font=(FONT_FAMILY, 13),
                text_color=COLORS["text_secondary"],
                wraplength=700,
                justify="left",
            ),
            "host.subtitle",
        ).pack(anchor="w", pady=(4, 0))

        grid = ctk.CTkFrame(page, fg_color="transparent")
        grid.pack(fill="both", expand=True, padx=30, pady=(4, 24))
        grid.grid_columnconfigure(0, weight=1, uniform="col")
        grid.grid_columnconfigure(1, weight=1, uniform="col")
        grid.grid_rowconfigure(0, weight=1)

        left = ctk.CTkFrame(
            grid,
            fg_color=COLORS["surface"],
            corner_radius=16,
            border_width=1,
            border_color=COLORS["border"],
        )
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        self._bind_text(
            ctk.CTkLabel(
                left,
                text=t("host.config_title"),
                image=self.icons.get("globe", 18),
                compound="left",
                font=(FONT_FAMILY, 15, "bold"),
                text_color=COLORS["text"],
            ),
            "host.config_title",
        ).pack(anchor="w", padx=22, pady=(22, 12))

        self._bind_text(
            ctk.CTkLabel(
                left,
                text=t("host.scope_label"),
                font=(FONT_FAMILY, 12),
                text_color=COLORS["text_secondary"],
            ),
            "host.scope_label",
        ).pack(anchor="w", padx=22, pady=(4, 6))

        self._tunnel_var = ctk.StringVar(value=_tunnel_label(self._selected_tunnel_mode))
        self._tunnel_menu = ctk.CTkOptionMenu(
            left,
            variable=self._tunnel_var,
            values=list(_tunnel_options_map().keys()),
            height=38,
            corner_radius=10,
            font=(FONT_FAMILY, 12),
            fg_color=COLORS["surface_alt"],
            button_color=COLORS["surface_hover"],
            button_hover_color=COLORS["border"],
            text_color=COLORS["text"],
            command=self._on_tunnel_mode_change,
        )
        self._tunnel_menu.pack(fill="x", padx=22, pady=(0, 16))

        self._host_status_box = ctk.CTkFrame(
            left,
            fg_color=COLORS["surface_alt"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        self._host_status_box.pack(fill="x", padx=22, pady=(0, 18))

        self._host_status_lbl = ctk.CTkLabel(
            self._host_status_box,
            text=t("host.status_idle"),
            font=(FONT_FAMILY, 12),
            text_color=COLORS["text_secondary"],
            wraplength=290,
            justify="left",
        )
        self._host_status_lbl.pack(anchor="w", padx=14, pady=12)

        self._host_start_btn = ctk.CTkButton(
            left,
            text=t("host.btn_start"),
            image=self.icons.mono("play", 16, "#FFFFFF"),
            compound="left",
            height=46,
            corner_radius=12,
            font=(FONT_FAMILY, 14, "bold"),
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            command=self._toggle_host_server,
        )
        self._host_start_btn.pack(fill="x", padx=22, pady=(0, 14))

        caps = ctk.CTkFrame(left, fg_color="transparent")
        caps.pack(fill="x", padx=22, pady=(6, 16))
        for cap_key, cap_kw in (
            ("host.cap_1", {}),
            ("host.cap_2", {"max_failures": MAX_AUTH_FAILURES}),
            ("host.cap_3", {}),
            ("host.cap_4", {}),
        ):
            self._bind_text(
                ctk.CTkLabel(
                    caps,
                    text=t(cap_key, **cap_kw),
                    image=self.icons.mono("check", 13, "#10B981"),
                    compound="left",
                    font=(FONT_FAMILY, 11),
                    text_color=COLORS["text_secondary"],
                ),
                cap_key,
                **cap_kw,
            ).pack(anchor="w", pady=3)

        right = ctk.CTkFrame(
            grid,
            fg_color=COLORS["surface"],
            corner_radius=16,
            border_width=1,
            border_color=COLORS["border"],
        )
        right.grid(row=0, column=1, sticky="nsew", padx=(10, 0))

        self._bind_text(
            ctk.CTkLabel(
                right,
                text=t("host.invite_title"),
                image=self.icons.mono("shield_lock", 18, "#10B981"),
                compound="left",
                font=(FONT_FAMILY, 15, "bold"),
                text_color=COLORS["text"],
            ),
            "host.invite_title",
        ).pack(anchor="w", padx=22, pady=(22, 6))

        self._bind_text(
            ctk.CTkLabel(
                right,
                text=t("host.invite_subtitle"),
                font=(FONT_FAMILY, 12),
                text_color=COLORS["text_secondary"],
            ),
            "host.invite_subtitle",
        ).pack(anchor="w", padx=22, pady=(0, 14))

        code_box = ctk.CTkFrame(
            right,
            fg_color=COLORS["surface_alt"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        code_box.pack(fill="x", padx=22, pady=(0, 12))

        self._bind_text(
            ctk.CTkLabel(
                code_box,
                text=t("host.code_label"),
                font=(FONT_FAMILY, 10, "bold"),
                text_color=COLORS["text_muted"],
            ),
            "host.code_label",
        ).pack(anchor="w", padx=14, pady=(10, 2))

        code_row = ctk.CTkFrame(code_box, fg_color="transparent")
        code_row.pack(fill="x", padx=14, pady=(0, 12))

        self._host_code_lbl = ctk.CTkLabel(
            code_row,
            text="DR-••••-••••",
            font=(MONO_FONT, 20, "bold"),
            text_color=COLORS["text"],
        )
        self._host_code_lbl.pack(side="left")

        ctk.CTkButton(
            code_row,
            text="",
            image=self.icons.get("copy", 16),
            width=34,
            height=34,
            corner_radius=8,
            fg_color=COLORS["surface"],
            hover_color=COLORS["surface_hover"],
            command=self._copy_host_code,
        ).pack(side="right")

        pin_box = ctk.CTkFrame(
            right,
            fg_color=COLORS["surface_alt"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        pin_box.pack(fill="x", padx=22, pady=(0, 12))

        self._bind_text(
            ctk.CTkLabel(
                pin_box,
                text=t("host.pin_label"),
                font=(FONT_FAMILY, 10, "bold"),
                text_color=COLORS["text_muted"],
            ),
            "host.pin_label",
        ).pack(anchor="w", padx=14, pady=(10, 2))

        pin_row = ctk.CTkFrame(pin_box, fg_color="transparent")
        pin_row.pack(fill="x", padx=14, pady=(0, 12))

        self._host_pin_lbl = ctk.CTkLabel(
            pin_row,
            text="••••-••••",
            font=(MONO_FONT, 21, "bold"),
            text_color=COLORS["accent"],
        )
        self._host_pin_lbl.pack(side="left")

        ctk.CTkButton(
            pin_row,
            text="",
            image=self.icons.get("copy", 16),
            width=34,
            height=34,
            corner_radius=8,
            fg_color=COLORS["surface"],
            hover_color=COLORS["surface_hover"],
            command=self._copy_host_pin,
        ).pack(side="right")

        self._rotate_pin_btn = ctk.CTkButton(
            pin_row,
            text="",
            image=self.icons.get("refresh", 15),
            width=34,
            height=34,
            corner_radius=8,
            fg_color=COLORS["surface"],
            hover_color=COLORS["surface_hover"],
            state="disabled",
            command=self._manual_rotate_pin,
        )
        self._rotate_pin_btn.pack(side="right", padx=(0, 6))

        self._host_lan_lbl = ctk.CTkLabel(
            right,
            text=t("host.lan_alt", lan="—"),
            font=(MONO_FONT, 11),
            text_color=COLORS["text_muted"],
        )
        self._host_lan_lbl.pack(anchor="w", padx=24, pady=(2, 12))

        self._copy_all_btn = self._bind_text(
            ctk.CTkButton(
                right,
                text=t("host.copy_all_btn"),
                image=self.icons.get("copy", 16),
                compound="left",
                height=40,
                corner_radius=10,
                font=(FONT_FAMILY, 12, "bold"),
                fg_color=COLORS["surface_alt"],
                hover_color=COLORS["surface_hover"],
                text_color=COLORS["text"],
                state="disabled",
                command=self._copy_full_invite,
            ),
            "host.copy_all_btn",
        )
        self._copy_all_btn.pack(fill="x", padx=22, pady=(0, 12))

        self._endpoint_badge = ctk.CTkLabel(
            right,
            text=t("host.endpoint_idle"),
            font=(FONT_FAMILY, 11),
            text_color=COLORS["text_muted"],
            wraplength=310,
            justify="left",
        )
        self._endpoint_badge.pack(anchor="w", padx=22, pady=(4, 16))
        return page

    # ------------------------------------------------------------------
    # Page 2: Huésped — Compartir Este Equipo
    # ------------------------------------------------------------------

    def _build_guest_page(self, parent: ctk.CTkFrame) -> ctk.CTkFrame:
        page = ctk.CTkFrame(parent, fg_color=COLORS["bg"], corner_radius=0)

        hdr = ctk.CTkFrame(page, fg_color="transparent")
        hdr.pack(fill="x", padx=30, pady=(26, 14))

        self._bind_text(
            ctk.CTkLabel(
                hdr,
                text=t("guest.title"),
                font=(FONT_FAMILY, 24, "bold"),
                text_color=COLORS["text"],
            ),
            "guest.title",
        ).pack(anchor="w")

        self._bind_text(
            ctk.CTkLabel(
                hdr,
                text=t("guest.subtitle"),
                font=(FONT_FAMILY, 13),
                text_color=COLORS["text_secondary"],
            ),
            "guest.subtitle",
        ).pack(anchor="w", pady=(4, 0))

        grid = ctk.CTkFrame(page, fg_color="transparent")
        grid.pack(fill="both", expand=True, padx=30, pady=(4, 24))
        grid.grid_columnconfigure(0, weight=1, uniform="gcol")
        grid.grid_columnconfigure(1, weight=1, uniform="gcol")
        grid.grid_rowconfigure(0, weight=1)

        left = ctk.CTkFrame(
            grid,
            fg_color=COLORS["surface"],
            corner_radius=16,
            border_width=1,
            border_color=COLORS["border"],
        )
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        self._bind_text(
            ctk.CTkLabel(
                left,
                text=t("guest.join_title"),
                image=self.icons.get("monitor", 18),
                compound="left",
                font=(FONT_FAMILY, 15, "bold"),
                text_color=COLORS["text"],
            ),
            "guest.join_title",
        ).pack(anchor="w", padx=22, pady=(22, 12))

        self._bind_text(
            ctk.CTkLabel(
                left,
                text=t("guest.code_label"),
                font=(FONT_FAMILY, 12),
                text_color=COLORS["text_secondary"],
            ),
            "guest.code_label",
        ).pack(anchor="w", padx=22)

        self._guest_code_entry = self._bind_placeholder(
            ctk.CTkEntry(
                left,
                placeholder_text=t("guest.code_placeholder"),
                height=40,
                corner_radius=10,
                font=(MONO_FONT, 13),
                fg_color=COLORS["surface_alt"],
                border_color=COLORS["border"],
            ),
            "guest.code_placeholder",
        )
        self._guest_code_entry.pack(fill="x", padx=22, pady=(4, 12))

        self._bind_text(
            ctk.CTkLabel(
                left,
                text=t("guest.pin_label"),
                font=(FONT_FAMILY, 12),
                text_color=COLORS["text_secondary"],
            ),
            "guest.pin_label",
        ).pack(anchor="w", padx=22)

        self._guest_pin_entry = self._bind_placeholder(
            ctk.CTkEntry(
                left,
                placeholder_text=t("guest.pin_placeholder"),
                height=40,
                corner_radius=10,
                font=(MONO_FONT, 14, "bold"),
                fg_color=COLORS["surface_alt"],
                border_color=COLORS["border"],
            ),
            "guest.pin_placeholder",
        )
        self._guest_pin_entry.pack(fill="x", padx=22, pady=(4, 14))

        self._guest_connect_btn = ctk.CTkButton(
            left,
            text=t("guest.btn_connect"),
            image=self.icons.mono("play", 15, "#FFFFFF"),
            compound="left",
            height=44,
            corner_radius=12,
            font=(FONT_FAMILY, 13, "bold"),
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            command=self._toggle_guest_connection,
        )
        self._guest_connect_btn.pack(fill="x", padx=22, pady=(0, 14))

        self._bind_text(
            ctk.CTkLabel(
                left,
                text=t("guest.perms_title"),
                font=(FONT_FAMILY, 10, "bold"),
                text_color=COLORS["text_muted"],
            ),
            "guest.perms_title",
        ).pack(anchor="w", padx=22, pady=(4, 6))

        self._perm_vars: dict[str, ctk.BooleanVar] = {}
        for key in (
            "allow_screen",
            "allow_input",
            "allow_files",
            "allow_shell",
            "allow_clipboard",
        ):
            var = ctk.BooleanVar(value=True)
            self._perm_vars[key] = var
            label_key = f"guest.perm_{key}"
            self._bind_text(
                ctk.CTkSwitch(
                    left,
                    text=t(label_key),
                    variable=var,
                    font=(FONT_FAMILY, 12),
                    progress_color=COLORS["success"],
                    command=self._sync_guest_permissions,
                ),
                label_key,
            ).pack(anchor="w", padx=22, pady=3)

        right = ctk.CTkFrame(
            grid,
            fg_color=COLORS["surface"],
            corner_radius=16,
            border_width=1,
            border_color=COLORS["border"],
        )
        right.grid(row=0, column=1, sticky="nsew", padx=(10, 0))

        self._guest_banner = ctk.CTkFrame(
            right,
            fg_color=COLORS["surface_alt"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        self._guest_banner.pack(fill="x", padx=18, pady=(18, 10))

        self._guest_status_lbl = ctk.CTkLabel(
            self._guest_banner,
            text=t("guest.status_idle"),
            font=(FONT_FAMILY, 13, "bold"),
            text_color=COLORS["text"],
        )
        self._guest_status_lbl.pack(anchor="w", padx=14, pady=(10, 2))

        self._guest_fp_lbl = ctk.CTkLabel(
            self._guest_banner,
            text=t("guest.fp_idle"),
            font=(MONO_FONT, 11),
            text_color=COLORS["text_muted"],
        )
        self._guest_fp_lbl.pack(anchor="w", padx=14, pady=(0, 10))

        self._bind_text(
            ctk.CTkLabel(
                right,
                text=t("guest.log_title"),
                font=(FONT_FAMILY, 12, "bold"),
                text_color=COLORS["text_secondary"],
            ),
            "guest.log_title",
        ).pack(anchor="w", padx=18, pady=(2, 4))

        self._guest_log = ctk.CTkTextbox(
            right,
            font=(MONO_FONT, 11),
            fg_color=COLORS["surface_alt"],
            text_color=COLORS["text"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        self._guest_log.pack(fill="both", expand=True, padx=18, pady=(0, 8))
        self._guest_log.configure(state="disabled")

        chat_bar = ctk.CTkFrame(right, fg_color="transparent")
        chat_bar.pack(fill="x", padx=18, pady=(0, 14))

        self._guest_chat_entry = self._bind_placeholder(
            ctk.CTkEntry(
                chat_bar,
                placeholder_text=t("guest.chat_placeholder"),
                height=34,
                corner_radius=8,
                fg_color=COLORS["surface_alt"],
                border_color=COLORS["border"],
            ),
            "guest.chat_placeholder",
        )
        self._guest_chat_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self._guest_chat_entry.bind("<Return>", self._guest_send_chat)

        self._bind_text(
            ctk.CTkButton(
                chat_bar,
                text=t("guest.btn_send"),
                width=74,
                height=34,
                corner_radius=8,
                font=(FONT_FAMILY, 12, "bold"),
                fg_color=COLORS["surface_hover"],
                hover_color=COLORS["accent"],
                text_color=COLORS["text"],
                command=self._guest_send_chat,
            ),
            "guest.btn_send",
        ).pack(side="right")

        return page

    # ------------------------------------------------------------------
    # Page 3: Conexión Directa (Host -> Guest listening directly)
    # ------------------------------------------------------------------

    def _build_direct_page(self, parent: ctk.CTkFrame) -> ctk.CTkFrame:
        page = ctk.CTkFrame(parent, fg_color=COLORS["bg"], corner_radius=0)

        hdr = ctk.CTkFrame(page, fg_color="transparent")
        hdr.pack(fill="x", padx=30, pady=(26, 14))

        self._bind_text(
            ctk.CTkLabel(
                hdr,
                text=t("direct.title"),
                font=(FONT_FAMILY, 24, "bold"),
                text_color=COLORS["text"],
            ),
            "direct.title",
        ).pack(anchor="w")

        self._bind_text(
            ctk.CTkLabel(
                hdr,
                text=t("direct.subtitle"),
                font=(FONT_FAMILY, 13),
                text_color=COLORS["text_secondary"],
            ),
            "direct.subtitle",
        ).pack(anchor="w", pady=(4, 0))

        grid = ctk.CTkFrame(page, fg_color="transparent")
        grid.pack(fill="x", padx=30, pady=10)
        grid.grid_columnconfigure(0, weight=1, uniform="dcol")
        grid.grid_columnconfigure(1, weight=1, uniform="dcol")

        c1 = ctk.CTkFrame(
            grid,
            fg_color=COLORS["surface"],
            corner_radius=16,
            border_width=1,
            border_color=COLORS["border"],
        )
        c1.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        self._bind_text(
            ctk.CTkLabel(
                c1,
                text=t("direct.host_card_title"),
                image=self.icons.get("link", 18),
                compound="left",
                font=(FONT_FAMILY, 15, "bold"),
                text_color=COLORS["text"],
            ),
            "direct.host_card_title",
        ).pack(anchor="w", padx=22, pady=(22, 12))

        self._direct_code = self._bind_placeholder(
            ctk.CTkEntry(
                c1,
                placeholder_text=t("direct.code_placeholder"),
                height=40,
                corner_radius=10,
                font=(MONO_FONT, 12),
                fg_color=COLORS["surface_alt"],
                border_color=COLORS["border"],
            ),
            "direct.code_placeholder",
        )
        self._direct_code.pack(fill="x", padx=22, pady=(0, 10))

        self._direct_pin = self._bind_placeholder(
            ctk.CTkEntry(
                c1,
                placeholder_text=t("direct.pin_placeholder"),
                height=40,
                corner_radius=10,
                font=(MONO_FONT, 13, "bold"),
                fg_color=COLORS["surface_alt"],
                border_color=COLORS["border"],
            ),
            "direct.pin_placeholder",
        )
        self._direct_pin.pack(fill="x", padx=22, pady=(0, 14))

        self._direct_btn = ctk.CTkButton(
            c1,
            text=t("direct.btn_connect"),
            image=self.icons.mono("play", 15, "#FFFFFF"),
            compound="left",
            height=42,
            corner_radius=10,
            font=(FONT_FAMILY, 13, "bold"),
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            command=self._direct_connect_as_host,
        )
        self._direct_btn.pack(fill="x", padx=22, pady=(0, 22))

        c2 = ctk.CTkFrame(
            grid,
            fg_color=COLORS["surface"],
            corner_radius=16,
            border_width=1,
            border_color=COLORS["border"],
        )
        c2.grid(row=0, column=1, sticky="nsew", padx=(10, 0))

        self._bind_text(
            ctk.CTkLabel(
                c2,
                text=t("direct.guest_card_title"),
                image=self.icons.get("server", 18),
                compound="left",
                font=(FONT_FAMILY, 15, "bold"),
                text_color=COLORS["text"],
            ),
            "direct.guest_card_title",
        ).pack(anchor="w", padx=22, pady=(22, 10))

        self._bind_text(
            ctk.CTkLabel(
                c2,
                text=t("direct.guest_card_desc"),
                font=(FONT_FAMILY, 12),
                text_color=COLORS["text_secondary"],
                wraplength=310,
                justify="left",
            ),
            "direct.guest_card_desc",
        ).pack(anchor="w", padx=22, pady=(0, 12))

        code_box = ctk.CTkFrame(
            c2,
            fg_color=COLORS["surface_alt"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        code_box.pack(fill="x", padx=22, pady=(0, 10))

        self._bind_text(
            ctk.CTkLabel(
                code_box,
                text=t("host.code_label"),
                font=(FONT_FAMILY, 10, "bold"),
                text_color=COLORS["text_muted"],
            ),
            "host.code_label",
        ).pack(anchor="w", padx=14, pady=(10, 2))

        code_row = ctk.CTkFrame(code_box, fg_color="transparent")
        code_row.pack(fill="x", padx=14, pady=(0, 10))

        self._guest_srv_code_lbl = ctk.CTkLabel(
            code_row,
            text="DR-••••-••••",
            anchor="w",
            font=(MONO_FONT, 13, "bold"),
            text_color=COLORS["text"],
        )
        self._guest_srv_code_lbl.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self._guest_copy_code_btn = ctk.CTkButton(
            code_row,
            text="",
            image=self.icons.get("copy", 16),
            width=34,
            height=34,
            corner_radius=8,
            fg_color=COLORS["surface"],
            hover_color=COLORS["surface_hover"],
            state="disabled",
            command=self._copy_guest_code,
        )
        self._guest_copy_code_btn.pack(side="right")

        pin_box = ctk.CTkFrame(
            c2,
            fg_color=COLORS["surface_alt"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        pin_box.pack(fill="x", padx=22, pady=(0, 10))

        self._bind_text(
            ctk.CTkLabel(
                pin_box,
                text=t("host.pin_label"),
                font=(FONT_FAMILY, 10, "bold"),
                text_color=COLORS["text_muted"],
            ),
            "host.pin_label",
        ).pack(anchor="w", padx=14, pady=(10, 2))

        pin_row = ctk.CTkFrame(pin_box, fg_color="transparent")
        pin_row.pack(fill="x", padx=14, pady=(0, 10))

        self._guest_srv_pin_lbl = ctk.CTkLabel(
            pin_row,
            text="••••-••••",
            anchor="w",
            font=(MONO_FONT, 18, "bold"),
            text_color=COLORS["accent"],
        )
        self._guest_srv_pin_lbl.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self._guest_copy_pin_btn = ctk.CTkButton(
            pin_row,
            text="",
            image=self.icons.get("copy", 16),
            width=34,
            height=34,
            corner_radius=8,
            fg_color=COLORS["surface"],
            hover_color=COLORS["surface_hover"],
            state="disabled",
            command=self._copy_guest_pin,
        )
        self._guest_copy_pin_btn.pack(side="right")

        self._guest_copy_all_btn = self._bind_text(
            ctk.CTkButton(
                c2,
                text=t("host.copy_all_btn"),
                image=self.icons.get("copy", 16),
                compound="left",
                height=38,
                corner_radius=10,
                font=(FONT_FAMILY, 12, "bold"),
                fg_color=COLORS["surface_alt"],
                hover_color=COLORS["surface_hover"],
                text_color=COLORS["text"],
                state="disabled",
                command=self._copy_guest_invite,
            ),
            "host.copy_all_btn",
        )
        self._guest_copy_all_btn.pack(fill="x", padx=22, pady=(0, 10))

        self._guest_listen_btn = ctk.CTkButton(
            c2,
            text=t("direct.btn_listen_start"),
            image=self.icons.get("wifi", 15),
            compound="left",
            height=42,
            corner_radius=10,
            font=(FONT_FAMILY, 13, "bold"),
            fg_color=COLORS["surface_alt"],
            hover_color=COLORS["surface_hover"],
            text_color=COLORS["text"],
            command=self._toggle_guest_listener,
        )
        self._guest_listen_btn.pack(fill="x", padx=22, pady=(0, 8))

        self._guest_copy_feedback_lbl = ctk.CTkLabel(
            c2,
            text="",
            font=(FONT_FAMILY, 11),
            text_color=COLORS["success"],
        )
        self._guest_copy_feedback_lbl.pack(anchor="w", padx=24, pady=(0, 14))
        return page

    # ------------------------------------------------------------------
    # Page 4: Seguridad, TOFU, Criptografía y Red
    # ------------------------------------------------------------------

    def _build_security_page(self, parent: ctk.CTkFrame) -> ctk.CTkFrame:
        page = ctk.CTkFrame(parent, fg_color=COLORS["bg"], corner_radius=0)

        hdr = ctk.CTkFrame(page, fg_color="transparent")
        hdr.pack(fill="x", padx=30, pady=(22, 10))

        self._bind_text(
            ctk.CTkLabel(
                hdr,
                text=t("security.title"),
                font=(FONT_FAMILY, 22, "bold"),
                text_color=COLORS["text"],
            ),
            "security.title",
        ).pack(side="left")

        self._bind_text(
            ctk.CTkButton(
                hdr,
                text=t("security.btn_audit_logs"),
                image=self.icons.get("folder", 15),
                compound="left",
                height=34,
                corner_radius=8,
                font=(FONT_FAMILY, 12),
                fg_color=COLORS["surface"],
                hover_color=COLORS["surface_hover"],
                text_color=COLORS["text"],
                command=self._open_audit_folder,
            ),
            "security.btn_audit_logs",
        ).pack(side="right")

        card = ctk.CTkFrame(
            page,
            fg_color=COLORS["surface"],
            corner_radius=14,
            border_width=1,
            border_color=COLORS["border"],
        )
        card.pack(fill="x", padx=30, pady=(0, 12))

        specs: list[tuple[str, str | None, str, dict[str, Any]]] = [
            (
                "security.spec_suite_k",
                None,
                "SPAKE2 (P-256 RFC 9382) + scrypt + X25519 + Ed25519 + AES-256-GCM",
                {},
            ),
            (
                "security.spec_id_k",
                "security.spec_id_v",
                "",
                {"fp": self.identity.fingerprint},
            ),
            (
                "security.spec_brute_k",
                "security.spec_brute_v",
                "",
                {"max_failures": MAX_AUTH_FAILURES},
            ),
        ]
        for k_key, v_key, static_v, kw in specs:
            row = ctk.CTkFrame(card, fg_color="transparent")
            row.pack(fill="x", padx=18, pady=4)
            self._bind_text(
                ctk.CTkLabel(
                    row,
                    text=t(k_key),
                    width=185,
                    anchor="w",
                    font=(FONT_FAMILY, 12, "bold"),
                    text_color=COLORS["text_secondary"],
                ),
                k_key,
            ).pack(side="left")
            val_lbl = ctk.CTkLabel(
                row,
                text=t(v_key, **kw) if v_key else static_v,
                anchor="w",
                font=(MONO_FONT, 11),
                text_color=COLORS["text"],
            )
            if v_key:
                self._bind_text(val_lbl, v_key, **kw)
            val_lbl.pack(side="left", fill="x", expand=True)

        bore_row = ctk.CTkFrame(card, fg_color="transparent")
        bore_row.pack(fill="x", padx=18, pady=(6, 14))

        self._bore_host_entry = self._bind_placeholder(
            ctk.CTkEntry(
                bore_row,
                placeholder_text=t("security.bore_host_placeholder"),
                height=34,
                corner_radius=8,
                fg_color=COLORS["surface_alt"],
                border_color=COLORS["border"],
            ),
            "security.bore_host_placeholder",
        )
        self._bore_host_entry.insert(0, BORE_DEFAULT_SERVER)
        self._bore_host_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self._bore_secret_entry = self._bind_placeholder(
            ctk.CTkEntry(
                bore_row,
                placeholder_text=t("security.bore_secret_placeholder"),
                show="•",
                height=34,
                width=210,
                corner_radius=8,
                fg_color=COLORS["surface_alt"],
                border_color=COLORS["border"],
            ),
            "security.bore_secret_placeholder",
        )
        self._bore_secret_entry.pack(side="left", padx=(0, 8))

        self._bind_text(
            ctk.CTkButton(
                bore_row,
                text=t("security.btn_apply"),
                width=84,
                height=34,
                corner_radius=8,
                fg_color=COLORS["accent"],
                hover_color=COLORS["accent_hover"],
                command=self._apply_bore_settings,
            ),
            "security.btn_apply",
        ).pack(side="right")

        # Bottom split: TOFU Trusted Peers + Security Log
        split = ctk.CTkFrame(page, fg_color="transparent")
        split.pack(fill="both", expand=True, padx=30, pady=(0, 20))
        split.grid_columnconfigure(0, weight=1, uniform="scol")
        split.grid_columnconfigure(1, weight=1, uniform="scol")
        split.grid_rowconfigure(0, weight=1)

        self._tofu_list = ctk.CTkScrollableFrame(
            split,
            label_text=t("security.tofu_title"),
            label_font=(FONT_FAMILY, 12, "bold"),
            fg_color=COLORS["surface"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        self._tofu_list.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        self._sec_log = ctk.CTkTextbox(
            split,
            font=(MONO_FONT, 11),
            fg_color=COLORS["surface"],
            text_color=COLORS["text_secondary"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        self._sec_log.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        self._sec_log.configure(state="disabled")

        self._refresh_tofu_list()
        return page

    def _refresh_tofu_list(self) -> None:
        if not hasattr(self, "_tofu_list"):
            return
        for w in self._tofu_list.winfo_children():
            w.destroy()
        peers = self.trust_store.list_peers()
        if not peers:
            ctk.CTkLabel(
                self._tofu_list,
                text=t("security.tofu_empty"),
                font=(FONT_FAMILY, 11),
                text_color=COLORS["text_muted"],
            ).pack(pady=18)
            return

        for rec in peers:
            row = ctk.CTkFrame(
                self._tofu_list, fg_color=COLORS["surface_alt"], corner_radius=8
            )
            row.pack(fill="x", padx=4, pady=3)
            txt = ctk.CTkFrame(row, fg_color="transparent")
            txt.pack(side="left", fill="x", expand=True, padx=10, pady=6)
            ctk.CTkLabel(
                txt,
                text=rec.peer_name,
                font=(FONT_FAMILY, 12, "bold"),
                text_color=COLORS["text"],
            ).pack(anchor="w")
            ctk.CTkLabel(
                txt,
                text=f"{rec.fingerprint} • {rec.last_seen}",
                font=(MONO_FONT, 10),
                text_color=COLORS["text_muted"],
            ).pack(anchor="w")
            ctk.CTkButton(
                row,
                text=t("security.btn_revoke"),
                width=68,
                height=26,
                corner_radius=6,
                font=(FONT_FAMILY, 11),
                fg_color=COLORS["surface"],
                hover_color=COLORS["danger"],
                text_color=COLORS["text"],
                command=lambda fp=rec.fingerprint: self._revoke_trusted_peer(fp),
            ).pack(side="right", padx=8)

    def _revoke_trusted_peer(self, fingerprint: str) -> None:
        if self.trust_store.revoke_peer(fingerprint):
            self.audit.record("TOFU", f"Confianza revocada para identidad {fingerprint}")
            self._log_security(t("log.tofu_revoked", fp=fingerprint))
            self._refresh_tofu_list()

    def _open_audit_folder(self) -> None:
        AUDIT_LOG_DIR.mkdir(parents=True, exist_ok=True)
        try:
            if os.name == "nt":
                os.startfile(str(AUDIT_LOG_DIR))  # type: ignore[attr-defined]
            else:
                opener = "open" if platform.system() == "Darwin" else "xdg-open"
                subprocess.Popen([opener, str(AUDIT_LOG_DIR)])
        except Exception as exc:
            messagebox.showinfo(
                t("security.audit_dialog_title"),
                t("security.audit_dialog_msg", path=AUDIT_LOG_DIR, err=exc),
            )

    # ------------------------------------------------------------------
    # Interactive TOFU Approval Helper (Thread-safe)
    # ------------------------------------------------------------------

    def _prompt_peer_approval_blocking(
        self, session_info: SessionInfo, remote_ip: str, direction_label: str
    ) -> bool:
        """Called from a worker thread; displays modal on UI thread and waits."""
        eval_res = self.trust_store.evaluate(
            session_info.peer_name,
            session_info.peer_fingerprint,
            session_info.peer_id_pub,
        )
        done = threading.Event()
        result = {"approved": False, "remember": False}

        def _show() -> None:
            dlg = SessionApprovalDialog(
                self,
                icons=self.icons,
                session_info=session_info,
                trust_eval=eval_res,
                remote_ip=remote_ip,
                direction_label=direction_label,
            )
            self.wait_window(dlg)
            result["approved"] = dlg.approved
            result["remember"] = dlg.remember_peer
            done.set()

        self.after(0, _show)
        if not done.wait(timeout=60.0):
            return False

        if result["approved"]:
            if result["remember"]:
                self.trust_store.trust_peer(
                    session_info.peer_name,
                    session_info.peer_fingerprint,
                    session_info.peer_id_pub,
                )
            elif eval_res.status == TrustStatus.TRUSTED:
                self.trust_store.touch_peer(session_info.peer_fingerprint)
            self.after(0, self._refresh_tofu_list)
        return result["approved"]

    # ------------------------------------------------------------------
    # Navigation & Theme
    # ------------------------------------------------------------------

    def _select_nav(self, key: str) -> None:
        for k, page in self._pages.items():
            if k == key:
                page.pack(fill="both", expand=True)
            else:
                page.pack_forget()
        for k, btn in self._nav_buttons.items():
            if k == key:
                btn.configure(fg_color=COLORS["accent_soft"], text_color=COLORS["accent"])
            else:
                btn.configure(fg_color="transparent", text_color=COLORS["text_secondary"])
        if key == "security":
            self._refresh_tofu_list()

    def _toggle_theme(self) -> None:
        self._is_dark = not self._is_dark
        ctk.set_appearance_mode("dark" if self._is_dark else "light")
        self._theme_btn.configure(
            text=t("sidebar.theme_light") if self._is_dark else t("sidebar.theme_dark"),
            image=self.icons.get("sun" if self._is_dark else "moon", 16),
        )

    def _on_tunnel_mode_change(self, label: str) -> None:
        self._selected_tunnel_mode = _tunnel_options_map().get(label, "auto")

    def _update_lang_indicator(self) -> None:
        is_es = get_language() == "es"
        self._lang_es_lbl.configure(
            font=(FONT_FAMILY, 11, "bold") if is_es else (FONT_FAMILY, 11),
            text_color=COLORS["accent"] if is_es else COLORS["text_muted"],
        )
        self._lang_en_lbl.configure(
            font=(FONT_FAMILY, 11, "bold") if not is_es else (FONT_FAMILY, 11),
            text_color=COLORS["accent"] if not is_es else COLORS["text_muted"],
        )

    def _toggle_language(self) -> None:
        next_lang = "en" if get_language() == "es" else "es"
        set_language(next_lang, persist=True)
        self._apply_language()

    def _apply_language(self) -> None:
        """Refresh all UI texts in-place without recreating widgets or disrupting sessions."""
        self.title(t("app.title", app_name=APP_NAME))

        for refresh_fn in self._i18n_bindings:
            try:
                refresh_fn()
            except Exception:
                pass

        self._update_lang_indicator()
        self._theme_btn.configure(
            text=t("sidebar.theme_light") if self._is_dark else t("sidebar.theme_dark")
        )

        # Tunnel selector (preserve active internal mode)
        tunnel_values = list(_tunnel_options_map().keys())
        self._tunnel_menu.configure(values=tunnel_values)
        self._tunnel_var.set(_tunnel_label(self._selected_tunnel_mode))

        # Host dynamic labels & button
        if self._host_state == "idle":
            self._host_start_btn.configure(text=t("host.btn_start"))
            self._host_status_lbl.configure(text=t("host.status_idle"))
            self._host_lan_lbl.configure(text=t("host.lan_alt", lan="—"))
            self._endpoint_badge.configure(text=t("host.endpoint_idle"))
        elif self._host_state == "starting":
            self._host_start_btn.configure(text=t("host.btn_starting"))
            self._host_status_lbl.configure(text=t("host.status_starting"))
        elif self._host_state == "stopped":
            self._host_start_btn.configure(text=t("host.btn_start"))
            self._host_status_lbl.configure(text=t("host.status_stopped"))
            self._host_lan_lbl.configure(text=t("host.lan_alt", lan="—"))
            self._endpoint_badge.configure(text=t("host.endpoint_idle"))
        elif self._host_state == "running" and self._active_server_info is not None:
            info = self._active_server_info
            scope = (
                t("host.scope_global")
                if info.endpoint.is_internet
                else t("host.scope_lan")
            )
            self._host_start_btn.configure(text=t("host.btn_stop"))
            self._host_status_lbl.configure(
                text=t("host.status_ready", scope=scope, detail=info.endpoint.detail)
            )
            self._host_lan_lbl.configure(text=t("host.lan_alt", lan=info.lan_code))
            self._endpoint_badge.configure(
                text=t(
                    "host.endpoint_active",
                    strategy=info.endpoint.strategy.upper(),
                    port=info.local_port,
                )
            )
        else:
            self._host_start_btn.configure(
                text=t("host.btn_stop")
                if (self._host_server and self._host_server.is_running)
                else t("host.btn_start")
            )

        # Guest dynamic labels & button
        if self._guest_state == "idle":
            self._guest_connect_btn.configure(text=t("guest.btn_connect"))
            self._guest_status_lbl.configure(text=t("guest.status_idle"))
            self._guest_fp_lbl.configure(text=t("guest.fp_idle"))
        elif self._guest_state == "connecting":
            self._guest_connect_btn.configure(text=t("guest.btn_verifying"))
            self._guest_status_lbl.configure(text=t("guest.status_negotiating"))
        elif self._guest_state == "active":
            self._guest_connect_btn.configure(text=t("guest.btn_disconnect"))
            if self._guest_peer_name:
                self._guest_status_lbl.configure(
                    text=t("guest.status_active", peer=self._guest_peer_name)
                )
            if self._guest_session_fp:
                self._guest_fp_lbl.configure(
                    text=t("guest.fp_verified", fp=self._guest_session_fp)
                )
        else:
            self._guest_connect_btn.configure(text=t("guest.btn_connect"))

        # Direct page dynamic labels & buttons
        self._direct_btn.configure(
            text=t("direct.btn_connecting")
            if self._direct_connecting
            else t("direct.btn_connect")
        )
        if self._guest_copy_feedback_key:
            self._guest_copy_feedback_lbl.configure(text=t(self._guest_copy_feedback_key))
        if self._guest_listener_state == "starting":
            self._guest_listen_btn.configure(text=t("direct.btn_listen_starting"))
        elif self._guest_listener_state == "running":
            self._guest_listen_btn.configure(text=t("direct.btn_listen_stop"))
        else:
            self._guest_listen_btn.configure(text=t("direct.btn_listen_start"))

        # Security TOFU frame label + list rows
        self._tofu_list.configure(label_text=t("security.tofu_title"))
        self._refresh_tofu_list()

        # Propagate live language update to any open RemoteControlWindow
        alive_windows: list[RemoteControlWindow] = []
        for win in list(self._remote_windows):
            try:
                if win.winfo_exists():
                    win.refresh_language()
                    alive_windows.append(win)
            except Exception:
                pass
        self._remote_windows = alive_windows

    def _apply_bore_settings(self) -> None:
        h = self._bore_host_entry.get().strip() or BORE_DEFAULT_SERVER
        s = self._bore_secret_entry.get().strip() or None
        self._custom_bore_host = h
        self._custom_bore_secret = s
        self._log_security(t("log.bore_updated", host=h))

    def _log_security(self, msg: str) -> None:
        stamp = time.strftime("%H:%M:%S")

        def _append() -> None:
            if not hasattr(self, "_sec_log"):
                return
            self._sec_log.configure(state="normal")
            self._sec_log.insert("end", f"[{stamp}] {msg}\n")
            self._sec_log.see("end")
            self._sec_log.configure(state="disabled")

        self.after(0, _append)

    # ------------------------------------------------------------------
    # Host Temporary Server Flow
    # ------------------------------------------------------------------

    def _toggle_host_server(self) -> None:
        if self._host_server and self._host_server.is_running:
            self._stop_host_server()
            return

        mode = _tunnel_options_map().get(self._tunnel_var.get(), self._selected_tunnel_mode)
        self._selected_tunnel_mode = mode
        self._host_state = "starting"
        self._host_start_btn.configure(state="disabled", text=t("host.btn_starting"))
        self._host_status_lbl.configure(
            text=t("host.status_starting"),
            text_color=COLORS["info"],
        )

        def _worker() -> None:
            srv = TemporarySessionServer(
                identity=self.identity,
                local_role=ROLE_HOST,
                on_approve_peer=lambda info, ip: self._prompt_peer_approval_blocking(
                    info, ip, t("approval.dir_host_incoming")
                ),
                on_connected=lambda ch: self.after(0, lambda: self._open_host_studio(ch)),
                on_auth_error=lambda err: self._on_host_auth_error(err),
                on_pin_rotated=lambda np, r: self.after(
                    0, lambda: self._on_host_pin_rotated(np, r)
                ),
                on_status=lambda st: self.after(
                    0, lambda: self._host_status_lbl.configure(text=st)
                ),
            )
            try:
                info = srv.start(
                    tunnel_mode=mode,
                    custom_bore_host=self._custom_bore_host,
                    custom_bore_port=self._custom_bore_port,
                    custom_bore_secret=self._custom_bore_secret,
                )
                self._host_server = srv
                self._active_server_info = info
                self.after(0, lambda: self._on_host_server_ready(info))
            except Exception as exc:
                self.after(0, lambda err=str(exc): self._on_host_server_failed(err))

        threading.Thread(target=_worker, name="HostServerStart", daemon=True).start()

    def _on_host_server_ready(self, info: ActiveServerInfo) -> None:
        self._host_state = "running"
        self._host_code_lbl.configure(text=info.session_code)
        self._host_pin_lbl.configure(text=info.pin)
        self._host_lan_lbl.configure(text=t("host.lan_alt", lan=info.lan_code))
        self._copy_all_btn.configure(state="normal")
        self._rotate_pin_btn.configure(state="normal")

        color = COLORS["success"] if info.endpoint.is_internet else COLORS["warning"]
        scope = t("host.scope_global") if info.endpoint.is_internet else t("host.scope_lan")
        self._host_status_lbl.configure(
            text=t("host.status_ready", scope=scope, detail=info.endpoint.detail),
            text_color=color,
        )
        self._endpoint_badge.configure(
            text=t(
                "host.endpoint_active",
                strategy=info.endpoint.strategy.upper(),
                port=info.local_port,
            )
        )
        self._host_start_btn.configure(
            state="normal",
            text=t("host.btn_stop"),
            image=self.icons.mono("stop", 15, "#FFFFFF"),
            fg_color=COLORS["danger"],
            hover_color=COLORS["danger_hover"],
        )
        self._log_security(
            t(
                "log.host_started",
                strategy=info.endpoint.strategy,
                code=info.session_code,
                lan=info.lan_code,
            )
        )

    def _on_host_pin_rotated(self, new_pin: str, reason: str) -> None:
        self._host_pin_lbl.configure(text=new_pin)
        self._host_status_lbl.configure(
            text=t("host.status_pin_rotated", reason=reason),
            text_color=COLORS["warning"],
        )
        self._log_security(t("log.pin_rotated", reason=reason))

    def _manual_rotate_pin(self) -> None:
        if self._host_server and self._host_server.is_running:
            self._host_server.rotate_pin(t("host.pin_rotate_manual"))

    def _on_host_server_failed(self, err: str) -> None:
        self._host_state = "error"
        self._host_status_lbl.configure(
            text=t("host.status_failed", err=err), text_color=COLORS["danger"]
        )
        self._host_start_btn.configure(
            state="normal",
            text=t("host.btn_start"),
            image=self.icons.mono("play", 16, "#FFFFFF"),
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
        )
        self._log_security(t("log.host_start_err", err=err))

    def _stop_host_server(self) -> None:
        if self._host_server:
            self._host_server.stop()
            self._host_server = None
        self._active_server_info = None
        self._host_state = "stopped"
        self._host_code_lbl.configure(text="DR-••••-••••")
        self._host_pin_lbl.configure(text="••••-••••")
        self._host_lan_lbl.configure(text=t("host.lan_alt", lan="—"))
        self._copy_all_btn.configure(state="disabled")
        self._rotate_pin_btn.configure(state="disabled")
        self._host_status_lbl.configure(
            text=t("host.status_stopped"),
            text_color=COLORS["text_secondary"],
        )
        self._endpoint_badge.configure(text=t("host.endpoint_idle"))
        self._host_start_btn.configure(
            state="normal",
            text=t("host.btn_start"),
            image=self.icons.mono("play", 16, "#FFFFFF"),
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
        )
        self._log_security(t("log.host_stopped"))

    def _on_host_auth_error(self, err: str) -> None:
        self._log_security(t("log.host_auth_rejected", err=err))
        self.after(
            0,
            lambda: self._host_status_lbl.configure(text=err, text_color=COLORS["warning"]),
        )

    def _open_host_studio(self, channel: SecureChannel) -> None:
        self._log_security(
            t(
                "log.session_approved",
                peer=channel.info.peer_name,
                fp=channel.info.session_fingerprint,
            )
        )
        self._host_status_lbl.configure(
            text=t("host.status_connected", peer=channel.info.peer_name),
            text_color=COLORS["success"],
        )

        def _on_studio_closed() -> None:
            self._log_security(t("log.session_closed", peer=channel.info.peer_name))
            if self._host_server and self._host_server.is_running:
                self._host_server.release_session_slot()
                self._host_server.rotate_pin(t("host.pin_rotate_ended"))

        win = RemoteControlWindow(
            self,
            channel=channel,
            icons=self.icons,
            on_closed=_on_studio_closed,
        )
        self._remote_windows.append(win)
        win.focus_force()

    def _copy_host_code(self) -> None:
        if self._active_server_info:
            pyperclip.copy(self._active_server_info.session_code)
            self._host_status_lbl.configure(text=t("host.status_copied_code"))

    def _copy_host_pin(self) -> None:
        if self._active_server_info:
            pyperclip.copy(self._active_server_info.pin)
            self._host_status_lbl.configure(text=t("host.status_copied_pin"))

    def _copy_full_invite(self) -> None:
        if not self._active_server_info:
            return
        i = self._active_server_info
        text = t(
            "host.invite_clipboard",
            code=i.session_code,
            pin=i.pin,
            lan=i.lan_code,
        )
        pyperclip.copy(text)
        self._host_status_lbl.configure(text=t("host.status_copied_invite"))

    # ------------------------------------------------------------------
    # Guest Outbound Connection Flow (with TOFU Approval)
    # ------------------------------------------------------------------

    def _toggle_guest_connection(self) -> None:
        if self._guest_agent is not None:
            self._guest_agent.stop(t("guest.revoked_reason"))
            self._guest_agent = None
            return

        code = self._guest_code_entry.get().strip()
        pin = self._guest_pin_entry.get().strip()
        if not code or not pin:
            messagebox.showwarning(
                t("guest.missing_fields_title"),
                t("guest.missing_fields_msg"),
            )
            return

        self._guest_state = "connecting"
        self._guest_connect_btn.configure(state="disabled", text=t("guest.btn_verifying"))
        self._guest_status_lbl.configure(
            text=t("guest.status_negotiating"),
            text_color=COLORS["info"],
        )

        def _worker() -> None:
            try:
                channel = connect_to_session(
                    code_or_address=code,
                    pin=pin,
                    identity=self.identity,
                    local_role=ROLE_GUEST,
                )
                approved = self._prompt_peer_approval_blocking(
                    channel.info,
                    code,
                    t("approval.dir_guest_outbound"),
                )
                if not approved:
                    try:
                        send_json(
                            channel,
                            PacketType.DISCONNECT,
                            {"reason": t("guest.rejected_reason")},
                        )
                    except Exception:
                        pass
                    channel.close()
                    self.after(
                        0,
                        lambda: self._on_guest_connect_error(t("guest.cancelled_err")),
                    )
                    return
                self.after(0, lambda: self._start_guest_agent(channel))
            except Exception as exc:
                self.after(0, lambda err=str(exc): self._on_guest_connect_error(err))

        threading.Thread(target=_worker, name="GuestConnect", daemon=True).start()

    def _start_guest_agent(self, channel: SecureChannel) -> None:
        perms = GuestPermissions(**{k: v.get() for k, v in self._perm_vars.items()})
        self._guest_agent = GuestAgent(
            channel=channel,
            permissions=perms,
            on_audit=lambda m: self._append_guest_log(f"[AUDIT] {m}"),
            on_chat=lambda s, txt: self._append_guest_log(f"[CHAT] {s}: {txt}"),
            on_disconnect=lambda r: self.after(0, lambda: self._on_guest_disconnected(r)),
        )
        self._guest_agent.start()

        self._guest_state = "active"
        self._guest_peer_name = channel.info.peer_name
        self._guest_session_fp = channel.info.session_fingerprint

        self._guest_status_lbl.configure(
            text=t("guest.status_active", peer=channel.info.peer_name),
            text_color=COLORS["success"],
        )
        self._guest_fp_lbl.configure(
            text=t("guest.fp_verified", fp=channel.info.session_fingerprint),
            text_color=COLORS["success"],
        )
        self._guest_connect_btn.configure(
            state="normal",
            text=t("guest.btn_disconnect"),
            image=self.icons.mono("stop", 15, "#FFFFFF"),
            fg_color=COLORS["danger"],
            hover_color=COLORS["danger_hover"],
        )
        self._append_guest_log(
            t(
                "log.session_approved",
                peer=channel.info.peer_name,
                fp=channel.info.session_fingerprint,
            )
        )
        self._log_security(
            t(
                "log.guest_active",
                peer=channel.info.peer_name,
                fp=channel.info.session_fingerprint,
            )
        )

    def _on_guest_connect_error(self, err: str) -> None:
        self._guest_state = "error"
        self._guest_peer_name = None
        self._guest_session_fp = None
        self._guest_status_lbl.configure(
            text=t("guest.status_error", err=err), text_color=COLORS["danger"]
        )
        self._guest_connect_btn.configure(
            state="normal",
            text=t("guest.btn_connect"),
            image=self.icons.mono("play", 15, "#FFFFFF"),
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
        )
        self._append_guest_log(f"[ERROR] {err}")

    def _on_guest_disconnected(self, reason: str) -> None:
        self._guest_agent = None
        self._guest_state = "idle"
        self._guest_peer_name = None
        self._guest_session_fp = None
        if self._guest_server and self._guest_server.is_running:
            self._guest_server.release_session_slot()
            self._guest_server.rotate_pin(t("host.pin_rotate_ended"))
        self._guest_status_lbl.configure(
            text=t("guest.status_idle"), text_color=COLORS["text"]
        )
        self._guest_fp_lbl.configure(
            text=t("guest.fp_idle"), text_color=COLORS["text_muted"]
        )
        self._guest_connect_btn.configure(
            state="normal",
            text=t("guest.btn_connect"),
            image=self.icons.mono("play", 15, "#FFFFFF"),
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
        )
        self._append_guest_log(f"{t('guest.log_end_tag')} {reason}")

    def _sync_guest_permissions(self) -> None:
        if self._guest_agent is None:
            return
        for k, var in self._perm_vars.items():
            setattr(self._guest_agent.permissions, k, var.get())
        self._guest_agent.update_permissions()

    def _append_guest_log(self, line: str) -> None:
        stamp = time.strftime("%H:%M:%S")

        def _do() -> None:
            self._guest_log.configure(state="normal")
            self._guest_log.insert("end", f"[{stamp}] {line}\n")
            self._guest_log.see("end")
            self._guest_log.configure(state="disabled")

        self.after(0, _do)

    def _guest_send_chat(self, _event=None) -> None:
        txt = self._guest_chat_entry.get().strip()
        if not txt or self._guest_agent is None:
            return
        self._guest_chat_entry.delete(0, "end")
        self._guest_agent.send_chat(txt)
        self._append_guest_log(f"[CHAT] {t('guest.chat_you')}: {txt}")

    # ------------------------------------------------------------------
    # Direct Mode Flows (with TOFU Approval)
    # ------------------------------------------------------------------

    def _direct_connect_as_host(self) -> None:
        code = self._direct_code.get().strip()
        pin = self._direct_pin.get().strip()
        if not code or not pin:
            messagebox.showwarning(t("direct.warn_title"), t("direct.warn_msg"))
            return
        self._direct_connecting = True
        self._direct_btn.configure(state="disabled", text=t("direct.btn_connecting"))

        def _worker() -> None:
            try:
                ch = connect_to_session(code, pin, self.identity, ROLE_HOST)
                approved = self._prompt_peer_approval_blocking(
                    ch.info, code, t("approval.dir_direct_host")
                )
                if not approved:
                    ch.close()
                    self.after(
                        0, lambda: self._on_direct_host_err(t("direct.cancelled"))
                    )
                    return
                self.after(0, lambda: self._on_direct_host_ok(ch))
            except Exception as exc:
                self.after(0, lambda e=str(exc): self._on_direct_host_err(e))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_direct_host_ok(self, ch: SecureChannel) -> None:
        self._direct_connecting = False
        self._direct_btn.configure(state="normal", text=t("direct.btn_connect"))
        self._open_host_studio(ch)

    def _on_direct_host_err(self, err: str) -> None:
        self._direct_connecting = False
        self._direct_btn.configure(state="normal", text=t("direct.btn_connect"))
        messagebox.showerror(t("direct.err_title"), err)

    def _toggle_guest_listener(self) -> None:
        if self._guest_server and self._guest_server.is_running:
            self._guest_server.stop()
            self._guest_server = None
            self._guest_listener_state = "idle"
            self._guest_listener_info = None
            self._guest_listener_code = ""
            self._guest_listener_pin = ""
            self._guest_copy_feedback_key = None
            self._guest_srv_code_lbl.configure(text="DR-••••-••••")
            self._guest_srv_pin_lbl.configure(text="••••-••••")
            self._guest_copy_code_btn.configure(state="disabled")
            self._guest_copy_pin_btn.configure(state="disabled")
            self._guest_copy_all_btn.configure(state="disabled")
            self._guest_copy_feedback_lbl.configure(text="")
            self._guest_listen_btn.configure(text=t("direct.btn_listen_start"))
            return

        self._guest_listener_state = "starting"
        self._guest_listen_btn.configure(
            state="disabled", text=t("direct.btn_listen_starting")
        )

        def _worker() -> None:
            srv = TemporarySessionServer(
                identity=self.identity,
                local_role=ROLE_GUEST,
                on_approve_peer=lambda info, ip: self._prompt_peer_approval_blocking(
                    info, ip, t("approval.dir_direct_guest")
                ),
                on_connected=lambda ch: self.after(0, lambda: self._on_direct_guest_accepted(ch)),
                on_auth_error=lambda err: self._log_security(
                    t("log.guest_listener_rejected", err=err)
                ),
                on_pin_rotated=lambda np, r: self.after(
                    0,
                    lambda: self._update_guest_listener_info(
                        srv.info.session_code if srv.info else self._guest_listener_code,
                        np,
                        srv.info,
                    ),
                ),
            )
            try:
                info = srv.start(tunnel_mode="auto")
                self._guest_server = srv
                self.after(
                    0,
                    lambda: (
                        setattr(self, "_guest_listener_state", "running"),
                        self._update_guest_listener_info(info.session_code, info.pin, info),
                        self._guest_listen_btn.configure(
                            state="normal", text=t("direct.btn_listen_stop")
                        ),
                    ),
                )
            except Exception as exc:
                self.after(
                    0,
                    lambda e=str(exc): (
                        setattr(self, "_guest_listener_state", "idle"),
                        self._guest_listen_btn.configure(
                            state="normal", text=t("direct.btn_listen_start")
                        ),
                        messagebox.showerror(t("direct.generic_err"), e),
                    ),
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _update_guest_listener_info(
        self, code: str, pin: str, info: ActiveServerInfo | None = None
    ) -> None:
        self._guest_listener_code = code
        self._guest_listener_pin = pin
        if info is not None:
            self._guest_listener_info = info
        self._guest_srv_code_lbl.configure(text=code or "DR-••••-••••")
        self._guest_srv_pin_lbl.configure(text=pin or "••••-••••")
        btn_state = "normal" if (code and pin) else "disabled"
        self._guest_copy_code_btn.configure(state=btn_state)
        self._guest_copy_pin_btn.configure(state=btn_state)
        self._guest_copy_all_btn.configure(state=btn_state)

    def _flash_guest_copy_feedback(
        self, btn: ctk.CTkButton, feedback_key: str
    ) -> None:
        self._guest_copy_feedback_key = feedback_key
        self._guest_copy_feedback_lbl.configure(text=t(feedback_key))
        btn.configure(image=self.icons.mono("check", 16, "#10B981"))

        if self._guest_copy_reset_job is not None:
            try:
                self.after_cancel(self._guest_copy_reset_job)
            except Exception:
                pass

        def _restore() -> None:
            self._guest_copy_reset_job = None
            for b in (
                self._guest_copy_code_btn,
                self._guest_copy_pin_btn,
                self._guest_copy_all_btn,
            ):
                try:
                    b.configure(image=self.icons.get("copy", 16))
                except Exception:
                    pass

        self._guest_copy_reset_job = self.after(1500, _restore)

    def _copy_guest_code(self) -> None:
        if not self._guest_listener_code:
            return
        pyperclip.copy(self._guest_listener_code)
        self._flash_guest_copy_feedback(
            self._guest_copy_code_btn, "host.status_copied_code"
        )

    def _copy_guest_pin(self) -> None:
        if not self._guest_listener_pin:
            return
        pyperclip.copy(self._guest_listener_pin)
        self._flash_guest_copy_feedback(
            self._guest_copy_pin_btn, "host.status_copied_pin"
        )

    def _copy_guest_invite(self) -> None:
        if not (self._guest_listener_code and self._guest_listener_pin):
            return
        lan = (
            self._guest_listener_info.lan_code
            if self._guest_listener_info is not None
            else "—"
        )
        text = t(
            "host.invite_clipboard",
            code=self._guest_listener_code,
            pin=self._guest_listener_pin,
            lan=lan,
        )
        pyperclip.copy(text)
        self._flash_guest_copy_feedback(
            self._guest_copy_all_btn, "host.status_copied_invite"
        )

    def _on_direct_guest_accepted(self, ch: SecureChannel) -> None:
        self._select_nav("guest")
        self._start_guest_agent(ch)

    # ------------------------------------------------------------------
    # Clean Shutdown
    # ------------------------------------------------------------------

    def _on_app_close(self) -> None:
        for w in list(self._remote_windows):
            try:
                w.close_session()
            except Exception:
                pass
        if self._guest_agent:
            try:
                self._guest_agent.stop(t("app.closed_reason"))
            except Exception:
                pass
        if self._host_server:
            self._host_server.stop()
        if self._guest_server:
            self._guest_server.stop()
        self.destroy()
