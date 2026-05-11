"""Tkinter dashboards for the client/server demo."""

from __future__ import annotations

import tkinter as tk
from datetime import datetime
from queue import Empty, Queue
from tkinter import ttk
from typing import Callable


class ConnectionDashboard:
    def __init__(
        self,
        title: str,
        local_label: str,
        remote_label: str,
        login_callback: Callable[[str, str], None] | None = None,
        send_callback: Callable[[str, str, str], None] | None = None,
        logout_callback: Callable[[], None] | None = None,
        default_username: str = "",
        default_password: str = "",
        default_message: str = "",
    ) -> None:
        self.root = tk.Tk()
        self.root.title(title)
        self.root.geometry("900x760")
        self.root.minsize(820, 700)
        self.root.configure(bg="#f3efe7")

        self.events: Queue[tuple[str, str]] = Queue()
        self.status_var = tk.StringVar(value="Idle")
        self.status_badge_var = tk.StringVar(value="OFFLINE")
        self.local_var = tk.StringVar(value=local_label)
        self.remote_var = tk.StringVar(value=remote_label)
        self.login_callback = login_callback
        self.send_callback = send_callback
        self.logout_callback = logout_callback
        self.username_var = tk.StringVar(value=default_username)
        self.password_var = tk.StringVar(value=default_password)
        self.message_var = tk.StringVar(value=default_message)
        self.login_button: ttk.Button | None = None
        self.send_button: ttk.Button | None = None
        self.logout_button: ttk.Button | None = None
        self.message_input: tk.Text | None = None

        self._configure_styles()
        self._build_layout()
        self.root.after(150, self._drain_events)

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("App.TFrame", background="#f3efe7")
        style.configure("Panel.TFrame", background="#fffdf8")
        style.configure(
            "Title.TLabel",
            background="#f3efe7",
            foreground="#1f2933",
            font=("Segoe UI Semibold", 22),
        )
        style.configure(
            "Muted.TLabel",
            background="#f3efe7",
            foreground="#52606d",
            font=("Segoe UI", 10),
        )
        style.configure(
            "PanelMuted.TLabel",
            background="#fffdf8",
            foreground="#52606d",
            font=("Segoe UI", 10),
        )
        style.configure(
            "Section.TLabel",
            background="#fffdf8",
            foreground="#102a43",
            font=("Segoe UI Semibold", 11),
        )
        style.configure(
            "Card.TLabelframe",
            background="#fffdf8",
            borderwidth=1,
            relief="solid",
        )
        style.configure(
            "Card.TLabelframe.Label",
            background="#fffdf8",
            foreground="#334e68",
            font=("Segoe UI Semibold", 11),
        )
        style.configure(
            "Field.TEntry",
            fieldbackground="#fffdf8",
            bordercolor="#bcccdc",
            lightcolor="#bcccdc",
            darkcolor="#bcccdc",
            padding=6,
        )

    def _build_layout(self) -> None:
        frame = ttk.Frame(self.root, padding=18, style="App.TFrame")
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(4, weight=1)

        header = ttk.Frame(frame, style="App.TFrame")
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(0, weight=1)

        title = ttk.Label(header, text=self.root.title(), style="Title.TLabel")
        title.grid(row=0, column=0, sticky="w")

        subtitle = ttk.Label(
            header,
            text="Secure session workflow with login, encrypted messaging, and explicit logout.",
            style="Muted.TLabel",
        )
        subtitle.grid(row=1, column=0, sticky="w", pady=(4, 0))

        status_panel = tk.Frame(
            frame,
            bg="#fffdf8",
            highlightbackground="#d9e2ec",
            highlightthickness=1,
            bd=0,
            padx=16,
            pady=12,
        )
        status_panel.grid(row=1, column=0, sticky="ew", pady=(16, 16))
        status_panel.grid_columnconfigure(1, weight=1)

        status_badge = tk.Label(
            status_panel,
            textvariable=self.status_badge_var,
            bg="#d9e2ec",
            fg="#102a43",
            font=("Segoe UI Semibold", 10),
            padx=12,
            pady=6,
        )
        status_badge.grid(row=0, column=0, sticky="w", padx=(0, 14))

        status = ttk.Label(
            status_panel,
            textvariable=self.status_var,
            style="Section.TLabel",
        )
        status.grid(row=0, column=1, sticky="w")

        diagram_card = tk.Frame(
            frame,
            bg="#fffdf8",
            highlightbackground="#d9e2ec",
            highlightthickness=1,
            bd=0,
            padx=14,
            pady=14,
        )
        diagram_card.grid(row=2, column=0, sticky="ew")

        canvas = tk.Canvas(
            diagram_card,
            height=170,
            bg="#fffdf8",
            highlightthickness=0,
            bd=0,
        )
        canvas.pack(fill="x")
        canvas.create_rectangle(40, 46, 250, 128, fill="#dceefb", outline="#186faf", width=2)
        canvas.create_rectangle(620, 46, 830, 128, fill="#e8f7d9", outline="#4d7c0f", width=2)
        canvas.create_text(145, 73, text=self.local_var.get(), font=("Segoe UI Semibold", 14), fill="#0f172a")
        canvas.create_text(725, 73, text=self.remote_var.get(), font=("Segoe UI Semibold", 14), fill="#0f172a")
        canvas.create_text(145, 101, text="Session endpoint", font=("Segoe UI", 10), fill="#486581")
        canvas.create_text(725, 101, text="Secure receiver", font=("Segoe UI", 10), fill="#486581")
        canvas.create_line(250, 86, 620, 86, fill="#475569", width=4, arrow=tk.LAST, arrowshape=(12, 14, 5))
        canvas.create_text(435, 56, text="Encrypted channel", font=("Segoe UI Semibold", 11), fill="#475569")
        canvas.create_text(435, 110, text="Login once  •  send many messages  •  logout to close", font=("Segoe UI", 10), fill="#7b8794")

        if self.login_callback is not None or self.send_callback is not None:
            self._build_input_panel(frame)

        log_card = ttk.LabelFrame(frame, text="Activity Log", style="Card.TLabelframe", padding=12)
        log_card.grid(row=4, column=0, sticky="nsew", pady=(16, 0))
        log_card.columnconfigure(0, weight=1)
        log_card.rowconfigure(0, weight=1)

        self.log_text = tk.Text(
            log_card,
            wrap="word",
            height=16,
            font=("Consolas", 10),
            bg="#fcfbf7",
            fg="#243b53",
            insertbackground="#243b53",
            relief="flat",
            padx=10,
            pady=10,
        )
        self.log_text.grid(row=0, column=0, sticky="nsew")
        self.log_text.configure(state="disabled")

        scrollbar = ttk.Scrollbar(log_card, orient="vertical", command=self.log_text.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.log_text.configure(yscrollcommand=scrollbar.set)

    def _build_input_panel(self, parent: ttk.Frame) -> None:
        panel = ttk.LabelFrame(parent, text="Client Controls", style="Card.TLabelframe", padding=14)
        panel.grid(row=3, column=0, sticky="ew", pady=(16, 0))

        helper = ttk.Label(
            panel,
            text="Open a session with your credentials, then send messages without re-entering the password.",
            style="PanelMuted.TLabel",
        )
        helper.grid(row=0, column=0, columnspan=4, sticky="w", pady=(0, 12))

        ttk.Label(panel, text="Username", style="Section.TLabel").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=(0, 8))
        ttk.Entry(panel, textvariable=self.username_var, width=28, style="Field.TEntry").grid(
            row=1,
            column=1,
            sticky="ew",
            pady=(0, 8),
        )

        ttk.Label(panel, text="Password", style="Section.TLabel").grid(row=1, column=2, sticky="w", padx=(16, 8), pady=(0, 8))
        ttk.Entry(panel, textvariable=self.password_var, show="*", width=28, style="Field.TEntry").grid(
            row=1,
            column=3,
            sticky="ew",
            pady=(0, 8),
        )

        ttk.Label(panel, text="Message", style="Section.TLabel").grid(row=2, column=0, sticky="nw", padx=(0, 8), pady=(4, 0))
        message_entry = tk.Text(
            panel,
            height=6,
            wrap="word",
            font=("Segoe UI", 10),
            bg="#fcfbf7",
            fg="#243b53",
            relief="flat",
            highlightbackground="#bcccdc",
            highlightthickness=1,
            padx=10,
            pady=8,
        )
        message_entry.grid(row=2, column=1, columnspan=3, sticky="ew", pady=(4, 0))
        message_entry.insert("1.0", self.message_var.get())
        self.message_input = message_entry

        self.login_button = tk.Button(
            panel,
            text="Login",
            command=self._on_login_clicked,
            font=("Segoe UI Semibold", 10),
            bg="#0f766e",
            fg="#ffffff",
            activebackground="#115e59",
            activeforeground="#ffffff",
            relief="flat",
            bd=0,
            padx=16,
            pady=8,
            cursor="hand2",
        )
        self.login_button.grid(row=3, column=1, sticky="w", pady=(14, 0))

        self.send_button = tk.Button(
            panel,
            text="Send Secure Message",
            command=self._on_send_clicked,
            state="disabled",
            font=("Segoe UI Semibold", 10),
            bg="#d97706",
            fg="#ffffff",
            activebackground="#b45309",
            activeforeground="#ffffff",
            disabledforeground="#f8fafc",
            relief="flat",
            bd=0,
            padx=16,
            pady=8,
            cursor="hand2",
        )
        self.send_button.grid(row=3, column=2, sticky="e", pady=(14, 0))

        self.logout_button = tk.Button(
            panel,
            text="Logout",
            command=self._on_logout_clicked,
            state="disabled",
            font=("Segoe UI Semibold", 10),
            bg="#e5e7eb",
            fg="#1f2937",
            activebackground="#d1d5db",
            activeforeground="#111827",
            disabledforeground="#9ca3af",
            relief="flat",
            bd=0,
            padx=16,
            pady=8,
            cursor="hand2",
        )
        self.logout_button.grid(row=3, column=3, sticky="e", pady=(14, 0), padx=(8, 0))

        panel.columnconfigure(1, weight=1)
        panel.columnconfigure(2, weight=1)
        panel.columnconfigure(3, weight=1)

    def _on_login_clicked(self) -> None:
        if self.login_callback is None:
            return

        self.login_callback(
            self.username_var.get().strip(),
            self.password_var.get().strip(),
        )

    def _on_send_clicked(self) -> None:
        if self.send_callback is None:
            return

        message = self.message_input.get("1.0", "end").strip()
        self.message_var.set(message)
        self.send_callback(
            self.username_var.get().strip(),
            self.password_var.get().strip(),
            message,
        )

    def _on_logout_clicked(self) -> None:
        if self.logout_callback is None:
            return
        self.logout_callback()

    def set_status(self, text: str) -> None:
        self.events.put(("status", text))

    def log(self, message: str) -> None:
        self.events.put(("log", message))

    def set_send_enabled(self, enabled: bool) -> None:
        self.events.put(("send_state", "normal" if enabled else "disabled"))

    def set_login_enabled(self, enabled: bool) -> None:
        self.events.put(("login_state", "normal" if enabled else "disabled"))

    def set_logout_enabled(self, enabled: bool) -> None:
        self.events.put(("logout_state", "normal" if enabled else "disabled"))

    def clear_message(self) -> None:
        self.events.put(("clear_message", ""))

    def run(self) -> None:
        self.root.mainloop()

    def _drain_events(self) -> None:
        while True:
            try:
                event_type, message = self.events.get_nowait()
            except Empty:
                break

            if event_type == "status":
                self.status_var.set(message)
                self._update_status_badge(message)
            elif event_type == "login_state":
                if self.login_button is not None:
                    self.login_button.configure(state=message)
            elif event_type == "send_state":
                if self.send_button is not None:
                    self.send_button.configure(state=message)
            elif event_type == "logout_state":
                if self.logout_button is not None:
                    self.logout_button.configure(state=message)
            elif event_type == "clear_message":
                if self.message_input is not None:
                    self.message_input.delete("1.0", "end")
            else:
                self.log_text.configure(state="normal")
                timestamp = datetime.now().strftime("%H:%M:%S")
                self.log_text.insert("end", f"[{timestamp}] {message}\n")
                self.log_text.see("end")
                self.log_text.configure(state="disabled")

        self.root.after(150, self._drain_events)

    def _update_status_badge(self, status_text: str) -> None:
        normalized = status_text.lower()
        if "logged in" in normalized or "message delivered" in normalized or "authenticated" in normalized:
            self.status_badge_var.set("ACTIVE")
        elif "connecting" in normalized or "preparing" in normalized or "connected" in normalized:
            self.status_badge_var.set("IN PROGRESS")
        elif "error" in normalized or "rejected" in normalized:
            self.status_badge_var.set("ERROR")
        elif "logged out" in normalized or "idle" in normalized:
            self.status_badge_var.set("OFFLINE")
        else:
            self.status_badge_var.set("READY")
