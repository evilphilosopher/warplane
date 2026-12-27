"""WarpLane Desktop Receiver GUI v1.2.0 (Modern Dark-Mode Tkinter — zero extra dependencies)."""

from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
import webbrowser

from warplane import __version__
from warplane.server import (
    DEFAULT_PORT,
    WarpLaneContext,
    WarpLaneServer,
    detect_local_ips,
    format_bytes,
    load_or_create_token,
)

BG = "#070b13"
CARD = "#0f1726"
CARD2 = "#0a101c"
BORDER = "#1e2d47"
FG = "#e6edf7"
MUTED = "#8b9bb4"
BLUE = "#3b82f6"
GREEN = "#10b981"
PURPLE = "#7c3aed"
AMBER = "#f59e0b"
RED = "#dc2626"


def _beep() -> None:
    if os.name == "nt":
        try:
            import winsound
            winsound.MessageBeep(winsound.MB_ICONASTERISK)
        except Exception:
            pass


class WarpLaneGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"WarpLane Server v{__version__}")
        self.root.geometry("820x740")
        self.root.minsize(740, 640)
        self.root.configure(bg=BG)

        self.server: WarpLaneServer | None = None
        self.ctx: WarpLaneContext | None = None
        self.ips = detect_local_ips()
        self._chime_pending_done = False
        self._chime_complete_done = False

        default_dest = str(Path.home() / "WarpLane_Received")
        cfg_file = Path.cwd() / "warplane_config.json"
        default_token = load_or_create_token(cfg_file, DEFAULT_PORT)

        self.var_mode = tk.StringVar(value="internet")  # Default to P2P or LAN cleanly toggleable
        self.var_dest = tk.StringVar(value=default_dest)
        self.var_port = tk.StringVar(value=str(DEFAULT_PORT))
        self.var_token = tk.StringVar(value=default_token)
        self.var_ip = tk.StringVar(value=self.ips[0])
        self.var_invite = tk.StringVar(value="")
        self.var_auto_close = tk.BooleanVar(value=False)

        self.var_speed = tk.StringVar(value="0.0 Mbps")
        self.var_speed_sub = tk.StringVar(value="0.00 MiB/s • Peak 0.0")
        self.var_recv = tk.StringVar(value="0 B")
        self.var_recv_sub = tk.StringVar(value="0 files • 0 active")
        self.var_saved = tk.StringVar(value="0 B")
        self.var_saved_sub = tk.StringVar(value="Wire 0.0 Mbps (0%)")
        self.var_free = tk.StringVar(value="-- GB")
        self.var_free_sub = tk.StringVar(value="0 errors • 0 banned")
        self.var_status_line = tk.StringVar(value="Ready — Select LAN/VPN or Internet P2P mode and click Start Server.")

        self._build_ui()
        self._refresh_mode_styles()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._poll_ui()

    def _make_card(self, parent, pady=(0, 10), pad=(14, 12), border_color=BORDER):
        f = tk.Frame(parent, bg=CARD, padx=pad[0], pady=pad[1], highlightbackground=border_color, highlightthickness=1)
        f.pack(fill="x", padx=16, pady=pady)
        return f

    def _build_ui(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("TCombobox", fieldbackground=CARD2, background="#182336", foreground=FG)

        # Header bar
        hdr = tk.Frame(self.root, bg=BG, padx=16, pady=12)
        hdr.pack(fill="x")
        left_h = tk.Frame(hdr, bg=BG)
        left_h.pack(side="left")
        tk.Label(left_h, text=f"WarpLane Server", font=("Segoe UI", 17, "bold"), fg=FG, bg=BG).pack(side="left")
        tk.Label(
            left_h, text=f" v{__version__} ", font=("Segoe UI", 8, "bold"), fg="#60a5fa",
            bg="#15243d", padx=6, pady=2
        ).pack(side="left", padx=(8, 0))
        self.lbl_pill = tk.Label(
            hdr, text="● STOPPED", font=("Segoe UI", 9, "bold"), fg=MUTED, bg="#151f30", padx=12, pady=4
        )
        self.lbl_pill.pack(side="right")

        # Mode segmented buttons
        mode_bar = tk.Frame(self.root, bg=BG, padx=16)
        mode_bar.pack(fill="x", pady=(0, 8))
        self.btn_mode_p2p = tk.Button(
            mode_bar,
            text="Internet P2P  (TLS 1.3 + Auto UPnP + Invite Code)",
            command=lambda: self._select_mode("internet"),
            font=("Segoe UI", 9, "bold"), relief="flat", padx=14, pady=8, cursor="hand2"
        )
        self.btn_mode_p2p.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.btn_mode_lan = tk.Button(
            mode_bar,
            text="LAN / Wi-Fi / VPN  (Local Network Direct)",
            command=lambda: self._select_mode("lan"),
            font=("Segoe UI", 9, "bold"), relief="flat", padx=14, pady=8, cursor="hand2"
        )
        self.btn_mode_lan.pack(side="left", fill="x", expand=True, padx=(6, 0))

        # Inline Approval Banner (hidden until an Internet peer connects)
        self.approval_frame = tk.Frame(
            self.root, bg="#261c0b", padx=14, pady=10, highlightbackground=AMBER, highlightthickness=2
        )
        self.lbl_approval = tk.Label(
            self.approval_frame, text="", fg="#fde68a", bg="#261c0b", font=("Segoe UI", 10, "bold"), justify="left"
        )
        self.lbl_approval.pack(side="left", fill="x", expand=True)
        tk.Button(
            self.approval_frame, text="Accept Transfer", command=lambda: self._decide(True),
            bg=GREEN, fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=12, pady=6, cursor="hand2"
        ).pack(side="right", padx=(6, 0))
        tk.Button(
            self.approval_frame, text="Reject & Block", command=lambda: self._decide(False),
            bg=RED, fg="#fff", font=("Segoe UI", 9, "bold"), relief="flat", padx=12, pady=6, cursor="hand2"
        ).pack(side="right")

        # Live Telemetry KPIs + Sparkline Card
        tel_card = self._make_card(self.root, pady=(0, 8), pad=(12, 10))
        kpi_row = tk.Frame(tel_card, bg=CARD)
        kpi_row.pack(fill="x")
        for idx, (title, v_main, v_sub, col) in enumerate([
            ("EFFECTIVE SPEED", self.var_speed, self.var_speed_sub, GREEN),
            ("TOTAL RECEIVED", self.var_recv, self.var_recv_sub, "#60a5fa"),
            ("COMPRESSION SAVED", self.var_saved, self.var_saved_sub, "#a78bfa"),
            ("DESTINATION FREE", self.var_free, self.var_free_sub, FG),
        ]):
            box = tk.Frame(kpi_row, bg=CARD2, padx=10, pady=8, highlightbackground=BORDER, highlightthickness=1)
            box.grid(row=0, column=idx, sticky="nsew", padx=(0 if idx == 0 else 6, 0))
            tk.Label(box, text=title, fg=MUTED, bg=CARD2, font=("Segoe UI", 7, "bold")).pack()
            tk.Label(box, textvariable=v_main, fg=col, bg=CARD2, font=("Segoe UI", 13, "bold")).pack(pady=(2, 1))
            tk.Label(box, textvariable=v_sub, fg=MUTED, bg=CARD2, font=("Segoe UI", 8)).pack()
            kpi_row.columnconfigure(idx, weight=1)

        self.spark = tk.Canvas(tel_card, height=74, bg="#060a12", highlightthickness=1, highlightbackground=BORDER)
        self.spark.pack(fill="x", pady=(8, 0))

        # Configuration & Share Card
        cfg = self._make_card(self.root, pady=(0, 8), pad=(14, 12))

        tk.Label(cfg, text="Destination:", fg=MUTED, bg=CARD, font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w", pady=4)
        tk.Entry(cfg, textvariable=self.var_dest, bg=CARD2, fg=FG, insertbackground=FG, relief="flat").grid(
            row=0, column=1, sticky="ew", padx=8, pady=4, ipady=4
        )
        dest_btns = tk.Frame(cfg, bg=CARD)
        dest_btns.grid(row=0, column=2, pady=4, sticky="e")
        tk.Button(dest_btns, text="Browse...", command=self._browse_dest, bg="#182336", fg=FG, relief="flat", padx=10, pady=3, cursor="hand2").pack(side="left")
        tk.Button(dest_btns, text="Open", command=self._open_dest_folder, bg="#182336", fg="#93c5fd", relief="flat", padx=10, pady=3, cursor="hand2").pack(side="left", padx=(6, 0))

        tk.Label(cfg, text="Port / LAN IP:", fg=MUTED, bg=CARD, font=("Segoe UI", 9, "bold")).grid(row=1, column=0, sticky="w", pady=4)
        net_row = tk.Frame(cfg, bg=CARD)
        net_row.grid(row=1, column=1, columnspan=2, sticky="ew", padx=8, pady=4)
        tk.Entry(net_row, textvariable=self.var_port, bg=CARD2, fg=FG, insertbackground=FG, relief="flat", width=7).pack(side="left", ipady=4)
        tk.Label(net_row, text="  LAN IP:", fg=MUTED, bg=CARD, font=("Segoe UI", 9)).pack(side="left")
        ttk.Combobox(net_row, textvariable=self.var_ip, values=self.ips, width=18, state="readonly").pack(side="left", padx=(6, 12))
        tk.Checkbutton(
            net_row, text="Auto-close port after transfer completes", variable=self.var_auto_close,
            bg=CARD, fg=MUTED, selectcolor=CARD2, activebackground=CARD, activeforeground=FG, font=("Segoe UI", 8)
        ).pack(side="left")

        tk.Label(cfg, text="Access Token:", fg=MUTED, bg=CARD, font=("Segoe UI", 9, "bold")).grid(row=2, column=0, sticky="w", pady=4)
        tk.Entry(cfg, textvariable=self.var_token, bg=CARD2, fg=GREEN, insertbackground=FG, relief="flat").grid(
            row=2, column=1, sticky="ew", padx=8, pady=4, ipady=4
        )
        tk.Button(cfg, text="Regenerate", command=self._regen_token, bg="#182336", fg=FG, relief="flat", padx=10, pady=3, cursor="hand2").grid(
            row=2, column=2, pady=4, sticky="ew"
        )

        tk.Label(cfg, text="Warp Invite:", fg=MUTED, bg=CARD, font=("Segoe UI", 9, "bold")).grid(row=3, column=0, sticky="w", pady=4)
        tk.Entry(
            cfg, textvariable=self.var_invite, bg=CARD2, fg="#60a5fa", readonlybackground=CARD2, relief="flat", state="readonly"
        ).grid(row=3, column=1, sticky="ew", padx=8, pady=4, ipady=4)
        inv_btns = tk.Frame(cfg, bg=CARD)
        inv_btns.grid(row=3, column=2, pady=4, sticky="e")
        self.btn_copy_inv = tk.Button(
            inv_btns, text="Copy Invite", command=self._copy_invite, bg=GREEN, fg="#fff",
            relief="flat", padx=9, pady=3, state="disabled", cursor="hand2"
        )
        self.btn_copy_inv.pack(side="left")
        self.btn_share = tk.Button(
            inv_btns, text="Share Msg", command=self._copy_share_msg, bg=PURPLE, fg="#fff",
            relief="flat", padx=9, pady=3, state="disabled", cursor="hand2"
        )
        self.btn_share.pack(side="left", padx=(6, 0))

        cfg.columnconfigure(1, weight=1)

        # Primary Action Bar
        act = tk.Frame(self.root, bg=BG, padx=16, pady=2)
        act.pack(fill="x")
        self.btn_toggle = tk.Button(
            act, text="▶  Start Server", command=self._toggle_server, bg=GREEN, fg="#fff",
            font=("Segoe UI", 10, "bold"), relief="flat", padx=20, pady=8, cursor="hand2"
        )
        self.btn_toggle.pack(side="left")
        self.btn_dash = tk.Button(
            act, text="Open Web Dashboard", command=self._open_dashboard, bg=BLUE, fg="#fff",
            font=("Segoe UI", 9, "bold"), relief="flat", padx=14, pady=8, state="disabled", cursor="hand2"
        )
        self.btn_dash.pack(side="left", padx=(8, 0))
        self.btn_copy = tk.Button(
            act, text="Copy Sender Command", command=self._copy_sender_cmd, bg="#182336", fg=FG,
            font=("Segoe UI", 9, "bold"), relief="flat", padx=14, pady=8, state="disabled", cursor="hand2"
        )
        self.btn_copy.pack(side="left", padx=(8, 0))
        if os.name == "nt":
            tk.Button(
                act, text="Firewall Helper", command=self._firewall_helper, bg="#182336", fg=MUTED,
                font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=8, cursor="hand2"
            ).pack(side="right")

        # Status + Activity Log
        st_lbl = tk.Label(self.root, textvariable=self.var_status_line, fg="#93c5fd", bg=BG, font=("Segoe UI", 9, "bold"), anchor="w")
        st_lbl.pack(fill="x", padx=18, pady=(8, 4))

        log_wrap = tk.Frame(self.root, bg=BG, padx=16)
        log_wrap.pack(fill="both", expand=True, pady=(0, 14))
        self.txt_log = tk.Text(
            log_wrap, bg="#05080f", fg="#b9c7da", font=("Consolas", 9),
            relief="flat", highlightbackground=BORDER, highlightthickness=1, state="disabled"
        )
        self.txt_log.pack(fill="both", expand=True)

    def _select_mode(self, mode: str) -> None:
        if self.server is not None:
            messagebox.showinfo("Server Running", "Stop the server before switching transfer mode.")
            return
        self.var_mode.set(mode)
        self._refresh_mode_styles()

    def _refresh_mode_styles(self) -> None:
        if self.var_mode.get() == "internet":
            self.btn_mode_p2p.configure(bg="#065f46", fg="#ecfdf5")
            self.btn_mode_lan.configure(bg="#131d2f", fg=MUTED)
        else:
            self.btn_mode_lan.configure(bg="#1d4ed8", fg="#eff6ff")
            self.btn_mode_p2p.configure(bg="#131d2f", fg=MUTED)

    def _append_log(self, line: str) -> None:
        def _do():
            self.txt_log.configure(state="normal")
            self.txt_log.insert("end", line + "\n")
            self.txt_log.see("end")
            self.txt_log.configure(state="disabled")
        self.root.after(0, _do)

    def _flash_btn(self, btn: tk.Button, copied_text: str = "✓ Copied!") -> None:
        orig = btn.cget("text")
        btn.configure(text=copied_text)
        self.root.after(1400, lambda: btn.configure(text=orig))

    def _on_pending_transfer(self, req: dict) -> None:
        def _show():
            if self.ctx is None or self.ctx.security.approval_status != "pending":
                return
            _beep()
            self.lbl_approval.configure(
                text=f"Incoming Internet Transfer from {req['peer_ip']}  •  {req['files']:,} files ({req['total_h']})"
            )
            self.approval_frame.pack(fill="x", padx=16, pady=(0, 8), before=self.root.winfo_children()[2])
            self.lbl_pill.configure(text="● APPROVAL NEEDED", fg="#fbbf24", bg="#3d2c0b")
            self.root.deiconify()
            self.root.lift()
        self.root.after(0, _show)

    def _decide(self, accept: bool) -> None:
        if self.ctx is not None:
            self.ctx.security.set_decision(accept)
            self._append_log(f"Receiver {'APPROVED' if accept else 'REJECTED & BLOCKED'} incoming transfer.")
        self.approval_frame.pack_forget()
        if accept:
            self.lbl_pill.configure(text="● TRANSFERRING", fg=GREEN, bg="#0a2e23")

    def _on_transfer_complete(self) -> None:
        def _done():
            _beep()
            self.lbl_pill.configure(text="● COMPLETED", fg="#34d399", bg="#064e3b")
            self.var_status_line.set("Transfer Complete! All files verified by SHA-256.")
            if self.var_auto_close.get():
                self._append_log("Auto-close enabled — closing ports & removing UPnP mapping in 3s...")
                self.root.after(3000, self._stop_server)
        self.root.after(0, _done)

    def _browse_dest(self) -> None:
        chosen = filedialog.askdirectory(initialdir=self.var_dest.get() or str(Path.home()))
        if chosen:
            self.var_dest.set(chosen)

    def _open_dest_folder(self) -> None:
        p = Path(self.var_dest.get().strip() or Path.home())
        p.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            os.startfile(str(p))
        else:
            webbrowser.open(p.as_uri())

    def _regen_token(self) -> None:
        if self.server is not None:
            messagebox.showinfo("Server Running", "Stop the server before changing the access token.")
            return
        self.var_token.set(secrets.token_urlsafe(16))

    def _firewall_helper(self) -> None:
        port = self.var_port.get().strip() or "8899"
        if not messagebox.askyesno(
            "Windows Firewall Helper",
            f"Add Windows Firewall inbound TCP rule for port {port}?\n"
            "(Requests Administrator UAC permission once so peers on LAN/VPN can connect.)",
        ):
            return
        ps = (
            f"New-NetFirewallRule -DisplayName 'WarpLane-{port}' -Direction Inbound "
            f"-Protocol TCP -LocalPort {port} -Action Allow -ErrorAction SilentlyContinue"
        )
        try:
            subprocess.Popen(
                ["powershell", "-NoProfile", "-Command", f"Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -Command \"{ps}\"'"],
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self._append_log(f"Launched elevated Firewall rule prompt for TCP port {port}.")
        except Exception as exc:
            messagebox.showerror("Firewall Helper Error", str(exc))

    def _toggle_server(self) -> None:
        if self.server is not None:
            self._stop_server()
            return
        try:
            port = int(self.var_port.get().strip())
            if not (1 <= port <= 65535):
                raise ValueError("Port must be 1–65535")
            dest = Path(self.var_dest.get().strip())
            internet = self.var_mode.get() == "internet"
            tok = secrets.token_urlsafe(24) if internet else (self.var_token.get().strip() or secrets.token_urlsafe(16))
            self.var_token.set(tok)
            self._chime_pending_done = False
            self._chime_complete_done = False

            self.var_status_line.set("Starting..." + (" (mapping UPnP/NAT-PMP & generating TLS 1.3 cert)" if internet else ""))
            self.root.update_idletasks()

            self.ctx = WarpLaneContext(
                upload_root=dest,
                host="0.0.0.0",
                port=port,
                token=tok,
                log_callback=self._append_log,
                internet_mode=internet,
                require_approval=internet,
                on_pending_callback=self._on_pending_transfer if internet else None,
                on_complete_callback=self._on_transfer_complete,
                auto_close=self.var_auto_close.get(),
            )
            self.server = WarpLaneServer(self.ctx, inhibit_sleep=True)
            self.server.start()

            if internet:
                self.var_invite.set(self.ctx.invite_code)
                self.btn_copy_inv.configure(state="normal")
                self.btn_share.configure(state="normal")
                nat_lbl = self.ctx.nat_result.method.upper() if self.ctx.nat_result else "TLS"
                self.lbl_pill.configure(text=f"● P2P LIVE ({nat_lbl})", fg="#34d399", bg="#064e3b")
                self.var_status_line.set(f"Internet P2P Active on TLS 1.3 port {self.ctx.p2p_port} — Click 'Copy Invite' or 'Share Msg'!")
                self._append_log("One-Time Warp Invite Code ready! Share it privately with the sender.")
                if self.ctx.nat_result and self.ctx.nat_result.warning:
                    messagebox.showwarning("NAT / Router Diagnostic", self.ctx.nat_result.warning)
            else:
                self.var_invite.set("(Switch to Internet P2P mode for Invite Codes)")
                self.btn_copy_inv.configure(state="disabled")
                self.btn_share.configure(state="disabled")
                url = f"http://{self.var_ip.get()}:{port}/"
                self.lbl_pill.configure(text="● LAN LIVE", fg="#60a5fa", bg="#172554")
                self.var_status_line.set(f"LAN/VPN Server Running at {url}  →  {self.ctx.upload_root}")
                self._append_log(f"WarpLane LAN Server listening at {url}")

            self.btn_toggle.configure(text="■  Stop Server", bg=RED)
            self.btn_dash.configure(state="normal")
            self.btn_copy.configure(state="normal")
        except Exception as exc:
            messagebox.showerror("Failed to Start Server", str(exc))
            self._stop_server()

    def _stop_server(self) -> None:
        self.approval_frame.pack_forget()
        if self.server is not None:
            try:
                self.server.stop()
            except Exception:
                pass
            self.server = None
            self.ctx = None
        self.var_invite.set("")
        self.lbl_pill.configure(text="● STOPPED", fg=MUTED, bg="#151f30")
        self.var_status_line.set("Stopped — Sockets closed and temporary UPnP mappings removed.")
        self.btn_toggle.configure(text="▶  Start Server", bg=GREEN)
        self.btn_dash.configure(state="disabled")
        self.btn_copy.configure(state="disabled")
        self.btn_copy_inv.configure(state="disabled")
        self.btn_share.configure(state="disabled")
        self._append_log("Server stopped cleanly.")

    def _open_dashboard(self) -> None:
        if self.ctx is not None:
            webbrowser.open(f"http://127.0.0.1:{self.ctx.port}/")

    def _copy_invite(self) -> None:
        if self.ctx is None or not self.ctx.invite_code:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self.ctx.invite_code)
        self._flash_btn(self.btn_copy_inv)
        self._append_log("Copied Warp Invite Code to clipboard!")

    def _copy_share_msg(self) -> None:
        if self.ctx is None or not self.ctx.invite_code:
            return
        msg = (
            "WarpLane Direct P2P Transfer Ready!\n"
            "1. Download WarpLane-Sender.exe: https://github.com/evilphilosopher/warplane/releases/latest\n"
            f"2. Open it, pick your folder, and paste this one-time Invite Code:\n{self.ctx.invite_code}"
        )
        self.root.clipboard_clear()
        self.root.clipboard_append(msg)
        self._flash_btn(self.btn_share)
        self._append_log("Copied ready-to-send share message for WhatsApp / Discord!")

    def _copy_sender_cmd(self) -> None:
        if self.ctx is None:
            return
        if self.ctx.internet_mode and self.ctx.invite_code:
            cmd = f'WarpLane-Sender.exe --source "D:\\FolderToSend" --invite "{self.ctx.invite_code}"'
        else:
            base = f"http://{self.var_ip.get()}:{self.ctx.port}"
            cmd = (
                f'irm "{base}/send.ps1?token={self.ctx.token}" -OutFile "$env:TEMP\\warplane_send.ps1"; '
                f'powershell -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\\warplane_send.ps1" '
                f'-Source "D:\\FolderToSend" -Streams 8'
            )
        self.root.clipboard_clear()
        self.root.clipboard_append(cmd)
        self._flash_btn(self.btn_copy)
        self._append_log("Copied sender CLI command to clipboard!")

    def _draw_sparkline(self, hist_raw: list[float], hist_wire: list[float]) -> None:
        c = self.spark
        c.delete("all")
        w = max(100, c.winfo_width())
        h = max(40, c.winfo_height())
        max_v = max(20.0, max(hist_raw or [0.0]), max(hist_wire or [0.0])) * 1.15
        for i in (1, 2, 3):
            y = int(h * i / 4)
            c.create_line(0, y, w, y, fill="#152033", dash=(3, 4))
        c.create_text(8, 10, anchor="nw", text=f"{max_v:.0f} Mbps", fill="#64748b", font=("Segoe UI", 7))

        def _pts(arr):
            if len(arr) < 2:
                return []
            pts = []
            step = w / (len(arr) - 1)
            for idx, v in enumerate(arr):
                x = idx * step
                y = h - 4 - (v / max_v) * (h - 10)
                pts.extend([x, y])
            return pts

        p_raw = _pts(hist_raw)
        p_wire = _pts(hist_wire)
        if p_raw:
            c.create_line(*p_raw, fill=GREEN, width=2, smooth=True)
        if p_wire:
            c.create_line(*p_wire, fill=BLUE, width=1.5, smooth=True)

    def _poll_ui(self) -> None:
        if self.ctx is not None:
            try:
                t = self.ctx.telemetry.snapshot()
                s = self.ctx.state.get_summary_status()
                sec = self.ctx.security.snapshot()
                free_gb = shutil.disk_usage(self.ctx.upload_root).free / (1024 ** 3)
                self.var_speed.set(f"{t['raw_mbps']:.1f} Mbps")
                self.var_speed_sub.set(f"{t['raw_mbs']:.2f} MiB/s • Peak {t['peak_mbps']:.1f}")
                self.var_recv.set(format_bytes(s["total_received_bytes"]))
                self.var_recv_sub.set(f"{s['completed_files']:,} files • {t['active_streams']} streams")
                self.var_saved.set(format_bytes(t["compression_saved_bytes"]))
                self.var_saved_sub.set(f"Wire {t['wire_mbps']:.1f} Mbps ({t['compression_saved_pct']:.0f}%)")
                self.var_free.set(f"{free_gb:.1f} GB")
                self.var_free_sub.set(f"{t['session_errors']} errs • {sec['banned_count']} banned")
                self._draw_sparkline(t.get("history_mbps", []), t.get("history_wire_mbps", []))
            except Exception:
                pass
        else:
            self._draw_sparkline([0.0] * 30, [0.0] * 30)
        self.root.after(1000, self._poll_ui)

    def _on_close(self) -> None:
        self._stop_server()
        self.root.destroy()


def launch_gui() -> None:
    import ctypes
    import sys

    if os.name == "nt" and getattr(sys, "frozen", False):
        try:
            hwnd = ctypes.windll.kernel32.GetConsoleWindow()
            if hwnd:
                ctypes.windll.user32.ShowWindow(hwnd, 0)
        except Exception:
            pass
    root = tk.Tk()
    WarpLaneGUI(root)
    root.mainloop()
