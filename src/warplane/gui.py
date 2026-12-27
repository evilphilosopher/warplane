"""WarpLane Desktop Launcher GUI (Pure Python Tkinter — LAN/VPN + Hardened Internet P2P Mode)."""

from __future__ import annotations

import secrets
import shutil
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


class WarpLaneGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"WarpLane Server v{__version__}")
        self.root.geometry("720x610")
        self.root.minsize(650, 540)
        self.root.configure(bg="#0b111c")

        self.server: WarpLaneServer | None = None
        self.ctx: WarpLaneContext | None = None
        self.ips = detect_local_ips()

        default_dest = str(Path.home() / "WarpLane_Received")
        cfg_file = Path.cwd() / "warplane_config.json"
        default_token = load_or_create_token(cfg_file, DEFAULT_PORT)

        self.var_mode = tk.StringVar(value="lan")  # "lan" | "internet"
        self.var_dest = tk.StringVar(value=default_dest)
        self.var_port = tk.StringVar(value=str(DEFAULT_PORT))
        self.var_token = tk.StringVar(value=default_token)
        self.var_ip = tk.StringVar(value=self.ips[0])
        self.var_invite = tk.StringVar(value="")
        self.var_status = tk.StringVar(value="Stopped — Choose LAN/VPN or Internet P2P mode and click Start Server.")
        self.var_live = tk.StringVar(value="Speed: 0.0 Mbps  |  Received: 0 B (0 files)  |  Active Streams: 0")

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._poll_ui()

    def _build_ui(self) -> None:
        bg = "#0b111c"
        card = "#121a2a"
        fg = "#e6edf3"
        muted = "#8b9bb4"
        accent = "#3b82f6"
        green = "#10b981"

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("TCombobox", fieldbackground="#0d1420", background="#1a2538", foreground=fg)

        hdr = tk.Frame(self.root, bg=bg, padx=18, pady=10)
        hdr.pack(fill="x")
        tk.Label(hdr, text=f"WarpLane Server v{__version__}", font=("Segoe UI", 16, "bold"), fg=fg, bg=bg).pack(anchor="w")
        tk.Label(
            hdr,
            text="Multi-Tier Transfer Receiver  •  LAN/VPN or Hardened Internet P2P (TLS 1.3 + Auto UPnP)",
            font=("Segoe UI", 9),
            fg=muted,
            bg=bg,
        ).pack(anchor="w", pady=(2, 0))

        # Mode selector card
        mode_frm = tk.Frame(self.root, bg=card, padx=16, pady=10, highlightbackground="#1f2d44", highlightthickness=1)
        mode_frm.pack(fill="x", padx=18, pady=(0, 8))
        tk.Label(mode_frm, text="Transfer Mode:", fg=muted, bg=card, font=("Segoe UI", 9, "bold")).pack(side="left")
        tk.Radiobutton(
            mode_frm,
            text="LAN / VPN (Local Network)",
            variable=self.var_mode,
            value="lan",
            bg=card,
            fg=fg,
            selectcolor="#0b111c",
            activebackground=card,
            activeforeground=fg,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=(14, 10))
        tk.Radiobutton(
            mode_frm,
            text="Internet P2P (TLS 1.3 + Auto UPnP + Invite Code)",
            variable=self.var_mode,
            value="internet",
            bg=card,
            fg=green,
            selectcolor="#0b111c",
            activebackground=card,
            activeforeground=green,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")

        # Settings card
        frm = tk.Frame(self.root, bg=card, padx=16, pady=12, highlightbackground="#1f2d44", highlightthickness=1)
        frm.pack(fill="x", padx=18, pady=(0, 8))

        tk.Label(frm, text="Destination Folder:", fg=muted, bg=card, font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w", pady=4)
        tk.Entry(frm, textvariable=self.var_dest, bg="#0b111c", fg=fg, insertbackground=fg, relief="flat", width=48).grid(
            row=0, column=1, sticky="ew", padx=8, pady=4, ipady=4
        )
        tk.Button(frm, text="Browse...", command=self._browse_dest, bg="#1e293b", fg=fg, relief="flat", padx=10, pady=3).grid(
            row=0, column=2, pady=4
        )

        tk.Label(frm, text="Port & LAN IP:", fg=muted, bg=card, font=("Segoe UI", 9, "bold")).grid(row=1, column=0, sticky="w", pady=4)
        sub_net = tk.Frame(frm, bg=card)
        sub_net.grid(row=1, column=1, columnspan=2, sticky="ew", padx=8, pady=4)
        tk.Entry(sub_net, textvariable=self.var_port, bg="#0b111c", fg=fg, insertbackground=fg, relief="flat", width=8).pack(side="left", ipady=4)
        tk.Label(sub_net, text="  LAN IP:", fg=muted, bg=card, font=("Segoe UI", 9)).pack(side="left")
        ttk.Combobox(sub_net, textvariable=self.var_ip, values=self.ips, width=22, state="readonly").pack(side="left", padx=(6, 0))

        tk.Label(frm, text="Access Token:", fg=muted, bg=card, font=("Segoe UI", 9, "bold")).grid(row=2, column=0, sticky="w", pady=4)
        tk.Entry(frm, textvariable=self.var_token, bg="#0b111c", fg=green, insertbackground=fg, relief="flat", width=48).grid(
            row=2, column=1, sticky="ew", padx=8, pady=4, ipady=4
        )
        tk.Button(frm, text="New Token", command=self._regen_token, bg="#1e293b", fg=fg, relief="flat", padx=10, pady=3).grid(
            row=2, column=2, pady=4
        )

        tk.Label(frm, text="Warp Invite Code:", fg=muted, bg=card, font=("Segoe UI", 9, "bold")).grid(row=3, column=0, sticky="w", pady=4)
        tk.Entry(
            frm, textvariable=self.var_invite, bg="#0b111c", fg="#60a5fa", readonlybackground="#0b111c", relief="flat", state="readonly"
        ).grid(row=3, column=1, sticky="ew", padx=8, pady=4, ipady=4)
        self.btn_copy_inv = tk.Button(
            frm, text="Copy Invite", command=self._copy_invite, bg="#059669", fg="#fff", relief="flat", padx=10, pady=3, state="disabled"
        )
        self.btn_copy_inv.grid(row=3, column=2, pady=4)

        frm.columnconfigure(1, weight=1)

        # Action buttons
        btns = tk.Frame(self.root, bg=bg, padx=18, pady=4)
        btns.pack(fill="x")
        self.btn_toggle = tk.Button(
            btns, text="Start Server", command=self._toggle_server, bg=green, fg="#ffffff",
            font=("Segoe UI", 10, "bold"), relief="flat", padx=18, pady=7,
        )
        self.btn_toggle.pack(side="left")

        self.btn_dash = tk.Button(
            btns, text="Open Web Dashboard", command=self._open_dashboard, bg=accent, fg="#ffffff",
            font=("Segoe UI", 9, "bold"), relief="flat", padx=14, pady=7, state="disabled",
        )
        self.btn_dash.pack(side="left", padx=(8, 0))

        self.btn_copy = tk.Button(
            btns, text="Copy Sender Command", command=self._copy_sender_cmd, bg="#1e293b", fg=fg,
            font=("Segoe UI", 9, "bold"), relief="flat", padx=14, pady=7, state="disabled",
        )
        self.btn_copy.pack(side="left", padx=(8, 0))

        # Status + live metrics card
        st_card = tk.Frame(self.root, bg=card, padx=14, pady=10, highlightbackground="#1f2d44", highlightthickness=1)
        st_card.pack(fill="x", padx=18, pady=(8, 8))
        tk.Label(st_card, textvariable=self.var_status, fg=fg, bg=card, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        tk.Label(st_card, textvariable=self.var_live, fg=green, bg=card, font=("Consolas", 9)).pack(anchor="w", pady=(4, 0))

        # Log output
        log_frame = tk.Frame(self.root, bg=bg, padx=18)
        log_frame.pack(fill="both", expand=True, pady=(0, 14))
        self.txt_log = tk.Text(
            log_frame, bg="#070b12", fg="#b9c7da", font=("Consolas", 9),
            relief="flat", highlightbackground="#1f2d44", highlightthickness=1, state="disabled",
        )
        self.txt_log.pack(fill="both", expand=True)

    def _append_log(self, line: str) -> None:
        def _do():
            self.txt_log.configure(state="normal")
            self.txt_log.insert("end", line + "\n")
            self.txt_log.see("end")
            self.txt_log.configure(state="disabled")

        self.root.after(0, _do)

    def _on_pending_transfer(self, req: dict) -> None:
        def _ask():
            if self.ctx is None or self.ctx.security.approval_status != "pending":
                return
            msg = (
                f"Incoming Internet P2P transfer from:\n"
                f"  Peer IP: {req['peer_ip']}\n"
                f"  Files:   {req['files']:,} files ({req['total_h']})\n"
                f"  Saving to: {self.ctx.upload_root}\n\n"
                "Do you want to ACCEPT this transfer?"
            )
            ok = messagebox.askyesno("WarpLane — Accept Incoming Transfer?", msg)
            if self.ctx is not None and self.ctx.security.approval_status == "pending":
                self.ctx.security.set_decision(ok)
                self._append_log(f"Incoming transfer from {req['peer_ip']} {'APPROVED' if ok else 'REJECTED & BLOCKED'}.")

        self.root.after(0, _ask)

    def _browse_dest(self) -> None:
        chosen = filedialog.askdirectory(initialdir=self.var_dest.get() or str(Path.home()))
        if chosen:
            self.var_dest.set(chosen)

    def _regen_token(self) -> None:
        if self.server is not None:
            messagebox.showinfo("Server Running", "Stop the server before changing the access token.")
            return
        self.var_token.set(secrets.token_urlsafe(16))

    def _toggle_server(self) -> None:
        if self.server is not None:
            self._stop_server()
            return
        try:
            port = int(self.var_port.get().strip())
            if not (1 <= port <= 65535):
                raise ValueError("Port must be 1-65535")
            dest = Path(self.var_dest.get().strip())
            internet = self.var_mode.get() == "internet"
            tok = secrets.token_urlsafe(24) if internet else (self.var_token.get().strip() or secrets.token_urlsafe(16))
            self.var_token.set(tok)

            self.var_status.set("Starting server..." + (" (mapping UPnP / generating TLS 1.3 cert)" if internet else ""))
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
            )
            self.server = WarpLaneServer(self.ctx, inhibit_sleep=True)
            self.server.start()

            if internet:
                self.var_invite.set(self.ctx.invite_code)
                self.btn_copy_inv.configure(state="normal")
                nat_lbl = self.ctx.nat_result.method.upper() if self.ctx.nat_result else "TLS"
                self.var_status.set(f"INTERNET P2P ACTIVE ({nat_lbl}, TLS 1.3 Port {self.ctx.p2p_port}) — Share Invite Code!")
                self._append_log("One-Time Warp Invite Code generated! Click 'Copy Invite' and send privately to sender.")
                if self.ctx.nat_result and self.ctx.nat_result.warning:
                    messagebox.showwarning("NAT / Router Diagnostic", self.ctx.nat_result.warning)
            else:
                self.var_invite.set("(Available in Internet P2P mode)")
                self.btn_copy_inv.configure(state="disabled")
                url = f"http://{self.var_ip.get()}:{port}/"
                self.var_status.set(f"RUNNING (LAN/VPN) on {url}  →  Saving to {self.ctx.upload_root}")
                self._append_log(f"WarpLane LAN Server started on {url}")

            self.btn_toggle.configure(text="Stop Server", bg="#dc2626")
            self.btn_dash.configure(state="normal")
            self.btn_copy.configure(state="normal")
        except Exception as exc:
            messagebox.showerror("Failed to Start Server", str(exc))
            self._stop_server()

    def _stop_server(self) -> None:
        if self.server is not None:
            try:
                self.server.stop()
            except Exception:
                pass
            self.server = None
            self.ctx = None
        self.var_invite.set("")
        self.var_status.set("Stopped (sockets & UPnP port mappings closed).")
        self.btn_toggle.configure(text="Start Server", bg="#10b981")
        self.btn_dash.configure(state="disabled")
        self.btn_copy.configure(state="disabled")
        self.btn_copy_inv.configure(state="disabled")
        self._append_log("Server stopped cleanly.")

    def _open_dashboard(self) -> None:
        if self.ctx is None:
            return
        webbrowser.open(f"http://127.0.0.1:{self.ctx.port}/")

    def _copy_invite(self) -> None:
        if self.ctx is None or not self.ctx.invite_code:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self.ctx.invite_code)
        self._append_log("Copied Warp Invite Code to clipboard!")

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
        self._append_log("Copied sender command to clipboard! (Replace D:\\FolderToSend on sender PC)")

    def _poll_ui(self) -> None:
        if self.ctx is not None:
            try:
                t = self.ctx.telemetry.snapshot()
                s = self.ctx.state.get_summary_status()
                free_gb = shutil.disk_usage(self.ctx.upload_root).free / (1024 ** 3)
                self.var_live.set(
                    f"Speed: {t['raw_mbps']:.1f} Mbps ({t['raw_mbs']:.1f} MiB/s)  |  "
                    f"Received: {format_bytes(s['total_received_bytes'])} ({s['completed_files']:,} files)  |  "
                    f"Streams: {t['active_streams']}  |  Free: {free_gb:.1f} GB"
                )
            except Exception:
                pass
        self.root.after(1000, self._poll_ui)

    def _on_close(self) -> None:
        self._stop_server()
        self.root.destroy()


def launch_gui() -> None:
    import ctypes
    import os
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
