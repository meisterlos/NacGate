from __future__ import annotations

import threading
import webbrowser
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from nacgate import __version__
from nacgate.core.interfaces import list_ethernet_interfaces
from nacgate.core.orchestrator import run_assessment
from nacgate.core.privileges import has_raw_capture, privilege_hint
from nacgate.core.models import ScanReport
from nacgate.core.report_paths import default_report_path, report_directory
from nacgate.reports.html_report import write_report_html


class NACGateApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("NACGate — Enterprise NAC Assessment")
        self.geometry("920x640")
        self.minsize(800, 520)

        self._report: ScanReport | None = None
        self._scan_thread: threading.Thread | None = None
        self._iface_map: dict[str, str] = {}

        self._build_ui()
        self._refresh_interfaces()

    def _build_ui(self) -> None:
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=20, pady=(20, 10))

        title = ctk.CTkLabel(
            header,
            text="NACGate",
            font=ctk.CTkFont(size=28, weight="bold"),
        )
        title.pack(anchor="w")
        subtitle = ctk.CTkLabel(
            header,
            text="Ethernet NAC detection · bypass analysis · HTML report (saved in the working directory)",
            font=ctk.CTkFont(size=13),
            text_color="gray70",
        )
        subtitle.pack(anchor="w")

        iface_frame = ctk.CTkFrame(self)
        iface_frame.pack(fill="x", padx=20, pady=10)

        ctk.CTkLabel(iface_frame, text="Ethernet interface to test", font=ctk.CTkFont(weight="bold")).pack(
            anchor="w", padx=16, pady=(12, 4)
        )

        row = ctk.CTkFrame(iface_frame, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=(0, 12))

        self.iface_var = ctk.StringVar(value="")
        self.iface_menu = ctk.CTkOptionMenu(row, variable=self.iface_var, values=["Loading..."], width=420)
        self.iface_menu.pack(side="left", padx=(0, 8))

        ctk.CTkButton(row, text="Refresh", width=90, command=self._refresh_interfaces).pack(side="left")

        prof_row = ctk.CTkFrame(iface_frame, fg_color="transparent")
        prof_row.pack(fill="x", padx=16, pady=(0, 8))
        ctk.CTkLabel(prof_row, text="Profile", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=(0, 8))
        self.profile_var = ctk.StringVar(value="Standard (listen + probe)")
        self.profile_menu = ctk.CTkOptionMenu(
            prof_row,
            variable=self.profile_var,
            values=["Passive (listen only)", "Standard (listen + probe)"],
            width=280,
        )
        self.profile_menu.pack(side="left")

        self.iface_detail = ctk.CTkLabel(iface_frame, text="", text_color="gray60", anchor="w")
        self.iface_detail.pack(fill="x", padx=16, pady=(0, 12))
        self.iface_var.trace_add("write", lambda *_: self._update_iface_detail())

        priv = ctk.CTkLabel(
            self,
            text=self._privilege_status_text(),
            text_color="gray60",
            font=ctk.CTkFont(size=12),
        )
        priv.pack(anchor="w", padx=24)

        ctrl = ctk.CTkFrame(self, fg_color="transparent")
        ctrl.pack(fill="x", padx=20, pady=8)

        self.start_btn = ctk.CTkButton(
            ctrl, text="Start Scan", height=40, font=ctk.CTkFont(weight="bold"), command=self._start_scan
        )
        self.start_btn.pack(side="left", padx=(0, 8))

        self.export_btn = ctk.CTkButton(
            ctrl, text="Save HTML Report", height=40, state="disabled", command=self._export_html
        )
        self.export_btn.pack(side="left", padx=(0, 8))

        self.open_btn = ctk.CTkButton(ctrl, text="Open Report", height=40, state="disabled", command=self._open_last_report)
        self.open_btn.pack(side="left")

        self.progress = ctk.CTkProgressBar(self)
        self.progress.pack(fill="x", padx=20, pady=(4, 4))
        self.progress.set(0)

        self.progress_label = ctk.CTkLabel(self, text="Ready", text_color="gray70")
        self.progress_label.pack(anchor="w", padx=24)

        log_frame = ctk.CTkFrame(self)
        log_frame.pack(fill="both", expand=True, padx=20, pady=(8, 20))

        ctk.CTkLabel(log_frame, text="Log", anchor="w").pack(anchor="w", padx=12, pady=(8, 4))
        self.log_box = ctk.CTkTextbox(log_frame, font=ctk.CTkFont(family="Consolas", size=12))
        self.log_box.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.log_box.configure(state="disabled")

        footer = ctk.CTkLabel(
            self,
            text=f"v{__version__}  ·  report: {report_directory()}",
            text_color="gray50",
        )
        footer.pack(pady=(0, 8))

        self._last_report_path: Path | None = None

    def _privilege_status_text(self) -> str:
        cap = "active" if has_raw_capture() else "limited"
        return f"Packet capture: {cap} — {privilege_hint()}"

    def _refresh_interfaces(self) -> None:
        nics = list_ethernet_interfaces()
        self._iface_map.clear()
        labels: list[str] = []
        for nic in nics:
            status = "UP" if nic.is_up else "DOWN"
            label = f"{nic.name} — {nic.friendly_name} [{status}]"
            self._iface_map[label] = nic.name
            labels.append(label)

        if not labels:
            labels = ["No Ethernet interface found"]
            self.iface_menu.configure(values=labels)
            self.iface_var.set(labels[0])
            self.start_btn.configure(state="disabled")
            return

        self.iface_menu.configure(values=labels)
        self.iface_var.set(labels[0])
        self.start_btn.configure(state="normal")
        self._log("Interface list updated.")

    def _update_iface_detail(self) -> None:
        name = self._selected_iface()
        if not name:
            return
        for nic in list_ethernet_interfaces():
            if nic.name == name:
                ips = ", ".join(nic.addresses) if nic.addresses else "no IPv4"
                speed = f"{nic.speed_mbps} Mbps" if nic.speed_mbps else "speed unknown"
                self.iface_detail.configure(
                    text=f"MAC: {nic.mac or '—'} · IP: {ips} · Speed: {speed}"
                )
                return

    def _selected_iface(self) -> str | None:
        label = self.iface_var.get()
        return self._iface_map.get(label)

    def _log(self, msg: str) -> None:
        def _append():
            self.log_box.configure(state="normal")
            ts = datetime.now().strftime("%H:%M:%S")
            self.log_box.insert("end", f"[{ts}] {msg}\n")
            self.log_box.see("end")
            self.log_box.configure(state="disabled")

        self.after(0, _append)

    def _set_progress(self, text: str, value: float) -> None:
        def _u():
            self.progress_label.configure(text=text)
            self.progress.set(max(0.0, min(1.0, value)))

        self.after(0, _u)

    def _start_scan(self) -> None:
        iface = self._selected_iface()
        if not iface:
            messagebox.showwarning("NACGate", "Select a valid Ethernet interface.")
            return
        if self._scan_thread and self._scan_thread.is_alive():
            return

        self._report = None
        self.export_btn.configure(state="disabled")
        self.open_btn.configure(state="disabled")
        self.start_btn.configure(state="disabled")
        self.progress.set(0)

        profile = "passive" if self.profile_var.get().lower().startswith("passive") else "standard"

        def worker():
            try:
                report = run_assessment(
                    iface,
                    log=self._log,
                    progress=lambda t, v: self._set_progress(t, v),
                    profile=profile,
                )
                self.after(0, lambda: self._on_scan_done(report, None))
            except Exception as exc:  # noqa: BLE001
                self.after(0, lambda: self._on_scan_done(None, exc))

        self._scan_thread = threading.Thread(target=worker, daemon=True)
        self._scan_thread.start()
        self._log(f"Scan started: {iface} · profile={profile}")

    def _on_scan_done(self, report: ScanReport | None, error: Exception | None) -> None:
        self.start_btn.configure(state="normal")
        if error:
            messagebox.showerror("NACGate", f"Scan error:\n{error}")
            self._set_progress("Error", 0)
            return
        assert report is not None
        self._report = report
        self.export_btn.configure(state="normal")
        nac = "yes" if report.nac_detected else "weak/unclear"
        self._set_progress(
            f"Complete — risk {report.risk_score}/100, NAC: {nac}",
            1.0,
        )
        self._log("Scan complete.")
        default = default_report_path(report.context.interface)
        try:
            write_report_html(report, default)
            self._last_report_path = default
            self.open_btn.configure(state="normal")
            self._log(f"Report: {default}")
            if report.pcap_path:
                self._log(f"Pcap: {report.pcap_path}")
        except OSError as exc:
            self._log(f"Could not write report: {exc}")

    def _export_html(self) -> None:
        if not self._report:
            return
        path = filedialog.asksaveasfilename(
            title="Save HTML report",
            defaultextension=".html",
            filetypes=[("HTML", "*.html")],
            initialdir=str(report_directory()),
            initialfile=f"nacgate_{self._report.context.interface}.html",
        )
        if not path:
            return
        try:
            write_report_html(self._report, path)
            self._last_report_path = Path(path)
            self.open_btn.configure(state="normal")
            messagebox.showinfo("NACGate", f"Report saved:\n{path}")
        except OSError as extra:
            messagebox.showerror("NACGate", str(extra))

    def _open_last_report(self) -> None:
        if self._last_report_path and self._last_report_path.exists():
            webbrowser.open(self._last_report_path.as_uri())


def run_gui() -> None:
    app = NACGateApp()
    app.mainloop()
