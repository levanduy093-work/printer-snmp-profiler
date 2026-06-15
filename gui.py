from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from models import SnmpConfig
from scanner import PrinterScanner, ScanController
from snmp_client import SnmpError


class PrinterSnmpProfilerApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("printer-snmp-profiler")
        self.geometry("1060x760")
        self.minsize(920, 650)

        self.log_queue: queue.Queue[str] = queue.Queue()
        self.controller = ScanController()
        self.worker: threading.Thread | None = None
        self.last_output_dir: str | None = None

        self._build_variables()
        self._build_layout()
        self._toggle_version_fields()
        self.after(100, self._drain_logs)

    def _build_variables(self) -> None:
        self.ip_var = tk.StringVar()
        self.port_var = tk.StringVar(value="161")
        self.vendor_var = tk.StringVar(value="auto")
        self.version_var = tk.StringVar(value="v2c")
        self.community_var = tk.StringVar(value="public")
        self.username_var = tk.StringVar()
        self.security_level_var = tk.StringVar(value="noAuthNoPriv")
        self.auth_protocol_var = tk.StringVar(value="SHA")
        self.auth_password_var = tk.StringVar()
        self.privacy_protocol_var = tk.StringVar(value="AES")
        self.privacy_password_var = tk.StringVar()
        self.timeout_var = tk.StringVar(value="3")
        self.retries_var = tk.StringVar(value="1")
        self.max_oids_var = tk.StringVar(value="5000")
        self.output_folder_var = tk.StringVar(value=str(Path.cwd() / "snmp-captures"))
        self.status_var = tk.StringVar(value="Idle")
        self.progress_var = tk.IntVar(value=0)

    def _build_layout(self) -> None:
        root = ttk.Frame(self, padding=12)
        root.pack(fill=tk.BOTH, expand=True)

        form = ttk.LabelFrame(root, text="SNMP Target", padding=10)
        form.pack(fill=tk.X)
        for col in range(6):
            form.columnconfigure(col, weight=1)

        self._entry(form, "Printer IP", self.ip_var, 0, 0)
        self._entry(form, "Port", self.port_var, 0, 2, width=10)
        self._combo(form, "Vendor", self.vendor_var, ["auto", "ricoh", "toshiba", "other"], 0, 4)
        self._combo(form, "SNMP version", self.version_var, ["v1", "v2c", "v3"], 1, 0)
        self.version_var.trace_add("write", lambda *_: self._toggle_version_fields())
        self._entry(form, "Timeout seconds", self.timeout_var, 1, 2, width=10)
        self._entry(form, "Retries", self.retries_var, 1, 4, width=10)
        self._entry(form, "Max OIDs per root", self.max_oids_var, 2, 0, width=12)

        self.community_frame = ttk.Frame(form)
        self.community_frame.grid(row=2, column=2, columnspan=2, sticky="ew", padx=4, pady=4)
        self.community_frame.columnconfigure(1, weight=1)
        ttk.Label(self.community_frame, text="Community").grid(row=0, column=0, sticky="w")
        ttk.Entry(self.community_frame, textvariable=self.community_var, show="*").grid(row=0, column=1, sticky="ew", padx=(6, 0))

        self.v3_frame = ttk.LabelFrame(root, text="SNMPv3 Security", padding=10)
        self.v3_frame.pack(fill=tk.X, pady=(10, 0))
        for col in range(6):
            self.v3_frame.columnconfigure(col, weight=1)
        self._entry(self.v3_frame, "Username", self.username_var, 0, 0)
        self._combo(self.v3_frame, "Security level", self.security_level_var, ["noAuthNoPriv", "authNoPriv", "authPriv"], 0, 2)
        self._combo(self.v3_frame, "Auth protocol", self.auth_protocol_var, ["MD5", "SHA", "SHA256"], 0, 4)
        self._entry(self.v3_frame, "Auth password", self.auth_password_var, 1, 0, show="*")
        self._combo(self.v3_frame, "Privacy protocol", self.privacy_protocol_var, ["DES", "AES"], 1, 2)
        self._entry(self.v3_frame, "Privacy password", self.privacy_password_var, 1, 4, show="*")

        output = ttk.LabelFrame(root, text="Output", padding=10)
        output.pack(fill=tk.X, pady=(10, 0))
        output.columnconfigure(1, weight=1)
        ttk.Label(output, text="Output folder").grid(row=0, column=0, sticky="w")
        ttk.Entry(output, textvariable=self.output_folder_var).grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(output, text="Browse", command=self._browse_output).grid(row=0, column=2)

        actions = ttk.Frame(root)
        actions.pack(fill=tk.X, pady=(12, 6))
        self.buttons: list[ttk.Button] = []
        for text, command in [
            ("Test Connection", self.test_connection),
            ("Scan Identity", self.scan_identity),
            ("Scan Standard OIDs", self.scan_standard),
            ("Scan Vendor OIDs", self.scan_vendor),
            ("Full Scan", self.full_scan),
            ("Stop/Cancel", self.cancel_scan),
            ("Open Output Folder", self.open_output_folder),
        ]:
            button = ttk.Button(actions, text=text, command=command)
            button.pack(side=tk.LEFT, padx=(0, 8))
            self.buttons.append(button)

        status = ttk.Frame(root)
        status.pack(fill=tk.X)
        ttk.Label(status, textvariable=self.status_var).pack(side=tk.LEFT)
        ttk.Progressbar(status, variable=self.progress_var, maximum=100).pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(12, 0))

        log_frame = ttk.LabelFrame(root, text="Log / Progress", padding=8)
        log_frame.pack(fill=tk.BOTH, expand=True, pady=(10, 0))
        self.log_text = tk.Text(log_frame, wrap=tk.WORD, height=18, state=tk.DISABLED)
        scroll = ttk.Scrollbar(log_frame, command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

    def _entry(self, parent, label: str, variable: tk.StringVar, row: int, col: int, width: int | None = None, show: str | None = None) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=col, sticky="w", padx=4, pady=4)
        ttk.Entry(parent, textvariable=variable, width=width, show=show).grid(row=row, column=col + 1, sticky="ew", padx=4, pady=4)

    def _combo(self, parent, label: str, variable: tk.StringVar, values: list[str], row: int, col: int) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=col, sticky="w", padx=4, pady=4)
        ttk.Combobox(parent, textvariable=variable, values=values, state="readonly").grid(row=row, column=col + 1, sticky="ew", padx=4, pady=4)

    def _toggle_version_fields(self) -> None:
        version = self.version_var.get()
        if version == "v3":
            self.community_frame.grid_remove()
            self.v3_frame.pack(fill=tk.X, pady=(10, 0))
        else:
            self.community_frame.grid()
            self.v3_frame.pack_forget()

    def _browse_output(self) -> None:
        folder = filedialog.askdirectory(initialdir=self.output_folder_var.get() or str(Path.cwd()))
        if folder:
            self.output_folder_var.set(folder)

    def _config(self) -> SnmpConfig:
        ip = self.ip_var.get().strip()
        if not ip:
            raise ValueError("Printer IP is required.")
        port = int(self.port_var.get())
        timeout = float(self.timeout_var.get())
        retries = int(self.retries_var.get())
        max_oids = int(self.max_oids_var.get())
        if port <= 0 or port > 65535:
            raise ValueError("Port must be between 1 and 65535.")
        if timeout <= 0:
            raise ValueError("Timeout must be greater than zero.")
        if retries < 0:
            raise ValueError("Retries must be zero or greater.")
        if max_oids <= 0:
            raise ValueError("Max OIDs per root must be greater than zero.")
        return SnmpConfig(
            ip=ip,
            port=port,
            vendor=self.vendor_var.get(),
            version=self.version_var.get(),
            community=self.community_var.get(),
            username=self.username_var.get(),
            security_level=self.security_level_var.get(),
            auth_protocol=self.auth_protocol_var.get(),
            auth_password=self.auth_password_var.get(),
            privacy_protocol=self.privacy_protocol_var.get(),
            privacy_password=self.privacy_password_var.get(),
            timeout=timeout,
            retries=retries,
            max_oids_per_root=max_oids,
            output_folder=self.output_folder_var.get(),
        )

    def _log(self, message: str) -> None:
        self.log_queue.put(message)

    def _drain_logs(self) -> None:
        while True:
            try:
                message = self.log_queue.get_nowait()
            except queue.Empty:
                break
            self.log_text.configure(state=tk.NORMAL)
            self.log_text.insert(tk.END, message + "\n")
            self.log_text.see(tk.END)
            self.log_text.configure(state=tk.DISABLED)
        self.after(100, self._drain_logs)

    def _set_busy(self, busy: bool) -> None:
        for button in self.buttons:
            if button.cget("text") != "Stop/Cancel":
                button.configure(state=tk.DISABLED if busy else tk.NORMAL)

    def _progress(self, label: str, done: int, total: int) -> None:
        percent = 0 if total <= 0 else min(100, int((done / total) * 100))
        self.after(0, lambda: self._apply_progress(label, done, total, percent))

    def _apply_progress(self, label: str, done: int, total: int, percent: int) -> None:
        self.progress_var.set(percent)
        self.status_var.set(f"{label}: {done}/{total}")

    def _run_worker(self, label: str, action) -> None:
        if self.worker and self.worker.is_alive():
            messagebox.showinfo("Scan running", "A scan is already running.")
            return
        try:
            config = self._config()
        except Exception as exc:
            messagebox.showerror("Invalid configuration", str(exc))
            return
        self.controller.reset()
        self._set_busy(True)
        self.progress_var.set(0)
        self.status_var.set(label)

        def target() -> None:
            try:
                scanner = PrinterScanner(config, log=self._log, progress=self._progress, controller=self.controller)
                result = action(scanner)
                if result is not None:
                    self.last_output_dir = scanner.write(result)
                self.after(0, lambda: self.status_var.set("Done"))
            except SnmpError as exc:
                message = str(exc)
                self._log(message)
                self.after(0, lambda: self.status_var.set("SNMP error"))
                self.after(0, lambda msg=message: messagebox.showerror("SNMP error", msg))
            except Exception as exc:
                message = str(exc)
                self._log(f"Error: {message}")
                self.after(0, lambda: self.status_var.set("Error"))
                self.after(0, lambda msg=message: messagebox.showerror("Error", msg))
            finally:
                self.after(0, lambda: self._set_busy(False))

        self.worker = threading.Thread(target=target, daemon=True)
        self.worker.start()

    def test_connection(self) -> None:
        self._run_worker("Testing connection", lambda scanner: self._test_action(scanner))

    def _test_action(self, scanner: PrinterScanner):
        rows = scanner.test_connection()
        for row in rows:
            scanner.log(f"{row.name} ({row.oid}) = {row.decodedValue}")
        return None

    def scan_identity(self) -> None:
        self._run_worker("Scanning identity", lambda scanner: scanner.scan_identity())

    def scan_standard(self) -> None:
        self._run_worker("Scanning standard OIDs", lambda scanner: scanner.scan_standard())

    def scan_vendor(self) -> None:
        self._run_worker("Scanning vendor OIDs", lambda scanner: scanner.scan_vendor())

    def full_scan(self) -> None:
        self._run_worker("Full scan", lambda scanner: scanner.full_scan())

    def cancel_scan(self) -> None:
        self.controller.cancel()
        self._log("Cancel requested. Current SNMP operation will finish or timeout, then partial report will be written.")

    def open_output_folder(self) -> None:
        folder = self.last_output_dir or self.output_folder_var.get()
        path = Path(folder).expanduser()
        if not path.exists():
            messagebox.showinfo("Output folder", f"Folder does not exist yet: {path}")
            return
        if sys.platform == "darwin":
            subprocess.run(["open", str(path)], check=False)
        elif os.name == "nt":
            os.startfile(path)  # type: ignore[attr-defined]
        else:
            subprocess.run(["xdg-open", str(path)], check=False)


def main() -> None:
    app = PrinterSnmpProfilerApp()
    app.mainloop()
