import os
import sys
import threading
import queue
import re
import json
from datetime import datetime
import tkinter as tk
from tkinter import filedialog, messagebox

try:
    import customtkinter as ctk
except ImportError:
    print("CustomTkinter not found. Installing...")
    os.system(f"{sys.executable} -m pip install customtkinter==5.2.2")
    import customtkinter as ctk

# Configure CustomTkinter Theme
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("dark-blue")

# Secret Detection Signatures
SIGNATURES = {
    "AWS Access Key ID": {
        "pattern": re.compile(r'(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}'),
        "severity": "Critical"
    },
    "GitHub Personal Access Token": {
        "pattern": re.compile(r'ghp_[a-zA-Z0-9]{36}'),
        "severity": "High"
    },
    "JSON Web Token (JWT)": {
        "pattern": re.compile(r'ey[a-zA-Z0-9_-]{10,}\.ey[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}'),
        "severity": "Medium"
    },
    "Generic API Key / Secret": {
        "pattern": re.compile(r'(?i)(api[_-]?key|secret[_-]?key|password|auth[_-]?token)\s*[:=]\s*[''\"]([a-zA-Z0-9_\-\.]{8,64})[''\"]'),
        "severity": "High"
    },
    "RSA Private Key Block": {
        "pattern": re.compile(r'-----BEGIN (?:RSA|DSA|EC|OPENSSH|ENCRYPTED )?PRIVATE KEY-----'),
        "severity": "Critical"
    },
    "Slack Token": {
        "pattern": re.compile(r'xox[baprs]-[0-9a-zA-Z]{10,48}'),
        "severity": "High"
    }
}

class ScanWorker(threading.Thread):
    def __init__(self, target_path, q):
        super().__init__()
        self.target_path = target_path
        self.q = q
        self.stopped = False

    def run(self):
        ignored_dirs = {'.git', '__pycache__', 'node_modules', 'venv', '.idea', 'dist', 'build'}
        total_files = 0
        scanned_files = 0

        # First pass: count files
        for root, dirs, files in os.walk(self.target_path):
            dirs[:] = [d for d in dirs if d not in ignored_dirs]
            for file in files:
                total_files += 1

        self.q.put(("progress_max", total_files))

        # Second pass: scan files
        for root, dirs, files in os.walk(self.target_path):
            dirs[:] = [d for d in dirs if d not in ignored_dirs]
            if self.stopped:
                break
            for file in files:
                if self.stopped:
                    break
                scanned_files += 1
                self.q.put(("progress", scanned_files))
                
                file_path = os.path.join(root, file)
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        lines = f.readlines()
                        for line_idx, line in enumerate(lines):
                            for sec_name, data in SIGNATURES.items():
                                match = data['pattern'].search(line)
                                if match:
                                    secret_val = match.group(0)
                                    finding = {
                                        "id": f"{file_path}:{line_idx+1}",
                                        "file": file_path,
                                        "line": line_idx + 1,
                                        "type": sec_name,
                                        "severity": data['severity'],
                                        "snippet": line.strip(),
                                        "secret": secret_val
                                    }
                                    self.q.put(("finding", finding))
                except Exception:
                    pass

        self.q.put(("complete", None))

    def stop(self):
        self.stopped = True

class CryptoGuardApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("CryptoGuard Secret Sentinel & Vault Inspector")
        self.geometry("1300\u00d7800")
        self.minsize(1000, 650)

        self.target_dir = tk.StringVar(value=os.getcwd())
        self.findings = []
        self.scan_thread = None
        self.queue = queue.Queue()

        self._build_layout()
        self._setup_grid()
        self.after(100, self._process_queue)

    def _setup_grid(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

    def _build_layout(self):
        # --- SIDEBAR NAVIGATION / CONTROLS --- 
        self.sidebar = ctk.CTkFrame(self, width=300, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_rowconfigure(7, weight=1)

        self.logo_label = ctk.CTkLabel(self.sidebar, text="🛡️ CryptoGuard", font=ctk.CTkFont(size=20, weight="bold"))
        self.logo_label.grid(row=0, column=0, padx=20, pady=(20, 10), sticky="w")
        
        self.sub_label = ctk.CTkLabel(self.sidebar, text="Secret Sentinel & Vault Inspector", text_color="gray", font=ctk.CTkFont(size=11))
        self.sub_label.grid(row=1, column=0, padx=20, pady=(0, 20), sticky="w")

        self.target_btn = ctk.CTkButton(self.sidebar, text="📁 Select Directory", command=self.select_directory)
        self.target_btn.grid(row=2, column=0, padx=20, pady=10, sticky="ew")

        self.path_label = ctk.CTkLabel(self.sidebar, textvariable=self.target_dir, wraplength=260, justify="left", text_color="lightblue", font=ctk.CTkFont(size=11))
        self.path_label.grid(row=3, column=0, padx=20, pady=5, sticky="w")

        self.scan_btn = ctk.CTkButton(self.sidebar, text="⚡ Start Deep Scan", fg_color="#2b8a3e", hover_color="#236c31", command=self.start_scan, font=ctk.CTkFont(weight="bold"))
        self.scan_btn.grid(row=4, column=0, padx=20, pady=15, sticky="ew")

        self.stop_btn = ctk.CTkButton(self.sidebar, text="🛑 Abort Scan", fg_color="#c92a2a", hover_color="#a61e1e", command=self.stop_scan, state="disabled")
        self.stop_btn.grid(row=5, column=0, padx=20, pady=5, sticky="ew")

        # Analytics Panel inside Sidebar
        self.stats_frame = ctk.CTkFrame(self.sidebar, fg_color="#1f2421")
        self.stats_frame.grid(row=6, column=0, padx=20, pady=20, sticky="nsew")
        
        self.stat_title = ctk.CTkLabel(self.stats_frame, text="Vault Threat Metrics", font=ctk.CTkFont(size=13, weight="bold"))
        self.stat_title.pack(padx=10, pady=(10, 5), anchor="w")
        
        self.stat_total = ctk.CTkLabel(self.stats_frame, text="Total Vulnerabilities: 0", text_color="white")
        self.stat_total.pack(padx=10, pady=2, anchor="w")
        
        self.stat_critical = ctk.CTkLabel(self.stats_frame, text="Critical Severity: 0", text_color="#ff6b6b")
        self.stat_critical.pack(padx=10, pady=2, anchor="w")

        self.stat_high = ctk.CTkLabel(self.stats_frame, text="High Severity: 0", text_color="#ffa94d")
        self.stat_high.pack(padx=10, pady=2, anchor="w")

        self.export_btn = ctk.CTkButton(self.sidebar, text="📥 Export JSON Report", command=self.export_report)
        self.export_btn.grid(row=8, column=0, padx=20, pady=20, sticky="ew")

        # --- MAIN CONTENT AREA --- 
        self.main_content = ctk.CTkFrame(self, fg_color="transparent")
        self.main_content.grid(row=0, column=1, sticky="nsew", padx=20, pady=20)
        self.main_content.grid_columnconfigure(0, weight=1)
        self.main_content.grid_rowconfigure(2, weight=1)

        # Progress & Status Bar
        self.status_frame = ctk.CTkFrame(self.main_content, fg_color="transparent")
        self.status_frame.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        self.status_frame.grid_columnconfigure(0, weight=1)

        self.progress_bar = ctk.CTkProgressBar(self.status_frame)
        self.progress_bar.grid(row=0, column=0, sticky="ew", padx=(0, 10))
        self.progress_bar.set(0)

        self.status_label = ctk.CTkLabel(self.status_frame, text="Status: Idle. Ready to scan source tree.", font=ctk.CTkFont(size=12))
        self.status_label.grid(row=1, column=0, sticky="w", pady=(5, 0))

        # Findings Table / List Frame
        self.table_frame = ctk.CTkFrame(self.main_content)
        self.table_frame.grid(row=2, column=0, sticky="nsew", pady=(0, 15))
        self.table_frame.grid_columnconfigure(0, weight=1)
        self.table_frame.grid_rowconfigure(0, weight=1)

        # Use CTkScrollableFrame for clean list presentation of findings
        self.scroll_findings = ctk.CTkScrollableFrame(self.table_frame, label_text="Detected Hardcoded Secrets & Tokens")
        self.scroll_findings.grid(row=0, column=0, sticky="nsew", padx=5, pady=5)
        self.scroll_findings.grid_columnconfigure(0, weight=1)

        # Remediation & Diff Inspector Panel
        self.inspector_frame = ctk.CTkFrame(self.main_content, height=220)
        self.inspector_frame.grid(row=3, column=0, sticky="ew")
        self.inspector_frame.grid_columnconfigure(0, weight=1)

        self.inspector_title = ctk.CTkLabel(self.inspector_frame, text="🔍 Vault Inspector & Remediation Workbench", font=ctk.CTkFont(size=14, weight="bold"))
        self.inspector_title.grid(row=0, column=0, padx=15, pady=(10, 5), sticky="w")

        self.diff_textbox = ctk.CTkTextbox(self.inspector_frame, height=120, font=("Courier", 12))
        self.diff_textbox.grid(row=1, column=0, padx=15, pady=5, sticky="ew")
        self.diff_textbox.insert("0.0", "Select any detected secret above to review source context, execute automated redaction, or replace with secure environment variables (.env pointer).")
        self.diff_textbox.configure(state="disabled")

        self.remediate_btn = ctk.CTkButton(self.inspector_frame, text="🛠️ Auto-Remediate (Replace with Env Variable)", fg_color="#d97706", hover_color="#b45309", state="disabled", command=self.remediate_finding)
        self.remediate_btn.grid(row=2, column=0, padx=15, pady=(5, 15), sticky="w")

        self.selected_finding = None

    def select_directory(self):
        dir_path = filedialog.askdirectory(initialdir=self.target_dir.get())
        if dir_path:
            self.target_dir.set(dir_path)

    def start_scan(self):
        if self.scan_thread and self.scan_thread.is_alive():
            return

        self.findings.clear()
        for widget in self.scroll_findings.winfo_children():
            widget.destroy()

        self.progress_bar.set(0)
        self.scan_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status_label.configure(text="Status: Scanning codebase for cryptographic tokens & secrets...")

        self.scan_thread = ScanWorker(self.target_dir.get(), self.queue)
        self.scan_thread.start()

    def stop_scan(self):
        if self.scan_thread and self.scan_thread.is_alive():
            self.scan_thread.stop()
            self.status_label.configure(text="Status: Scan aborted by user.")
            self.scan_btn.configure(state="normal")
            self.stop_btn.configure(state="disabled")

    def _process_queue(self):
        try:
            while True:
                msg_type, data = self.queue.get_nowait()
                if msg_type == "progress_max":
                    self.max_files = data
                elif msg_type == "progress":
                    if hasattr(self, 'max_files') and self.max_files > 0:
                        self.progress_bar.set(data / self.max_files)
                elif msg_type == "finding":
                    self.add_finding(data)
                elif msg_type == "complete":
                    self.scan_btn.configure(state="normal")
                    self.stop_btn.configure(state="disabled")
                    self.status_label.configure(text=f"Status: Scan complete. Found {len(self.findings)} vulnerabilities.")
                    self.update_stats()
        except queue.Empty:
            pass
        self.after(100, self._process_queue)

    def add_finding(self, finding):
        self.findings.append(finding)
        self.update_stats()

        # Create UI Card for Finding
        card = ctk.CTkFrame(self.scroll_findings, fg_color="#262626")
        card.pack(fill="x", padx=5, pady=5)
        card.grid_columnconfigure(1, weight=1)

        sev_color = "#ff6b6b" if finding["severity"] == "Critical" else "#ffa94d"
        sev_lbl = ctk.CTkLabel(card, text=f" {finding['severity']} ", fg_color=sev_color, text_color="black", font=ctk.CTkFont(size=11, weight="bold"))
        sev_lbl.grid(row=0, column=0, padx=10, pady=10, sticky="w")

        info_text = f"{os.path.basename(finding['file'])} (Line {finding['line']})\nType: {finding['type']}"
        info_lbl = ctk.CTkLabel(card, text=info_text, justify="left", font=ctk.CTkFont(size=12))
        info_lbl.grid(row=0, column=1, padx=10, pady=10, sticky="w")

        inspect_btn = ctk.CTkButton(card, text="Inspect & Diff", width=110, command=lambda f=finding: self.inspect_finding(f))
        inspect_btn.grid(row=0, column=2, padx=10, pady=10, sticky="e")

    def update_stats(self):
        total = len(self.findings)
        critical = sum(1 for f in self.findings if f["severity"] == "Critical")
        high = sum(1 for f in self.findings if f["severity"] == "High")

        self.stat_total.configure(text=f"Total Vulnerabilities: {total}")
        self.stat_critical.configure(text=f"Critical Severity: {critical}")
        self.stat_high.configure(text=f"High Severity: {high}")

    def inspect_finding(self, finding):
        self.selected_finding = finding
        self.remediate_btn.configure(state="normal")
        
        # Construct visual diff representation
        file_rel = os.path.relpath(finding['file'], self.target_dir.get())
        masked_secret = finding['secret'][:4] + "*" * (len(finding['secret']) - 8) + finding['secret'][-4:] if len(finding['secret']) > 8 else "****"
        
        diff_content = (
            f"--- a/{file_rel}\n"
            f"+++ b/{file_rel} (Remediated Target)\n"
            f"@@ -{finding['line']},1 +{finding['line']},1 @@\n"
            f"- {finding['snippet']}\n"
            f"+ # REPLACED: os.getenv(\"CRYPTO_GUARD_SECRET_KEY\")"
        )

        self.diff_textbox.configure(state="normal")
        self.diff_textbox.delete("0.0", "end")
        self.diff_textbox.insert("0.0", diff_content)
        self.diff_textbox.configure(state="disabled")

    def remediate_finding(self):
        if not self.selected_finding:
            return
        
        f_path = self.selected_finding["file"]
        target_line = self.selected_finding["line"]
        secret_val = self.selected_finding["secret"]

        try:
            with open(f_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
            
            if target_line <= len(lines):
                original_line = lines[target_line - 1]
                # Replace secret with safe environment call
                env_replacement = f'os.getenv("SECURE_VAULT_KEY")'
                new_line = original_line.replace(secret_val, env_replacement)
                lines[target_line - 1] = new_line

                with open(f_path, 'w', encoding='utf-8') as f:
                    f.writelines(lines)

                messagebox. erfolgreich = messagebox.showinfo("Remediation Success", f"Successfully patched {os.path.basename(f_path)} at line {target_line}!")
                self.remediate_btn.configure(state="disabled")
                self.diff_textbox.configure(state="normal")
                self.diff_textbox.delete("0.0", "end")
                self.diff_textbox.insert("0.0", "[Successfully Remediated] Hardcoded secret replaced with environment variable lookup.")
                self.diff_textbox.configure(state="disabled")
        except Exception as e:
            messagebox.showerror("Remediation Error", f"Failed to patch file: {str(e)}")

    def export_report(self):
        if not self.findings:
            messagebox.showwarning("Export Warning", "No findings available to export.")
            return
        
        file_path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON Files", "*.json"), ("All Files", "*.*")])
        if file_path:
            try:
                report_data = {
                    "scan_timestamp": datetime.now().isoformat(),
                    "target_directory": self.target_dir.get(),
                    "total_findings": len(self.findings),
                    "findings": self.findings
                }
                with open(file_path, 'w', encoding='utf-8') as f:
                    json.dump(report_data, f, indent=4)
                messagebox.showinfo("Export Successful", f"Report successfully exported to:\n{file_path}")
            except Exception as e:
                messagebox.showerror("Export Error", f"Failed to export report: {str(e)}")

if __name__ == "__main__()" or __name__ == "__main__":
    app = CryptoGuardApp()
    app.mainloop()
