import customtkinter as ctk
import os
import queue
import threading
import time
import json
import traceback
from pathlib import Path
from tkinter import filedialog, messagebox

from core.scanner import PortScanner, NetworkUtils, PORT_CATEGORIES
from identify.well_known_ports import service_by_port
from report.report import ReportGenerator

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")


def _display_service(service):
                                    
    s = (service or "").strip()
    if s in ("", "未知服务", "未知"):
        return ""
    return s


_BANNER_EMPTY_MSG = "未返回协议数据（端口已开放，探测未收到可识别响应）"

def _make_status_icon_label(parent, icon_text: str, text_color):
                                                 
    frame = ctk.CTkFrame(parent, fg_color="transparent", width=32, height=26)
    frame.pack(side="right", padx=(0, 6))
    frame.pack_propagate(False)
    ctk.CTkLabel(
        frame,
        text=icon_text,
        font=ctk.CTkFont(size=15, weight="bold"),
        text_color=text_color,
        width=32,
        height=26,
        anchor="center",
    ).pack(expand=True, fill="both")
    return frame


class PageFrame(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)


class ScanResultDialog(ctk.CTkToplevel):
    def __init__(self, parent, results):
        super().__init__(parent)
        self.title("扫描详情")
        self.geometry("850x600")
        self.minsize(650, 450)
        self.lift()
        self.focus_force()
        self.attributes('-topmost', True)
        self.after(200, lambda: self.attributes('-topmost', False))

        by_target = {}
        for r in results:
            target = r.get("target", "")
            ports = r.get("open_ports", [])
            if ports:
                by_target[target] = ports

        total_ports = sum(len(ports) for ports in by_target.values())

        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=20, pady=(20, 10))
        ctk.CTkLabel(header, text=f"扫描结果 — {len(by_target)} 台主机, {total_ports} 个开放端口",
                     font=ctk.CTkFont(size=17, weight="bold"), text_color=("#000000", "#ffffff")).pack(anchor="w")

        if not by_target:
            ctk.CTkLabel(self, text="未发现开放端口。", text_color=("#000000", "#666"), font=ctk.CTkFont(size=14)).pack(expand=True)
            return

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=10)

        for target in sorted(by_target.keys(), key=lambda x: [int(o) for o in x.split(".")]):
            ports = by_target[target]
            has_vuln = any(p.get("vulns", []) for p in ports)
            vuln_count = sum(len(p.get("vulns", [])) for p in ports)

            main_card = ctk.CTkFrame(scroll, fg_color=("#ffffff", "#121212"), corner_radius=8, border_width=1,
                                      border_color=("#cccccc", "#2e2e2e"))
            main_card.pack(fill="x", pady=3)

            ip_header = ctk.CTkFrame(main_card, fg_color="transparent")
            ip_header.pack(fill="x", padx=14, pady=(8, 4))

            expand_btn = ctk.CTkLabel(ip_header, text="▶ ", font=ctk.CTkFont(size=11), text_color=("#000000", "#888"), cursor="hand2")
            expand_btn.pack(side="left")

            ctk.CTkLabel(ip_header, text=target, font=ctk.CTkFont(size=15, weight="bold"), text_color=("#000000", "#ffffff")).pack(side="left")

            ctk.CTkLabel(ip_header, text=f"  {len(ports)} 个端口", font=ctk.CTkFont(size=12), text_color=("#000000", "#888")).pack(side="left", padx=(10, 0))

            if vuln_count > 0:
                ctk.CTkLabel(ip_header, text=f"  ⚠ {vuln_count} 个漏洞", font=ctk.CTkFont(size=12), text_color="#F44336").pack(side="left")

            body = ctk.CTkFrame(main_card, fg_color="transparent")
            body.pack(fill="x", padx=14, pady=(0, 6))
            body.pack_forget()

            for p in ports:
                port = p["port"]
                service = p.get("service", "未知")
                banner = p.get("banner", "")
                vulns = p.get("vulns", [])
                skipped = p.get("detail_skipped", False)
                has = len(vulns) > 0

                if skipped:
                    bg, border = "#3a2a0e", "#6a4a1a"
                elif has:
                    bg, border = "#4a0e0e", "#6a1a1a"
                else:
                    bg, border = "#0a2a0e", "#2a5a3e"

                port_card = ctk.CTkFrame(body, fg_color=bg, corner_radius=6, border_width=1, border_color=border)
                port_card.pack(fill="x", pady=1)

                row1 = ctk.CTkFrame(port_card, fg_color="transparent")
                row1.pack(fill="x", padx=10, pady=(4, 1))
                ctk.CTkLabel(row1, text=f"端口 {port}", font=ctk.CTkFont(size=14, weight="bold"), text_color="#4FC3F7").pack(side="left")
                svc = _display_service(service)
                if svc:
                    svc_text = f"  {svc} (推测)" if skipped else f"  {svc}"
                    ctk.CTkLabel(row1, text=svc_text, font=ctk.CTkFont(size=13), text_color=("#000000", "#ccc")).pack(side="left", padx=(10, 0))
                if skipped:
                    status_text, status_color = "⏸ 未完成检测", "#FF9800"
                elif has:
                    status_text, status_color = "❌ 有漏洞", "#F44336"
                else:
                    status_text, status_color = "✓ 无漏洞", "#4CAF50"
                ctk.CTkLabel(row1, text=status_text, font=ctk.CTkFont(size=11), text_color=status_color).pack(side="right")

                detail = ctk.CTkFrame(port_card, fg_color="transparent")
                detail.pack(fill="x", padx=10, pady=(1, 4))
                if banner:
                    ctk.CTkLabel(detail, text=f"Banner: {banner[:200]}", font=ctk.CTkFont(size=11), text_color=("#000000", "#888"), wraplength=700, anchor="w").pack(fill="x")
                elif skipped:
                    ctk.CTkLabel(detail, text="Banner: 未检测（扫描已停止）", font=ctk.CTkFont(size=11), text_color="#FF9800", wraplength=700, anchor="w").pack(fill="x")
                else:
                    ctk.CTkLabel(detail, text=f"Banner: {_BANNER_EMPTY_MSG}", font=ctk.CTkFont(size=11), text_color=("#000000", "#666"), wraplength=700, anchor="w").pack(fill="x")
                if has:
                    for v in vulns:
                        sev = v.get("severity", "low")
                        cv = {"critical": "🔴", "high": "🟠", "medium": "🔵", "low": "🟢"}
                        ctk.CTkLabel(detail, text=f"  {cv.get(sev, '⚪')} {v.get('vuln_id', '')}: {v.get('desc', '')}",
                                     font=ctk.CTkFont(size=11), text_color=("#000000", "#ccc"), wraplength=700, anchor="w").pack(fill="x", pady=1)
                elif skipped:
                    ctk.CTkLabel(detail, text="漏洞: 未检测（扫描已停止）", font=ctk.CTkFont(size=11), text_color="#FF9800", wraplength=700, anchor="w").pack(fill="x")

            visible = [False]
            def toggle(event=None, b=body, eb=expand_btn, v=visible):
                v[0] = not v[0]
                if v[0]:
                    b.pack(fill="x", padx=14, pady=(0, 6))
                    eb.configure(text="▼ ")
                else:
                    b.pack_forget()
                    eb.configure(text="▶ ")
            ip_header.bind("<Button-1>", toggle)
            expand_btn.bind("<Button-1>", lambda e, t=toggle: (t(), "break")[1])


class HostDiscoveryDialog(ctk.CTkToplevel):
    def __init__(self, parent, app):
        super().__init__(parent)
        self.app = app
        self._alive = True
        self.title("主机发现 - 扫描局域网")
        self.geometry("700x500")
        self.minsize(600, 400)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self._build_ui()
        self.lift()
        self.focus_force()
        self.attributes('-topmost', True)
        self.after(200, lambda: self._ui_safe(lambda: self.attributes('-topmost', False)))
        self.after(100, lambda: self._ui_safe(self._start_discovery))

    def _on_close(self):
        self._alive = False
        try:
            self.destroy()
        except Exception:
            pass

    def _ui_safe(self, fn):
        if not self._alive:
            return
        try:
            if not self.winfo_exists():
                self._alive = False
                return
            fn()
        except Exception:
            self._alive = False

    def _schedule_ui(self, fn):
        self.after(0, lambda: self._ui_safe(fn))

    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=20, pady=(15, 5))
        header.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(header, text="📡 主机发现", font=ctk.CTkFont(size=16, weight="bold"), text_color=("#000000", "#ffffff")).grid(row=0, column=0, sticky="w")
        self.progress_label = ctk.CTkLabel(header, text="准备中...", font=ctk.CTkFont(size=12), text_color=("#000000", "#888"))
        self.progress_label.grid(row=0, column=1, sticky="e")

        self.progress_bar = ctk.CTkProgressBar(self, height=6, corner_radius=3)
        self.progress_bar.grid(row=1, column=0, sticky="ew", padx=20, pady=(0, 10))
        self.progress_bar.set(0)

        self.scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.scroll.grid(row=2, column=0, sticky="nsew", padx=20, pady=(0, 10))
        self.scroll.grid_columnconfigure(0, weight=1)

        self.empty_label = ctk.CTkLabel(self.scroll, text="正在扫描...", text_color=("#000000", "#555"), font=ctk.CTkFont(size=13))
        self.empty_label.pack(pady=30)

        bottom = ctk.CTkFrame(self, fg_color="transparent")
        bottom.grid(row=3, column=0, sticky="ew", padx=20, pady=(0, 12))
        self.count_label = ctk.CTkLabel(bottom, text="已发现 0 台主机", font=ctk.CTkFont(size=12), text_color=("#000000", "#888"))
        self.count_label.pack(side="left")
        ctk.CTkButton(bottom, text="关闭", width=80, height=30, command=self._on_close,
                       fg_color=("#ffffff", "#1e1e1e"), text_color=("#000000", "#dddddd"), hover_color=("#cccccc", "#2e2e2e"),
                       font=ctk.CTkFont(size=12), corner_radius=6).pack(side="right")

    def _start_discovery(self):
        self.hosts = []
        self._shown_ips = set()
        self._list_header = None

        def on_progress(completed, total, _ip):
            c, t = completed, total
            self._schedule_ui(lambda: self._update_progress(c, t))

        def on_host(ip):
            addr = ip
            self._schedule_ui(lambda: self._add_host_card(addr))

        def worker():
            try:
                ping_workers = 32
                settings = self.app.pages.get("settings")
                if settings and hasattr(settings, "thread_var"):
                    try:
                        ping_workers = int(settings.thread_var.get())
                    except ValueError:
                        pass
                hosts = NetworkUtils.discover_hosts(
                    callback=on_progress, on_host=on_host, max_workers=ping_workers,
                )
                if not self._alive:
                    return
                self.hosts = hosts
                self._schedule_ui(self._finish_discovery)
            except Exception as e:
                err = str(e)
                if self._alive:
                    self._schedule_ui(
                        lambda: messagebox.showerror("错误", f"主机发现失败:\n{err}")
                    )

        threading.Thread(target=worker, daemon=True).start()

    def _update_progress(self, completed, total):
        if not self._alive:
            return
        pct = completed / total if total > 0 else 0
        try:
            self.progress_bar.set(pct)
            self.progress_label.configure(text=f"探测中... {completed}/{total}")
        except Exception:
            self._alive = False

    def _ensure_list_header(self):
        if self._list_header is not None:
            return
        if self.empty_label.winfo_exists():
            self.empty_label.destroy()
        self._list_header = ctk.CTkLabel(
            self.scroll, text=f"{'IP地址':<18}",
            font=ctk.CTkFont(size=11, weight="bold"), text_color=("#000000", "#888"), anchor="w",
        )
        self._list_header.pack(fill="x", padx=4, pady=(0, 4))

    def _add_host_card(self, ip):
        if not self._alive or ip in self._shown_ips:
            return
        self._shown_ips.add(ip)
        self.hosts.append(ip)
        self._ensure_list_header()

        card = ctk.CTkFrame(self.scroll, fg_color=("#ffffff", "#121212"), corner_radius=8, border_width=1, border_color=("#cccccc", "#2e2e2e"))
        card.pack(fill="x", pady=2)
        card.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(card, text="●", font=ctk.CTkFont(size=10), text_color="#4CAF50").grid(row=0, column=0, padx=(12, 4), pady=10)
        ctk.CTkLabel(card, text=ip, font=ctk.CTkFont(size=13, weight="bold"), text_color=("#000000", "#ffffff")).grid(row=0, column=1, sticky="w")
        ctk.CTkButton(
            card, text="扫描", width=50, height=26,
            fg_color=("#ffffff", "#1e1e1e"), text_color=("#000000", "#dddddd"), hover_color=("#cccccc", "#2e2e2e"),
            font=ctk.CTkFont(size=10), corner_radius=6,
            command=lambda addr=ip: self._scan_host(addr),
        ).grid(row=0, column=4, padx=(10, 12))

        n = len(self._shown_ips)
        try:
            self.count_label.configure(text=f"已发现 {n} 台主机")
        except Exception:
            self._alive = False

    def _finish_discovery(self):
        if not self._alive:
            return
        n = len(self.hosts)
        try:
            self.count_label.configure(text=f"已发现 {n} 台主机")
            self.progress_label.configure(text=f"完成 ({n} 台存活)")
            self.progress_bar.set(1)
        except Exception:
            self._alive = False
            return
        if n == 0:
            if self.empty_label.winfo_exists():
                self.empty_label.configure(text="未发现存活主机")
            else:
                ctk.CTkLabel(self.scroll, text="未发现存活主机", text_color=("#000000", "#555"), font=ctk.CTkFont(size=13)).pack(pady=30)

    def _scan_host(self, ip):
        self.app._show_page("scan")
        scan_page = self.app.pages["scan"]
        scan_page.target_entry.delete(0, "end")
        scan_page.target_entry.insert(0, ip)
        scan_page.port_category_var.set("常用端口")
        scan_page._on_category_change("常用端口")
        self._on_close()


class App(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("端口扫描器")
        self.geometry("760x580")
        self.minsize(700, 520)

        self.scanner = None
        self.scan_thread = None
        self.is_scanning = False
        self.is_stopping = False
        self.scan_results = []
        self.history_data = self._load_history()
        self._ui_queue = queue.Queue()
        self._shutting_down = False
        self._close_in_progress = False
        self._ui_drain_after_id = None

        self._setup_ui()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(100, self._check_dpi)
        self.after(50, self._drain_ui_queue)

    def _drain_ui_queue(self):
                                                         
        if self._shutting_down:
            return
        while True:
            try:
                fn = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except Exception:
                pass
        if self._shutting_down:
            return
        try:
            if self.winfo_exists():
                self._ui_drain_after_id = self.after(50, self._drain_ui_queue)
        except Exception:
            pass

    def _on_close(self):
                                           
        if self._close_in_progress:
            os._exit(0)
        self._close_in_progress = True
        self._shutting_down = True

        if self._ui_drain_after_id is not None:
            try:
                self.after_cancel(self._ui_drain_after_id)
            except Exception:
                pass
            self._ui_drain_after_id = None

        if self.is_scanning and self.scanner:
            try:
                self.scanner.stop()
            except Exception:
                pass

        if self.scan_thread and self.scan_thread.is_alive():
            self.scan_thread.join(timeout=8.0)

        try:
            self.quit()
        except Exception:
            pass
        try:
            self.destroy()
        except Exception:
            pass
        os._exit(0)

    def _schedule_ui(self, fn):
        if self._shutting_down:
            return
        self._ui_queue.put(fn)

    def _check_dpi(self):
        try:
            self.tk.call('tk', 'scaling', 1.25)
        except:
            pass

    def _setup_ui(self):
        self._sidebar_expanded = False
        self._sidebar_width = 50
        self._sidebar_full_width = 160

        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.sidebar = self._create_sidebar()
        self.sidebar.grid(row=0, column=0, sticky="nsew")

        self.content_area = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        self.content_area.grid(row=0, column=1, sticky="nsew")
        self.content_area.grid_columnconfigure(0, weight=1)
        self.content_area.grid_rowconfigure(0, weight=1)

        self.pages = {}
        self._create_pages()
        self._show_page("dashboard")

    def _create_sidebar(self):
        sidebar = ctk.CTkFrame(self, width=self._sidebar_width, corner_radius=0, fg_color=("#ffffff", "#121212"))
        sidebar.grid_propagate(False)
        sidebar.grid_columnconfigure(0, weight=1)

        toggle_btn = ctk.CTkLabel(sidebar, text="▶ ", font=ctk.CTkFont(size=12), text_color=("#000000", "#888"), cursor="hand2")
        toggle_btn.grid(row=0, column=0, sticky="e", padx=(0, 8), pady=(10, 5))

        self.nav_icons = {
            "dashboard": "📊",
            "scan": "🔍",
            "history": "📋",
            "settings": "🛠",
        }

        nav_items = [
            ("dashboard", "仪表盘"),
            ("scan", "扫描"),
            ("history", "历史"),
            ("settings", "设置"),
        ]

        self.nav_buttons = {}
        for i, (page, label) in enumerate(nav_items):
            icon = self.nav_icons[page]
            btn = ctk.CTkButton(
                sidebar, text=f"  {icon}  ",
                anchor="w", height=36,
                fg_color="transparent",
                text_color=("#000000", "#aaa"),
                hover_color=("#e0e0e0", "#2e2e2e"),
                corner_radius=6,
                font=ctk.CTkFont(size=13),
                command=lambda p=page: self._show_page(p),
            )
            btn.grid(row=i + 1, column=0, pady=2, padx=8, sticky="ew")
            self.nav_buttons[page] = btn

        self._sidebar_btn = toggle_btn
        label_texts = {"dashboard": "仪表盘", "scan": "扫描", "history": "历史", "settings": "设置"}

        def toggle_sidebar(event=None):
            self._sidebar_expanded = not self._sidebar_expanded
            w = self._sidebar_full_width if self._sidebar_expanded else self._sidebar_width
            sidebar.configure(width=w)
            toggle_btn.configure(text="◀ " if self._sidebar_expanded else "▶ ")
            for page, label in label_texts.items():
                btn = self.nav_buttons[page]
                icon = self.nav_icons[page]
                btn.configure(text=f"{icon}  {label}" if self._sidebar_expanded else f"  {icon}  ")

        toggle_btn.bind("<Button-1>", toggle_sidebar)

        return sidebar

    def _create_pages(self):
        self.pages["dashboard"] = DashboardPage(self.content_area, self)
        self.pages["scan"] = ScanPage(self.content_area, self)
        self.pages["history"] = HistoryPage(self.content_area, self)
        self.pages["settings"] = SettingsPage(self.content_area, self)

        for page in self.pages.values():
            page.grid(row=0, column=0, sticky="nsew")

    def _show_page(self, page_name):
        for pname, page in self.pages.items():
            page.grid_remove() if pname != page_name else page.grid()
        for pname, btn in self.nav_buttons.items():
            if pname == page_name:
                btn.configure(fg_color=("#e0e0e0", "#2e2e2e"), text_color=("#000000", "#ffffff"))
            else:
                btn.configure(fg_color="transparent", text_color=("#000000", "#aaa"))
        if hasattr(self.pages[page_name], "on_show"):
            self.pages[page_name].on_show()

    def start_scan(self, targets, ports, scan_type="tcp", timeout=0.5, max_workers=300, use_ping=False):
        if self.is_scanning or self.is_stopping:
            return
        self.is_scanning = True
        self.is_stopping = False
        self.scan_results = []

        def callback(type_, data):
            self._schedule_ui(
                lambda t=type_, d=data: self._scan_callback(t, d),
            )

        self.scanner = PortScanner(callback=callback)

        def scan_worker():
            scan_error = None
            results = []
            try:
                udp_filtered = False
                settings = self.pages.get("settings")
                if settings and hasattr(settings, "udp_filtered_var"):
                    udp_filtered = bool(settings.udp_filtered_var.get())
                results = self.scanner.run(
                    targets, ports, scan_type, timeout, max_workers, use_ping,
                    udp_include_filtered=udp_filtered,
                )
                self.scan_results = results
                stats = ReportGenerator(results).get_summary_stats()
                if stats.get("total_open", 0) > 0:
                    record = {
                        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "targets": targets,
                        "ports": ports,
                        "scan_type": scan_type,
                        "results": results,
                        "stats": stats,
                    }
                    self.history_data.insert(0, record)
                    self._save_history()
            except Exception as e:
                scan_error = str(e)
                err_msg = scan_error
                self._schedule_ui(
                    lambda: messagebox.showerror("扫描错误", err_msg),
                )
            finally:
                self.is_scanning = False
                self.is_stopping = False
                if scan_error:
                    self._schedule_ui(
                        lambda err=scan_error: self._scan_callback(
                            "scan_failed", err,
                        ),
                    )
                else:
                    self._schedule_ui(
                        lambda r=results: self._scan_callback("scan_done", r),
                    )

        self.scan_thread = threading.Thread(target=scan_worker, daemon=True)
        self.scan_thread.start()

    def stop_scan(self):
        if self.is_stopping or not self.is_scanning:
            return
        if self.scanner:
            self.scanner.stop()
        self.is_stopping = True

    def _scan_callback(self, type_, data):
        scan_page = self.pages.get("scan")
        if not scan_page or not hasattr(scan_page, "handle_callback"):
            return
        try:
            if not scan_page.winfo_exists():
                return
            scan_page.handle_callback(type_, data)
        except Exception:
            pass

    def _load_history(self):
        path = Path(__file__).parent.parent / "history.json"
        if path.exists():
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except:
                pass
        return []

    def _save_history(self):
        path = Path(__file__).parent.parent / "history.json"
        try:
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(self.history_data[:50], f, ensure_ascii=False, indent=2)
        except:
            pass


class DashboardPage(PageFrame):
    def __init__(self, master, app):
        super().__init__(master)
        self.app = app
        self._build_ui()

    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1)

        stats_frame = ctk.CTkFrame(self, fg_color="transparent")
        stats_frame.grid(row=0, column=0, sticky="ew", padx=25, pady=(15, 6))
        stats_frame.grid_columnconfigure((0, 1, 2, 3), weight=1, uniform="stats")

        self.stat_cards = {}
        stat_configs = [
            ("total_scans", "扫描次数", "0", "#4FC3F7", "📊"),
            ("open_ports", "开放端口", "0", "#4CAF50", "🔓"),
            ("vulns", "漏洞数量", "0", "#F44336", "⚠"),
            ("critical", "严重漏洞", "0", "#FF9800", "🚨"),
        ]
        for i, (key, label, value, color, icon) in enumerate(stat_configs):
            card = self._make_stat_card(stats_frame, icon, label, value, color)
            card.grid(row=0, column=i, sticky="ew", padx=4, pady=4)
            self.stat_cards[key] = card

        bottom_frame = ctk.CTkFrame(self, fg_color="transparent")
        bottom_frame.grid(row=2, column=0, sticky="nsew", padx=25, pady=(0, 15))
        bottom_frame.grid_columnconfigure(0, weight=1)
        bottom_frame.grid_columnconfigure(1, weight=1)

        recent_frame = ctk.CTkFrame(bottom_frame, fg_color=("#ffffff", "#121212"), corner_radius=12, border_width=1, border_color=("#cccccc", "#2e2e2e"))
        recent_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        recent_frame.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(recent_frame, text="最近活动", font=ctk.CTkFont(size=14, weight="bold"), text_color=("#000000", "#ffffff")).grid(row=0, column=0, sticky="w", padx=14, pady=(8, 3))
        self.recent_list = ctk.CTkScrollableFrame(recent_frame, fg_color="transparent")
        self.recent_list.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 6))
        ctk.CTkLabel(self.recent_list, text="暂无扫描记录", text_color=("#000000", "#555")).pack(pady=15)

        tools_frame = ctk.CTkFrame(bottom_frame, fg_color=("#ffffff", "#121212"), corner_radius=12, border_width=1, border_color=("#cccccc", "#2e2e2e"))
        tools_frame.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        tools_frame.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(tools_frame, text="快捷工具", font=ctk.CTkFont(size=14, weight="bold"), text_color=("#000000", "#ffffff")).grid(row=0, column=0, sticky="w", padx=14, pady=(8, 3))

        tools_inner = ctk.CTkFrame(tools_frame, fg_color="transparent")
        tools_inner.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 6))
        tools_inner.grid_columnconfigure(0, weight=1)

        tools = [
            ("🌐 本机IP信息", self._my_ip),
            ("📡 主机发现", self._host_discovery),
            ("🏠 局域网扫描", self._local_net),
            ("📄 导出报告", self._export_report),
        ]
        for text, cmd in tools:
            ctk.CTkButton(
                tools_inner, text=text, anchor="w", height=32,
                fg_color=("#ffffff", "#1e1e1e"), text_color=("#000000", "#dddddd"), hover_color=("#cccccc", "#2e2e2e"),
                corner_radius=6, font=ctk.CTkFont(size=12),
                command=cmd
            ).pack(fill="x", pady=2)

    def _make_stat_card(self, parent, icon, label, value, color):
        card = ctk.CTkFrame(parent, fg_color=("#ffffff", "#121212"), corner_radius=12, border_width=1, border_color=("#cccccc", "#2e2e2e"))
        card.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(card, text=f"{icon} {label}", font=ctk.CTkFont(size=11), text_color=("#000000", "#888")).grid(row=0, column=0, sticky="w", padx=14, pady=(10, 0))
        value_label = ctk.CTkLabel(card, text=value, font=ctk.CTkFont(size=22, weight="bold"), text_color=color)
        value_label.grid(row=1, column=0, sticky="w", padx=14, pady=(0, 10))
        return card

    def _my_ip(self):
        ip = NetworkUtils.get_local_ip()
        messagebox.showinfo("IP信息", f"本机IP: {ip}")

    def _host_discovery(self):
        HostDiscoveryDialog(self, self.app)

    def _local_net(self):
        ip, mask = NetworkUtils.get_network_info()
        start, end = NetworkUtils.get_subnet_range(ip, mask)
        self.app._show_page("scan")
        scan_page = self.app.pages["scan"]
        scan_page.target_entry.delete(0, "end")
        scan_page.target_entry.insert(0, f"{start}-{end}")
        scan_page.port_category_var.set("全部端口")
        scan_page._on_category_change("全部端口")

    def _export_report(self):
        if not self.app.scan_results:
            messagebox.showwarning("无数据", "没有扫描结果可导出。")
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML", "*.html"), ("JSON", "*.json"), ("CSV", "*.csv")]
        )
        if filepath:
            rep = ReportGenerator(self.app.scan_results)
            ext = Path(filepath).suffix.lower()
            if ext == ".json":
                rep.export_json(filepath)
            elif ext == ".csv":
                rep.export_csv(filepath)
            else:
                rep.export_html(filepath)
            messagebox.showinfo("成功", f"报告已保存:\n{filepath}")

    def on_show(self):
        stats = {"total_scans": 0, "open_ports": 0, "vulns": 0, "critical": 0}
        for h in self.app.history_data:
            s = h.get("stats", {})
            stats["total_scans"] += 1
            stats["open_ports"] += s.get("total_open", 0)
            stats["vulns"] += s.get("total_vulns", 0)
            stats["critical"] += s.get("severity", {}).get("critical", 0)

        for key, card in self.stat_cards.items():
            label = card.winfo_children()[1]
            val = stats.get(key, 0)
            label.configure(text=str(val))

        for w in self.recent_list.winfo_children():
            w.destroy()

        recent = self.app.history_data[:8]
        if recent:
            for h in recent:
                item = ctk.CTkFrame(self.recent_list, fg_color=("#ffffff", "#1e1e1e"), corner_radius=6)
                item.pack(fill="x", pady=1)
                ctk.CTkLabel(item, text=f"  {h.get('targets', '')}", font=ctk.CTkFont(size=11, weight="bold"), text_color=("#000000", "#ddd")).pack(anchor="w", padx=10, pady=(6, 0))
                ctk.CTkLabel(item, text=f"  {h.get('time', '')}  |  {h.get('scan_type', '')}  |  开放:{h.get('stats', {}).get('total_open', 0)}", font=ctk.CTkFont(size=10), text_color=("#000000", "#666")).pack(anchor="w", padx=10, pady=(0, 6))
        else:
            ctk.CTkLabel(self.recent_list, text="暂无扫描记录", text_color=("#000000", "#555")).pack(pady=30)


class ScanPage(PageFrame):
    def __init__(self, master, app):
        super().__init__(master)
        self.app = app
        self.port_details = {}
        self._open_port_total = 0
        self._vuln_queued = 0
        self._vuln_done = 0
        self._progress_total = 0
        self._ui_port_pending = {}
        self._ui_flush_after_id = None
        self._build_ui()

    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        config_frame = ctk.CTkFrame(self, fg_color=("#ffffff", "#121212"), corner_radius=12, border_width=1, border_color=("#cccccc", "#2e2e2e"))
        config_frame.grid(row=0, column=0, sticky="ew", padx=25, pady=(15, 3))
        config_frame.grid_columnconfigure((0, 1, 2, 3, 4), weight=1)

        ctk.CTkLabel(config_frame, text="目标IP:", font=ctk.CTkFont(size=11), text_color=("#000000", "#888")).grid(row=0, column=0, sticky="w", padx=(14, 5), pady=(10, 1))
        self.target_entry = ctk.CTkEntry(config_frame, placeholder_text="例如 192.168.1.1 或 192.168.1.1-254", height=30)
        self.target_entry.grid(row=1, column=0, sticky="ew", padx=(14, 5), pady=(0, 10))

        ctk.CTkLabel(config_frame, text="端口类别:", font=ctk.CTkFont(size=11), text_color=("#000000", "#888")).grid(row=0, column=1, sticky="w", padx=5, pady=(10, 1))
        self.port_category_var = ctk.StringVar(value="常用端口")
        category_names = list(PORT_CATEGORIES.keys()) + ["自定义"]
        self.port_category_menu = ctk.CTkOptionMenu(
            config_frame, variable=self.port_category_var,
            values=category_names, height=30,
            fg_color=("#ffffff", "#1e1e1e"), text_color=("#000000", "#dddddd"),
            button_color=("#cccccc", "#2e2e2e"),
            command=self._on_category_change
        )
        self.port_category_menu.grid(row=1, column=1, sticky="ew", padx=5, pady=(0, 10))

        ctk.CTkLabel(config_frame, text="端口范围:", font=ctk.CTkFont(size=11), text_color=("#000000", "#888")).grid(row=0, column=2, sticky="w", padx=5, pady=(10, 1))
        self.port_entry = ctk.CTkEntry(config_frame, height=30)
        self.port_entry.grid(row=1, column=2, sticky="ew", padx=5, pady=(0, 10))

        ctk.CTkLabel(config_frame, text="扫描协议:", font=ctk.CTkFont(size=11), text_color=("#000000", "#888")).grid(row=0, column=3, sticky="w", padx=5, pady=(10, 1))
        self.scan_type_var = ctk.StringVar(value="TCP")
        scan_type_menu = ctk.CTkOptionMenu(config_frame, variable=self.scan_type_var, values=["TCP", "UDP"], height=30, fg_color=("#ffffff", "#1e1e1e"), text_color=("#000000", "#dddddd"), button_color=("#cccccc", "#2e2e2e"))
        scan_type_menu.grid(row=1, column=3, sticky="ew", padx=5, pady=(0, 10))

        self.scan_btn = ctk.CTkButton(
            config_frame, text="▶ 开始扫描", height=35,
            fg_color="#1a5fb4", hover_color="#2a7fdf",
            font=ctk.CTkFont(size=13, weight="bold"),
            corner_radius=8, command=self._toggle_scan
        )
        self.scan_btn.grid(row=1, column=4, sticky="ew", padx=(5, 18), pady=(0, 14))

        self._on_category_change("常用端口")

        result_frame = ctk.CTkFrame(self, fg_color="transparent")
        result_frame.grid(row=1, column=0, sticky="nsew", padx=25, pady=(3, 15))
        result_frame.grid_columnconfigure(0, weight=1)
        result_frame.grid_rowconfigure(0, weight=0)
        result_frame.grid_rowconfigure(1, weight=1)
        result_frame.grid_rowconfigure(2, weight=0)

        self.progress_frame = ctk.CTkFrame(result_frame, fg_color=("#ffffff", "#121212"), corner_radius=12, border_width=1, border_color=("#cccccc", "#2e2e2e"))
        self.progress_frame.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        self.progress_frame.grid_columnconfigure(1, weight=1)
        self.progress_frame.grid_remove()

        ctk.CTkLabel(self.progress_frame, text="进度:", font=ctk.CTkFont(size=11), text_color=("#000000", "#888")).grid(row=0, column=0, padx=(14, 8), pady=8)
        self.progress_bar = ctk.CTkProgressBar(self.progress_frame, height=8, corner_radius=4, fg_color=("#ffffff", "#1e1e1e"), progress_color="#4FC3F7")
        self.progress_bar.grid(row=0, column=1, sticky="ew", padx=5, pady=8)
        self.progress_bar.set(0)
        self.progress_label = ctk.CTkLabel(self.progress_frame, text="0/0", font=ctk.CTkFont(size=12), text_color=("#000000", "#888"), width=120)
        self.progress_label.grid(row=0, column=2, padx=(8, 14), pady=8)

        self.status_label = ctk.CTkLabel(self.progress_frame, text="", font=ctk.CTkFont(size=12), text_color=("#000000", "#aaa"))
        self.status_label.grid(row=1, column=0, columnspan=3, sticky="w", padx=14, pady=(0, 8))

        result_container = ctk.CTkFrame(result_frame, fg_color=("#ffffff", "#121212"), corner_radius=12, border_width=1, border_color=("#cccccc", "#2e2e2e"))
        result_container.grid(row=1, column=0, sticky="nsew")
        result_container.grid_columnconfigure(0, weight=1)
        result_container.grid_rowconfigure(1, weight=1)

        result_header = ctk.CTkFrame(result_container, fg_color="transparent")
        result_header.grid(row=0, column=0, sticky="ew", padx=14, pady=(10, 3))
        ctk.CTkLabel(result_header, text="扫描结果", font=ctk.CTkFont(size=15, weight="bold"), text_color=("#000000", "#ffffff")).pack(side="left")

        self.result_count_label = ctk.CTkLabel(result_header, text="0 个端口开放", font=ctk.CTkFont(size=12), text_color=("#000000", "#888"))
        self.result_count_label.pack(side="right")

        self.result_scroll = ctk.CTkScrollableFrame(result_container, fg_color="transparent")
        self.result_scroll.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 6))

        self.export_bar = ctk.CTkFrame(result_frame, fg_color="transparent")
        self.export_bar.grid(row=2, column=0, sticky="ew", pady=(5, 0))
        self.export_bar.grid_columnconfigure(0, weight=1)
        self.export_bar.grid_remove()

        ctk.CTkButton(
            self.export_bar, text="📄 导出HTML", height=32, width=120,
            fg_color=("#ffffff", "#1e1e1e"), text_color=("#000000", "#dddddd"), hover_color=("#cccccc", "#2e2e2e"), corner_radius=8,
            font=ctk.CTkFont(size=12), command=lambda: self._export("html")
        ).pack(side="left", padx=(0, 8))
        ctk.CTkButton(
            self.export_bar, text="📄 导出JSON", height=32, width=120,
            fg_color=("#ffffff", "#1e1e1e"), text_color=("#000000", "#dddddd"), hover_color=("#cccccc", "#2e2e2e"), corner_radius=8,
            font=ctk.CTkFont(size=12), command=lambda: self._export("json")
        ).pack(side="left", padx=(0, 8))
        ctk.CTkButton(
            self.export_bar, text="📄 导出CSV", height=32, width=120,
            fg_color=("#ffffff", "#1e1e1e"), text_color=("#000000", "#dddddd"), hover_color=("#cccccc", "#2e2e2e"), corner_radius=8,
            font=ctk.CTkFont(size=12), command=lambda: self._export("csv")
        ).pack(side="left")

    def _on_category_change(self, category):
        if category == "自定义":
            self.port_entry.configure(placeholder_text="例如 80,443 或 1-1024")
            self.port_entry.delete(0, "end")
        elif category == "全部端口":
            self.port_entry.delete(0, "end")
            self.port_entry.insert(0, "1-65535")
        else:
            ports = ",".join(str(p) for p in PORT_CATEGORIES[category])
            self.port_entry.delete(0, "end")
            self.port_entry.insert(0, ports)

    def _toggle_scan(self):
        if self.app.is_stopping:
            return

        if self.app.is_scanning:
            self.app.stop_scan()
            self.scan_btn.configure(text="正在停止…", fg_color="#FF9800", state="disabled")
            self.status_label.configure(text="正在停止扫描，请稍候…")
            return

        targets = self.target_entry.get().strip()
        ports = self.port_entry.get().strip()

        if not targets:
            messagebox.showwarning("输入错误", "请输入目标IP地址或域名。")
            return
        if not ports:
            messagebox.showwarning("输入错误", "请选择端口类别或输入端口。")
            return

        if self.scan_type_var.get().upper() == "UDP":
            messagebox.showinfo(
                "UDP 扫描说明",
                "UDP 仅「有协议响应」记为确定开放。\n"
                "建议：端口选「UDP常用」；超时调到 1000–2000ms。\n"
                "若仍为空：设置里可开「UDP 含 open|filtered」（勿配合 1–65535）。\n"
                "全端口 UDP 无响应不会列出，以免误报上千条。",
            )

        self._clear_results()
        self.progress_frame.grid()
        self.progress_bar.set(0)
        self.progress_label.configure(text="初始化…")
        self.status_label.configure(text="正在初始化扫描...")
        self.scan_btn.configure(text="■ 停止", fg_color="#F44336")

        settings = self.app.pages.get("settings")
        ping_enabled = settings.ping_var.get() if hasattr(settings, "ping_var") else False
        thread_count = int(settings.thread_var.get()) if hasattr(settings, "thread_var") else 300
        scan_timeout = int(settings.timeout_var.get()) / 1000 if hasattr(settings, "timeout_var") else 0.5
        self.app.start_scan(targets, ports, self.scan_type_var.get().lower(), timeout=scan_timeout, max_workers=thread_count, use_ping=ping_enabled)

    def handle_callback(self, type_, data):
        try:
            self._handle_callback_impl(type_, data)
        except Exception as e:
            traceback.print_exc()
            try:
                messagebox.showerror(
                    "界面更新错误",
                    f"事件 {type_} 处理失败：\n{e}\n\n请把终端里的报错发给开发者。",
                )
            except Exception:
                pass

    def _handle_callback_impl(self, type_, data):
        if type_ == "scan_start":
            targets = data.get("targets", [])
            self._open_port_total = 0
            self._vuln_queued = 0
            self._vuln_done = 0
            hosts = data.get("hosts_total", len(targets))
            pph = data.get("ports_per_host", 0)
            self._progress_total = hosts * pph
            self.progress_bar.set(0)
            if self._progress_total > 0:
                self.progress_label.configure(text=f"0/{self._progress_total}")
            else:
                self.progress_label.configure(text="准备中…")
            self.status_label.configure(
                text=f"准备扫描 {hosts} 台主机，每台 {pph} 个端口（共 {self._progress_total} 次探测）"
            )

        elif type_ == "parse_warning":
            messagebox.showwarning("解析提示", data.get("message", ""))

        elif type_ == "scan_failed":
            self.progress_bar.set(0)
            self.progress_label.configure(text="0/0")
            self.scan_btn.configure(text="▶ 开始扫描", fg_color="#1a5fb4", state="normal")
            self.status_label.configure(text=f"扫描失败：{data}")
            self.export_bar.grid_remove()

        elif type_ == "progress":
            self._update_progress_ui(data)

        elif type_ == "detail_progress":
            self._vuln_queued = data.get("queued", 0)
            self._vuln_done = data.get("done", 0)

        elif type_ == "port_found":
            target = data.get("target", "")
            port = data.get("port", "")
            key = self._port_card_key(target, port)
            if key not in self.port_details:
                self._open_port_total += 1
            self._refresh_port_count()
            st = (data.get("scan_type") or self.scan_type_var.get() or "tcp").lower()
            self.status_label.configure(
                text=f"发现{'UDP ' if st == 'udp' else ''}开放端口 {port} @ {target}（累计 {self._open_port_total}）"
            )
            if st == "udp":
                pass
            else:
                self._upsert_port_card({
                    "port": port,
                    "target": target,
                    "service": service_by_port(port),
                    "banner": "",
                    "vulns": [],
                    "detail_skipped": False,
                    "pending": True,
                })

        elif type_ == "port_detail":
            key = self._port_card_key(
                data.get("target", ""), data.get("port", ""),
            )
            self._ui_port_pending.pop(key, None)
            self._upsert_port_card(data)

        elif type_ == "target_done":
            target = data.get("target", "")
            count = len(data.get("open_ports", []))
            self.status_label.configure(
                text=f"{target} 完成（本机 {count} 个开放端口，累计 {self._open_port_total}）"
            )

        elif type_ == "scan_done":
            self.progress_bar.set(1)
            open_n = data and sum(len(r.get("open_ports", [])) for r in data) or 0
            if self._progress_total > 0:
                self.progress_label.configure(
                    text=f"{self._progress_total}/{self._progress_total} (100%)"
                )
            else:
                self.progress_label.configure(text="完成")
            self.scan_btn.configure(text="▶ 开始扫描", fg_color="#1a5fb4", state="normal")
            self.result_count_label.configure(text=f"{open_n} 个端口开放")
            was_stopped = any(r.get("status") == "stopped" for r in (data or []))
            if was_stopped:
                self.status_label.configure(text=f"扫描已停止。共发现 {open_n} 个开放端口。")
            else:
                self.status_label.configure(text=f"扫描完成。共发现 {open_n} 个开放端口。")
            if data:
                self.export_bar.grid()

    @staticmethod
    def _progress_done_label(current, total):
        if total <= 0:
            return "100%"
        return f"{current}/{total} (100%)"

    def _update_progress_ui(self, p):
        current = p.get("current", 0)
        total = p.get("total", 0) or self._progress_total
        target = p.get("target", "")
        host_i = p.get("host_index", 0)
        hosts_t = p.get("hosts_total", 0)
        hp_done = p.get("host_ports_done", 0)
        pph = p.get("ports_per_host", 0)

        if total > 0:
            pct = min(current / total, 1.0)
            self.progress_bar.set(pct)
            if total >= 100000:
                self.progress_label.configure(
                    text=f"{current}/{total} ({pct * 100:.2f}%)"
                )
            else:
                self.progress_label.configure(
                    text=f"{current}/{total} ({pct * 100:.1f}%)"
                )
        elif pph > 0:
            self.progress_bar.set(min(hp_done / pph, 1.0))
            self.progress_label.configure(text=f"本机 {hp_done}/{pph}")

        if target and hosts_t:
            vuln_bit = ""
            if self._vuln_queued > 0:
                vuln_bit = f" | 漏洞检测 {self._vuln_done}/{self._vuln_queued}"
            self.status_label.configure(
                text=(
                    f"总进度 {current}/{total} | "
                    f"主机 {host_i}/{hosts_t} {target}（本机端口 {hp_done}/{pph}）"
                    f"{vuln_bit}"
                )
            )

    def _port_card_key(self, target, port):
        return f"{target}:{port}"

    def _schedule_flush_port_cards(self):
        if self._ui_flush_after_id is not None:
            return
        try:
            self._ui_flush_after_id = self.after(200, self._flush_pending_port_cards)
        except Exception:
            self._ui_flush_after_id = None

    def _flush_pending_port_cards(self):
        self._ui_flush_after_id = None
        batch = list(self._ui_port_pending.values())[:12]
        for info in batch:
            key = self._port_card_key(info.get("target", ""), info.get("port", ""))
            self._ui_port_pending.pop(key, None)
            if key not in self.port_details:
                self._upsert_port_card(info)
        if self._ui_port_pending:
            self._schedule_flush_port_cards()

    def _refresh_port_count(self):
        n = max(len(self.port_details), self._open_port_total)
        self.result_count_label.configure(text=f"{n} 个端口开放")

    def _remove_port_card(self, key):
        card = self.port_details.pop(key, None)
        if card is not None:
            try:
                if card.winfo_exists():
                    card.destroy()
            except Exception:
                pass

    def _upsert_port_card(self, info):
        port = info["port"]
        target = info.get("target", "")
        key = self._port_card_key(target, port)
        if key in self.port_details:
            self._remove_port_card(key)
        self._add_port_card(info)

    def _add_port_card(self, info):
        port = info["port"]
        service = info.get("service", "") or ""
        banner = info.get("banner", "")
        vulns = info.get("vulns", [])
        detail_skipped = info.get("detail_skipped", False)
        pending = info.get("pending", False)
        confirmed = info.get("confirmed", True)
        target = info.get("target", "")
        key = self._port_card_key(target, port)

        has_vuln = len(vulns) > 0
        status_color = ("#000000", "#ccc")
        if pending:
            card_bg = ("#fffde7", "#2a2a14")
            border_color = ("#fff59d", "#5a5a2a")
            status_icon = "…"
            status_color = "#FF9800"
        elif detail_skipped:
            card_bg = ("#fff8e1", "#3a2a0e")
            border_color = ("#ffcc80", "#6a4a1a")
            status_icon = "⏸"
            status_color = "#FF9800"
        elif not confirmed:
            card_bg = ("#fff8e1", "#3a2a0e")
            border_color = ("#ffcc80", "#6a4a1a")
            status_icon = "?"
            status_color = "#FF9800"
        elif has_vuln:
            card_bg = ("#ffcdd2", "#4a0e0e")
            border_color = ("#ef9a9a", "#6a1a1a")
            status_icon = "×"
            status_color = "#F44336"
        else:
            card_bg = ("#e8f5e9", "#0a2a0e")
            border_color = ("#a5d6a7", "#2a5a3e")
            status_icon = "✓"
            status_color = "#4CAF50"

        card = ctk.CTkFrame(
            self.result_scroll, fg_color=card_bg, corner_radius=8,
            border_width=1, border_color=border_color,
        )
        card.pack(fill="x", pady=2)

        header_row = ctk.CTkFrame(card, fg_color="transparent")
        header_row.pack(fill="x", padx=14, pady=(8, 2))

        expand_btn = ctk.CTkLabel(
            header_row, text="▶ ", font=ctk.CTkFont(size=10),
            text_color=("#000000", "#888"), cursor="hand2",
        )
        expand_btn.pack(side="left")

        ctk.CTkLabel(
            header_row, text="#PORT", font=ctk.CTkFont(size=13, weight="bold"),
            text_color=("#999999", "#aaa"),
        ).pack(side="left")
        ctk.CTkLabel(
            header_row, text=f" {port}", font=ctk.CTkFont(size=17, weight="bold"),
            text_color="#4FC3F7", width=60, anchor="w",
        ).pack(side="left")

        svc = _display_service(service)
        if pending:
            ctk.CTkLabel(
                header_row, text="  检测中…", font=ctk.CTkFont(size=14),
                text_color=("#000000", "#888"), anchor="w",
            ).pack(side="left")
        elif svc:
            if detail_skipped or not confirmed:
                svc_label = f"  {svc} (推测)"
            else:
                svc_label = f"  {svc}"
            ctk.CTkLabel(
                header_row, text=svc_label, font=ctk.CTkFont(size=15, weight="bold"),
                text_color=("#000000", "#ccc"), anchor="w",
            ).pack(side="left")

        if status_icon:
            _make_status_icon_label(header_row, status_icon, status_color)

        detail_frame = ctk.CTkFrame(card, fg_color="transparent")
        detail_frame.pack(fill="x", padx=14, pady=(0, 8))
        detail_frame.pack_forget()
        detail_visible = [False]

        def toggle(event=None):
            detail_visible[0] = not detail_visible[0]
            if detail_visible[0]:
                detail_frame.pack(fill="x", padx=14, pady=(4, 8))
                expand_btn.configure(text="▼ ")
            else:
                detail_frame.pack_forget()
                expand_btn.configure(text="▶ ")

        header_row.bind("<Button-1>", toggle)
        expand_btn.bind("<Button-1>", lambda e: (toggle(), "break")[1])

        ctk.CTkLabel(detail_frame, text=f"目标IP: {target}", font=ctk.CTkFont(size=11), text_color=("#000000", "#888"), anchor="w").pack(fill="x", pady=(0, 4))

        if pending:
            ctk.CTkLabel(
                detail_frame, text="状态: 端口已开放，正在抓取 Banner 并检测漏洞…",
                font=ctk.CTkFont(size=11), text_color="#FF9800", wraplength=900, anchor="w",
            ).pack(fill="x", pady=(0, 4))
        elif not confirmed and not pending:
            ctk.CTkLabel(
                detail_frame,
                text="状态: UDP open|filtered（无响应，可能开放但被防火墙过滤；未做 CVE 查询）",
                font=ctk.CTkFont(size=11), text_color="#FF9800",
                wraplength=900, anchor="w",
            ).pack(fill="x", pady=(0, 4))
        elif detail_skipped:
            ctk.CTkLabel(detail_frame, text="状态: 端口已确认开放，Banner/漏洞检测未完成（扫描已停止）",
                         font=ctk.CTkFont(size=11), text_color="#FF9800", wraplength=900, anchor="w").pack(fill="x", pady=(0, 4))
        elif info.get("scan_type") == "udp" and not banner:
            ctk.CTkLabel(
                detail_frame,
                text="状态: UDP 端口有响应（已确认开放）；无应用层 Banner，未做 CVE 联网查询",
                font=ctk.CTkFont(size=11), text_color=("#000000", "#888"),
                wraplength=900, anchor="w",
            ).pack(fill="x", pady=(0, 4))
        elif banner:
            ctk.CTkLabel(detail_frame, text="Banner 信息:", font=ctk.CTkFont(size=11, weight="bold"), text_color=("#000000", "#888"), anchor="w").pack(fill="x")
            ctk.CTkLabel(detail_frame, text=banner, font=ctk.CTkFont(size=11), text_color=("#000000", "#aaa"), wraplength=900, justify="left", anchor="w").pack(fill="x", pady=(2, 6))
        else:
            ctk.CTkLabel(detail_frame, text=f"Banner 信息: {_BANNER_EMPTY_MSG}", font=ctk.CTkFont(size=11), text_color=("#000000", "#666"), wraplength=900, anchor="w").pack(fill="x", pady=(0, 6))

        if pending or detail_skipped:
            pass
        elif has_vuln:
            api_hits = [v for v in vulns if v.get("source") in ("osv", "nvd")]
            plugin_hits = [v for v in vulns if v.get("source") == "plugin"]
            if api_hits and plugin_hits:
                heading = "安全发现（版本库 + 探测）:"
            elif api_hits:
                heading = "关联 CVE（OSV/NVD，已匹配软件版本）:"
            else:
                heading = "安全发现（探测命中，非版本库直接匹配）:"
            ctk.CTkLabel(detail_frame, text=heading, font=ctk.CTkFont(size=11, weight="bold"), text_color=("#000000", "#888"), anchor="w").pack(fill="x")
            for v in vulns:
                vuln_id = v.get("vuln_id", "N/A")
                desc = v.get("desc", "")
                sev_l = v.get("severity", "low")
                src = v.get("source", "")
                src_tag = f"[{src}] " if src else ""
                cv = {"critical": "🔴", "high": "🟠", "medium": "🔵", "low": "🟢"}
                ctk.CTkLabel(detail_frame, text=f"  {cv.get(sev_l, '⚪')} {src_tag}{vuln_id}: {desc}", font=ctk.CTkFont(size=11), text_color=("#000000", "#ccc"), anchor="w", wraplength=900).pack(anchor="w", pady=1)
        else:
            ctk.CTkLabel(detail_frame, text="漏洞: 当前版本未命中公开漏洞库记录", font=ctk.CTkFont(size=11), text_color="#4CAF50", anchor="w").pack(fill="x", pady=(2, 0))

        self.port_details[key] = card
        self._refresh_port_count()

    def _clear_results(self):
        for key in list(self.port_details.keys()):
            self._remove_port_card(key)
        for w in self.result_scroll.winfo_children():
            try:
                w.destroy()
            except Exception:
                pass
        self.port_details = {}
        self._ui_port_pending = {}
        if self._ui_flush_after_id is not None:
            try:
                self.after_cancel(self._ui_flush_after_id)
            except Exception:
                pass
            self._ui_flush_after_id = None
        self._open_port_total = 0
        self.result_count_label.configure(text="0 个端口开放")
        self.export_bar.grid_remove()

    def _export(self, fmt):
        if not self.app.scan_results:
            messagebox.showwarning("无数据", "没有扫描结果可导出。")
            return
        ext_map = {"html": "HTML", "json": "JSON", "csv": "CSV"}
        filepath = filedialog.asksaveasfilename(
            defaultextension=f".{fmt}",
            filetypes=[(ext_map[fmt], f"*.{fmt}")]
        )
        if filepath:
            rep = ReportGenerator(self.app.scan_results)
            getattr(rep, f"export_{fmt}")(filepath)
            messagebox.showinfo("成功", f"报告已保存:\n{filepath}")

    def on_show(self):
        pass


class HistoryPage(PageFrame):
    def __init__(self, master, app):
        super().__init__(master)
        self.app = app
        self._build_ui()

    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.scroll_frame = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.scroll_frame.grid(row=0, column=0, sticky="nsew", padx=25, pady=(15, 5))
        self.scroll_frame.grid_columnconfigure(0, weight=1)

        self.empty_label = ctk.CTkLabel(self.scroll_frame, text="暂无扫描历史。\n进行一次扫描后结果将显示在这里。", text_color=("#000000", "#555"), font=ctk.CTkFont(size=14))
        self.empty_label.pack(pady=40)

        bottom_bar = ctk.CTkFrame(self, fg_color="transparent")
        bottom_bar.grid(row=1, column=0, sticky="e", padx=25, pady=(0, 12))
        clear_btn = ctk.CTkButton(
            bottom_bar, text="🗑 清空全部", width=100, height=30,
            fg_color=("#ffcdd2", "#4a0e0e"), text_color=("#000000", "#ffffff"), hover_color=("#ef9a9a", "#6a1a1a"),
            font=ctk.CTkFont(size=11), corner_radius=8,
            command=self._clear_history
        )
        clear_btn.pack()

    def on_show(self):
        for w in self.scroll_frame.winfo_children():
            w.destroy()

        if not self.app.history_data:
            self.empty_label = ctk.CTkLabel(self.scroll_frame, text="暂无扫描历史。\n进行一次扫描后结果将显示在这里。", text_color=("#000000", "#555"), font=ctk.CTkFont(size=14))
            self.empty_label.pack(pady=40)
            return

        for i, h in enumerate(self.app.history_data):
            targets = h.get("targets", "")
            scan_time = h.get("time", "")
            scan_type = h.get("scan_type", "")
            stats = h.get("stats", {})
            total_open = stats.get("total_open", 0)
            total_vulns = stats.get("total_vulns", 0)
            results = h.get("results", [])

            card = ctk.CTkFrame(self.scroll_frame, fg_color=("#ffffff", "#121212"), corner_radius=12, border_width=1, border_color=("#cccccc", "#2e2e2e"))
            card.pack(fill="x", pady=4)
            card.grid_columnconfigure(1, weight=1)

            ctk.CTkLabel(card, text="🔍", font=ctk.CTkFont(size=16)).grid(row=0, column=0, padx=(14, 8), pady=(10, 2))
            ctk.CTkLabel(card, text=targets, font=ctk.CTkFont(size=14, weight="bold"), text_color=("#000000", "#ffffff")).grid(row=0, column=1, sticky="w", pady=(10, 2))

            btn_frame = ctk.CTkFrame(card, fg_color="transparent")
            btn_frame.grid(row=0, column=2, sticky="e", padx=(0, 14), pady=(10, 2))
            ctk.CTkButton(
                btn_frame, text="查看详情", height=26, width=80,
                fg_color=("#ffffff", "#1e1e1e"), text_color=("#000000", "#dddddd"), hover_color=("#cccccc", "#2e2e2e"),
                font=ctk.CTkFont(size=10), corner_radius=6,
                command=lambda r=results: self._view_details(r)
            ).pack(side="left", padx=2)
            if results:
                ctk.CTkButton(
                    btn_frame, text="HTML", height=26, width=60,
                    fg_color=("#ffffff", "#1e1e1e"), text_color=("#000000", "#dddddd"), hover_color=("#cccccc", "#2e2e2e"),
                    font=ctk.CTkFont(size=10), corner_radius=6,
                    command=lambda r=results: self._quick_export(r, "html")
                ).pack(side="left", padx=2)
                ctk.CTkButton(
                    btn_frame, text="CSV", height=26, width=55,
                    fg_color=("#ffffff", "#1e1e1e"), text_color=("#000000", "#dddddd"), hover_color=("#cccccc", "#2e2e2e"),
                    font=ctk.CTkFont(size=10), corner_radius=6,
                    command=lambda r=results: self._quick_export(r, "csv")
                ).pack(side="left", padx=2)

            detail_text = f"{scan_time}  |  {scan_type.upper()}  |  开放:{total_open}  |  漏洞:{total_vulns}"
            ctk.CTkLabel(card, text=detail_text, font=ctk.CTkFont(size=11), text_color=("#000000", "#888")).grid(row=1, column=0, columnspan=3, sticky="w", padx=(14, 5), pady=(0, 6))

    def _view_details(self, results):
        if not results:
            return
        ScanResultDialog(self, results)

    def _quick_export(self, results, fmt):
        rep = ReportGenerator(results)
        ext_map = {"html": "HTML", "json": "JSON", "csv": "CSV"}
        filepath = filedialog.asksaveasfilename(
            defaultextension=f".{fmt}",
            filetypes=[(ext_map[fmt], f"*.{fmt}")]
        )
        if filepath:
            getattr(rep, f"export_{fmt}")(filepath)
            messagebox.showinfo("成功", f"报告已保存:\n{filepath}")

    def _clear_history(self):
        if messagebox.askyesno("确认", "确定要清空所有扫描历史吗？"):
            self.app.history_data = []
            self.app._save_history()
            self.on_show()


class SettingsPage(PageFrame):
    def __init__(self, master, app):
        super().__init__(master)
        self.app = app
        self._build_ui()

    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        main_frame = ctk.CTkFrame(self, fg_color=("#ffffff", "#121212"), corner_radius=12, border_width=1, border_color=("#cccccc", "#2e2e2e"))
        main_frame.grid(row=0, column=0, sticky="nsew", padx=25, pady=(15, 15))
        main_frame.grid_columnconfigure(1, weight=1)

        row = 0
        section_title = ctk.CTkLabel(main_frame, text="扫描配置", font=ctk.CTkFont(size=15, weight="bold"), text_color=("#000000", "#ffffff"))
        section_title.grid(row=row, column=0, columnspan=3, sticky="w", padx=20, pady=(15, 10))

        row += 1
        ctk.CTkLabel(main_frame, text="线程数:", font=ctk.CTkFont(size=12), text_color=("#000000", "#ccc")).grid(row=row, column=0, sticky="w", padx=20, pady=5)
        self.thread_var = ctk.StringVar(value="300")
        thread_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
        thread_frame.grid(row=row, column=1, sticky="ew", padx=8, pady=5)
        thread_slider = ctk.CTkSlider(thread_frame, from_=50, to=500, command=lambda v: self.thread_var.set(str(int(v))))
        thread_slider.pack(side="left", fill="x", expand=True)
        thread_slider.set(300)
        ctk.CTkLabel(thread_frame, textvariable=self.thread_var, font=ctk.CTkFont(size=13), text_color="#4FC3F7", width=40).pack(side="right", padx=(10, 0))
        ctk.CTkLabel(main_frame, text="线程越多扫描越快，过高可能导致误报", font=ctk.CTkFont(size=10), text_color=("#000000", "#555")).grid(row=row, column=2, sticky="w", padx=8, pady=5)

        row += 1
        ctk.CTkLabel(main_frame, text="超时(毫秒):", font=ctk.CTkFont(size=12), text_color=("#000000", "#ccc")).grid(row=row, column=0, sticky="w", padx=20, pady=5)
        self.timeout_var = ctk.StringVar(value="500")
        timeout_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
        timeout_frame.grid(row=row, column=1, sticky="ew", padx=8, pady=5)
        timeout_slider = ctk.CTkSlider(timeout_frame, from_=100, to=5000, command=lambda v: self.timeout_var.set(str(int(v))))
        timeout_slider.pack(side="left", fill="x", expand=True)
        timeout_slider.set(500)
        ctk.CTkLabel(timeout_frame, textvariable=self.timeout_var, font=ctk.CTkFont(size=13), text_color="#4FC3F7", width=40).pack(side="right", padx=(10, 0))
        ctk.CTkLabel(main_frame, text="超时越短扫描越快，局域网推荐500毫秒", font=ctk.CTkFont(size=10), text_color=("#000000", "#555")).grid(row=row, column=2, sticky="w", padx=8, pady=5)

        row += 1
        ctk.CTkLabel(main_frame, text="Ping探测:", font=ctk.CTkFont(size=12), text_color=("#000000", "#ccc")).grid(row=row, column=0, sticky="w", padx=20, pady=5)
        self.ping_var = ctk.BooleanVar(value=False)
        ping_switch = ctk.CTkSwitch(main_frame, text="扫描前进行Ping存活检测", variable=self.ping_var, onvalue=True, offvalue=False)
        ping_switch.grid(row=row, column=1, sticky="w", padx=8, pady=5)

        row += 1
        self.udp_filtered_var = ctk.BooleanVar(value=False)
        ctk.CTkSwitch(
            main_frame,
            text="UDP：无响应时标 open|filtered（仅≤512个端口，常用UDP口）",
            variable=self.udp_filtered_var,
            onvalue=True, offvalue=False,
        ).grid(row=row, column=1, columnspan=2, sticky="w", padx=8, pady=5)

        row += 1
        separator = ctk.CTkFrame(main_frame, height=1, fg_color=("#cccccc", "#2e2e2e"))
        separator.grid(row=row, column=0, columnspan=3, sticky="ew", padx=20, pady=10)

        row += 1
        section_title2 = ctk.CTkLabel(main_frame, text="外观设置", font=ctk.CTkFont(size=15, weight="bold"), text_color=("#000000", "#ffffff"))
        section_title2.grid(row=row, column=0, columnspan=3, sticky="w", padx=20, pady=(3, 10))

        row += 1
        ctk.CTkLabel(main_frame, text="主题:", font=ctk.CTkFont(size=12), text_color=("#000000", "#ccc")).grid(row=row, column=0, sticky="w", padx=20, pady=5)
        self.theme_var = ctk.StringVar(value="深色")
        theme_menu = ctk.CTkOptionMenu(main_frame, variable=self.theme_var, values=["深色", "浅色"], height=32, fg_color=("#ffffff", "#1e1e1e"), text_color=("#000000", "#dddddd"), button_color=("#cccccc", "#2e2e2e"), command=self._change_theme)
        theme_menu.grid(row=row, column=1, sticky="w", padx=8, pady=5)

        ctk.CTkLabel(main_frame, text="", font=ctk.CTkFont(size=12)).grid(row=row, column=0, pady=10)

    def _change_theme(self, theme):
        mode_map = {"深色": "dark", "浅色": "light"}
        ctk.set_appearance_mode(mode_map.get(theme, "dark"))
