import json
import csv
import time
from pathlib import Path
from datetime import datetime


class ReportGenerator:
    def __init__(self, results=None):
        self.results = results or []

    def export_json(self, filepath=None):
        if not filepath:
            filepath = self._default_path("json")
        data = {
            "scan_time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "PortScanner",
            "targets": len(self.results),
            "results": self.results,
        }
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return filepath

    def export_csv(self, filepath=None):
        if not filepath:
            filepath = self._default_path("csv")
        with open(filepath, 'w', newline='', encoding='utf-8-sig') as f:
            writer = csv.writer(f)
            writer.writerow(["目标", "端口", "状态", "服务", "Banner", "CVE编号", "漏洞描述", "严重级别", "扫描时间"])
            for r in self.results:
                target = r.get("target", "")
                scan_time = r.get("start_time", "")
                if r.get("open_ports"):
                    for p in r["open_ports"]:
                        vulns = p.get("vulns", [])
                        if vulns:
                            for v in vulns:
                                writer.writerow([
                                    target, p["port"], p["state"], p["service"],
                                    p.get("banner", ""), v.get("vuln_id", ""),
                                    v.get("desc", ""), v.get("severity", ""),
                                    scan_time
                                ])
                        elif p.get("detail_skipped"):
                            writer.writerow([
                                target, p["port"], p["state"], p["service"],
                                "", "", "Banner/漏洞未检测（扫描已停止）", "skipped",
                                scan_time
                            ])
                        else:
                            writer.writerow([
                                target, p["port"], p["state"], p["service"],
                                p.get("banner", ""), "", "", "none",
                                scan_time
                            ])
                else:
                    writer.writerow([target, "", r.get("status", ""), "", "", "", "", "", scan_time])
        return filepath

    def export_html(self, filepath=None):
        if not filepath:
            filepath = self._default_path("html")

        total_targets = len(self.results)
        total_open = sum(len(r.get("open_ports", [])) for r in self.results)
        total_vulns = sum(
            sum(len(p.get("vulns", [])) for p in r.get("open_ports", []))
            for r in self.results
        )
        critical = sum(
            sum(1 for p in r.get("open_ports", []) for v in p.get("vulns", []) if v.get("severity") == "critical")
            for r in self.results
        )
        high = sum(
            sum(1 for p in r.get("open_ports", []) for v in p.get("vulns", []) if v.get("severity") == "high")
            for r in self.results
        )

        status_names = {"completed": "已完成", "stopped": "已停止", "offline": "离线", "scanning": "扫描中"}

        target_rows = ""
        for r in self.results:
            target = r.get("target", "")
            status = r.get("status", "")
            ports_count = len(r.get("open_ports", []))
            vulns_count = sum(len(p.get("vulns", [])) for p in r.get("open_ports", []))
            status_color = {
                "completed": "#4CAF50",
                "stopped": "#FF9800",
                "offline": "#F44336",
                "scanning": "#2196F3",
            }.get(status, "#999")
            target_rows += f"""
            <tr>
                <td>{target}</td>
                <td><span style="color:{status_color};font-weight:bold">{status_names.get(status, status)}</span></td>
                <td>{ports_count}</td>
                <td>{vulns_count}</td>
            </tr>"""

        detail_sections = ""
        for r in self.results:
            target = r.get("target", "")
            ports = r.get("open_ports", [])
            if not ports:
                continue
            rows = ""
            for p in ports:
                vuln_badges = ""
                for v in p.get("vulns", []):
                    sev = v.get("severity", "low")
                    colors = {"critical": "#F44336", "high": "#FF9800", "medium": "#2196F3", "low": "#4CAF50"}
                    vuln_badges += f'<span class="badge" style="background:{colors.get(sev,"#999")}">{v.get("vuln_id","")}</span> '
                rows += f"""
                <tr>
                    <td>{p["port"]}</td>
                    <td>{"" if p.get("service","").strip() in ("", "未知服务", "未知") else p.get("service","")}</td>
                    <td style="max-width:300px;overflow:hidden;text-overflow:ellipsis">{p.get("banner","")[:100]}</td>
                    <td>{vuln_badges}</td>
                </tr>"""
            if rows:
                detail_sections += f"""
                <div class="section">
                    <h3 onclick="toggleSection(this)" style="cursor:pointer;user-select:none">
                        ▶ {target} — {len(ports)} 个开放端口
                    </h3>
                    <div class="section-content">
                        <table>
                            <tr><th>端口</th><th>服务</th><th>Banner</th><th>漏洞</th></tr>
                            {rows}
                        </table>
                    </div>
                </div>"""

        html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>端口扫描报告</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
               background: #0f0f1a; color: #e0e0e0; padding: 30px; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        h1 {{ font-size: 28px; margin-bottom: 8px; color: #fff; }}
        .subtitle {{ color: #888; margin-bottom: 30px; font-size: 14px; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
                  gap: 16px; margin-bottom: 30px; }}
        .stat-card {{ background: #1a1a2e; border-radius: 12px; padding: 20px; text-align: center;
                      border: 1px solid #2a2a3e; }}
        .stat-card .num {{ font-size: 32px; font-weight: 700; color: #fff; }}
        .stat-card .label {{ font-size: 13px; color: #888; margin-top: 4px; }}
        table {{ width: 100%; border-collapse: collapse; background: #1a1a2e; border-radius: 12px;
                 overflow: hidden; margin-bottom: 20px; }}
        th, td {{ padding: 12px 16px; text-align: left; border-bottom: 1px solid #2a2a3e; }}
        th {{ background: #16213e; color: #888; font-weight: 600; font-size: 13px; }}
        td {{ font-size: 14px; }}
        .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px;
                   font-weight: 600; color: #fff; margin: 2px; }}
        .section {{ background: #1a1a2e; border: 1px solid #2a2a3e; border-radius: 12px; margin-bottom: 12px; }}
        .section h3 {{ padding: 16px 20px; font-size: 15px; color: #fff; }}
        .section-content {{ padding: 0 20px 20px; display: none; }}
        .section-content.show {{ display: block; }}
        .footer {{ text-align: center; color: #555; font-size: 12px; margin-top: 40px; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡 端口扫描报告</h1>
        <p class="subtitle">生成时间: {time.strftime("%Y-%m-%d %H:%M:%S")}</p>

        <div class="stats">
            <div class="stat-card"><div class="num">{total_targets}</div><div class="label">扫描目标</div></div>
            <div class="stat-card"><div class="num">{total_open}</div><div class="label">开放端口</div></div>
            <div class="stat-card"><div class="num">{total_vulns}</div><div class="label">漏洞数量</div></div>
            <div class="stat-card"><div class="num" style="color:#F44336">{critical}</div><div class="label">严重漏洞</div></div>
            <div class="stat-card"><div class="num" style="color:#FF9800">{high}</div><div class="label">高危漏洞</div></div>
        </div>

        <h2 style="font-size:18px;margin-bottom:12px;color:#fff">目标概览</h2>
        <table>
            <tr><th>目标</th><th>状态</th><th>开放端口</th><th>漏洞</th></tr>
            {target_rows}
        </table>

        <h2 style="font-size:18px;margin-bottom:12px;color:#fff">端口详情</h2>
        {detail_sections if detail_sections else '<p style="color:#666;padding:20px">未发现开放端口。</p>'}
        <div class="footer">端口扫描器 — 安全分析报告</div>
    </div>
    <script>
        function toggleSection(h) {{
            var content = h.nextElementSibling;
            content.classList.toggle('show');
            h.innerHTML = (content.classList.contains('show') ? '▼ ' : '▶ ') + h.innerHTML.slice(2);
        }}
    </script>
</body>
</html>"""

        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html)
        return filepath

    def _default_path(self, ext):
        report_dir = Path(__file__).parent.parent / "reports"
        report_dir.mkdir(exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return str(report_dir / f"scan_{timestamp}.{ext}")

    def get_summary_stats(self):
        total_targets = len(self.results)
        total_open = sum(len(r.get("open_ports", [])) for r in self.results)
        total_vulns = sum(
            sum(len(p.get("vulns", [])) for p in r.get("open_ports", []))
            for r in self.results
        )
        severity_count = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for r in self.results:
            for p in r.get("open_ports", []):
                for v in p.get("vulns", []):
                    sev = v.get("severity", "low")
                    if sev in severity_count:
                        severity_count[sev] += 1
        return {
            "total_targets": total_targets,
            "total_open": total_open,
            "total_vulns": total_vulns,
            "severity": severity_count,
        }
