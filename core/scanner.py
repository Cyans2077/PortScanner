import socket
import ssl
import subprocess
import concurrent.futures
import re
import time
import threading

from vuln import VulnDatabase
from probes import tcp_probes_for_port, banner_timeout_for_port, NO_EARLY_BREAK_PORTS, UDP_PROBES
from fingerprint import banner_text_from_bytes
from identify import service_identify


PORT_CATEGORIES = {
    "全部端口": list(range(1, 65536)),
    "常用端口": [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 993,
                 995, 1433, 1521, 2049, 3306, 3389, 5432, 6379, 8080, 8443, 9090, 9200, 11211, 27017],
    "Web服务": [80, 443, 8080, 8443, 9090, 3000, 5000, 8000, 8888],
    "数据库": [3306, 5432, 1433, 1521, 27017, 6379, 9200, 11211],
    "远程管理": [22, 3389, 5900, 5800, 23, 5631, 6000],
    "文件传输": [21, 22, 445, 2049, 69, 990, 989],
    "邮件服务": [25, 110, 143, 587, 993, 995, 465],
    "UDP常用": [
        53, 67, 68, 69, 123, 135, 137, 161, 162, 500, 514, 520, 623, 626,
        1900, 5353, 2049, 111, 1234, 4500, 5060,
    ],
}

                                                        
DETAIL_WORKERS_MAX = 24
                                  
UDP_SCAN_WORKERS_CAP = 96

class PortScanner:
                                                         
    UDP_FILTERED_MAX_PORTS = 64
                                              
    UDP_MAX_OPEN_PER_HOST = 80
    UDP_MAX_DETAIL_QUEUE = 40
                                              
    UDP_KNOWN_PROBE_PORTS = frozenset(UDP_PROBES.keys()) | frozenset(
        PORT_CATEGORIES["UDP常用"],
    )

    def __init__(self, callback=None):
        self.results = []
        self.callback = callback
        self.stop_flag = threading.Event()
        self.vuln_db = VulnDatabase()
        self._progress = 0
        self._total = 0
        self.udp_include_filtered = False

    _SKIP_NOTIFY_WHEN_STOPPED = frozenset({
        "progress", "port_found", "port_detail", "detail_progress", "target_done",
    })

    @staticmethod
    def resolve_scan_workers(scan_type: str, max_workers) -> int:
                                                    
        w = max(1, int(max_workers))
        if scan_type == "udp":
            return min(w, UDP_SCAN_WORKERS_CAP)
        return w

    @staticmethod
    def resolve_detail_workers(scan_type: str, max_workers) -> int:
                                             
        base = max(1, int(max_workers))
        if scan_type == "udp":
            return max(2, min(8, base // 25))
        return max(4, min(DETAIL_WORKERS_MAX, base // 12))

    @staticmethod
    def resolve_discover_workers(max_workers, host_count: int) -> int:
                                            
        w = max(1, int(max_workers))
        return min(w, max(1, int(host_count)), 128)

    def _notify(self, type_, data=None):
        if not self.callback:
            return
        if self.stop_flag.is_set() and type_ in self._SKIP_NOTIFY_WHEN_STOPPED:
            return
        try:
            self.callback(type_, data)
        except RuntimeError:
            pass

    def ping_sweep(self, ip):
        try:
            result = subprocess.run(
                ["ping", "-n", "1", "-w", "800", ip],
                capture_output=True, text=True, timeout=2
            )
            if "TTL=" in result.stdout.upper():
                match = re.search(r"[Tt][Tt][Ll]=(\d+)", result.stdout)
                ttl = int(match.group(1)) if match else None
                return True, ttl
            return False, None
        except:
            return False, None

    def _recv_banner(self, sock, timeout):
        sock.settimeout(timeout)
        chunks = []
        try:
            while True:
                part = sock.recv(4096)
                if not part:
                    break
                chunks.append(part)
                if sum(len(c) for c in chunks) >= 4096:
                    break
        except socket.timeout:
            pass
        except OSError:
            pass
        return b"".join(chunks)

    def banner_grab(self, ip, port, timeout=2):
        https_ports = {443, 8443, 993, 995}
        probes_list = tcp_probes_for_port(port)
        per_step = max(0.05, timeout / max(len(probes_list), 1))

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((ip, port))

            if port in https_ports:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                s = ctx.wrap_socket(s, server_hostname=ip)

            raw = b""
            for probe in probes_list:
                if probe:
                    try:
                        s.sendall(probe)
                    except OSError:
                        pass
                part = self._recv_banner(s, per_step)
                if part:
                    raw += part
                if raw and probe == b"" and port not in NO_EARLY_BREAK_PORTS:
                    if 6660 <= port <= 6670 or 6697 <= port <= 7000:
                        if b"unreal" in raw.lower():
                            break
                    else:
                        break

            if port in NO_EARLY_BREAK_PORTS:
                extra = self._recv_banner(s, max(per_step, 1.5))
                if extra:
                    raw += extra

            s.close()
            text = banner_text_from_bytes(raw, port=port)
            return text, raw
        except OSError:
            return "", b""

    def scan_port(self, ip, port, timeout=0.5):
        if self.stop_flag.is_set():
            return None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            s.close()
            return port if result == 0 else None
        except:
            return None

    @staticmethod
    def _udp_probe_timeout(base_timeout: float) -> float:
                                         
        t = max(0.05, float(base_timeout or 0.5))
        return t * 2.0

    @staticmethod
    def _udp_response_valid(port: int, data: bytes) -> bool:
        if not data:
            return False
        if port in UDP_PROBES:
            return len(data) >= 1
        return len(data) >= 8

    def scan_udp(self, ip, port, timeout=0.5):
        if self.stop_flag.is_set():
            return None

        wait = self._udp_probe_timeout(timeout)
        allow_filtered = self.udp_include_filtered and port in UDP_PROBES
        probe = UDP_PROBES.get(port, b"\x00")

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((ip, port))
            deadline = time.time() + wait
            s.send(probe)
            while time.time() < deadline:
                try:
                    s.settimeout(max(0.25, deadline - time.time()))
                    data = s.recv(1024)
                    if self._udp_response_valid(port, data):
                        s.close()
                        return port
                except socket.timeout:
                    continue
                except ConnectionResetError:
                    s.close()
                    return None
            s.close()
            if allow_filtered:
                return -port
            return None
        except OSError:
            return None

    def banner_grab_udp(self, ip, port, timeout=2):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((ip, port))
            s.settimeout(timeout)
            probe = UDP_PROBES.get(port, b"\x00")
            s.send(probe)
            try:
                data = s.recv(4096)
                s.close()
                text = banner_text_from_bytes(data, port=port)
                return text, data
            except socket.timeout:
                s.close()
                return "", b""
            except ConnectionResetError:
                s.close()
                return "", b""
        except OSError:
            return "", b""

    def match_vuln(self, port, service, banner, ip=None, raw=b"", timeout=4.0):
        return self.vuln_db.check(port, service, banner, ip=ip, raw=raw, timeout=timeout)

    def _process_open_port(self, target, port, confirmed, scan_type, timeout):
        banner_timeout = banner_timeout_for_port(port, timeout)
        if scan_type == "udp":
            banner, raw = self.banner_grab_udp(target, port, timeout=banner_timeout)
        else:
            banner, raw = self.banner_grab(target, port, timeout=banner_timeout)
        if scan_type != "udp" and (not raw or len(raw) < 8) and port in NO_EARLY_BREAK_PORTS:
            retry_t = banner_timeout * 2.0
            banner2, raw2 = self.banner_grab(target, port, timeout=retry_t)
            if len(raw2) > len(raw):
                banner, raw = banner2, raw2
                banner_timeout = retry_t
        service = service_identify(port, banner, raw)
        skip_vuln = (
            scan_type == "udp"
            and (not (banner or "").strip() and not raw)
        )
        if skip_vuln or (scan_type == "udp" and port >= 49152 and not raw):
            vulns = []
        else:
            vulns = self.match_vuln(
                port, service, banner,
                ip=target, raw=raw, timeout=banner_timeout,
            )
        port_info = self._make_port_info(
            target, port, confirmed,
            banner=banner or "", service=service, vulns=vulns,
        )
        if scan_type == "udp":
            port_info["scan_type"] = "udp"
        self._notify("port_detail", port_info)
        return port_info

    def _make_port_info(self, target, port, confirmed, banner="", service=None, vulns=None, detail_skipped=False):
        if service is None:
            service = ""
        if vulns is None:
            vulns = []
        return {
            "port": port,
            "confirmed": confirmed,
            "state": "open" if confirmed else "open|filtered",
            "service": service,
            "banner": banner,
            "vulns": vulns,
            "severity": max([v.get("severity", "low") for v in vulns], key=lambda x: {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(x, 0)) if vulns else "none",
            "detail_skipped": detail_skipped,
            "target": target,
        }

    def run(
        self, targets, ports, scan_type="tcp", timeout=0.5, max_workers=300,
        use_ping=False, udp_include_filtered=False,
    ):
        self.results = []
        self.stop_flag.clear()
        self._progress = 0

        target_list, target_failed = self._parse_targets(targets)
        port_list, port_invalid = self._parse_ports(ports)

        self.udp_include_filtered = bool(
            udp_include_filtered
            and scan_type == "udp"
            and len(port_list) <= self.UDP_FILTERED_MAX_PORTS
        )

        if target_failed:
            self._notify(
                "parse_warning",
                {"message": "已跳过无法解析的目标: " + "、".join(target_failed)},
            )
        if port_invalid:
            self._notify(
                "parse_warning",
                {"message": "已忽略无效端口项: " + "、".join(port_invalid)},
            )

        if not target_list:
            detail = "、".join(target_failed) if target_failed else targets
            raise ValueError(f"无法解析目标，请检查输入。\n{detail}")
        if not port_list:
            detail = "、".join(port_invalid) if port_invalid else ports
            raise ValueError(f"无法解析端口，请检查输入。\n无效项: {detail}")

        if scan_type == "udp" and len(port_list) > self.UDP_FILTERED_MAX_PORTS:
            n_known = len(self.UDP_KNOWN_PROBE_PORTS)
            port_list = sorted(self.UDP_KNOWN_PROBE_PORTS)
            self._notify(
                "parse_warning",
                {
                    "message": (
                        f"UDP 大范围扫描已改为仅探测 {n_known} 个常见 UDP 服务口"
                        "（全 65535 口在高并发下易串包误报 thousands 条并卡死界面）。"
                        "精确排查请选「UDP常用」或自定义少量端口。"
                    ),
                },
            )

        self._total = len(target_list) * len(port_list)
        self._hosts_total = len(target_list)
        self._ports_per_host = len(port_list)
        self._notify("scan_start", {
            "targets": target_list,
            "ports": len(port_list),
            "hosts_total": self._hosts_total,
            "ports_per_host": self._ports_per_host,
        })

        for host_index, target in enumerate(target_list, 1):
            if self.stop_flag.is_set():
                break

            self._host_index = host_index
            result = self._scan_target(target, port_list, scan_type, timeout, max_workers, use_ping)
            self.results.append(result)
            self._notify("target_done", result)

        self._notify("scan_done", self.results)
        return self.results

    def stop(self):
        self.stop_flag.set()

    def _is_valid_ipv4(self, ip_str):
        parts = ip_str.split(".")
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(p) <= 255 for p in parts)
        except ValueError:
            return False

    def _resolve_target(self, host):
        try:
            socket.inet_aton(host)
            return host
        except socket.error:
            pass
        try:
            return socket.gethostbyname(host)
        except socket.error:
            raise ValueError(f"无法解析目标 '{host}'（DNS 查询失败）")

    def _expand_ip_range_full(self, first, last):
        f_parts = [int(x) for x in first.split(".")]
        l_parts = [int(x) for x in last.split(".")]
        if f_parts > l_parts:
            f_parts, l_parts = l_parts, f_parts
        expanded = []
        current = f_parts[:]
        while current <= l_parts:
            expanded.append(".".join(str(x) for x in current))
            current[3] += 1
            for k in (3, 2, 1):
                if current[k] > 255:
                    current[k] = 0
                    current[k - 1] += 1
        return expanded

    def _expand_ip_range_short(self, first, last_octet):
        base = ".".join(first.split(".")[:3])
        start = int(first.split(".")[-1])
        end = int(last_octet)
        if start > end:
            start, end = end, start
        return [f"{base}.{i}" for i in range(start, end + 1)]

    def _parse_single_target_token(self, token):
        m_full = re.match(
            r"^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$", token
        )
        if m_full:
            first, last = m_full.group(1), m_full.group(2)
            if not self._is_valid_ipv4(first) or not self._is_valid_ipv4(last):
                return [], f"'{token}'（IP 格式无效）"
            try:
                return self._expand_ip_range_full(first, last), None
            except (ValueError, IndexError):
                return [], f"'{token}'（IP 范围无效）"

                                                             
        m_subnet_tail = re.match(
            r"^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3})\.(\d{1,3})\.(\d{1,3})$",
            token,
        )
        if m_subnet_tail:
            first = m_subnet_tail.group(1)
            if not self._is_valid_ipv4(first):
                return [], f"'{token}'（IP 格式无效）"
            try:
                end_octet = int(m_subnet_tail.group(4))
                if end_octet < 0 or end_octet > 255:
                    return [], f"'{token}'（末段须在 0–255）"
                return self._expand_ip_range_short(first, str(end_octet)), None
            except (ValueError, IndexError):
                return [], f"'{token}'（IP 范围无效）"

        m_short = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})-(\d+)$", token)
        if m_short:
            first, last_octet = m_short.group(1), m_short.group(2)
            if not self._is_valid_ipv4(first):
                return [], f"'{token}'（IP 格式无效）"
            try:
                end = int(last_octet)
                if end < 0 or end > 255:
                    return [], f"'{token}'（末段 octet 须在 0–255）"
                return self._expand_ip_range_short(first, last_octet), None
            except (ValueError, IndexError):
                return [], f"'{token}'（IP 范围无效）"

        try:
            return [self._resolve_target(token)], None
        except ValueError:
            return [], f"'{token}'（DNS 查询失败）"

    def _parse_targets(self, targets):
        targets = targets.replace("，", ",").replace(" ", "")
        result = []
        failed = []
        for t in targets.split(","):
            t = t.strip()
            if not t:
                continue
            ips, err = self._parse_single_target_token(t)
            if err:
                failed.append(err)
            else:
                result.extend(ips)
        seen = set()
        unique = []
        for ip in result:
            if ip not in seen:
                seen.add(ip)
                unique.append(ip)
        return unique, failed

    def _parse_ports(self, ports):
        if isinstance(ports, list):
            return sorted(set(p for p in ports if 1 <= p <= 65535)), []

        ports = ports.replace("，", ",").replace(" ", ",")
        result = []
        invalid = []
        for p in ports.split(","):
            p = p.strip()
            if not p:
                continue
            if p.lower() == "common":
                result.extend(PORT_CATEGORIES["常用端口"])
            elif p.lower() == "all" or p == "全部端口":
                result.extend(range(1, 65536))
            elif p in PORT_CATEGORIES:
                result.extend(PORT_CATEGORIES[p])
            elif "-" in p:
                parts = p.split("-", 1)
                try:
                    start, end = int(parts[0]), int(parts[1])
                    if start > end:
                        start, end = end, start
                    if start < 1 or end > 65535:
                        invalid.append(p)
                    else:
                        for i in range(start, min(end + 1, 65536)):
                            result.append(i)
                except (ValueError, IndexError):
                    invalid.append(p)
            else:
                try:
                    i = int(p)
                    if 1 <= i <= 65535:
                        result.append(i)
                    else:
                        invalid.append(p)
                except ValueError:
                    invalid.append(p)
        return sorted(set(result)), invalid

    def _scan_target(self, target, ports, scan_type, timeout, max_workers, use_ping=False):
        result = {
            "target": target,
            "start_time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "end_time": "",
            "status": "scanning",
            "alive": False,
            "open_ports": [],
            "scan_type": scan_type,
            "total_ports": len(ports),
        }

        if use_ping:
            alive, _ = self.ping_sweep(target)
        else:
            alive = True
        result["alive"] = alive

        if not alive:
            result["status"] = "offline"
            result["end_time"] = time.strftime("%Y-%m-%d %H:%M:%S")
            return result

        open_ports = []
        completed = 0
        detail_futures = {}
        detail_queued = 0
        detail_done = 0
        detail_lock = threading.Lock()

        def _detail_progress():
            with detail_lock:
                q, d = detail_queued, detail_done
            self._notify("detail_progress", {
                "target": target,
                "queued": q,
                "done": d,
            })

        def _on_detail_future_done(_fut):
            nonlocal detail_done
            if self.stop_flag.is_set():
                return
            with detail_lock:
                detail_done += 1
            _detail_progress()

        scan_workers = self.resolve_scan_workers(scan_type, max_workers)
        detail_workers = self.resolve_detail_workers(scan_type, max_workers)
        udp_open_count = 0
        udp_detail_queued = 0
        udp_cap_notified = False

        with concurrent.futures.ThreadPoolExecutor(max_workers=scan_workers) as executor:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=detail_workers,
            ) as detail_executor:
                if scan_type == "udp":
                    futures = {
                        executor.submit(self.scan_udp, target, p, timeout): p
                        for p in ports
                    }
                else:
                    futures = {
                        executor.submit(self.scan_port, target, p, timeout): p
                        for p in ports
                    }

                for future in concurrent.futures.as_completed(futures):
                    if self.stop_flag.is_set():
                        executor.shutdown(wait=False, cancel_futures=True)
                        break
                    completed += 1
                    self._progress += 1
                    port = future.result()
                    if port is not None:
                        if scan_type == "udp":
                            if udp_open_count >= self.UDP_MAX_OPEN_PER_HOST:
                                if not udp_cap_notified:
                                    udp_cap_notified = True
                                    self._notify("parse_warning", {
                                        "message": (
                                            f"UDP 结果已截断为 {self.UDP_MAX_OPEN_PER_HOST} 条"
                                            "（避免串包误报拖垮界面）。"
                                            "请用「UDP常用」或关闭 open|filtered。"
                                        ),
                                    })
                                continue
                            udp_open_count += 1
                        if port > 0:
                            p, confirmed = port, True
                        else:
                            p, confirmed = -port, False
                        open_ports.append({"port": p, "confirmed": confirmed})
                        do_detail = not self.stop_flag.is_set()
                        if scan_type == "udp":
                            do_detail = (
                                do_detail
                                and udp_detail_queued < self.UDP_MAX_DETAIL_QUEUE
                            )
                            if do_detail:
                                udp_detail_queued += 1
                        if do_detail:
                            self._notify("port_found", {
                                "target": target,
                                "port": p,
                                "confirmed": confirmed,
                                "scan_type": scan_type,
                                "host_ports_done": completed,
                                "ports_per_host": len(ports),
                            })
                            fut = detail_executor.submit(
                                self._process_open_port,
                                target, p, confirmed, scan_type, timeout,
                            )
                            fut.add_done_callback(_on_detail_future_done)
                            detail_futures[p] = fut
                            with detail_lock:
                                detail_queued += 1
                            _detail_progress()
                        elif scan_type == "udp":
                            port_info = self._make_port_info(
                                target, p, confirmed,
                                service=service_identify(p, "", b""),
                            )
                            port_info["scan_type"] = "udp"
                            self._notify("port_detail", port_info)
                    step = max(1, min(self._total // 100, 200))
                    if (
                        completed == 1
                        or completed == len(ports)
                        or self._progress % step == 0
                    ):
                        self._notify("progress", {
                            "current": self._progress,
                            "total": self._total,
                            "target": target,
                            "host_index": getattr(self, "_host_index", 1),
                            "hosts_total": getattr(self, "_hosts_total", 1),
                            "host_ports_done": completed,
                            "ports_per_host": len(ports),
                        })

        open_ports.sort(key=lambda x: x["port"])

                                                  
        wait_timeout = 150 if self.stop_flag.is_set() else 180
        for item in open_ports:
            port = item["port"]
            confirmed = item["confirmed"]
            fut = detail_futures.get(port)
            port_info = None
            if fut is not None:
                try:
                    port_info = fut.result(timeout=wait_timeout)
                except Exception:
                    port_info = None
            if port_info is None:
                port_info = self._make_port_info(
                    target, port, confirmed, detail_skipped=True,
                )
                if not self.stop_flag.is_set():
                    self._notify("port_detail", port_info)
            result["open_ports"].append(port_info)

        result["open_ports"].sort(key=lambda x: x["port"])

        result["status"] = "completed" if not self.stop_flag.is_set() else "stopped"
        result["end_time"] = time.strftime("%Y-%m-%d %H:%M:%S")
        return result


class NetworkUtils:
    @staticmethod
    def get_local_ip():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"

    @staticmethod
    def get_network_info():
        try:
            result = subprocess.run(
                ["ipconfig"],
                capture_output=True, text=True, timeout=3
            )
            lines = result.stdout.split('\n')
            ip = None
            mask = None
            i = 0
            while i < len(lines):
                line = lines[i]
                if "无线局域网适配器 WLAN" in line or "Wi-Fi" in line or "Wireless LAN adapter" in line:
                    for j in range(i, min(i + 15, len(lines))):
                        l = lines[j]
                        ip = _extract_ip(l, ip)
                        mask = _extract_mask(l, mask)
                    if ip and mask and ip != "127.0.0.1":
                        break
                i += 1

            if not ip or ip == "127.0.0.1":
                i = 0
                while i < len(lines):
                    line = lines[i]
                    if "以太网适配器" in line or "Ethernet adapter" in line:
                        for j in range(i, min(i + 15, len(lines))):
                            l = lines[j]
                            ip = _extract_ip(l, ip)
                            mask = _extract_mask(l, mask)
                        if ip and mask and ip != "127.0.0.1":
                            break
                    i += 1

            if ip and mask:
                return ip, mask

            ip = NetworkUtils.get_local_ip()
            return ip, "255.255.255.0"
        except:
            return NetworkUtils.get_local_ip(), "255.255.255.0"

    @staticmethod
    def get_subnet_range(ip, mask):
        try:
            ip_parts = [int(x) for x in ip.split(".")]
            mask_parts = [int(x) for x in mask.split(".")]
            network = [ip_parts[i] & mask_parts[i] for i in range(4)]
            wildcard = [255 ^ mask_parts[i] for i in range(4)]
            broadcast = [network[i] | wildcard[i] for i in range(4)]
            start = f"{network[0]}.{network[1]}.{network[2]}.{network[3] + 1}"
            end = f"{broadcast[0]}.{broadcast[1]}.{broadcast[2]}.{broadcast[3] - 1}"
            return start, end
        except:
            base = ".".join(ip.split(".")[:3])
            return f"{base}.1", f"{base}.254"

    @staticmethod
    def discover_hosts(subnet=None, callback=None, on_host=None, max_workers=None):
        ip, mask = NetworkUtils.get_network_info()
        base = ".".join(ip.split(".")[:3])

        if subnet is None:
            subnet = f"{base}.1-{base}.254"

        hosts = []
        lock = threading.Lock()
        pinged = 0

        if "-" in subnet:
            parts = subnet.split("-")
            f_parts = [int(x) for x in parts[0].strip().split(".")]
            l_parts = [int(x) for x in parts[1].strip().split(".")]
            all_ips = []
            current = f_parts[:]
            while current <= l_parts:
                all_ips.append(".".join(str(x) for x in current))
                current[3] += 1
                for k in (3, 2, 1):
                    if current[k] > 255:
                        current[k] = 0
                        current[k-1] += 1
            total = len(all_ips)
        else:
            base = ".".join(subnet.split(".")[:3])
            all_ips = [f"{base}.{i}" for i in range(1, 255)]
            total = 254

        def ping(ip):
            nonlocal pinged
            try:
                result = subprocess.run(
                    ["ping", "-n", "1", "-w", "1000", ip],
                    capture_output=True, text=True, timeout=3,
                )
                out = (result.stdout or "").upper()
                if "TTL=" in out:
                    with lock:
                        hosts.append(ip)
                    if on_host:
                        on_host(ip)
            except Exception:
                pass
            with lock:
                pinged += 1
                p = pinged
            if callback:
                callback(p, total, ip)

        if max_workers is not None:
            workers = PortScanner.resolve_discover_workers(max_workers, len(all_ips))
        else:
            workers = min(32, max(1, len(all_ips)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            executor.map(ping, all_ips)

        local_ip = NetworkUtils.get_local_ip()
        if local_ip and local_ip not in hosts and local_ip != "127.0.0.1":
            hosts.append(local_ip)
            if on_host:
                on_host(local_ip)

        hosts.sort(key=lambda x: [int(o) for o in x.split(".")])
        return hosts


def _extract_ip(line, current_ip=""):
    for key in ("IPv4 地址", "IPv4 Address", "IP Address"):
        if key in line:
            ip = line.split(":")[-1].strip()
            if ip:
                return ip
    return current_ip


def _extract_mask(line, current_mask=""):
    for key in ("子网掩码", "Subnet Mask"):
        if key in line:
            mask = line.split(":")[-1].strip()
            if mask:
                return mask
    return current_mask
