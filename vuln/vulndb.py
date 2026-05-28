import json
import re
import threading
import time
import urllib.parse
import urllib.request


class VulnDatabase:
    OSV_API = "https://api.osv.dev/v1/query"
    NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    _NVD_MIN_INTERVAL = 5.5
                                            
    _OSV_HITS_SKIP_NVD = 3
    _ALWAYS_NVD_PRODUCTS = frozenset({
        "openssh", "ssh", "apache", "httpd", "php", "tomcat",
        "mysql", "proftpd", "postgresql", "postgres",
    })

                                                    
    ENABLE_PLUGIN_CHECKS = True
                            
    MAX_VULNS_PER_PORT = 8
    MAX_API_VULNS = 6

    _SKIP_VULN_PORTS = frozenset({902, 912})

    _NVD_DESC_TOKENS = {
        "apache": ("apache", "http server", "httpd"),
        "httpd": ("apache", "http server", "httpd"),
        "nginx": ("nginx",),
        "openssh": ("openssh",),
        "mysql": ("mysql",),
        "mariadb": ("mariadb",),
        "postgresql": ("postgresql", "postgres"),
        "postgres": ("postgresql", "postgres"),
        "vsftpd": ("vsftpd", "vsftpd_project"),
        "proftpd": ("proftpd",),
        "samba": ("samba",),
        "tomcat": ("tomcat", "coyote"),
        "php": ("php",),
        "redis": ("redis",),
        "openssl": ("openssl",),
        "unrealircd": ("unrealircd", "unreal ircd"),
        "distcc": ("distcc",),
        "postfix": ("postfix",),
    }

    _DISTRO_ECOSYSTEM_MARKERS = (
        "AlmaLinux", "Alpine", "Debian:", "Ubuntu:", "Red Hat", "Rocky",
        "CentOS", "openEuler", "Mageia", "Azure Linux", "Oracle Linux",
        "SUSE", "Amazon Linux", "Mariner", "Alinux", "OESA", "RHSA", "ALSA",
        "ALBA", "MGASA", "AZL",
    )

    _OSV_GIT_REPOS = {
        "httpd": "github.com/apache/httpd",
        "apache": "github.com/apache/httpd",
        "nginx": "github.com/nginx/nginx",
        "redis": "github.com/redis/redis",
        "openssl": "github.com/openssl/openssl",
        "postgresql": "github.com/postgres/postgres",
        "mysql": "github.com/mysql/mysql-server",
    }

    def __init__(self):
        self.cache = {}
        self.cache_ttl = 600
        self._nvd_last_request = 0.0
        self._nvd_lock = threading.RLock()

    def check(self, port, service, banner, ip=None, raw=b"", timeout=4.0):
        svc = (service or "").strip().lower()
        if port in self._SKIP_VULN_PORTS or svc in ("vmware",):
            return []

        merged = []
        seen = set()

                                 
        api_timeout = min(max(float(timeout or 4.0), 3.0), 5.0)
        for item in self._search_all(
            service, banner, port=port, ip=ip, raw=raw, timeout=api_timeout,
        ):
            vid = item.get("vuln_id", "")
            if vid and vid not in seen:
                seen.add(vid)
                item.setdefault("source", "api")
                merged.append(item)
            if len(merged) >= self.MAX_API_VULNS:
                break

                                                    
        if self.ENABLE_PLUGIN_CHECKS and ip and len(merged) < self.MAX_VULNS_PER_PORT:
            from vuln.plugins import run_plugins

            plugin_timeout = min(float(timeout or 4.0), 3.0)
            for item in run_plugins(
                ip, port, service, banner, raw, timeout=plugin_timeout,
            ):
                vid = item.get("vuln_id", "")
                if vid and vid not in seen:
                    seen.add(vid)
                    item.setdefault("source", "plugin")
                    merged.append(item)
                if len(merged) >= self.MAX_VULNS_PER_PORT:
                    break

        merged.sort(
            key=lambda x: (
                0 if x.get("source") != "plugin" else 1,
                -self._severity_rank(x.get("severity", "medium")),
            ),
        )
        return merged[: self.MAX_VULNS_PER_PORT]

    def _search_all(self, service, banner, port=0, ip=None, raw=b"", timeout=4.0):
        from vuln.identity import resolve_software_identities

        if not ip:
            return []

        identities = resolve_software_identities(
            ip, port, service, banner, raw=raw, timeout=timeout,
        )
        if not identities:
            return []

        identities = self._prioritize_identities(identities, port)

        cache_key = (
            f"all:{ip}:{port}:{','.join(f'{i.product}:{i.version}' for i in identities)}"
        )
        if cache_key in self.cache:
            cached_time, cached_results = self.cache[cache_key]
            if time.time() - cached_time < self.cache_ttl:
                return cached_results

        merged = []
        seen = set()
        per_product = {}
        try:
            for identity in identities[:3]:
                if len(merged) >= 6:
                    break

                def _absorb(items):
                    items.sort(
                        key=lambda x: self._severity_rank(
                            x.get("severity", "medium")
                        ),
                        reverse=True,
                    )
                    cap = 3 if identity.product in ("apache", "httpd", "php") else 5
                    for item in items:
                        vid = item.get("vuln_id", "")
                        if vid and not self._api_hit_plausible(
                            identity, vid, item.get("desc", "")
                        ):
                            continue
                        item["match"] = (
                            f"{identity.product} {identity.version} "
                            f"({identity.method})"
                        )[:200]
                        if vid and vid not in seen:
                            n = per_product.get(identity.product, 0)
                            if n >= cap:
                                continue
                            seen.add(vid)
                            per_product[identity.product] = n + 1
                            merged.append(item)
                        if len(merged) >= 6:
                            return

                osv_items = []
                if not self._skip_osv(identity.product, identity.version):
                    osv_items = self._query_osv_identity(identity)
                    _absorb(osv_items)
                if len(merged) >= 5:
                    break
                prod = (identity.product or "").lower()
                if prod in self._ALWAYS_NVD_PRODUCTS or len(osv_items) < self._OSV_HITS_SKIP_NVD:
                    _absorb(self._query_nvd_identity(identity))
        except Exception:
            merged = merged or []

        results = merged[:6]
        if results:
            self.cache[cache_key] = (time.time(), results)
        return results[:5]

    def _skip_osv(self, name, version):
        n = name.lower()
        vt = self._version_tuple(version)
        if n in ("openssh", "ssh"):
            return True
        if n == "php" and vt and vt[0] < 7:
            return True
        return False

    def _prioritize_identities(self, identities, port):
                                                          
        rank = {
            "apache": 0,
            "httpd": 0,
            "nginx": 1,
            "openssh": 0,
            "vsftpd": 0,
            "proftpd": 0,
            "mysql": 0,
            "postgresql": 0,
            "postgres": 0,
            "samba": 0,
            "tomcat": 1,
            "unrealircd": 0,
            "distcc": 0,
            "php": 8,
        }
        return sorted(identities, key=lambda i: rank.get(i.product, 5))

    def _api_hit_plausible(self, identity, cve_id, desc):
                                                        
        if not cve_id or not cve_id.startswith("CVE-"):
            return True
        m = re.match(r"CVE-(\d{4})-", cve_id)
        if not m:
            return True
        year = int(m.group(1))
        product = (identity.product or "").lower()
        version = identity.version or ""
        vt = self._version_tuple(version)
        text = (desc or "").lower()
        if product == "tomcat" and vt and vt[0] <= 7:
            if year >= 2019 and not self._desc_mentions_version(desc, version):
                return False
        if product == "unrealircd" and vt and vt[:2] <= (3, 2):
            if year >= 2014 and "3.2.3" not in text and not re.search(
                r"3\.2\.[0-3]", text
            ):
                if not self._desc_mentions_version(desc, version):
                    return False
        if product in ("apache", "httpd") and vt and vt[0] == 2 and vt[1] == 2:
            if year >= 2015 and "2.4" in text and "2.2" not in text:
                if not self._desc_mentions_version(desc, version):
                    return False
        if product == "mysql" and vt and vt[0] == 5 and vt[1] == 0:
            if re.search(r"\b5\.[6-9]\b", text) and not self._desc_mentions_version(
                desc, version
            ):
                return False
            if year >= 2013 and "5.6" in text and "5.0" not in text:
                if not self._desc_mentions_version(desc, version):
                    return False
        if product == "proftpd" and vt and vt[0] == 1 and vt[1] == 3:
            if year >= 2015 and not self._desc_mentions_version(desc, version):
                return False
        if product == "vsftpd" and "alpaca" in text:
            return False
        return True

    @staticmethod
    def _upstream_version(version: str) -> str:
        if not version:
            return ""
        return re.split(r"[-+~]", version.strip())[0]

    @staticmethod
    def _severity_rank(sev):
        return {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(sev, 0)

    def _name_to_osv(self, name):
        mapping = {
            "apache": "httpd",
            "http": "httpd",
            "openssh": "openssh",
            "ssh": "openssh",
            "mysql": "mysql",
            "mariadb": "mariadb",
            "nginx": "nginx",
            "vsftpd": "vsftpd",
            "postgresql": "postgresql",
            "postgres": "postgresql",
            "redis": "redis",
            "mongodb": "mongodb",
            "tomcat": "tomcat",
            "proftpd": "proftpd",
            "samba": "samba",
            "openssl": "openssl",
            "php": "php",
            "unrealircd": "unrealircd",
            "distcc": "distcc",
        }
        return mapping.get(name.lower(), name.lower())

    def _cpe_version(self, version):
        return re.split(r"[-+~]", str(version).strip())[0]

    def _cpe_for_product(self, name, version):
        from vuln.cpe_map import nvd_cpe_string
        return nvd_cpe_string(name, version)

    def _nvd_get(self, params):
        with self._nvd_lock:
            elapsed = time.time() - self._nvd_last_request
            if elapsed < self._NVD_MIN_INTERVAL:
                time.sleep(self._NVD_MIN_INTERVAL - elapsed)
            self._nvd_last_request = time.time()
            url = self.NVD_API + "?" + urllib.parse.urlencode(params)
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "PortScanner/2.0"},
            )
            last_err = None
            for attempt in range(2):
                try:
                    with urllib.request.urlopen(req, timeout=12) as resp:
                        return json.loads(resp.read().decode("utf-8"))
                except Exception as e:
                    last_err = e
                    if attempt == 0:
                        time.sleep(4.0)
            if last_err:
                raise last_err

    def _version_from_cpe(self, criteria):
        parts = (criteria or "").split(":")
        if len(parts) >= 6 and parts[5] not in ("", "*", "-"):
            return parts[5]
        return None

    def _cpe_criteria_matches_product(self, criteria, name):
        if not criteria or not criteria.lower().startswith("cpe:"):
            return False
        cl = criteria.lower()
        n = self._name_to_osv((name or "").lower())
        for token in self._NVD_DESC_TOKENS.get(n, (n,) if n else ()):
            t = token.replace(" ", "_").replace("-", "_")
            if t and t in cl:
                return True
        return False

    def _version_in_cpe_range(self, vt, match):
        def bound(key):
            raw = match.get(key)
            if not raw:
                return None
            return self._version_tuple(str(raw))

        si, se = bound("versionStartIncluding"), bound("versionStartExcluding")
        ei, ee = bound("versionEndIncluding"), bound("versionEndExcluding")
        if si and vt < si:
            return False
        if se and vt <= se:
            return False
        if ee and vt >= ee:
            return False
        if ei and vt > ei:
            return False
        return bool(si or se or ei or ee)

    def _cpe_match_affects_version(self, match, name, version):
        criteria = match.get("criteria") or ""
        if not match.get("vulnerable", True):
            return False
        if not self._cpe_criteria_matches_product(criteria, name):
            return False
        cpe_ver = self._version_from_cpe(criteria)
        if cpe_ver and self._versions_equivalent(cpe_ver, version):
            return True
        vt = self._version_tuple(version)
        if not vt:
            return False
        return self._version_in_cpe_range(vt, match)

    def _nvd_cve_affects_version(self, cve, name, version):
        check_ver = self._upstream_version(version) or version

        def walk(nodes):
            for node in nodes or []:
                for match in node.get("cpeMatch") or []:
                    if self._cpe_match_affects_version(match, name, check_ver):
                        return True
                if walk(node.get("children") or []):
                    return True
            return False

        for conf in cve.get("configurations") or []:
            if walk(conf.get("nodes") or []):
                return True
        return False

    def _query_nvd_identity(self, identity):
        name = identity.product
        version = identity.version
        cache_key = f"nvd:{name}:{version}"
        if cache_key in self.cache:
            cached_time, cached_results = self.cache[cache_key]
            if time.time() - cached_time < self.cache_ttl:
                return cached_results

        items = []
        cpe = self._cpe_for_product(name, version)
        if not cpe:
            return []

        try:
            data = self._nvd_get({
                "cpeName": cpe,
                "resultsPerPage": 30,
            })
            for entry in data.get("vulnerabilities") or []:
                cve = entry.get("cve") or {}
                cve_id = cve.get("id", "")
                if not cve_id.startswith("CVE-"):
                    continue
                if not self._nvd_cve_affects_version(cve, name, version):
                    continue
                desc = ""
                for d in cve.get("descriptions") or []:
                    if d.get("lang") == "en":
                        desc = d.get("value", "")
                        break
                if not desc and cve.get("descriptions"):
                    desc = cve["descriptions"][0].get("value", "")
                items.append({
                    "port": 0,
                    "service": "",
                    "vuln_id": cve_id,
                    "desc": (desc or cve_id)[:120],
                    "severity": self._severity_from_nvd(cve),
                    "match": f"{name} {version}",
                    "source": "nvd",
                    "_score": self._cvss_score(cve),
                })
        except Exception:
            items = []

        if not items and name.lower() in ("openssh", "ssh"):
            base = self._upstream_version(version)
            try:
                data = self._nvd_get({
                    "keywordSearch": f"OpenSSH {base}",
                    "resultsPerPage": 25,
                })
                for entry in data.get("vulnerabilities") or []:
                    cve = entry.get("cve") or {}
                    cve_id = cve.get("id", "")
                    if not cve_id.startswith("CVE-"):
                        continue
                    if not self._nvd_cve_affects_version(cve, name, version):
                        continue
                    desc = ""
                    for d in cve.get("descriptions") or []:
                        if d.get("lang") == "en":
                            desc = d.get("value", "")
                            break
                    items.append({
                        "port": 0,
                        "service": "",
                        "vuln_id": cve_id,
                        "desc": (desc or cve_id)[:120],
                        "severity": self._severity_from_nvd(cve),
                        "match": f"{name} {version}",
                        "source": "nvd",
                        "_score": self._cvss_score(cve),
                    })
            except Exception:
                pass

        items.sort(key=lambda x: x.get("_score", 0), reverse=True)
        out = []
        for row in items[:5]:
            row.pop("_score", None)
            out.append(row)
        if out:
            self.cache[cache_key] = (time.time(), out)
        return out

    def _cve_desc_matches_product(self, desc, name):
        if not desc:
            return False
        n = self._name_to_osv((name or "").lower())
        tokens = self._NVD_DESC_TOKENS.get(n)
        if tokens is None:
            tokens = (n,) if n else ()
        if not tokens:
            return False
        dl = desc.lower()
        return any(t in dl for t in tokens)

    def _desc_mentions_version(self, desc, version):
        if not desc or not version:
            return False
        dl = desc.lower()
        ver = version.lower()
        if ver in dl:
            return True
        base = re.split(r"[pP+-]", ver)[0]
        if base and base in dl:
            return True
        parts = self._version_tuple(version)
        if len(parts) >= 2:
            prefix = f"{parts[0]}.{parts[1]}"
            if prefix in dl:
                return True
        return False

    def _desc_version_plausible(self, desc, version, name):
        if not self._desc_mentions_version(desc, version):
            return False
        dl = (desc or "").lower()
        vt = self._version_tuple(version)
        if not vt:
            return False
        if vt[0] >= 7 and name.lower() in ("ssh", "openssh"):
            stale = (
                "ssh 2.0", "sshd 2.0", "ssh before 2", "ssh-2.0",
                "before 2.0", "ssh 1.", "sshd 1.",
            )
            if any(s in dl for s in stale):
                return False
        return True

    def _parse_nvd_response(
        self, data, name, version, limit=5,
        require_product_in_desc=False,
        require_version_plausible=False,
    ):
        rows = []
        for entry in data.get("vulnerabilities") or []:
            cve = entry.get("cve") or {}
            cve_id = cve.get("id", "")
            if not cve_id.startswith("CVE-"):
                continue
            desc = ""
            for d in cve.get("descriptions") or []:
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break
            if not desc and cve.get("descriptions"):
                desc = cve["descriptions"][0].get("value", "")
            if require_product_in_desc and not self._cve_desc_matches_product(desc, name):
                continue
            if require_version_plausible and not self._desc_version_plausible(desc, version, name):
                continue
            rows.append({
                "port": 0,
                "service": "",
                "vuln_id": cve_id,
                "desc": (desc or cve_id)[:120],
                "severity": self._severity_from_nvd(cve),
                "match": f"{self._name_to_osv(name)} {version}",
                "source": "nvd",
                "_score": self._cvss_score(cve),
            })
        rows.sort(key=lambda x: x.get("_score", 0), reverse=True)
        out = []
        for row in rows[:limit]:
            row.pop("_score", None)
            out.append(row)
        return out

    def _cvss_score(self, cve):
        metrics = cve.get("metrics") or {}
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            for m in metrics.get(key) or []:
                score = m.get("cvssData", {}).get("baseScore")
                if score is not None:
                    try:
                        return float(score)
                    except (TypeError, ValueError):
                        pass
        return 0.0

    def _severity_from_nvd(self, cve):
        metrics = cve.get("metrics") or {}
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            for m in metrics.get(key) or []:
                sev = (m.get("cvssData", {}).get("baseSeverity") or "").lower()
                if sev in ("critical", "high", "medium", "low"):
                    return sev
        score = self._cvss_score(cve)
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        return "low"

    def _osv_query_payloads_for_identity(self, identity):
                                                  
        payloads = []
        upstream = re.split(r"[-+~]", identity.version.strip())[0]
        osv_upstream = self._name_to_osv(identity.product)

        git_repo = self._OSV_GIT_REPOS.get(osv_upstream)
        if git_repo:
            payloads.append({
                "package": {"name": git_repo, "ecosystem": "GIT"},
                "version": upstream,
            })

        if identity.ecosystem in ("Debian", "Ubuntu") and identity.osv_name:
            payloads.append({
                "package": {
                    "name": identity.osv_name,
                    "ecosystem": identity.ecosystem,
                },
                "version": identity.version,
            })

        if identity.product == "vsftpd":
            payloads.append({
                "package": {"name": "vsftpd", "ecosystem": "Debian"},
                "version": upstream,
            })

        payloads.append({
            "package": {"name": osv_upstream},
            "version": upstream,
        })
        return payloads

    def _query_osv_identity(self, identity):
        cache_key = f"osv:{identity.ecosystem}:{identity.osv_name}:{identity.version}"
        if cache_key in self.cache:
            cached_time, cached_results = self.cache[cache_key]
            if time.time() - cached_time < self.cache_ttl:
                return cached_results

        merged = []
        seen_cve = set()
        label = identity.osv_name or self._name_to_osv(identity.product)
        for body in self._osv_query_payloads_for_identity(identity):
            pkg = body["package"]
            query_name = pkg.get("name", label)
            ver = body.get("version", identity.version)
            data = json.dumps(body).encode("utf-8")
            req = urllib.request.Request(
                self.OSV_API,
                data=data,
                headers={
                    "User-Agent": "PortScanner/2.0",
                    "Content-Type": "application/json",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=12) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
            except Exception:
                continue
            for item in self._parse_osv_response(
                payload,
                query_name,
                ver,
                label=label,
                identity_ecosystem=identity.ecosystem,
                product=identity.product,
            ):
                vid = item.get("vuln_id", "")
                if vid and vid not in seen_cve:
                    seen_cve.add(vid)
                    merged.append(item)
                if len(merged) >= 5:
                    break
            if merged:
                break

        if merged:
            self.cache[cache_key] = (time.time(), merged)
        return merged

    def _parse_osv_response(
        self,
        data,
        pkg_name,
        version,
        label=None,
        identity_ecosystem="",
        product="",
    ):
        display = label or pkg_name
        results = []
        for item in data.get("vulns", []):
            if not self._osv_item_has_cve(item):
                continue
            cve = self._cve_from_item(item)
            if not cve:
                continue
            if product and self._osv_wrong_product(item, product):
                continue
            affected = item.get("affected") or []
            if affected:
                applies = self._vuln_applies(
                    item, pkg_name, version, identity_ecosystem=identity_ecosystem,
                )
                if not applies and not self._osv_trust_git_query_hit(item):
                    continue
            summary = (item.get("summary") or "").strip()
            details = (item.get("details") or "").strip()
            check_text = summary or details
            if check_text and self._summary_version_mismatch(check_text, version):
                continue

            results.append({
                "port": 0,
                "service": "",
                "vuln_id": cve,
                "desc": (summary or details or cve)[:120],
                "severity": self._severity_from_item(item),
                "match": f"{display} {version}",
                "source": "osv",
            })
        return results[:5]

    def _cve_from_item(self, item):
        for alias in item.get("aliases") or []:
            if isinstance(alias, str) and alias.startswith("CVE-"):
                return alias
        vid = (item.get("id") or "").strip()
        if vid.startswith("CVE-"):
            return vid
        m = re.search(r"CVE-\d{4}-\d{4,}", vid)
        if m:
            return m.group(0)
        return ""

    def _osv_item_has_cve(self, item):
        return bool(self._cve_from_item(item))

    def _severity_from_item(self, item):
        severity = "medium"
        if "CRITICAL" in str(item.get("severity", [])).upper():
            return "critical"
        if "HIGH" in str(item.get("severity", [])).upper():
            return "high"
        if "LOW" in str(item.get("severity", [])).upper():
            return "low"
        ds = item.get("database_specific") or {}
        sev = (ds.get("severity") or "").upper()
        sev_map = {
            "CRITICAL": "critical",
            "HIGH": "high",
            "MEDIUM": "medium",
            "LOW": "low",
        }
        return sev_map.get(sev, severity)

    @staticmethod
    def _is_semver_event_version(val):
                                                   
        if val is None:
            return False
        s = str(val).strip()
        if not s or s == "0":
            return True
        return bool(re.match(r"^[\d]+(?:\.[\d]+)*", s))

    def _version_tuple(self, ver):
        if not ver:
            return ()
        base = re.split(r"[-+~]", str(ver).strip())[0]
        for prefix in ("candidate-", "release-"):
            if base.startswith(prefix):
                base = base[len(prefix):]
        parts = re.findall(r"\d+", base)
        if not parts:
            return ()
        return tuple(int(x) for x in parts)

    def _versions_equivalent(self, a, b):
        if not a or not b:
            return False
        a = str(a).strip()
        b = str(b).strip()
        if a == b:
            return True
        ta = self._version_tuple(a)
        tb = self._version_tuple(b)
        return bool(ta and tb and ta == tb)

    def _version_in_events(self, version, events):
        vt = self._version_tuple(version)
        if not vt:
            return False
        introduced = (0,)
        saw_upper = False
        for ev in events or []:
            if "introduced" in ev:
                intro_raw = ev["introduced"]
                if self._is_semver_event_version(intro_raw):
                    introduced = self._version_tuple(intro_raw) or (0,)
            if "fixed" in ev:
                fixed_raw = ev["fixed"]
                if not self._is_semver_event_version(fixed_raw):
                    continue
                fixed = self._version_tuple(fixed_raw)
                if fixed:
                    saw_upper = True
                    if introduced <= vt < fixed:
                        return True
            if "last_affected" in ev:
                la = ev["last_affected"]
                if not self._is_semver_event_version(la):
                    continue
                if self._versions_equivalent(la, version):
                    return True
                last = self._version_tuple(la)
                if last:
                    saw_upper = True
                    if introduced <= vt <= last:
                        return True
        return not saw_upper and introduced <= vt

    def _range_applies_version(self, version, range_obj):
        if self._version_in_events(version, range_obj.get("events") or []):
            return True
        vt = self._version_tuple(version)
        if not vt:
            return False
        ds = range_obj.get("database_specific") or {}
        for dv in ds.get("versions") or []:
            la = dv.get("last_affected")
            fixed = dv.get("fixed")
            intro = dv.get("introduced")
            if la and self._versions_equivalent(la, version):
                return True
            if intro and fixed:
                it = self._version_tuple(intro)
                fx = self._version_tuple(fixed)
                if it and fx and it <= vt < fx:
                    return True
            if intro and self._versions_equivalent(intro, version) and not fixed:
                return True
        return False

    def _is_distro_ecosystem(self, ecosystem):
        if not ecosystem:
            return False
        return any(m in ecosystem for m in self._DISTRO_ECOSYSTEM_MARKERS)

    def _osv_trust_git_query_hit(self, item):
                                                            
        saw_git = False
        for aff in item.get("affected") or []:
            for r in aff.get("ranges") or []:
                if (r.get("type") or "") != "GIT":
                    return False
                saw_git = True
                for ev in r.get("events") or []:
                    for key in ("fixed", "last_affected"):
                        if key in ev and self._is_semver_event_version(ev[key]):
                            return False
        return saw_git

    def _ecosystem_matches_identity(self, aff_eco, identity_ecosystem):
        if not aff_eco:
            return True
        if not identity_ecosystem:
            return not self._is_distro_ecosystem(aff_eco)
        if identity_ecosystem in aff_eco:
            return True
        if identity_ecosystem == "Ubuntu" and "Debian" in aff_eco:
            return False
        if identity_ecosystem == "Debian" and "Ubuntu" in aff_eco:
            return False
        return not self._is_distro_ecosystem(aff_eco)

    def _vuln_applies(self, item, pkg_name, version, identity_ecosystem=""):
        pkg_lower = pkg_name.lower()
        for aff in item.get("affected") or []:
            pkg = aff.get("package") or {}
            name = (pkg.get("name") or "").lower()
            if name and name != pkg_lower and pkg_lower not in name:
                tail = name.rsplit("/", 1)[-1]
                if tail != pkg_lower and pkg_lower.rsplit("/", 1)[-1] != tail:
                    continue

            eco = pkg.get("ecosystem") or ""
            if not self._ecosystem_matches_identity(eco, identity_ecosystem):
                continue

            for v in aff.get("versions") or []:
                if self._versions_equivalent(v, version):
                    return True
                if v.startswith(version + "-") or v.startswith(version + "+"):
                    return True

            for r in aff.get("ranges") or []:
                rtype = r.get("type") or ""
                if rtype == "SEMVER" and self._range_applies_version(version, r):
                    return True
                if rtype in ("GIT", "ECOSYSTEM") and self._range_applies_version(
                    version, r
                ):
                    return True
        return False

    def _version_in_affected_text(self, text, version):
        if not text or not version:
            return False
        ver_base = re.split(r"[-+~]", str(version).strip())[0]
        vt = self._version_tuple(ver_base)
        if not vt:
            return False
        for m in re.finditer(
            r"Affected\s+([\d.]+)\s*[-–]\s*([\d.]+)",
            text,
            re.I,
        ):
            lo_t = self._version_tuple(m.group(1))
            hi_t = self._version_tuple(m.group(2))
            if lo_t and hi_t and lo_t <= vt <= hi_t:
                return True
        return False

    def _osv_wrong_product(self, item, product):
                                
        text = (
            (item.get("summary") or "") + " " + (item.get("details") or "")
        ).lower()
        if not text.strip():
            return False
        p = product.lower()
        markers = self._NVD_DESC_TOKENS.get(p, (p,))
        if any(m in text for m in markers if len(m) > 2):
            return False
        cross = {
            "apache": ("vsftpd", "openssh", "proftpd", "mysql"),
            "httpd": ("vsftpd", "openssh", "proftpd", "mysql"),
            "openssh": ("vsftpd", "apache http", "proftpd"),
            "vsftpd": ("openssh", "apache http", "http server"),
        }
        for other in cross.get(p, ()):
            if other in text:
                return True
        return False

    def _summary_version_mismatch(self, summary, version):
        if not summary or not version:
            return False
        if self._version_in_affected_text(summary, version):
            return False
        ver_base = re.split(r"[-+~]", str(version).strip())[0].lower()
        text = summary.lower()
        if ver_base in text:
            return False
        if ver_base.startswith("2.3.") and "3.0" in text and "vsftpd" in text:
            if "2.3." in text and not self._version_in_affected_text(summary, version):
                return True
        found = re.findall(r"\b(\d+\.\d+(?:\.\d+)?)\b", summary)
        for f in found:
            if f == ver_base:
                return False
            if (
                f.startswith(ver_base.split(".")[0] + ".")
                and self._version_tuple(f) > self._version_tuple(ver_base)
                and len(self._version_tuple(f)) >= 2
                and len(self._version_tuple(ver_base)) >= 2
            ):
                return True
        return False
