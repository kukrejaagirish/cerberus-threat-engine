import re
import dns.resolver

class DomainSecurityScanner:
    def __init__(self, timeout=5.0):
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = timeout
        self.resolver.lifetime = timeout
        self.resolver.nameservers = ['8.8.8.8', '1.1.1.1', '8.8.4.4']

    def scan(self, domain: str) -> dict:
        domain = domain.strip().lower()
        results = {
            "domain": domain,
            "spf": self._check_spf(domain),
            "dmarc": self._check_dmarc(domain),
            "mx": self._check_mx(domain),
            "dkim_probes": self._probe_dkim(domain)
        }
        return results

    def _check_spf(self, domain: str) -> dict:
        spf_data = {
            "record": None,
            "exists": False,
            "qualifier": None,
            "includes": [],
            "recursive_includes": [],
            "lookup_count": 0,
            "issues": []
        }
        try:
            answers = self.resolver.resolve(domain, 'TXT')
            for rdata in answers:
                txt_record = "".join([part.decode('utf-8', errors='ignore') if isinstance(part, bytes) else str(part) for part in rdata.strings])
                if txt_record.startswith("v=spf1"):
                    spf_data["record"] = txt_record
                    spf_data["exists"] = True
                    break
        except Exception as e:
            spf_data["issues"].append(f"SPF query failed or no TXT record: {str(e)}")

        if not spf_data["exists"]:
            spf_data["issues"].append("CRITICAL: No SPF record published on apex domain.")
            return spf_data

        record = spf_data["record"]
        if "-all" in record:
            spf_data["qualifier"] = "Hardfail (-all)"
        elif "~all" in record:
            spf_data["qualifier"] = "Softfail (~all)"
            spf_data["issues"].append("MEDIUM: Softfail (~all) allows mail to be accepted with warning unless DMARC enforces reject.")
        elif "+all" in record:
            spf_data["qualifier"] = "Allow All (+all)"
            spf_data["issues"].append("CRITICAL: SPF +all explicitly authorizes entire internet to send mail for this domain.")
        elif "?all" in record:
            spf_data["qualifier"] = "Neutral (?all)"
            spf_data["issues"].append("HIGH: SPF ?all indicates neutral policy with no deliverability protection.")

        self._trace_spf_includes(record, spf_data, depth=0)
        
        if spf_data["lookup_count"] > 10:
            spf_data["issues"].append(f"HIGH: SPF DNS lookup count ({spf_data['lookup_count']}) exceeds RFC 7208 limit of 10 (causes PermError on strict receivers).")

        return spf_data

    def _trace_spf_includes(self, record_text: str, spf_data: dict, depth: int = 0):
        if depth > 5:
            spf_data["issues"].append("HIGH: SPF delegation recursion depth exceeded 5 levels.")
            return

        includes = re.findall(r'include:([^\s]+)', record_text)
        for inc in includes:
            inc = inc.strip()
            spf_data["lookup_count"] += 1
            entry = {"domain": inc, "depth": depth, "record": None, "sub_includes": []}
            if inc not in [x.get("domain") for x in spf_data["recursive_includes"]]:
                spf_data["includes"].append(inc)
                try:
                    ans = self.resolver.resolve(inc, 'TXT')
                    for r in ans:
                        txt = "".join([p.decode('utf-8', errors='ignore') if isinstance(p, bytes) else str(p) for p in r.strings])
                        if txt.startswith("v=spf1"):
                            entry["record"] = txt
                            sub_incs = re.findall(r'include:([^\s]+)', txt)
                            entry["sub_includes"] = sub_incs
                            spf_data["recursive_includes"].append(entry)
                            self._trace_spf_includes(txt, spf_data, depth + 1)
                            break
                except Exception as e:
                    entry["error"] = str(e)
                    spf_data["recursive_includes"].append(entry)

    def _check_dmarc(self, domain: str) -> dict:
        dmarc_domain = f"_dmarc.{domain}"
        dmarc_data = {
            "record": None,
            "exists": False,
            "policy": None,
            "subdomain_policy": None,
            "rua": None,
            "pct": 100,
            "enforced": False,
            "issues": []
        }
        try:
            answers = self.resolver.resolve(dmarc_domain, 'TXT')
            for rdata in answers:
                txt = "".join([part.decode('utf-8', errors='ignore') if isinstance(part, bytes) else str(part) for part in rdata.strings])
                if txt.startswith("v=DMARC1"):
                    dmarc_data["record"] = txt
                    dmarc_data["exists"] = True
                    break
        except Exception as e:
            dmarc_data["issues"].append(f"DMARC query failed or no record at {dmarc_domain}")

        if not dmarc_data["exists"]:
            dmarc_data["issues"].append("CRITICAL: No DMARC record found. Domain has zero spoofing enforcement.")
            return dmarc_data

        record = dmarc_data["record"]
        p_match = re.search(r'\bp=([a-zA-Z]+)', record)
        if p_match:
            policy = p_match.group(1).lower()
            dmarc_data["policy"] = policy
            if policy == "reject":
                dmarc_data["enforced"] = True
            elif policy == "quarantine":
                dmarc_data["enforced"] = True
            elif policy == "none":
                dmarc_data["enforced"] = False
                dmarc_data["issues"].append("CRITICAL: DMARC policy is p=none (monitoring only). Receiving servers will not block spoofed emails.")
        else:
            dmarc_data["issues"].append("CRITICAL: Malformed DMARC record; missing 'p=' tag.")

        sp_match = re.search(r'\bsp=([a-zA-Z]+)', record)
        if sp_match:
            dmarc_data["subdomain_policy"] = sp_match.group(1).lower()

        rua_match = re.search(r'\brua=([^\s;]+)', record)
        if rua_match:
            dmarc_data["rua"] = rua_match.group(1)
        else:
            dmarc_data["issues"].append("MEDIUM: No aggregate reporting URI (rua=) configured. Visibility into spoofing attempts is lost.")

        pct_match = re.search(r'\bpct=(\d+)', record)
        if pct_match:
            pct = int(pct_match.group(1))
            dmarc_data["pct"] = pct
            if pct < 100:
                dmarc_data["issues"].append(f"MEDIUM: DMARC pct={pct} applies policy to only {pct}% of traffic.")

        return dmarc_data

    def _check_mx(self, domain: str) -> dict:
        mx_data = {"records": [], "exists": False, "issues": []}
        try:
            answers = self.resolver.resolve(domain, 'MX')
            for rdata in answers:
                mx_data["records"].append({
                    "preference": rdata.preference,
                    "exchange": str(rdata.exchange).rstrip('.')
                })
            mx_data["records"].sort(key=lambda x: x["preference"])
            mx_data["exists"] = len(mx_data["records"]) > 0
        except Exception as e:
            mx_data["issues"].append(f"MX lookup failed: {str(e)}")

        if not mx_data["exists"]:
            mx_data["issues"].append("HIGH: No MX records found. Domain cannot receive bounce reports or incoming communications.")
        return mx_data

    def _probe_dkim(self, domain: str) -> list:
        common_selectors = ['default', 'google', 'k1', 's1', 's2', 'mail', 'selector1', 'dkim']
        found = []
        for selector in common_selectors:
            dkim_target = f"{selector}._domainkey.{domain}"
            try:
                answers = self.resolver.resolve(dkim_target, 'TXT')
                for rdata in answers:
                    txt = "".join([p.decode('utf-8', errors='ignore') if isinstance(p, bytes) else str(p) for p in rdata.strings])
                    if "v=DKIM1" in txt or "p=" in txt:
                        found.append({"selector": selector, "record": txt[:60] + "..."})
                        break
            except Exception:
                continue
        return found
