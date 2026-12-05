import dns.resolver

class BrandTyposquatScanner:
    def __init__(self, timeout=3.0):
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = timeout
        self.resolver.lifetime = timeout
        self.resolver.nameservers = ['8.8.8.8', '1.1.1.1']

    def generate_lookalikes(self, domain: str) -> list:
        parts = domain.split('.')
        if len(parts) < 2:
            return []
        name = parts[0]
        tld = ".".join(parts[1:])

        lookalikes = set()

        bfsi_patterns = [
            f"{name}-login.{tld}",
            f"{name}-emi.{tld}",
            f"{name}-loans.{tld}",
            f"{name}-kyc.{tld}",
            f"{name}-verify.{tld}",
            f"{name}-pay.{tld}",
            f"{name}support.{tld}",
            f"{name}app.{tld}",
            f"login-{name}.{tld}",
            f"verify-{name}.{tld}"
        ]
        for p in bfsi_patterns:
            lookalikes.add(p)

        replacements = {
            'o': ['0'],
            'i': ['1', 'l'],
            'l': ['1', 'i'],
            'e': ['3'],
            'a': ['4'],
            's': ['5']
        }
        for i, char in enumerate(name):
            if char in replacements:
                for rep in replacements[char]:
                    mod_name = name[:i] + rep + name[i+1:]
                    lookalikes.add(f"{mod_name}.{tld}")

        if len(name) > 4:
            for i in range(1, len(name)-1):
                omitted = name[:i] + name[i+1:]
                lookalikes.add(f"{omitted}.{tld}")

        return sorted(list(lookalikes))

    def check_active_threats(self, domain: str, max_check: int = 15) -> list:
        candidates = self.generate_lookalikes(domain)[:max_check]
        active_threats = []

        for candidate in candidates:
            info = {"domain": candidate, "resolves": False, "ip": None, "mx": None}
            try:
                a_records = self.resolver.resolve(candidate, 'A')
                ips = [str(rdata) for rdata in a_records]
                if ips:
                    info["resolves"] = True
                    info["ip"] = ips[0]
            except Exception:
                pass

            try:
                mx_records = self.resolver.resolve(candidate, 'MX')
                if mx_records:
                    info["resolves"] = True
                    info["mx"] = str(mx_records[0].exchange).rstrip('.')
            except Exception:
                pass

            if info["resolves"]:
                active_threats.append(info)

        return active_threats
