class ThreatScoringEngine:
    def calculate_risk(self, dns_results: dict, typosquat_threats: list) -> dict:
        score = 0
        factors = []
        compliance_violations = []

        dmarc = dns_results.get("dmarc", {})
        if not dmarc.get("exists"):
            score += 40
            factors.append({"severity": "CRITICAL", "weight": 40, "desc": "Missing DMARC record (Domain completely unauthenticated)"})
            compliance_violations.append("Non-compliant with Google/Yahoo Feb 2024 Sender Requirements")
            compliance_violations.append("Violation of RBI Cyber Security Framework (Lack of anti-phishing controls)")
        elif not dmarc.get("enforced"):
            score += 30
            factors.append({"severity": "CRITICAL", "weight": 30, "desc": "DMARC policy is unenforced (p=none) allowing delivery of spoofed mail"})
            compliance_violations.append("Fails Google/Yahoo Bulk Sender Enforcement Guidelines")
            compliance_violations.append("Exposes digital borrowers to fake EMI collection notices under RBI Digital Lending Norms")
        elif dmarc.get("policy") == "quarantine":
            score += 10
            factors.append({"severity": "LOW", "weight": 10, "desc": "DMARC policy is 'quarantine'; full 'reject' recommended for BFSI"})

        if dmarc.get("exists") and not dmarc.get("rua"):
            score += 10
            factors.append({"severity": "MEDIUM", "weight": 10, "desc": "No DMARC aggregate reporting (rua=) configured for threat visibility"})

        spf = dns_results.get("spf", {})
        if not spf.get("exists"):
            score += 35
            factors.append({"severity": "CRITICAL", "weight": 35, "desc": "Missing SPF record on apex domain"})
        else:
            if spf.get("qualifier") == "Allow All (+all)":
                score += 40
                factors.append({"severity": "CRITICAL", "weight": 40, "desc": "SPF configured with '+all' authorizing unauthorized senders globally"})
            elif spf.get("qualifier") == "Softfail (~all)" and not dmarc.get("enforced"):
                score += 15
                factors.append({"severity": "HIGH", "weight": 15, "desc": "SPF '~all' softfail combined with unenforced DMARC leaves domain open to spoofing"})

            if spf.get("lookup_count", 0) > 10:
                score += 15
                factors.append({"severity": "HIGH", "weight": 15, "desc": f"SPF lookup count ({spf.get('lookup_count')}) exceeds RFC 7208 10-lookup limit"})

            for inc in spf.get("includes", []):
                if any(x in inc.lower() for x in ["leather", "shop", "test", "temp", "unrelated"]):
                    score += 20
                    factors.append({"severity": "CRITICAL", "weight": 20, "desc": f"Suspected rogue/unrelated third-party SPF include: {inc}"})

        active_count = len(typosquat_threats)
        if active_count > 0:
            add_weight = min(active_count * 10, 25)
            score += add_weight
            factors.append({"severity": "HIGH", "weight": add_weight, "desc": f"Detected {active_count} actively resolving brand lookalike domain(s)"})

        score = min(score, 100)

        if score >= 80:
            grade = "CRITICAL"
            summary = "Imminent Brand Impersonation & Borrower Spoofing Risk"
        elif score >= 55:
            grade = "HIGH"
            summary = "High Vulnerability to Targeted Phishing & Loan Fraud"
        elif score >= 30:
            grade = "MEDIUM"
            summary = "Sub-optimal Domain Authentication & Hygiene"
        else:
            grade = "LOW"
            summary = "Hardened & Enforced Domain Authentication Posture"

        remediation_steps = [
            "Step 1: Audit and purge obsolete or third-party 'include:' records from your apex SPF record.",
            "Step 2: Ensure all legitimate transactional email sources (SES, SendGrid, Outlook, GSuite) are signed with 2048-bit DKIM.",
            "Step 3: Elevate DMARC policy from 'p=none' to 'p=quarantine' and ultimately 'p=reject' with active 'rua=' inbox monitoring."
        ]

        return {
            "risk_score": score,
            "risk_grade": grade,
            "summary": summary,
            "factors": factors,
            "compliance_violations": compliance_violations,
            "remediation_steps": remediation_steps
        }
