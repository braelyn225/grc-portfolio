"""Offline host-security posture review using a synthetic or authorized inventory."""
import argparse
import json
import sys
from pathlib import Path

CHECKS = {
    "firewall_enabled": ("Firewall enabled", "HIGH", "Enable and verify the host firewall."),
    "disk_encrypted": ("Disk encryption enabled", "HIGH", "Enroll the host in approved full-disk encryption."),
    "admin_mfa": ("Administrative MFA", "HIGH", "Require phishing-resistant MFA for privileged access."),
    "edr_active": ("Endpoint protection active", "HIGH", "Install or restore approved endpoint detection and response."),
    "audit_logging": ("Audit logging enabled", "MEDIUM", "Enable security logging and verify collection."),
}
AGE_CHECKS = {
    "patch_age_days": ("Patch recency", 30, "HIGH", "Review and remediate overdue security updates."),
    "backup_age_days": ("Backup recency", 7, "MEDIUM", "Complete and verify a recent backup."),
}


def assess_inventory(data):
    """Return findings and counts. Null/absent evidence is UNKNOWN, never PASS."""
    if not isinstance(data, dict) or not isinstance(data.get("hosts"), list) or not data["hosts"]:
        raise ValueError("Expected a JSON object with at least one host")
    findings, seen = [], set()
    for host in data["hosts"]:
        if not isinstance(host, dict) or not isinstance(host.get("host_id"), str) or not host["host_id"].strip():
            raise ValueError("Each host needs a nonempty host_id")
        host_id = host["host_id"].strip()
        if host_id in seen:
            raise ValueError(f"Duplicate host: {host_id}")
        seen.add(host_id)
        for key, (title, severity, advice) in CHECKS.items():
            value = host.get(key)
            if value is not None and type(value) is not bool:
                raise ValueError(f"{host_id}.{key} must be true, false, or null")
            status = "UNKNOWN" if value is None else "PASS" if value else "FAIL"
            findings.append({"host": host_id, "check": title, "status": status, "severity": severity,
                             "observed": value, "remediation": advice})
        for key, (title, limit, severity, advice) in AGE_CHECKS.items():
            value = host.get(key)
            if value is not None and (type(value) is not int or value < 0):
                raise ValueError(f"{host_id}.{key} must be a nonnegative integer or null")
            status = "UNKNOWN" if value is None else "PASS" if value <= limit else "FAIL"
            findings.append({"host": host_id, "check": title, "status": status, "severity": severity,
                             "observed_days": value, "maximum_days": limit, "remediation": advice})
    counts = {status: sum(f["status"] == status for f in findings) for status in ("PASS", "FAIL", "UNKNOWN")}
    checked = counts["PASS"] + counts["FAIL"]
    return {"hosts": len(seen), "checks": len(findings), "counts": counts,
            "pass_rate_known_pct": round(100 * counts["PASS"] / checked, 1) if checked else None,
            "evidence_coverage_pct": round(100 * checked / len(findings), 1), "findings": findings}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("output", type=Path, nargs="?", default=Path("audit_report.json"))
    args = parser.parse_args(argv)
    try:
        if args.inventory.resolve() == args.output.resolve():
            raise ValueError("Input and output paths must differ")
        result = assess_inventory(json.loads(args.inventory.read_text()))
        args.output.write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps({k: v for k, v in result.items() if k != "findings"}, indent=2))
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
