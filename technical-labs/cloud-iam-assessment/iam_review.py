"""Offline AWS-style IAM snapshot reviewer; educational heuristics, not a live AWS audit."""
import argparse
from datetime import date
import json
from pathlib import Path
import sys


def parse_day(value):
    if not isinstance(value, str):
        raise ValueError("Dates must be YYYY-MM-DD")
    d = date.fromisoformat(value)
    if d.isoformat() != value:
        raise ValueError("Dates must be YYYY-MM-DD")
    return d


def bool_or_none(value, field):
    if value is not None and type(value) is not bool:
        raise ValueError(f"{field} must be true, false, or null")
    return value


def values(value, field):
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(v, str) for v in value) and value:
        return value
    raise ValueError(f"{field} must be a nonempty string or string array")


def review(data):
    if not isinstance(data, dict):
        raise ValueError("Expected an object")
    as_of = parse_day(data.get("as_of"))
    if not isinstance(data.get("root"), dict) or not isinstance(data.get("users"), list):
        raise ValueError("Expected a root object and users array")
    results = []
    def add(principal, check, status, severity, detail):
        results.append({"principal": principal, "check": check, "status": status,
                        "severity": severity, "detail": detail})
    root_mfa = bool_or_none(data["root"].get("mfa_enabled"), "root.mfa_enabled")
    add("ROOT", "Root MFA", "UNKNOWN" if root_mfa is None else "PASS" if root_mfa else "FINDING",
        "CRITICAL", "Verify MFA is enabled for the root user.")
    seen=set()
    for user in data["users"]:
        if not isinstance(user, dict) or not isinstance(user.get("name"), str) or not user["name"].strip():
            raise ValueError("Each user requires a name")
        name = user["name"]
        if name in seen or name == "ROOT":
            raise ValueError(f"Duplicate or reserved principal: {name}")
        seen.add(name)
        console = bool_or_none(user.get("console_password_enabled"), "console_password_enabled")
        mfa = bool_or_none(user.get("mfa_enabled"), "mfa_enabled")
        if console is None:
            status = "UNKNOWN"
        elif not console:
            status = "NOT_APPLICABLE"
        else:
            status = "UNKNOWN" if mfa is None else "PASS" if mfa else "FINDING"
        add(name, "Console MFA", status, "HIGH", "Require MFA for principals with console passwords.")
        keys = user.get("keys")
        if not isinstance(keys, list):
            raise ValueError(f"{name}: keys must be an array")
        key_ids = set()
        for key in keys:
            if not isinstance(key, dict) or not isinstance(key.get("id"), str) or not key["id"].strip():
                raise ValueError(f"{name}: each key requires a nonempty label")
            kid = key["id"]
            if kid in key_ids:
                raise ValueError(f"{name}: duplicate key label {kid}")
            key_ids.add(kid)
            active = bool_or_none(key.get("active"), "active")
            if active is False:
                add(name, "Key age: " + kid, "NOT_APPLICABLE", "MEDIUM", "Key marked inactive.")
                continue
            if active is None or key.get("created") is None:
                add(name, "Key age: " + kid, "UNKNOWN", "HIGH", "Key state or creation evidence missing.")
                continue
            age = (as_of - parse_day(key["created"])).days
            if age < 0:
                raise ValueError(f"{name}: key created after assessment date")
            add(name, "Key age: " + kid, "FINDING" if age > 90 else "PASS", "HIGH",
                f"Active key age: {age} days; educational threshold 90. Prefer short-lived roles.")
        policies = user.get("policies")
        if not isinstance(policies, list):
            raise ValueError(f"{name}: policies must be an array")
        for policy in policies:
            if not isinstance(policy, dict) or not isinstance(policy.get("name"), str):
                raise ValueError(f"{name}: invalid policy")
            statements = policy.get("Statement")
            if isinstance(statements, dict):
                statements = [statements]
            if not isinstance(statements, list) or not statements:
                raise ValueError(f"{name}: policy needs Statement objects")
            for statement in statements:
                if not isinstance(statement, dict) or statement.get("Effect") not in ("Allow", "Deny"):
                    raise ValueError(f"{name}: invalid statement effect")
                if statement["Effect"] != "Allow":
                    continue
                check = "Policy: " + policy["name"]
                if "NotAction" in statement or "NotResource" in statement:
                    add(name, check, "REVIEW", "HIGH", "Allow with NotAction/NotResource needs manual evaluation.")
                    continue
                actions = values(statement.get("Action"), "Action")
                resources = values(statement.get("Resource"), "Resource")
                explicit_wildcard = "*" in resources and any(a == "*" or a.lower().endswith(":*") for a in actions)
                if explicit_wildcard:
                    add(name, check, "REVIEW", "HIGH",
                        "Candidate broad Allow with wildcard actions/resources. Review conditions, explicit denies and effective permissions.")
                else:
                    add(name, check, "NO_PATTERN", "INFO",
                        "No selected wildcard pattern; this does not establish least privilege.")
    categories = ("PASS", "FINDING", "REVIEW", "UNKNOWN", "NOT_APPLICABLE", "NO_PATTERN")
    return {"assessment_date": as_of.isoformat(), "users": len(seen),
            "counts": {s: sum(r["status"] == s for r in results) for s in categories},
            "limitations": "Offline screening only; does not evaluate effective permissions, SCPs, boundaries, groups, roles, resources or all IAM conditions.",
            "results": results}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("output", type=Path, nargs="?", default=Path("iam_report.json"))
    args = parser.parse_args(argv)
    try:
        if args.snapshot.resolve() == args.output.resolve():
            raise ValueError("Input and output paths must differ")
        result = review(json.loads(args.snapshot.read_text()))
        args.output.write_text(json.dumps(result, indent=2)+"\n")
        print(json.dumps({"users":result["users"], "counts":result["counts"]}, indent=2))
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
