import json
from pathlib import Path

def extract_findings(stage):
    path = Path(
        f"reports/{stage}/scoutsuite-results/"
        "scoutsuite_results_aws-audit.js"
    )

    raw = path.read_text(encoding="utf-8")
    start = raw.index("{")
    report, _ = json.JSONDecoder().raw_decode(raw[start:])

    findings = []

    for service in ["iam", "s3", "ec2"]:
        config = report.get("services", {}).get(service, {})

        for rule_id, rule in config.get("findings", {}).items():
            flagged = rule.get("flagged_items", 0)

            if not isinstance(flagged, int):
                flagged = len(rule.get("items", []))

            findings.append({
                "service": service.upper(),
                "rule_id": rule_id,
                "title": rule.get("description", rule_id),
                "severity": rule.get("level", "unknown"),
                "flagged_items": flagged
            })

    return findings

data = {
    "before": extract_findings("before"),
    "after": extract_findings("final")
}

if not data["before"] or not data["after"]:
    raise RuntimeError("No audit rules extracted. Check report structure.")

Path("data").mkdir(exist_ok=True)

Path("data/audit_summary.json").write_text(
    json.dumps(data, indent=2)
)

for stage, findings in data.items():
    print(f"\n{stage.upper()}")
    print("Rules extracted:", len(findings))
    print("Flagged rules:", sum(
        f["flagged_items"] > 0 for f in findings
    ))
    print("Flagged resource occurrences:", sum(
        f["flagged_items"] for f in findings
    ))

print("\nAudit summary generated successfully.")
