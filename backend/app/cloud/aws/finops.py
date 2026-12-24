"""FinOps rules for AWS: idle and oversized resources, waste, cost anomalies and budgets.

Savings are ESTIMATES based on approximate us-east-1 on-demand list prices (PRICES below,
Linux, no Savings Plans or Reserved Instances). Every finding says so. Where a price is
not known the finding has no savings figure rather than a guessed one.

CloudGuard never stops, resizes or deletes resources. Every recommendation is for the
customer to review and approve in their own change process.
"""

from __future__ import annotations

import statistics
from collections import defaultdict
from datetime import date

from app.cloud.common import CloudFinding, Evaluation, as_list
from app.models.enums import Severity

SCANNER = "cloudguard-finops"
HOURS_PER_MONTH = 730
ESTIMATE_NOTE = "Estimate from approximate on-demand list prices (us-east-1, before discounts and Savings Plans)."

# USD per hour, on-demand Linux, us-east-1 (approximate; update periodically).
EC2_HOURLY = {
    "t3.nano": 0.0052, "t3.micro": 0.0104, "t3.small": 0.0208, "t3.medium": 0.0416, "t3.large": 0.0832, "t3.xlarge": 0.1664, "t3.2xlarge": 0.3328,
    "t3a.micro": 0.0094, "t3a.small": 0.0188, "t3a.medium": 0.0376, "t3a.large": 0.0752, "t3a.xlarge": 0.1504, "t3a.2xlarge": 0.3008,
    "t2.micro": 0.0116, "t2.small": 0.023, "t2.medium": 0.0464, "t2.large": 0.0928, "t2.xlarge": 0.1856,
    "m5.large": 0.096, "m5.xlarge": 0.192, "m5.2xlarge": 0.384, "m5.4xlarge": 0.768, "m5.8xlarge": 1.536,
    "m6i.large": 0.096, "m6i.xlarge": 0.192, "m6i.2xlarge": 0.384, "m6i.4xlarge": 0.768,
    "m7i.large": 0.1008, "m7i.xlarge": 0.2016, "m7i.2xlarge": 0.4032,
    "c5.large": 0.085, "c5.xlarge": 0.17, "c5.2xlarge": 0.34, "c5.4xlarge": 0.68,
    "c6i.large": 0.085, "c6i.xlarge": 0.17, "c6i.2xlarge": 0.34,
    "r5.large": 0.126, "r5.xlarge": 0.252, "r5.2xlarge": 0.504, "r5.4xlarge": 1.008,
    "r6i.large": 0.126, "r6i.xlarge": 0.252, "r6i.2xlarge": 0.504,
}
RDS_HOURLY = {  # single-AZ; Multi-AZ doubles
    "db.t3.micro": 0.017, "db.t3.small": 0.034, "db.t3.medium": 0.068, "db.t3.large": 0.136, "db.t3.xlarge": 0.272,
    "db.t4g.micro": 0.016, "db.t4g.small": 0.032, "db.t4g.medium": 0.065, "db.t4g.large": 0.129,
    "db.m5.large": 0.171, "db.m5.xlarge": 0.342, "db.m5.2xlarge": 0.684, "db.m5.4xlarge": 1.368,
    "db.m6g.large": 0.152, "db.m6g.xlarge": 0.304, "db.m6g.2xlarge": 0.608,
    "db.r5.large": 0.24, "db.r5.xlarge": 0.48, "db.r5.2xlarge": 0.96, "db.r6g.large": 0.215, "db.r6g.xlarge": 0.43,
}
EBS_GB_MONTH = {"gp3": 0.08, "gp2": 0.10, "io1": 0.125, "io2": 0.125, "st1": 0.045, "sc1": 0.015, "standard": 0.05}
EIP_MONTH = 3.65
NAT_MONTH = 32.85  # hourly charge only, excluding data processing
SIZES = ["nano", "micro", "small", "medium", "large", "xlarge", "2xlarge", "4xlarge", "8xlarge", "12xlarge", "16xlarge"]
NON_PROD = {"dev", "development", "test", "testing", "qa", "staging", "stage", "sandbox", "demo", "uat"}


def smaller(instance_type: str) -> str | None:
    family, _, size = instance_type.rpartition(".")
    if size not in SIZES or SIZES.index(size) == 0:
        return None
    return f"{family}.{SIZES[SIZES.index(size) - 1]}"


def _sev(savings: float | None) -> Severity:
    if savings is None:
        return Severity.LOW
    if savings >= 500:
        return Severity.HIGH
    if savings >= 100:
        return Severity.MEDIUM
    return Severity.LOW


def _f(rule_id, title, *, savings=None, severity=None, resource=None, resource_type=None, region=None, description=None,
       remediation=None, evidence=None, category="FINOPS") -> CloudFinding:
    return CloudFinding(
        rule_id=rule_id, scanner=SCANNER, severity=severity or _sev(savings), title=title, category=category,
        description=(description + " " if description else "") + (ESTIMATE_NOTE if savings is not None else ""),
        resource=resource, remediation=(remediation or "") + " CloudGuard never changes resources: review and apply through your own change process.",
        evidence=evidence, resource_type=resource_type, region=region,
        estimated_monthly_savings=round(savings, 2) if savings is not None else None,
    )


def _env(tags: dict) -> str | None:
    for key in ("env", "environment", "Environment", "Env", "stage", "Stage"):
        if key in tags:
            return str(tags[key]).lower()
    return None


def _resources(snapshot: dict, ev: Evaluation) -> None:
    account = str(snapshot.get("account_id") or "unknown")
    for region, d in (snapshot.get("regions_data") or {}).items():
        if not isinstance(d, dict):
            continue
        for i in as_list(d.get("ec2_instances")):
            if not isinstance(i, dict) or i.get("state") != "running":
                continue
            itype = str(i.get("type") or "")
            hourly = EC2_HOURLY.get(itype)
            monthly = hourly * HOURS_PER_MONTH if hourly else None
            name = (i.get("tags") or {}).get("Name") or i.get("id")
            arn = f"arn:aws:ec2:{region}:{account}:instance/{i.get('id')}"
            avg, mx = i.get("cpu_avg_14d"), i.get("cpu_max_14d")
            env = _env(i.get("tags") or {})
            if avg is not None and avg < 2 and (mx is None or mx < 10):
                ev.findings.append(_f("CG-FIN-EC2-001", f"Instance '{name}' ({itype}) looks idle", savings=monthly, resource=arn,
                                      resource_type="AWS::EC2::Instance", region=region,
                                      evidence=f"14-day average CPU {avg}%, maximum {mx}%",
                                      description="CPU stayed under 2% for 14 days. The instance may be forgotten or no longer needed.",
                                      remediation="Confirm with the owner, snapshot if needed, then stop or terminate it."))
                continue
            if avg is not None and avg < 10 and (mx is None or mx < 40):
                target = smaller(itype)
                saving = (monthly - EC2_HOURLY[target] * HOURS_PER_MONTH) if (monthly and target in EC2_HOURLY) else None
                ev.findings.append(_f("CG-FIN-EC2-002", f"Instance '{name}' is underutilised; consider {target or 'a smaller size'}", savings=saving,
                                      resource=arn, resource_type="AWS::EC2::Instance", region=region,
                                      evidence=f"14-day average CPU {avg}%, maximum {mx}%",
                                      description="Memory utilisation is not visible without the CloudWatch agent; confirm before resizing.",
                                      remediation=f"Resize from {itype} to {target or 'a smaller type'} during a maintenance window, or consider Graviton (t4g/m7g) types."))
            if env in NON_PROD and monthly:
                ev.findings.append(_f("CG-FIN-SCHED-001", f"Non-production instance '{name}' runs around the clock", savings=monthly * 0.64,
                                      resource=f"{arn}/schedule", resource_type="AWS::EC2::Instance", region=region,
                                      evidence=f"tag environment={env}",
                                      description="Running only 12 hours on weekdays cuts running hours by about 64%.",
                                      remediation="Use AWS Instance Scheduler or an EventBridge schedule to stop it outside working hours."))
        for v in as_list(d.get("volumes")):
            if not isinstance(v, dict) or v.get("state") != "available":
                continue
            per_gb = EBS_GB_MONTH.get(str(v.get("type")))
            cost = per_gb * float(v.get("size_gb") or 0) if per_gb else None
            ev.findings.append(_f("CG-FIN-EBS-001", f"Unattached EBS volume {v.get('id')} ({v.get('size_gb')} GiB {v.get('type')})", savings=cost,
                                  resource=f"arn:aws:ec2:{region}:{account}:volume/{v.get('id')}", resource_type="AWS::EC2::Volume", region=region,
                                  remediation="Snapshot the volume if the data may be needed, then delete it."))
        for a in as_list(d.get("addresses")):
            if isinstance(a, dict) and not a.get("associated"):
                ev.findings.append(_f("CG-FIN-EIP-001", f"Elastic IP {a.get('public_ip')} is not attached", savings=EIP_MONTH,
                                      resource=f"arn:aws:ec2:{region}:{account}:eip/{a.get('allocation_id')}", resource_type="AWS::EC2::EIP", region=region,
                                      remediation="Release the address if it is not reserved for a planned use."))
        nats = [n for n in as_list(d.get("nat_gateways")) if isinstance(n, dict) and n.get("state") == "available"]
        by_vpc: dict[str, list] = defaultdict(list)
        for n in nats:
            by_vpc[str(n.get("vpc_id"))].append(n)
        for vpc, items in by_vpc.items():
            extra = len(items) - 1
            ev.findings.append(_f("CG-FIN-NAT-001", f"{len(items)} NAT gateway(s) in {vpc} cost at least ${len(items) * NAT_MONTH:.0f}/month",
                                  savings=extra * NAT_MONTH if extra > 0 else None, severity=Severity.LOW,
                                  resource=f"arn:aws:ec2:{region}:{account}:vpc/{vpc}/nat", resource_type="AWS::EC2::NatGateway", region=region,
                                  evidence=f"{len(items)} gateway(s); data processing ($0.045/GB) comes on top",
                                  description="NAT gateways bill per hour and per GB. Traffic to S3 and DynamoDB through NAT is a common hidden cost.",
                                  remediation="Add free gateway VPC endpoints for S3/DynamoDB. In non-production VPCs, one NAT gateway is usually enough."))
        for db in as_list(d.get("rds")):
            if not isinstance(db, dict):
                continue
            avg = db.get("cpu_avg_14d")
            cls = str(db.get("class") or "")
            if avg is not None and avg < 10:
                target = smaller(cls)
                mult = 2 if db.get("multi_az") else 1
                saving = ((RDS_HOURLY[cls] - RDS_HOURLY[target]) * HOURS_PER_MONTH * mult) if (cls in RDS_HOURLY and target in RDS_HOURLY) else None
                ev.findings.append(_f("CG-FIN-RDS-001", f"RDS instance '{db.get('id')}' ({cls}) looks oversized", savings=saving,
                                      resource=db.get("arn") or f"arn:aws:rds:{region}:{account}:db:{db.get('id')}", resource_type="AWS::RDS::DBInstance",
                                      region=region, evidence=f"14-day average CPU {avg}%",
                                      description="Check memory (FreeableMemory) and connections before resizing.",
                                      remediation=f"Consider {target or 'a smaller class'} or Graviton (db.t4g / db.m6g)."))


def _anomalies(costs: dict | None, ev: Evaluation) -> dict:
    """Month-over-month service increases and daily spikes. Returns a cost summary."""
    if not costs:
        ev.coverage["cost_explorer"] = "not_assessed"
        return {}
    ev.coverage["cost_explorer"] = "assessed"
    by_month: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    for row in as_list(costs.get("monthly")):
        if isinstance(row, dict) and row.get("period") and row.get("service"):
            by_month[str(row["period"])][str(row["service"])] += float(row.get("amount") or 0)
    months = sorted(by_month)
    current_month = date.today().replace(day=1).isoformat()
    complete = [m for m in months if m < current_month]
    if len(complete) >= 2:
        last, prev = complete[-1], complete[-2]
        for service, amount in by_month[last].items():
            before = by_month[prev].get(service, 0.0)
            increase = amount - before
            if increase >= 50 and (before == 0 or increase / before >= 0.3):
                pct = "new" if before == 0 else f"+{increase / before:.0%}"
                storage = any(s in service for s in ("Simple Storage Service", "S3", "Elastic Block Store", "EFS"))
                ev.findings.append(_f("CG-FIN-S3-001" if storage else "CG-FIN-ANOM-001",
                                      f"{service} cost rose {pct} to ${amount:,.0f} in {last[:7]}",
                                      severity=Severity.HIGH if increase >= 1000 else Severity.MEDIUM,
                                      resource=f"cost:{service}:{last[:7]}", resource_type="AWS::CostExplorer::Service",
                                      evidence=f"{prev[:7]}: ${before:,.2f} -> {last[:7]}: ${amount:,.2f}",
                                      description="A significant month-over-month increase. It may be expected growth or a misconfiguration.",
                                      remediation="Break the cost down by usage type and resource tags in Cost Explorer and confirm the increase is expected."))
    daily = [r for r in as_list(costs.get("daily")) if isinstance(r, dict)]
    amounts = [float(r.get("amount") or 0) for r in daily]
    if len(amounts) >= 14:
        base, last = amounts[:-1][-30:], amounts[-1]
        mean = statistics.fmean(base)
        sd = statistics.pstdev(base) or 1.0
        if last > mean + 3 * sd and last - mean >= 20:
            ev.findings.append(_f("CG-FIN-ANOM-002", f"Daily spend spike: ${last:,.2f} on {daily[-1].get('period')}",
                                  severity=Severity.MEDIUM, resource=f"cost:daily:{daily[-1].get('period')}",
                                  resource_type="AWS::CostExplorer::Daily", evidence=f"30-day average ${mean:,.2f}, standard deviation ${sd:,.2f}",
                                  remediation="Check Cost Explorer for the day by service and usage type; look for runaway jobs or data transfer."))
    totals = {m: round(sum(v.values()), 2) for m, v in sorted(by_month.items())}
    mtd = totals.get(current_month, 0.0)
    forecast = costs.get("forecast_remaining")
    return {"monthly_totals": totals, "month_to_date": mtd,
            "forecast_month_end": round(mtd + float(forecast), 2) if isinstance(forecast, int | float) else None}


def evaluate(snapshot: dict, budgets: list[tuple[str, float, int]] | None = None) -> tuple[Evaluation, dict]:
    """Returns the evaluation and a cost summary. budgets: [(name, monthly_limit, alert_threshold_pct)]."""
    ev = Evaluation()
    _resources(snapshot, ev)
    summary = _anomalies(snapshot.get("costs"), ev)
    projected = summary.get("forecast_month_end") or summary.get("month_to_date")
    for name, limit, threshold in budgets or []:
        if projected is None or not limit:
            continue
        ratio = projected / float(limit)
        if ratio >= threshold / 100:
            ev.findings.append(_f("CG-FIN-BUD-001", f"Budget '{name}': projected ${projected:,.0f} is {ratio:.0%} of ${float(limit):,.0f}",
                                  severity=Severity.HIGH if ratio >= 1 else Severity.MEDIUM, resource=f"budget:{name}",
                                  resource_type="CloudGuard::Budget", evidence=f"month to date ${summary.get('month_to_date', 0):,.2f}",
                                  remediation="Review the largest services this month and the open savings recommendations."))
    summary["potential_monthly_savings"] = round(sum(f.estimated_monthly_savings or 0 for f in ev.findings), 2)
    return ev, summary
