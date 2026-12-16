"""Subscription plans. Prices are hypotheses to test with beta customers, not final."""

from dataclasses import dataclass

from app.models.enums import Plan


@dataclass(frozen=True)
class PlanLimits:
    name: str
    monthly_price_usd: int | None
    scans_per_month: int | None  # None = unlimited
    max_members: int | None
    pdf_reports: bool
    scan_history: bool
    white_label: bool = False  # own logo, colour and name on PDF reports


PLANS: dict[str, PlanLimits] = {
    Plan.FREE: PlanLimits("Free", 0, 5, 1, pdf_reports=True, scan_history=True),
    Plan.DEVELOPER: PlanLimits("Developer", 9, 50, 1, pdf_reports=True, scan_history=True),
    Plan.PROFESSIONAL: PlanLimits("Professional", 29, 300, 5, pdf_reports=True, scan_history=True, white_label=True),
    Plan.CONSULTANCY: PlanLimits("Consultancy", 79, None, 25, pdf_reports=True, scan_history=True, white_label=True),
}


def limits_for(plan: str) -> PlanLimits:
    return PLANS.get(plan, PLANS[Plan.FREE])
