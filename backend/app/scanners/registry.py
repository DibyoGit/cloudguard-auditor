from app.core.config import get_settings
from app.scanners.base import Scanner
from app.scanners.builtin import BuiltinScanner
from app.scanners.checkov import CheckovScanner
from app.scanners.semgrep import SemgrepScanner
from app.scanners.trivy import TrivyScanner
from app.scanners.trivy_vuln import TrivyVulnScanner

_ALL: dict[str, type[Scanner]] = {
    "builtin": BuiltinScanner,
    "checkov": CheckovScanner,
    "trivy": TrivyScanner,
    "semgrep": SemgrepScanner,
    "trivy-vuln": TrivyVulnScanner,
}


ALL_SCANNER_NAMES = list(_ALL)


def enabled_scanners(names: list[str] | None = None) -> list[Scanner]:
    selected = names if names is not None else get_settings().enabled_scanners
    return [_ALL[name]() for name in selected if name in _ALL]
