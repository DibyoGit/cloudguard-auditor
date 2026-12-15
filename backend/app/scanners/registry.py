from app.core.config import get_settings
from app.scanners.base import Scanner
from app.scanners.builtin import BuiltinScanner
from app.scanners.checkov import CheckovScanner
from app.scanners.semgrep import SemgrepScanner
from app.scanners.trivy import TrivyScanner

_ALL: dict[str, type[Scanner]] = {
    "builtin": BuiltinScanner,
    "checkov": CheckovScanner,
    "trivy": TrivyScanner,
    "semgrep": SemgrepScanner,
}


def enabled_scanners() -> list[Scanner]:
    return [_ALL[name]() for name in get_settings().enabled_scanners if name in _ALL]
