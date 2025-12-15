import abc
import typing
from dataclasses import dataclass, field

@dataclass
class Vulnerability:
    name: str
    description: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    location: str
    remediation: str = ""

@dataclass
class ScanResult:
    target: str
    vulnerabilities: list[Vulnerability] = field(default_factory=list)

class ScannerModule(abc.ABC):
    @abc.abstractmethod
    def scan(self, target: str) -> ScanResult:
        """
        Scans the target and returns a ScanResult.
        Target can be a file path or a URL depending on the module context.
        """
        pass
