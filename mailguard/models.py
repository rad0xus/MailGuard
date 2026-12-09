"""Small, explicit data models shared by MAILGUARD modules."""

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    evidence: str
    recommendation: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class DmarcRecord:
    source_ip: str
    count: int
    disposition: str
    dmarc_result: str
    spf_result: str
    dkim_result: str
    spf_aligned: str
    dkim_aligned: str
    envelope_to: str | None = None


@dataclass
class DmarcReport:
    organization: str
    report_id: str
    begin: int | None
    end: int | None
    policy_domain: str
    policy_p: str
    records: list[DmarcRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "organization": self.organization,
            "report_id": self.report_id,
            "begin": self.begin,
            "end": self.end,
            "policy_domain": self.policy_domain,
            "policy_p": self.policy_p,
            "records": [asdict(record) for record in self.records],
        }
