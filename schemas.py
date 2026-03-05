from pydantic import BaseModel
from typing import List, Optional
from datetime import datetime

class VulnerabilityBase(BaseModel):
    vulnerability_id: str
    pkg_name: str
    installed_version: str
    fixed_version: Optional[str] = None
    severity: str
    title: Optional[str] = None
    description: Optional[str] = None

class VulnerabilityCreate(VulnerabilityBase):
    pass

class Vulnerability(VulnerabilityBase):
    id: int
    scan_id: int

    class Config:
        from_attributes = True

class ScanBase(BaseModel):
    artifact_name: str
    artifact_type: str
    scan_time: Optional[datetime] = None

class ScanCreate(ScanBase):
    vulnerabilities: List[VulnerabilityCreate] = []

class Scan(ScanBase):
    id: int
    created_at: datetime

    class Config:
        from_attributes = True

class ScanSummary(BaseModel):
    scan_id: int
    artifact_name: str
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    unknown: int = 0
    total: int = 0
