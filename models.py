from sqlalchemy import Column, Integer, String, JSON, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from database import Base

class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    artifact_name = Column(String, index=True)
    artifact_type = Column(String)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    scan_time = Column(DateTime(timezone=True))

    vulnerabilities = relationship("Vulnerability", back_populates="scan", cascade="all, delete-orphan")

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"))
    vulnerability_id = Column(String, index=True)
    pkg_name = Column(String, index=True)
    installed_version = Column(String)
    fixed_version = Column(String)
    severity = Column(String, index=True)
    title = Column(String)
    description = Column(String)

    scan = relationship("Scan", back_populates="vulnerabilities")
