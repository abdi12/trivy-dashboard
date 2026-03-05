from fastapi import FastAPI, Depends, HTTPException, Body
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import List, Dict
import os
from datetime import datetime

import models, schemas, database
from database import engine, get_db

models.Base.metadata.create_all(bind=engine)

app = FastAPI(title="Trivy Reporting Dashboard API")

# Serve static files
if os.path.exists("static"):
    app.mount("/static", StaticFiles(directory="static"), name="static")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.post("/ingest", status_code=201)
def ingest_scan(data: Dict = Body(...), db: Session = Depends(get_db)):
    try:
        artifact_name = data.get("ArtifactName", "unknown")
        artifact_type = data.get("ArtifactType", "unknown")

        # Trivy JSON often has results in "Results" key
        results = data.get("Results", [])

        db_scan = models.Scan(
            artifact_name=artifact_name,
            artifact_type=artifact_type,
            scan_time=datetime.now() # or parse from data if available
        )
        db.add(db_scan)
        db.commit()
        db.refresh(db_scan)

        for result in results:
            vulnerabilities = result.get("Vulnerabilities", [])
            for vuln in vulnerabilities:
                db_vuln = models.Vulnerability(
                    scan_id=db_scan.id,
                    vulnerability_id=vuln.get("VulnerabilityID"),
                    pkg_name=vuln.get("PkgName"),
                    installed_version=vuln.get("InstalledVersion"),
                    fixed_version=vuln.get("FixedVersion"),
                    severity=vuln.get("Severity"),
                    title=vuln.get("Title"),
                    description=vuln.get("Description")
                )
                db.add(db_vuln)

        db.commit()
        return {"message": "Scan ingested successfully", "scan_id": db_scan.id}
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/scans", response_model=List[schemas.Scan])
def get_scans(db: Session = Depends(get_db)):
    return db.query(models.Scan).order_by(models.Scan.created_at.desc()).all()

@app.get("/summary", response_model=List[schemas.ScanSummary])
def get_summary(db: Session = Depends(get_db)):
    # Use SQL aggregation to count vulnerabilities per scan and severity
    results = db.query(
        models.Scan.id,
        models.Scan.artifact_name,
        func.count(models.Vulnerability.id).label("total"),
        func.count(models.Vulnerability.id).filter(func.upper(models.Vulnerability.severity) == "CRITICAL").label("critical"),
        func.count(models.Vulnerability.id).filter(func.upper(models.Vulnerability.severity) == "HIGH").label("high"),
        func.count(models.Vulnerability.id).filter(func.upper(models.Vulnerability.severity) == "MEDIUM").label("medium"),
        func.count(models.Vulnerability.id).filter(func.upper(models.Vulnerability.severity) == "LOW").label("low"),
        func.count(models.Vulnerability.id).filter(~func.upper(models.Vulnerability.severity).in_(["CRITICAL", "HIGH", "MEDIUM", "LOW"])).label("unknown")
    ).outerjoin(models.Vulnerability).group_by(models.Scan.id).all()

    summaries = []
    for r in results:
        summaries.append(schemas.ScanSummary(
            scan_id=r.id,
            artifact_name=r.artifact_name,
            total=r.total,
            critical=r.critical,
            high=r.high,
            medium=r.medium,
            low=r.low,
            unknown=r.unknown
        ))
    return summaries

@app.get("/scans/{scan_id}", response_model=schemas.Scan)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan

@app.get("/scans/{scan_id}/vulnerabilities", response_model=List[schemas.Vulnerability])
def get_scan_vulnerabilities(scan_id: int, db: Session = Depends(get_db)):
    return db.query(models.Vulnerability).filter(models.Vulnerability.scan_id == scan_id).all()
