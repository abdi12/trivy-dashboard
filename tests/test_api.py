import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
import os

from main import app
from database import Base, get_db

# Use in-memory database for tests to avoid "readonly" issues in sandbox
SQLALCHEMY_DATABASE_URL = "sqlite:///:memory:"
engine = create_engine(
    SQLALCHEMY_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def override_get_db():
    try:
        db = TestingSessionLocal()
        yield db
    finally:
        db.close()

app.dependency_overrides[get_db] = override_get_db

client = TestClient(app)

@pytest.fixture(autouse=True)
def setup_db():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)

def test_ingest_scan():
    payload = {
        "ArtifactName": "test-image:latest",
        "ArtifactType": "container_image",
        "Results": [
            {
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-TEST-1",
                        "PkgName": "test-pkg",
                        "InstalledVersion": "1.0.0",
                        "Severity": "HIGH"
                    }
                ]
            }
        ]
    }
    response = client.post("/ingest", json=payload)
    assert response.status_code == 201
    assert response.json()["message"] == "Scan ingested successfully"
    assert "scan_id" in response.json()

def test_get_scans():
    # First ingest
    client.post("/ingest", json={"ArtifactName": "test-1", "Results": []})

    response = client.get("/scans")
    assert response.status_code == 200
    assert len(response.json()) >= 1
    assert response.json()[0]["artifact_name"] == "test-1"

def test_get_summary():
    client.post("/ingest", json={
        "ArtifactName": "test-summary",
        "Results": [
            {
                "Vulnerabilities": [
                    {"VulnerabilityID": "V1", "PkgName": "P1", "InstalledVersion": "1", "Severity": "CRITICAL"},
                    {"VulnerabilityID": "V2", "PkgName": "P2", "InstalledVersion": "1", "Severity": "LOW"}
                ]
            }
        ]
    })

    response = client.get("/summary")
    assert response.status_code == 200
    summary = [s for s in response.json() if s["artifact_name"] == "test-summary"][0]
    assert summary["critical"] == 1
    assert summary["low"] == 1
    assert summary["total"] == 2
