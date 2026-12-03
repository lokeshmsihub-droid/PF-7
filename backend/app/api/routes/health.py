from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy import text
from app.api.dependencies import get_db

router = APIRouter()

@router.get("/health", status_code=status.HTTP_200_OK)
def health_check():
    """Simple Liveness probe."""
    return {"status": "healthy", "timestamp": "OK"}

@router.get("/ready", status_code=status.HTTP_200_OK)
def readiness_check(db: Session = Depends(get_db)):
    """Readiness probe checking the unified PostgreSQL database health status."""
    postgres_ok = False

    # Verify PostgreSQL
    try:
        db.execute(text("SELECT 1"))
        postgres_ok = True
    except Exception:
        postgres_ok = False

    if not postgres_ok:
        details = {"postgresql": "DOWN"}
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"message": "Service dependencies not ready", "status": details}
        )

    return {
        "status": "ready",
        "dependencies": {
            "postgresql": "UP"
        }
    }
