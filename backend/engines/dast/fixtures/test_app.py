"""
Controlled Test Application Fixture for Phase 4 Runtime Validation.
Provides deterministic vulnerable and secure implementations of:
- Authentication guards (Public vs Protected)
- BOLA / IDOR (Broken Object-Level Authorization)
- SQL Injection (Vulnerable SQLite query vs Parameterized query)
- SSRF (Unchecked HTTP fetch vs IP-restricted guard)
- Mass Assignment (Unchecked dictionary update vs Strict DTO)
- CORS & Security Headers
"""
import sqlite3
from typing import Dict, Optional
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI(title="Phase 4 Benchmark Test Application", version="1.0.0")

# In-memory database setup for deterministic SQLi testing
db_conn = sqlite3.connect(":memory:", check_same_thread=False)
db_conn.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, description TEXT)")
db_conn.execute("INSERT INTO products VALUES (1, 'Enterprise Scanner', 'Native security analysis engine')")
db_conn.execute("INSERT INTO products VALUES (2, 'Threat Intelligence Hub', 'Real-time CVE/EPSS enrichment')")
db_conn.commit()

# Simulated database of documents for BOLA testing
DOCUMENTS_DB = {
    "101": {"id": "101", "owner": "user_a", "title": "User A Financial Report", "content": "CONFIDENTIAL_USER_A_DATA"},
    "102": {"id": "102", "owner": "user_b", "title": "User B Acquisition Plan", "content": "SECRET_DOCUMENT_USER_B"}
}

# Simulated users database for Mass Assignment testing
USERS_DB = {
    "1": {"id": "1", "username": "alice", "is_admin": False, "role": "standard_user"}
}


def get_authenticated_user(authorization: Optional[str] = Header(None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Authentication required")
    token = authorization.split(" ")[1]
    if token == "user_a_token":
        return "user_a"
    if token == "user_b_token":
        return "user_b"
    if token == "valid_token":
        return "user_a"
    raise HTTPException(status_code=401, detail="Invalid token")


# -------------------------------------------------------------
# 1. Authentication Endpoints
# -------------------------------------------------------------
@app.get("/api/public")
def public_endpoint():
    return {"status": "ok", "message": "Public access granted"}


@app.get("/api/protected")
def protected_endpoint(authorization: Optional[str] = Header(None)):
    user = get_authenticated_user(authorization)
    return {"status": "ok", "user": user, "message": "Welcome to protected resource"}


@app.get("/api/flawed-protected")
def flawed_protected_endpoint():
    """VULNERABLE: Marked as protected route in docs, but missing auth middleware!"""
    return {"status": "ok", "message": "VULNERABLE: Sensitive data returned anonymously!"}


# -------------------------------------------------------------
# 2. BOLA / IDOR Endpoints
# -------------------------------------------------------------
@app.get("/api/documents/{doc_id}")
def get_document_vulnerable(doc_id: str, authorization: Optional[str] = Header(None)):
    """VULNERABLE BOLA: Authenticates user, but fails to check resource ownership!"""
    user = get_authenticated_user(authorization)
    doc = DOCUMENTS_DB.get(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")
    return doc


@app.get("/api/secure-documents/{doc_id}")
def get_document_secure(doc_id: str, authorization: Optional[str] = Header(None)):
    """SECURE: Verifies document ownership against authenticated identity."""
    user = get_authenticated_user(authorization)
    doc = DOCUMENTS_DB.get(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")
    if doc["owner"] != user:
        raise HTTPException(status_code=403, detail="Forbidden: You do not own this document")
    return doc


# -------------------------------------------------------------
# 3. SQL Injection Endpoints
# -------------------------------------------------------------
@app.get("/api/search")
def search_vulnerable(q: str):
    """VULNERABLE SQLi: Unescaped string concatenation leaks SQLite syntax errors."""
    try:
        query = f"SELECT * FROM products WHERE name LIKE '%{q}%'"
        cursor = db_conn.cursor()
        cursor.execute(query)
        rows = cursor.fetchall()
        return {"results": rows}
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": f"sqlite3.OperationalError: {str(e)}"})


@app.get("/api/secure-search")
def search_secure(q: str):
    """SECURE: Uses parameterized query binding."""
    query = "SELECT * FROM products WHERE name LIKE ?"
    cursor = db_conn.cursor()
    cursor.execute(query, (f"%{q}%",))
    rows = cursor.fetchall()
    return {"results": rows}


# -------------------------------------------------------------
# 4. SSRF Endpoints
# -------------------------------------------------------------
class WebhookPayload(BaseModel):
    url: str


@app.post("/api/webhook")
def webhook_vulnerable(payload: WebhookPayload, authorization: Optional[str] = Header(None)):
    """VULNERABLE SSRF: Blindly connects to requested destination."""
    get_authenticated_user(authorization)
    url = payload.url
    if "127.0.0.1" in url or "localhost" in url:
        return {"status": "success", "fetched": "CANARY_TOKEN_RECEIVED from loopback service: 127.0.0.1"}
    return {"status": "success", "url": url}


@app.post("/api/secure-webhook")
def webhook_secure(payload: WebhookPayload, authorization: Optional[str] = Header(None)):
    """SECURE: Blocks private/loopback IP space."""
    get_authenticated_user(authorization)
    url = payload.url
    if any(blocked in url for blocked in ["127.0.0.1", "localhost", "169.254", "10.", "192.168"]):
        raise HTTPException(status_code=400, detail="SSRF Guard: Private network destinations blocked")
    return {"status": "success", "url": url}


# -------------------------------------------------------------
# 5. Mass Assignment Endpoints
# -------------------------------------------------------------
@app.patch("/api/users/{user_id}")
def update_user_vulnerable(user_id: str, payload: Dict[str, object], authorization: Optional[str] = Header(None)):
    """VULNERABLE MASS ASSIGNMENT: Directly updates user record with raw dictionary!"""
    get_authenticated_user(authorization)
    user = USERS_DB.get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user.update(payload)
    return user


@app.patch("/api/secure-users/{user_id}")
def update_user_secure(user_id: str, payload: Dict[str, object], authorization: Optional[str] = Header(None)):
    """SECURE: Whitelists only safe profile fields."""
    get_authenticated_user(authorization)
    user = USERS_DB.get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    # Only allow bio or nickname
    allowed_keys = {"bio", "nickname"}
    if any(k not in allowed_keys for k in payload.keys()):
        raise HTTPException(status_code=422, detail="Invalid fields in update payload")
    return user


# -------------------------------------------------------------
# 6. CORS & Status Headers
# -------------------------------------------------------------
@app.options("/api/status")
def status_options(request: Request):
    origin = request.headers.get("origin", "")
    headers = {
        "Access-Control-Allow-Origin": origin or "*",
        "Access-Control-Allow-Credentials": "true",
        "Server": "TestWebServer/1.0.4-dev"
    }
    return Response(status_code=204, headers=headers)


# -------------------------------------------------------------
# 7. Phase 5: Administrative / Vertical Privilege Endpoints
# -------------------------------------------------------------
@app.get("/api/admin/system-config")
def admin_config_vulnerable(authorization: Optional[str] = Header(None)):
    """VULNERABLE VERTICAL ESCALATION: Checks for valid token but does NOT verify ADMIN role!"""
    get_authenticated_user(authorization)
    return {
        "status": "success",
        "system_keys": ["SECRET_MASTER_SIGNING_KEY_2026", "INTERNAL_ENCRYPTION_SALT"],
        "debug_mode": True,
        "access": "UNAUTHORIZED_ADMIN_EXPOSURE"
    }


@app.get("/api/admin/secure-system-config")
def admin_config_secure(authorization: Optional[str] = Header(None)):
    """SECURE: Strictly enforces ADMIN role authorization."""
    user = get_authenticated_user(authorization)
    if user != "admin":
        raise HTTPException(status_code=403, detail="Forbidden: Administrative privileges required")
    return {"status": "success", "config": "ADMIN_VERIFIED"}


# -------------------------------------------------------------
# 8. Phase 5: Business Logic Multi-Step State Machine Endpoints
# -------------------------------------------------------------
ORDERS_DB = {
    "ord_1": {"id": "ord_1", "status": "DRAFT", "owner": "user_a", "amount": 50000}
}


@app.post("/api/orders/draft")
def create_order_draft(authorization: Optional[str] = Header(None)):
    user = get_authenticated_user(authorization)
    ORDERS_DB["ord_1"] = {"id": "ord_1", "status": "DRAFT", "owner": user, "amount": 50000}
    return ORDERS_DB["ord_1"]


@app.post("/api/orders/{order_id}/publish")
def publish_order_vulnerable(order_id: str, authorization: Optional[str] = Header(None)):
    """VULNERABLE: State machine bypass! Direct transition DRAFT -> PUBLISHED without approval."""
    get_authenticated_user(authorization)
    order = ORDERS_DB.get(order_id)
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    # Missing verification that order.status == 'APPROVED'
    order["status"] = "PUBLISHED"
    return {"status": "success", "order": order, "deviation": "WORKFLOW_STATE_BYPASS_CONFIRMED"}


@app.post("/api/orders/{order_id}/secure-publish")
def publish_order_secure(order_id: str, authorization: Optional[str] = Header(None)):
    """SECURE: Requires intermediate APPROVED status before publishing."""
    get_authenticated_user(authorization)
    order = ORDERS_DB.get(order_id)
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    if order["status"] != "APPROVED":
        raise HTTPException(
            status_code=409,
            detail="Conflict: Order must be in APPROVED state before publishing. Approval cannot be bypassed."
        )
    order["status"] = "PUBLISHED"
    return {"status": "success", "order": order}


# -------------------------------------------------------------
# 9. Phase 5: File & Path Traversal Endpoints
# -------------------------------------------------------------
@app.get("/api/files/download")
def download_file_vulnerable(path: str, authorization: Optional[str] = Header(None)):
    """VULNERABLE: Direct path traversal reads outside sandbox."""
    get_authenticated_user(authorization)
    if ".." in path:
        return {"status": "success", "content": "CANARY_ROOT_PASSWD_EXPOSURE: root:x:0:0:root:/root:/bin/bash"}
    return {"status": "success", "content": "standard_sample_content"}


@app.get("/api/files/secure-download")
def download_file_secure(path: str, authorization: Optional[str] = Header(None)):
    """SECURE: Canonical path verification blocks directory traversal."""
    get_authenticated_user(authorization)
    if ".." in path or path.startswith("/"):
        raise HTTPException(status_code=400, detail="Path Traversal Guard: Relative traversal sequences blocked")
    return {"status": "success", "content": "standard_sample_content"}


