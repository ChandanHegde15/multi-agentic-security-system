"""FastAPI application exposing authentication, user profiles, and the 5-agent scan API."""

from __future__ import annotations

import json
from typing import Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from .auth import (
    SESSION_COOKIE_NAME,
    AuthenticationError,
    AuthValidationError,
    ConflictError,
    ForbiddenError,
)
from .service import InputValidationError, ScanService


class SignupBody(BaseModel):
    full_name: str
    email: str
    password: str
    confirm_password: Optional[str] = None
    organization: str = ""
    role: str = "Security Engineer"
    remember_me: bool = False


class LoginBody(BaseModel):
    email: str
    password: str
    remember_me: bool = False


class ProfileUpdateBody(BaseModel):
    full_name: Optional[str] = None
    organization: Optional[str] = None
    role: Optional[str] = None
    theme_preference: Optional[str] = None


class PasswordChangeBody(BaseModel):
    current_password: str
    new_password: str
    confirm_password: Optional[str] = None


def _extract_token(request: Request) -> Optional[str]:
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        return cookie_token
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return None


def _set_session_cookie(response: Response, token: str, ttl_seconds: int, remember_me: bool) -> None:
    kwargs: dict = {
        "key": SESSION_COOKIE_NAME,
        "value": token,
        "httponly": True,
        "samesite": "lax",
        "path": "/",
        "secure": False,
    }
    if remember_me:
        kwargs["max_age"] = ttl_seconds
    response.set_cookie(**kwargs)


def create_app(service: Optional[ScanService] = None) -> FastAPI:
    svc = service or ScanService()
    application = FastAPI(
        title="Multi-Agentic Dependency Security API",
        version="0.2.0",
        description="Authenticated API wrapper over the five-agent dependency verification pipeline.",
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    @application.exception_handler(InputValidationError)
    async def _validation_handler(request: Request, exc: InputValidationError):
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @application.exception_handler(AuthValidationError)
    async def _auth_validation_handler(request: Request, exc: AuthValidationError):
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @application.exception_handler(AuthenticationError)
    async def _auth_error_handler(request: Request, exc: AuthenticationError):
        return JSONResponse(status_code=401, content={"detail": str(exc)})

    @application.exception_handler(ForbiddenError)
    async def _forbidden_handler(request: Request, exc: ForbiddenError):
        return JSONResponse(status_code=403, content={"detail": str(exc)})

    @application.exception_handler(ConflictError)
    async def _conflict_handler(request: Request, exc: ConflictError):
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @application.exception_handler(Exception)
    async def _unhandled_handler(request: Request, exc: Exception):
        return JSONResponse(status_code=500, content={"detail": "An unexpected server error occurred."})

    def _require_user(request: Request) -> dict:
        token = _extract_token(request)
        return svc.authenticate_session(token)

    # ------------------------------------------------------------------ public

    @application.get("/api/health")
    def get_health():
        return svc.health_info()

    # ------------------------------------------------------------------ authentication

    @application.post("/api/auth/signup")
    def signup(body: SignupBody):
        res = svc.signup(
            full_name=body.full_name,
            email=body.email,
            password=body.password,
            confirm_password=body.confirm_password,
            organization=body.organization,
            role=body.role,
            remember_me=body.remember_me,
        )
        payload = {
            "user": res["user"],
            "adopted_legacy_scans": res["adopted_legacy_scans"],
            "session_expires_at": res["session_expires_at"],
        }
        resp = JSONResponse(status_code=201, content=payload)
        _set_session_cookie(resp, res["_raw_token"], res["_ttl_seconds"], res["_remember_me"])
        return resp

    @application.post("/api/auth/login")
    def login(body: LoginBody):
        res = svc.login(email=body.email, password=body.password, remember_me=body.remember_me)
        payload = {
            "user": res["user"],
            "session_expires_at": res["session_expires_at"],
        }
        resp = JSONResponse(status_code=200, content=payload)
        _set_session_cookie(resp, res["_raw_token"], res["_ttl_seconds"], res["_remember_me"])
        return resp

    @application.post("/api/auth/logout")
    def logout(request: Request):
        token = _extract_token(request)
        svc.logout(token)
        resp = JSONResponse(status_code=200, content={"status": "logged_out"})
        resp.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return resp

    @application.get("/api/auth/me")
    def get_me(user: dict = Depends(_require_user)):
        return {"user": user}

    @application.patch("/api/auth/profile")
    @application.put("/api/auth/profile")
    def update_profile(body: ProfileUpdateBody, user: dict = Depends(_require_user)):
        updated = svc.update_profile(
            user["user_id"],
            full_name=body.full_name,
            organization=body.organization,
            role=body.role,
            theme_preference=body.theme_preference,
        )
        return {"user": updated}

    @application.post("/api/auth/password")
    def change_password(body: PasswordChangeBody, user: dict = Depends(_require_user)):
        svc.change_password(
            user["user_id"],
            current_password=body.current_password,
            new_password=body.new_password,
            confirm_password=body.confirm_password,
        )
        return {"status": "password_updated"}

    # ------------------------------------------------------------------ protected scans

    @application.get("/api/scans")
    def list_scans(
        limit: int = 50,
        status: Optional[str] = None,
        variant: Optional[str] = None,
        registry_mode: Optional[str] = None,
        search: Optional[str] = None,
        user: dict = Depends(_require_user),
    ):
        return svc.list_scans_and_stats(
            user_id=user["user_id"],
            limit=limit,
            status=status,
            variant=variant,
            registry_mode=registry_mode,
            search=search,
        )

    @application.post("/api/scans")
    async def create_scan(
        files: list[UploadFile] = File(default=[]),
        project_name: Optional[str] = Form(default=None),
        text: Optional[str] = Form(default=None),
        git_url: Optional[str] = Form(default=None),
        variant: str = Form(default="R0"),
        registry_mode: str = Form(default="snapshot"),
        evidence_cutoff: Optional[str] = Form(default=None),
        wait: bool = Form(default=False),
        user: dict = Depends(_require_user),
    ):
        uploaded: list[tuple[str, bytes]] = []
        for f in files:
            if not f.filename:
                continue
            data = await f.read()
            uploaded.append((f.filename, data))
        result = svc.submit_scan(
            user_id=user["user_id"],
            project_name=project_name,
            uploaded_files=uploaded or None,
            pasted_text=text,
            git_url=git_url,
            variant=variant,
            registry_mode=registry_mode,
            evidence_cutoff=evidence_cutoff,
            verifier_enabled=True,
            wait=wait,
        )
        return result

    @application.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str, user: dict = Depends(_require_user)):
        detail = svc.get_scan_detail(scan_id, user_id=user["user_id"])
        if detail is None:
            raise HTTPException(status_code=404, detail="Scan not found.")
        return detail

    @application.delete("/api/scans/{scan_id}")
    def delete_scan(scan_id: str, user: dict = Depends(_require_user)):
        deleted = svc.delete_scan(scan_id, user_id=user["user_id"])
        if not deleted:
            raise HTTPException(status_code=404, detail="Scan not found.")
        return {"status": "deleted", "scan_id": scan_id}

    @application.get("/api/scans/{scan_id}/export")
    def export_scan(scan_id: str, user: dict = Depends(_require_user)):
        detail = svc.get_scan_detail(scan_id, user_id=user["user_id"])
        if detail is None:
            raise HTTPException(status_code=404, detail="Scan not found.")
        report = svc.export_report(scan_id, user_id=user["user_id"])
        if report is None:
            raise HTTPException(status_code=409, detail="Report is not available for this scan.")
        payload = json.dumps(report, indent=2, ensure_ascii=False)
        filename = f"security-report-{scan_id}.json"
        return Response(
            content=payload,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    return application


_default_app: Optional[FastAPI] = None


def __getattr__(name: str):
    """Create the default ``app`` only when it is first asked for (``uvicorn ...api.app:app``).

    Importing this module, for example in tests, must not build a ScanService: that would load the evidence
    store and create ``runtime/scans.db`` in the repository.
    """
    global _default_app
    if name == "app":
        if _default_app is None:
            _default_app = create_app()
        return _default_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
