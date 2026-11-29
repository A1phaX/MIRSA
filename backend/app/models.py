"""Request bodies. Pydantic checks types and lengths before our code runs,
so bad input becomes a clear 422 error instead of a crash or a bad database row."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["Low", "Medium", "High", "Critical"]
AlertStatus = Literal["Open", "Investigating", "Resolved"]
Outcome = Literal[
    "Confirmed threat - contained",
    "Confirmed threat - fully remediated",
    "False positive",
    "Authorized or expected activity",
]
Short = Field(min_length=1, max_length=200)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=200)
    otp: str | None = Field(default=None, max_length=12)   # six-digit code, only for accounts with two-step sign-in on


class OtpIn(BaseModel):
    code: str = Field(min_length=6, max_length=12)


class OtpDisable(BaseModel):
    password: str = Field(max_length=200)
    code: str = Field(min_length=6, max_length=12)


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    password: str = Field(min_length=10, max_length=200)
    role: Literal["viewer", "analyst", "admin"] = "analyst"


class CompanyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    contact: str = Field(default="", max_length=120)
    plan: Literal["Standard", "Professional", "Enterprise"] = "Standard"
    notes: str = Field(default="", max_length=400)
    # Optional: choose the first client login yourself. Left empty, MIRSA generates one.
    username: str | None = Field(default=None, min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    password: str | None = Field(default=None, min_length=10, max_length=200)


class CompanyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=80)
    status: Literal["Onboarding", "Active", "Suspended"] | None = None
    contact: str | None = Field(default=None, max_length=120)
    plan: Literal["Standard", "Professional", "Enterprise"] | None = None
    notes: str | None = Field(default=None, max_length=400)


class ClientUserCreate(BaseModel):
    username: str | None = Field(default=None, min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    password: str | None = Field(default=None, min_length=10, max_length=200)
    display_name: str = Field(default="", max_length=80)


class PasswordChange(BaseModel):
    current_password: str = Field(max_length=200)
    new_password: str = Field(min_length=10, max_length=200)


class EventIn(BaseModel):
    title: str = Short
    severity: Severity
    category: str = Field(default="General", max_length=60)
    source: str = Short
    target: str = Short
    description: str = Field(default="", max_length=500)
    timestamp: datetime | None = None   # defaults to "now" on the server


class EventBatch(BaseModel):
    events: list[EventIn] = Field(min_length=1, max_length=500)


class AssetIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    type: str = Field(default="Server", max_length=40)
    ip: str = Field(default="", max_length=45)
    status: Literal["Online", "Degraded", "Offline"] = "Online"


class AgentCreate(BaseModel):
    name: str = Field(min_length=2, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    company_id: int = Field(default=0, ge=0)   # 0 = the platform's own systems


class RuleIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    event_title: str = Short
    threshold: int = Field(ge=1, le=1000)
    window_sec: int = Field(ge=5, le=86400)
    group_by: Literal["source", "target", "none"] = "source"
    severity: Severity = "High"
    enabled: bool = True


class RuleToggle(BaseModel):
    enabled: bool


class AlertUpdate(BaseModel):
    status: AlertStatus
    outcome: Outcome | None = None
    notes: str = Field(default="", max_length=400)


class IncidentCreate(BaseModel):
    alert_id: int
    title: str | None = Field(default=None, max_length=200)


class IncidentUpdate(BaseModel):
    status: AlertStatus | None = None
    assignee: str | None = Field(default=None, max_length=64)
    outcome: Outcome | None = None
    notes: str = Field(default="", max_length=400)


class NoteIn(BaseModel):
    text: str = Field(min_length=1, max_length=200)


class BlockIn(BaseModel):
    ip: str = Field(min_length=7, max_length=15)
