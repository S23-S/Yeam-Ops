import os
from pathlib import Path

from sqlalchemy import Boolean, ForeignKey, String, create_engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    relationship,
    sessionmaker,
)

DB_PATH = Path(os.environ.get("YEAM_DB") or Path(__file__).parent / "yeam.db")   # tests point this elsewhere
engine = create_engine(
    f"sqlite:///{DB_PATH}", connect_args={"check_same_thread": False}
)
SessionLocal = sessionmaker(bind=engine, autoflush=False)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    totp_secret: Mapped[str | None] = mapped_column(String(255), nullable=True)    # "enc:" + Fernet token
    totp_pending: Mapped[str | None] = mapped_column(String(255), nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    clients: Mapped[list["UserClient"]] = relationship(
        cascade="all, delete-orphan"
    )


class UserClient(Base):
    __tablename__ = "user_clients"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    client_name: Mapped[str] = mapped_column(String(40), primary_key=True)


def init_db():
    Base.metadata.create_all(engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


from sqlalchemy import BigInteger, Float


class TelegramLink(Base):
    __tablename__ = "telegram_links"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    chat_id: Mapped[int] = mapped_column(BigInteger)


class LinkCode(Base):
    __tablename__ = "link_codes"

    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    expires: Mapped[float] = mapped_column(Float)


class KV(Base):
    __tablename__ = "kv"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(255))


class LookupResult(Base):
    __tablename__ = "lookup_results"

    request_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    client: Mapped[str] = mapped_column(String(40))
    ip: Mapped[str] = mapped_column(String(45))
    requested_by: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(10))
    created: Mapped[float] = mapped_column(Float)
    score: Mapped[int | None] = mapped_column(nullable=True)
    country: Mapped[str | None] = mapped_column(String(2), nullable=True)
    reports: Mapped[int | None] = mapped_column(nullable=True)


class LookupDetail(Base):
    __tablename__ = "lookup_details"

    request_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    isp: Mapped[str | None] = mapped_column(String(120), nullable=True)
    usage_type: Mapped[str | None] = mapped_column(String(60), nullable=True)
    domain: Mapped[str | None] = mapped_column(String(120), nullable=True)
    reporters: Mapped[int | None] = mapped_column(nullable=True)
    last_reported: Mapped[str | None] = mapped_column(String(40), nullable=True)
    is_tor: Mapped[bool | None] = mapped_column(nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[float] = mapped_column(Float)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(40))
    target: Mapped[str] = mapped_column(String(64))
    detail: Mapped[str] = mapped_column(String(300))


class ApprovedAgent(Base):
    __tablename__ = "approved_agents"

    agent_id: Mapped[str] = mapped_column(String(10), primary_key=True)
    client: Mapped[str] = mapped_column(String(40), primary_key=True)
    approved_by: Mapped[str] = mapped_column(String(64))
    ts: Mapped[float] = mapped_column(Float)


class ClientProfile(Base):
    __tablename__ = "client_profiles"

    client: Mapped[str] = mapped_column(String(40), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(80))
    created_by: Mapped[str] = mapped_column(String(64))
    ts: Mapped[float] = mapped_column(Float)


# ---- SOC: IP reputation cache, triage, suppressions, cases ----
from sqlalchemy import Text


class IpReputation(Base):
    """Latest AbuseIPDB verdict per IP (filled by the Shuffle callback)."""
    __tablename__ = "ip_reputation"

    ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    score: Mapped[int] = mapped_column()
    country: Mapped[str | None] = mapped_column(String(2), nullable=True)
    reports: Mapped[int | None] = mapped_column(nullable=True)
    isp: Mapped[str | None] = mapped_column(String(120), nullable=True)
    usage_type: Mapped[str | None] = mapped_column(String(60), nullable=True)
    domain: Mapped[str | None] = mapped_column(String(120), nullable=True)
    is_tor: Mapped[bool | None] = mapped_column(nullable=True)
    last_reported: Mapped[str | None] = mapped_column(String(40), nullable=True)
    checked_at: Mapped[float] = mapped_column(Float)


class AlertState(Base):
    """Analyst decision on one Wazuh alert: ack, fp (false positive) or escalated."""
    __tablename__ = "alert_state"

    alert_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    client: Mapped[str] = mapped_column(String(40), index=True)
    status: Mapped[str] = mapped_column(String(12))
    actor: Mapped[str] = mapped_column(String(64))
    ts: Mapped[float] = mapped_column(Float)
    note: Mapped[str | None] = mapped_column(String(300), nullable=True)
    case_id: Mapped[int | None] = mapped_column(nullable=True)


class Suppression(Base):
    """Hide alerts matching rule (+ optional agent / source IP) for a client."""
    __tablename__ = "suppressions"

    id: Mapped[int] = mapped_column(primary_key=True)
    client: Mapped[str] = mapped_column(String(40), index=True)
    rule_id: Mapped[str] = mapped_column(String(12))
    agent: Mapped[str | None] = mapped_column(String(64), nullable=True)
    src_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    reason: Mapped[str] = mapped_column(String(200))
    created_by: Mapped[str] = mapped_column(String(64))
    created: Mapped[float] = mapped_column(Float)
    expires: Mapped[float | None] = mapped_column(Float, nullable=True)


class Case(Base):
    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(primary_key=True)
    client: Mapped[str] = mapped_column(String(40), index=True)
    title: Mapped[str] = mapped_column(String(160))
    severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(16), index=True)
    assignee: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created: Mapped[float] = mapped_column(Float)
    updated: Mapped[float] = mapped_column(Float)
    acked: Mapped[float | None] = mapped_column(Float, nullable=True)
    resolved: Mapped[float | None] = mapped_column(Float, nullable=True)
    rule_key: Mapped[str | None] = mapped_column(String(40), nullable=True)      # detection rule that opened it
    group_key: Mapped[str | None] = mapped_column(String(200), nullable=True, index=True)
    reason: Mapped[str | None] = mapped_column(String(400), nullable=True)
    action_state: Mapped[str | None] = mapped_column(String(12), nullable=True)   # recommended | done | failed
    action_detail: Mapped[str | None] = mapped_column(String(300), nullable=True)
    action_until: Mapped[float | None] = mapped_column(Float, nullable=True)


class CaseAlert(Base):
    __tablename__ = "case_alerts"

    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), primary_key=True)
    alert_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    snapshot: Mapped[str] = mapped_column(Text)  # JSON of the alert when it was linked


class CaseEvent(Base):
    __tablename__ = "case_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    ts: Mapped[float] = mapped_column(Float)
    actor: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(12))  # created, note, status, assign, severity, link
    text: Mapped[str] = mapped_column(String(2000))


class AutomationRule(Base):
    """Settings for one detection rule (defaults live in detect.py)."""
    __tablename__ = "automation_rules"

    key: Mapped[str] = mapped_column(String(40), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    severity: Mapped[str] = mapped_column(String(10))
    params: Mapped[str] = mapped_column(Text, default="{}")


class IpBlock(Base):
    """A firewall block pushed to an agent through Wazuh active response."""
    __tablename__ = "ip_blocks"

    id: Mapped[int] = mapped_column(primary_key=True)
    ip: Mapped[str] = mapped_column(String(45), index=True)
    agent_id: Mapped[str] = mapped_column(String(10))
    agent: Mapped[str] = mapped_column(String(64))
    client: Mapped[str] = mapped_column(String(40), index=True)
    case_id: Mapped[int | None] = mapped_column(nullable=True)
    command: Mapped[str] = mapped_column(String(40))
    actor: Mapped[str] = mapped_column(String(64))
    ts: Mapped[float] = mapped_column(Float)
    until: Mapped[float] = mapped_column(Float)


class IntelIoc(Base):
    """An indicator from a threat-intel feed (IP, domain or file hash)."""
    __tablename__ = "intel_iocs"

    value: Mapped[str] = mapped_column(String(128), primary_key=True)   # lower-case
    kind: Mapped[str] = mapped_column(String(8))                        # ip | domain | hash
    source: Mapped[str] = mapped_column(String(40))
    label: Mapped[str | None] = mapped_column(String(120), nullable=True)
    first_seen: Mapped[float] = mapped_column(Float)
    last_seen: Mapped[float] = mapped_column(Float, index=True)


def migrate():
    """Add columns that create_all() cannot add to tables that already exist."""
    from sqlalchemy import text
    with engine.begin() as c:
        have = {r[1] for r in c.execute(text("PRAGMA table_info(cases)"))}
        for col, ddl in (("rule_key", "VARCHAR(40)"), ("group_key", "VARCHAR(200)"), ("reason", "VARCHAR(400)"),
                         ("action_state", "VARCHAR(12)"), ("action_detail", "VARCHAR(300)"), ("action_until", "FLOAT")):
            if have and col not in have:
                c.execute(text(f"ALTER TABLE cases ADD COLUMN {col} {ddl}"))
        c.execute(text("CREATE INDEX IF NOT EXISTS ix_cases_group_key ON cases (group_key)"))
        have = {r[1] for r in c.execute(text("PRAGMA table_info(users)"))}
        for col, ddl in (("totp_secret", "VARCHAR(64)"), ("totp_pending", "VARCHAR(64)"),
                         ("totp_enabled", "BOOLEAN NOT NULL DEFAULT 0")):
            if have and col not in have:
                c.execute(text(f"ALTER TABLE users ADD COLUMN {col} {ddl}"))


if "_init_db_base" not in globals():
    _init_db_base = init_db


def init_db():
    """Create tables, then migrate. (Redefines init_db above.)"""
    _init_db_base()
    migrate()
