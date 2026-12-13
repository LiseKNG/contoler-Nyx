import hashlib, os, re
from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
import jwt
from dotenv import load_dotenv
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import create_engine, text, String, Integer, DateTime, ForeignKey, Text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session
from sqlalchemy.pool import NullPool

load_dotenv()
SECRET = os.getenv("JWT_SECRET", "")
if len(SECRET) < 32 or SECRET.startswith("CHANGE-ME"):
    raise RuntimeError("JWT_SECRET manquant ou trop faible (32 caractères aléatoires minimum).")
ALGORITHM = "HS256"
ISSUER = "nyx-controle"
TOKEN_MINUTES = int(os.getenv("ACCESS_TOKEN_MINUTES", "720"))

def database_url(raw: str) -> str:
    for prefix in ("postgres://", "postgresql://"):
        if raw.startswith(prefix):
            return "postgresql+psycopg://" + raw[len(prefix):]
    if raw.startswith("postgresql+psycopg://"):
        return raw
    raise RuntimeError("DATABASE_URL doit être une URL PostgreSQL.")

# NullPool : adapté au serverless. prepare_threshold=None : compatible avec les poolers (PgBouncer).
engine = create_engine(database_url(os.getenv("DATABASE_URL", "")), poolclass=NullPool,
                       connect_args={"prepare_threshold": None, "connect_timeout": 10})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

class Base(DeclarativeBase): pass

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class CheckRecord(Base):
    __tablename__ = "checks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    phone: Mapped[str] = mapped_column(String(20))
    result: Mapped[str] = mapped_column(String(80), default="À vérifier dans WhatsApp")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class ReportRecord(Base):
    __tablename__ = "reports"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    phone: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(String(80))
    details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    confirmed: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class AuthAttempt(Base):
    __tablename__ = "auth_attempts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key: Mapped[str] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

_schema_ready = False

def init_schema():
    """Crée les tables manquantes une fois par instance, sous verrou PostgreSQL."""
    global _schema_ready
    if _schema_ready: return
    with engine.begin() as c:
        c.execute(text("SELECT pg_advisory_xact_lock(7420261)"))
        Base.metadata.create_all(c)
    _schema_ready = True

oauth2 = OAuth2PasswordBearer(tokenUrl="/api/auth/login")
app = FastAPI(title="Nyx Controle API", version="1.1.0", docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)
# Même domaine en production : CORS ne sert que si le frontend est hébergé ailleurs.
origins = [o.strip().rstrip("/") for o in os.getenv("FRONTEND_ORIGIN", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"])

@app.middleware("http")
async def no_store(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response

def db():
    init_schema()
    s = SessionLocal()
    try: yield s
    finally: s.close()

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(12)).decode()

def verify_password(password: str, hashed: str) -> bool:
    try: return bcrypt.checkpw(password.encode(), hashed.encode())
    except ValueError: return False

DUMMY_HASH = hash_password("nyx-dummy-password")

def rate_key(request: Request, scope: str) -> str:
    # x-forwarded-for est réécrit par Vercel.
    ip = request.headers.get("x-forwarded-for", "").split(",")[0].strip() or (request.client.host if request.client else "")
    return hashlib.sha256(f"{scope}|{ip}".encode()).hexdigest()

def limit(s: Session, key: str, maximum: int, record: bool = True):
    since = datetime.now(timezone.utc) - timedelta(minutes=15)
    s.query(AuthAttempt).filter(AuthAttempt.created_at < since).delete()
    if s.query(AuthAttempt).filter_by(key=key).count() >= maximum:
        s.commit()
        raise HTTPException(status_code=429, detail="Trop de tentatives. Réessayez dans 15 minutes.")
    if record: s.add(AuthAttempt(key=key))
    s.commit()

def token_for(user_id: int):
    exp = datetime.now(timezone.utc) + timedelta(minutes=TOKEN_MINUTES)
    return jwt.encode({"sub": str(user_id), "exp": exp, "iat": datetime.now(timezone.utc), "iss": ISSUER}, SECRET, algorithm=ALGORITHM)

def current_user(token: str = Depends(oauth2), s: Session = Depends(db)):
    try:
        payload = jwt.decode(token, SECRET, algorithms=[ALGORITHM], issuer=ISSUER, options={"require": ["sub", "exp", "iat", "iss"]})
        uid = int(payload["sub"])
    except (jwt.InvalidTokenError, ValueError, KeyError):
        raise HTTPException(status_code=401, detail="Session invalide ou expirée")
    user = s.get(User, uid)
    if not user: raise HTTPException(status_code=401, detail="Utilisateur introuvable")
    return user

def normalize_phone(raw: str):
    value = re.sub(r"[\s().-]", "", raw)
    if value.startswith("00"): value = "+" + value[2:]
    if not re.fullmatch(r"\+[1-9]\d{7,14}", value):
        raise HTTPException(status_code=422, detail="Utilisez le format international, par exemple +2376XXXXXXXX.")
    return value

class Credentials(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=72)

    @field_validator("password")
    @classmethod
    def bcrypt_limit(cls, v: str):
        if len(v.encode()) > 72: raise ValueError("Mot de passe trop long (72 octets maximum).")
        return v

class CheckIn(BaseModel):
    phone: str = Field(min_length=8, max_length=30)

class ReportIn(BaseModel):
    phone: str = Field(min_length=8, max_length=30)
    reason: str = Field(pattern="^(spam|fraud|harassment|impersonation|other)$")
    details: str = Field(default="", max_length=1500)
    confirmed: bool = False

@app.get("/api/health")
def health(s: Session = Depends(db)):
    s.execute(text("SELECT 1"))
    return {"status": "ok", "service": "Nyx Controle", "database": "ok"}

@app.post("/api/auth/register")
def register(data: Credentials, request: Request, s: Session = Depends(db)):
    limit(s, rate_key(request, "register"), 10)
    email = data.email.lower()
    if s.query(User).filter_by(email=email).first():
        raise HTTPException(status_code=409, detail="Cette adresse email possède déjà un compte.")
    user = User(email=email, password_hash=hash_password(data.password))
    try:
        s.add(user); s.commit(); s.refresh(user)
    except IntegrityError:
        s.rollback()
        raise HTTPException(status_code=409, detail="Cette adresse email possède déjà un compte.")
    return {"access_token": token_for(user.id), "token_type": "bearer", "email": user.email}

@app.post("/api/auth/login")
def login(data: Credentials, request: Request, s: Session = Depends(db)):
    email = data.email.lower()
    key = rate_key(request, "login|" + email)
    limit(s, key, 8, record=False)
    user = s.query(User).filter_by(email=email).first()
    valid = verify_password(data.password, user.password_hash if user else DUMMY_HASH)
    if not user or not valid:
        s.add(AuthAttempt(key=key)); s.commit()
        raise HTTPException(status_code=401, detail="Email ou mot de passe incorrect.")
    return {"access_token": token_for(user.id), "token_type": "bearer", "email": user.email}

@app.get("/api/me")
def me(user: User = Depends(current_user)):
    return {"id": user.id, "email": user.email, "created_at": user.created_at.isoformat()}

@app.post("/api/checks")
def create_check(data: CheckIn, user: User = Depends(current_user), s: Session = Depends(db)):
    phone = normalize_phone(data.phone)
    record = CheckRecord(user_id=user.id, phone=phone)
    s.add(record); s.commit(); s.refresh(record)
    # Existence / ban status cannot be authoritatively determined by a public WhatsApp API.
    return {"id": record.id, "phone": phone, "status": record.result,
            "message": "Format valide. Ouvrez WhatsApp pour vérifier manuellement si le compte est accessible.",
            "whatsapp_url": "https://wa.me/" + phone[1:], "created_at": record.created_at.isoformat()}

@app.get("/api/checks")
def checks(user: User = Depends(current_user), s: Session = Depends(db)):
    rows = s.query(CheckRecord).filter_by(user_id=user.id).order_by(CheckRecord.id.desc()).limit(100).all()
    return [{"id": r.id, "phone": r.phone, "status": r.result, "created_at": r.created_at.isoformat()} for r in rows]

@app.post("/api/reports")
def create_report(data: ReportIn, user: User = Depends(current_user), s: Session = Depends(db)):
    if not data.confirmed:
        raise HTTPException(status_code=400, detail="La confirmation explicite est obligatoire.")
    phone = normalize_phone(data.phone)
    report = ReportRecord(user_id=user.id, phone=phone, reason=data.reason, details=data.details.strip(), confirmed=True)
    s.add(report); s.commit(); s.refresh(report)
    return {"id": report.id, "phone": phone, "status": "Dossier préparé — transmission manuelle requise",
            "next_step": "Ouvrez WhatsApp et utilisez son option officielle de signalement si le motif est fondé.",
            "created_at": report.created_at.isoformat()}

@app.get("/api/reports")
def reports(user: User = Depends(current_user), s: Session = Depends(db)):
    rows = s.query(ReportRecord).filter_by(user_id=user.id).order_by(ReportRecord.id.desc()).limit(100).all()
    return [{"id": r.id, "phone": r.phone, "reason": r.reason, "status": "Préparé — non transmis", "created_at": r.created_at.isoformat()} for r in rows]
