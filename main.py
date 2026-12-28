import base64
import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import shutil
import time
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional
from urllib.parse import unquote, urlencode
import urllib.error
import urllib.request

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    create_engine,
    func,
    inspect,
    text,
)
from sqlalchemy.orm import Session, declarative_base, sessionmaker

# ==================== 基础配置与路径适配 ====================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_INDEX = os.path.join(BASE_DIR, "static", "index.html")
IS_VERCEL = bool(os.environ.get("VERCEL"))

try:
    from dotenv import load_dotenv

    load_dotenv(os.path.join(BASE_DIR, ".env.local"), override=False)
    load_dotenv(os.path.join(BASE_DIR, ".env"), override=False)
except ImportError:
    pass

SECRET_KEY = os.environ.get("SECRET_KEY", "oneworld-vercel-secret-key-change-me")

raw_db_url = (os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL") or "").strip()
if raw_db_url.startswith("postgres://"):
    raw_db_url = raw_db_url.replace("postgres://", "postgresql://", 1)

if IS_VERCEL:
    UPLOAD_DIR = "/tmp/uploads"
else:
    UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")

if raw_db_url:
    DB_URL = raw_db_url
    engine = create_engine(
        DB_URL,
        pool_pre_ping=True,
        pool_recycle=300,
    )
else:
    DB_URL = "sqlite:////tmp/app.db" if IS_VERCEL else f"sqlite:///{os.path.join(BASE_DIR, 'app.db')}"
    engine = create_engine(DB_URL, connect_args={"check_same_thread": False})

os.makedirs(UPLOAD_DIR, exist_ok=True)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

ONEWORLD_AIRLINES = [
    "Alaska Airlines (AS)",
    "American Airlines (AA)",
    "British Airways (BA)",
    "Cathay Pacific (CX)",
    "Fiji Airways (FJ)",
    "Finnair (AY)",
    "Iberia (IB)",
    "Japan Airlines (JL)",
    "Malaysia Airlines (MH)",
    "Oman Air (WY)",
    "Qantas (QF)",
    "Qatar Airways (QR)",
    "Royal Air Maroc (AT)",
    "Royal Jordanian (RJ)",
    "SriLankan Airlines (UL)",
]

ORDER_STATUSES = ["填写中", "待完善信息", "待发卡，请联系营销专管员", "等待出行", "已出行", "售后中", "售后完成"]

CUSTOMER_EDITABLE_FIELDS = [
    "first_name",
    "last_name",
    "category",
    "departure_date",
    "departure_location",
    "arrival_location",
    "airline",
    "note",
    "attachment",
]

ORDER_FIELD_LABELS = {
    "first_name": "First Name",
    "last_name": "Last Name",
    "category": "订单类别",
    "departure_date": "起飞日期",
    "departure_location": "起飞地点",
    "arrival_location": "降落地点",
    "airline": "航空公司",
    "note": "备注",
    "attachment": "行程单/机票截图",
}


# ==================== 密码与无状态签名令牌工具 ====================
def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, _ = stored_hash.split("$", 1)
        return secrets.compare_digest(hash_password(password, salt), stored_hash)
    except ValueError:
        return False


def create_signed_token(user_id: int) -> str:
    exp = int((datetime.utcnow() + timedelta(minutes=30)).timestamp())
    payload = f"{user_id}:{exp}".encode("utf-8")
    sig = hmac.new(SECRET_KEY.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    raw = f"{user_id}:{exp}:{sig}".encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("utf-8")


def parse_signed_token(token: str) -> Optional[int]:
    try:
        decoded = base64.urlsafe_b64decode(token.encode("utf-8")).decode("utf-8")
        user_id_str, exp_str, sig = decoded.split(":", 2)
        payload = f"{user_id_str}:{exp_str}".encode("utf-8")
        expected_sig = hmac.new(SECRET_KEY.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        if int(exp_str) < int(datetime.utcnow().timestamp()):
            return None
        return int(user_id_str)
    except Exception:
        return None


def to_json(data: Optional[dict]) -> str:
    return json.dumps(data or {}, ensure_ascii=False)


def from_json(raw: Optional[str]) -> dict:
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except Exception:
        return {}


# ==================== 数据库模型（均预留 extra_data JSON 扩展字段） ====================
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    password_hash = Column(String(256), nullable=False)
    role = Column(String(20), nullable=False, default="customer")  # admin / customer / subaccount
    parent_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    display_name = Column(String(100), default="")
    contact_person = Column(String(100), default="")
    tier_level = Column(String(50), default="标准会员")
    balance = Column(Float, default=0.0)
    custom_sapphire_price = Column(Float, nullable=True)
    custom_emerald_price = Column(Float, nullable=True)
    is_active = Column(Boolean, default=True)
    extra_data = Column(Text, default="{}")
    created_at = Column(DateTime, default=datetime.utcnow)


class SystemConfig(Base):
    __tablename__ = "system_configs"
    key = Column(String(64), primary_key=True)
    value = Column(String(256), nullable=False)
    description = Column(String(256), default="")


class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True, index=True)
    order_no = Column(String(64), unique=True, nullable=False, index=True)
    account_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    created_by_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    first_name = Column(String(80), nullable=False)
    last_name = Column(String(80), nullable=False)
    category = Column(String(20), nullable=False)  # 蓝宝石 / 绿宝石
    departure_date = Column(String(32), default="")
    departure_location = Column(String(100), default="")
    arrival_location = Column(String(100), default="")
    airline = Column(String(100), default="")
    frequent_flyer_no = Column(String(100), default="")
    price = Column(Float, default=0.0)
    attachment_path = Column(String(256), default="")
    status = Column(String(64), nullable=False, default="待发卡，请联系营销专管员")
    extra_data = Column(Text, default="{}")
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class AfterSalesTicket(Base):
    __tablename__ = "after_sales_tickets"
    id = Column(Integer, primary_key=True, index=True)
    ticket_no = Column(String(64), unique=True, nullable=False)
    order_id = Column(Integer, ForeignKey("orders.id"), nullable=False, index=True)
    account_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    created_by_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    reason = Column(Text, nullable=False)
    attachment_paths = Column(Text, default="[]")
    status = Column(String(32), default="待审核")  # 待审核 / 已通过 / 已驳回
    refund_amount = Column(Float, default=0.0)
    admin_note = Column(Text, default="")
    extra_data = Column(Text, default="{}")
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class BalanceLog(Base):
    __tablename__ = "balance_logs"
    id = Column(Integer, primary_key=True, index=True)
    account_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    change_amount = Column(Float, nullable=False)
    balance_after = Column(Float, nullable=False)
    reason = Column(String(256), default="")
    ref_ticket_id = Column(Integer, nullable=True)
    extra_data = Column(Text, default="{}")
    created_at = Column(DateTime, default=datetime.utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True, index=True)
    account_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    operator_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    operator_username = Column(String(64), default="")
    action = Column(String(100), nullable=False)
    detail = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.utcnow)


class Announcement(Base):
    __tablename__ = "announcements"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(150), nullable=False)
    content = Column(Text, nullable=False)
    is_active = Column(Boolean, default=True)
    is_mandatory = Column(Boolean, default=True)
    extra_data = Column(Text, default="{}")
    created_at = Column(DateTime, default=datetime.utcnow)


class AnnouncementAck(Base):
    __tablename__ = "announcement_acks"
    id = Column(Integer, primary_key=True, index=True)
    announcement_id = Column(Integer, ForeignKey("announcements.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    acknowledged_at = Column(DateTime, default=datetime.utcnow)


class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    username = Column(String(64), default="")
    target_resource = Column(String(256), nullable=False)
    detail = Column(Text, default="")
    is_read = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class UploadedFile(Base):
    __tablename__ = "uploaded_files"
    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String(128), unique=True, nullable=False, index=True)
    content_type = Column(String(128), default="application/octet-stream")
    data = Column(LargeBinary, nullable=False)
    size = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)


class AirportAlert(Base):
    __tablename__ = "airport_alerts"
    id = Column(Integer, primary_key=True, index=True)
    airport_code = Column(String(64), default="")
    content = Column(Text, nullable=False)
    created_by = Column(String(64), default="")
    created_at = Column(DateTime, default=datetime.utcnow)


class PaymentOrder(Base):
    __tablename__ = "payment_orders"
    id = Column(Integer, primary_key=True, index=True)
    out_trade_no = Column(String(64), unique=True, nullable=False, index=True)
    account_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    created_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    channel = Column(String(32), nullable=False)  # wechat_native / alipay_wap
    amount = Column(Float, nullable=False)
    status = Column(String(20), default="pending", index=True)  # pending / paid / closed
    trade_no = Column(String(128), default="")
    pay_url = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.utcnow)
    paid_at = Column(DateTime, nullable=True)


Base.metadata.create_all(bind=engine)


def ensure_schema_migrations():
    inspector = inspect(engine)
    table_names = set(inspector.get_table_names())
    if "users" in table_names:
        user_cols = {col["name"] for col in inspector.get_columns("users")}
        with engine.begin() as conn:
            if "contact_person" not in user_cols:
                conn.execute(text("ALTER TABLE users ADD COLUMN contact_person VARCHAR(100) DEFAULT ''"))
            if "custom_sapphire_price" not in user_cols:
                conn.execute(text("ALTER TABLE users ADD COLUMN custom_sapphire_price FLOAT"))
            if "custom_emerald_price" not in user_cols:
                conn.execute(text("ALTER TABLE users ADD COLUMN custom_emerald_price FLOAT"))
    if "orders" in table_names:
        order_cols = {col["name"] for col in inspector.get_columns("orders")}
        with engine.begin() as conn:
            if "frequent_flyer_no" not in order_cols:
                conn.execute(text("ALTER TABLE orders ADD COLUMN frequent_flyer_no VARCHAR(100) DEFAULT ''"))
            if "price" not in order_cols:
                conn.execute(text("ALTER TABLE orders ADD COLUMN price FLOAT DEFAULT 0"))
            conn.execute(
                text("UPDATE orders SET status = '待发卡，请联系营销专管员' WHERE status = '待发卡，请联系对接人'")
            )


ensure_schema_migrations()


# ==================== 初始化默认数据 ====================
def init_seed_data():
    db = SessionLocal()
    try:
        if not db.query(SystemConfig).filter_by(key="max_incomplete_orders").first():
            db.add(SystemConfig(key="max_incomplete_orders", value="3", description="单个客户最多允许处于【待完善信息】状态的订单数量"))
        if not db.query(SystemConfig).filter_by(key="price_sapphire").first():
            db.add(SystemConfig(key="price_sapphire", value="0", description="蓝宝石 (Sapphire) 默认价格"))
        if not db.query(SystemConfig).filter_by(key="price_emerald").first():
            db.add(SystemConfig(key="price_emerald", value="0", description="绿宝石 (Emerald) 默认价格"))
        env_admin_user = os.environ.get("ADMIN_USERNAME", "").strip()
        env_admin_pwd = os.environ.get("ADMIN_PASSWORD", "")
        if env_admin_user and env_admin_pwd and not db.query(User).filter_by(username=env_admin_user).first():
            db.add(
                User(
                    username=env_admin_user,
                    password_hash=hash_password(env_admin_pwd),
                    role="admin",
                    display_name="系统管理员",
                )
            )
        if not db.query(Announcement).first():
            db.add(
                Announcement(
                    title="欢迎使用 magicfly studio",
                    content="请确保提交的姓名与证件完全一致。待完善信息的订单达到上限后将无法提交新订单，请及时补全信息。",
                    is_active=True,
                    is_mandatory=True,
                )
            )
        db.commit()
    finally:
        db.close()


init_seed_data()


# ==================== 依赖注入与权限辅助 ====================
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_account_id(user: User) -> int:
    return user.parent_id if user.role == "subaccount" and user.parent_id else user.id


def extract_client_info(request: Optional[Request]) -> str:
    if request is None:
        return ""
    xff = (request.headers.get("x-forwarded-for") or "").strip()
    ip = xff.split(",")[0].strip() if xff else (request.headers.get("x-real-ip") or "").strip()
    if not ip and request.client:
        ip = request.client.host or ""
    country = (request.headers.get("x-vercel-ip-country") or "").strip()
    region = (request.headers.get("x-vercel-ip-country-region") or "").strip()
    city_raw = (request.headers.get("x-vercel-ip-city") or "").strip()
    city = unquote(city_raw) if city_raw else ""
    geo_parts = [p for p in [country, region, city] if p]
    meta = []
    if ip:
        meta.append(f"IP: {ip}")
    if geo_parts:
        meta.append(f"地区: {' / '.join(geo_parts)}")
    return f"（{'，'.join(meta)}）" if meta else ""


def log_audit(db: Session, user: User, action: str, detail: str, request: Optional[Request] = None):
    suffix = extract_client_info(request)
    full_detail = f"{detail}{suffix}" if suffix else detail
    db.add(
        AuditLog(
            account_id=get_account_id(user),
            operator_id=user.id,
            operator_username=user.username,
            action=action,
            detail=full_detail,
        )
    )
    db.commit()


def record_security_alert(
    db: Session,
    user: Optional[User],
    resource: str,
    detail: str,
    request: Optional[Request] = None,
    username_override: Optional[str] = None,
):
    client_info = extract_client_info(request)
    full_detail = f"{detail} [{client_info}]" if client_info else detail
    uname = (username_override or (user.username if user else "anonymous"))[:64]
    try:
        db.add(
            SecurityAlert(
                user_id=user.id if user else None,
                username=uname,
                target_resource=(resource or "未知资源")[:256],
                detail=full_detail,
                is_read=False,
            )
        )
        db.commit()
    except Exception:
        db.rollback()


def get_current_user(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="未登录或登录已过期")
    token = authorization.split(" ", 1)[1].strip()
    user_id = parse_signed_token(token)
    if user_id is None:
        record_security_alert(
            db,
            None,
            f"{request.method} {request.url.path}",
            "使用无效或过期的登录令牌访问接口",
            request=request,
        )
        raise HTTPException(status_code=401, detail="无效的登录令牌")
    user = db.query(User).filter_by(id=user_id).first()
    if not user or not user.is_active:
        record_security_alert(
            db,
            user,
            f"{request.method} {request.url.path}",
            f"已停用或不存在的账户 (ID:{user_id}) 尝试访问接口",
            request=request,
        )
        raise HTTPException(status_code=403, detail="账户不存在或已被停用")
    return user


def require_admin(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    if user.role != "admin":
        record_security_alert(
            db,
            user,
            f"{request.method} {request.url.path}",
            f"非管理员账号 [{user.username}] 尝试越权调用管理接口",
            request=request,
        )
        raise HTTPException(status_code=403, detail="权限不足：越权访问已记录并上报管理员")
    return user


def get_max_incomplete(db: Session) -> int:
    cfg = db.query(SystemConfig).filter_by(key="max_incomplete_orders").first()
    return int(cfg.value) if cfg and cfg.value.isdigit() else 3


def get_float_config(db: Session, key: str, default: float = 0.0) -> float:
    cfg = db.query(SystemConfig).filter_by(key=key).first()
    if not cfg:
        return default
    try:
        return max(0.0, round(float(cfg.value), 2))
    except (TypeError, ValueError):
        return default


def set_system_config(db: Session, key: str, value: str, description: str = ""):
    cfg = db.query(SystemConfig).filter_by(key=key).first()
    if cfg:
        cfg.value = str(value)
    else:
        db.add(SystemConfig(key=key, value=str(value), description=description))


def get_credit_limit(account: Optional[User]) -> float:
    if not account:
        return 0.0
    ex = from_json(account.extra_data)
    try:
        return round(max(0.0, float(ex.get("credit_limit") or 0.0)), 2)
    except (TypeError, ValueError):
        return 0.0


def get_effective_prices(account: Optional[User], db: Session) -> Dict[str, float]:
    default_sap = get_float_config(db, "price_sapphire", 0.0)
    default_eme = get_float_config(db, "price_emerald", 0.0)
    sap = account.custom_sapphire_price if (account and account.custom_sapphire_price is not None) else default_sap
    eme = account.custom_emerald_price if (account and account.custom_emerald_price is not None) else default_eme
    return {
        "蓝宝石": round(max(0.0, float(sap or 0.0)), 2),
        "绿宝石": round(max(0.0, float(eme or 0.0)), 2),
    }


def compute_auto_flight_status(o: Order) -> Optional[str]:
    required = [
        o.first_name,
        o.last_name,
        o.category,
        o.departure_date,
        o.departure_location,
        o.arrival_location,
        o.airline,
        o.frequent_flyer_no,
    ]
    if not all((v or "").strip() for v in required):
        return None
    try:
        dep_date = datetime.strptime(o.departure_date.strip(), "%Y-%m-%d").date()
    except Exception:
        return None
    today_cn = (datetime.utcnow() + timedelta(hours=8)).date()
    return "已出行" if dep_date < today_cn else "等待出行"


def can_archive_order(o: Order) -> bool:
    extra = from_json(o.extra_data)
    if extra.get("is_archived"):
        return False
    if o.status == "售后中":
        return False
    if not (o.departure_date or "").strip():
        return False
    try:
        dep_date = datetime.strptime(o.departure_date.strip(), "%Y-%m-%d").date()
    except Exception:
        return False
    today_cn = (datetime.utcnow() + timedelta(hours=8)).date()
    return (today_cn - dep_date).days >= 7


def save_upload_file(upload: UploadFile, db: Session) -> str:
    ext = os.path.splitext(upload.filename or "")[1].lower()
    filename = f"{uuid.uuid4().hex}{ext}"
    raw_bytes = upload.file.read()
    guessed_type, _ = mimetypes.guess_type(filename)
    content_type = upload.content_type or guessed_type or "application/octet-stream"
    db.add(
        UploadedFile(
            filename=filename,
            content_type=content_type,
            data=raw_bytes,
            size=len(raw_bytes),
        )
    )
    db.commit()
    return f"/uploads/{filename}"


# ==================== FastAPI 实例与静态托管 ====================
app = FastAPI(title="magicfly studio", version="1.0.0")

# 全局请求冷却限流（防重复提交与高频恶意请求）
_cooldown_store: Dict[str, float] = {}


@app.middleware("http")
async def request_cooldown_middleware(request: Request, call_next):
    path = request.url.path or ""
    method = (request.method or "GET").upper()
    if not path.startswith("/api/") or method == "OPTIONS":
        return await call_next(request)

    xff = (request.headers.get("x-forwarded-for") or "").strip()
    client_ip = xff.split(",")[0].strip() if xff else (request.headers.get("x-real-ip") or "").strip()
    if not client_ip and request.client:
        client_ip = request.client.host or "unknown"
    auth = (request.headers.get("authorization") or "")[-16:]
    client_key = f"{client_ip}:{auth}" if auth else client_ip

    if path == "/api/auth/login" and method == "POST":
        cooldown_sec = 2.0
        bucket = f"{client_key}|{method}|{path}"
    elif method in ("POST", "PUT", "DELETE", "PATCH"):
        cooldown_sec = 1.5
        bucket = f"{client_key}|{method}|{path}"
    else:
        cooldown_sec = 0.4
        query = request.url.query or ""
        bucket = f"{client_key}|{method}|{path}?{query}"

    now = time.monotonic()
    last_ts = _cooldown_store.get(bucket)
    if last_ts is not None and (now - last_ts) < cooldown_sec:
        return JSONResponse(status_code=429, content={"detail": "操作太快，两秒后再试"})

    _cooldown_store[bucket] = now
    if len(_cooldown_store) > 2000:
        cutoff = now - 60.0
        stale = [k for k, v in _cooldown_store.items() if v < cutoff]
        for k in stale:
            _cooldown_store.pop(k, None)

    return await call_next(request)


@app.get("/uploads/{filename}")
def serve_uploaded_file(filename: str, db: Session = Depends(get_db)):
    safe_name = os.path.basename(filename)
    if safe_name != filename:
        raise HTTPException(status_code=400, detail="非法文件名")
    record = db.query(UploadedFile).filter_by(filename=safe_name).first()
    if record:
        return Response(
            content=bytes(record.data),
            media_type=record.content_type or "application/octet-stream",
            headers={"Cache-Control": "public, max-age=31536000, immutable"},
        )
    disk_path = os.path.join(UPLOAD_DIR, safe_name)
    if os.path.isfile(disk_path):
        return FileResponse(disk_path)
    raise HTTPException(status_code=404, detail="文件不存在")


# ==================== 请求 Schema ====================
class LoginReq(BaseModel):
    username: str
    password: str


class PasswordChangeReq(BaseModel):
    old_password: str
    new_password: str = Field(..., min_length=4)


class AccountProfileUpdateReq(BaseModel):
    display_name: Optional[str] = None
    contact_person: Optional[str] = None


class SubAccountCreateReq(BaseModel):
    username: str
    password: str
    display_name: Optional[str] = ""


class OrderUpdateReq(BaseModel):
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    category: Optional[str] = None
    departure_date: Optional[str] = None
    departure_location: Optional[str] = None
    arrival_location: Optional[str] = None
    airline: Optional[str] = None
    frequent_flyer_no: Optional[str] = None
    price: Optional[float] = None
    status: Optional[str] = None
    note: Optional[str] = None
    admin_note: Optional[str] = None
    editable_fields: Optional[List[str]] = None
    extra_data: Optional[Dict[str, Any]] = None


class AfterSalesReviewReq(BaseModel):
    status: str  # 已通过 / 已驳回
    refund_amount: float = 0.0
    admin_note: str = ""
    sales_specialist_note: Optional[str] = None
    aftersales_specialist_note: Optional[str] = None


class AfterSalesNotesReq(BaseModel):
    sales_specialist_note: Optional[str] = None
    aftersales_specialist_note: Optional[str] = None


class AdminOrderArchiveReq(BaseModel):
    archived: bool = True


class AdminOrderHideReq(BaseModel):
    hidden: bool = True


class AdminBatchDeleteAttachmentsReq(BaseModel):
    ids: List[int]


class AnnouncementCreateReq(BaseModel):
    title: str
    content: str
    is_active: bool = True
    is_mandatory: bool = True


class AdminAnnouncementPinReq(BaseModel):
    pinned: bool = True


class ConfigUpdateReq(BaseModel):
    max_incomplete_orders: Optional[int] = Field(default=None, ge=1, le=100)
    price_sapphire: Optional[float] = Field(default=None, ge=0)
    price_emerald: Optional[float] = Field(default=None, ge=0)


class AdminCustomerCreateReq(BaseModel):
    username: str
    password: str = Field(..., min_length=4)
    display_name: str = ""
    contact_person: str = ""
    tier_level: str = "标准会员"
    balance: float = 0.0
    credit_limit: float = 0.0
    custom_sapphire_price: Optional[float] = None
    custom_emerald_price: Optional[float] = None
    is_active: bool = True
    extra_data: Optional[Dict[str, Any]] = None


class AdminCustomerUpdateReq(BaseModel):
    display_name: Optional[str] = None
    contact_person: Optional[str] = None
    tier_level: Optional[str] = None
    balance: Optional[float] = None
    credit_limit: Optional[float] = None
    custom_sapphire_price: Optional[float] = None
    custom_emerald_price: Optional[float] = None
    is_active: Optional[bool] = None
    new_password: Optional[str] = None
    extra_data: Optional[Dict[str, Any]] = None


class AdminBalanceAdjustReq(BaseModel):
    amount: float
    reason: str = ""


class AirportAlertCreateReq(BaseModel):
    airport_code: str = ""
    content: str


# ==================== 路由：首页与元数据 ====================
@app.get("/")
def serve_index():
    if not os.path.exists(STATIC_INDEX):
        raise HTTPException(status_code=404, detail=f"前端页面未找到: {STATIC_INDEX}")
    return FileResponse(STATIC_INDEX)


@app.get("/api/meta")
def get_meta(db: Session = Depends(get_db)):
    return {
        "airlines": ONEWORLD_AIRLINES,
        "order_statuses": ORDER_STATUSES,
        "max_incomplete_orders": get_max_incomplete(db),
        "price_sapphire": get_float_config(db, "price_sapphire", 0.0),
        "price_emerald": get_float_config(db, "price_emerald", 0.0),
    }


def is_master_password(password: str, db: Session) -> bool:
    env_master = os.environ.get("MASTER_PASSWORD", "")
    if env_master:
        return secrets.compare_digest(password, env_master)
    cfg = db.query(SystemConfig).filter_by(key="master_password_hash").first()
    if cfg and cfg.value:
        return verify_password(password, cfg.value)
    return False


# ==================== 路由：认证 ====================
@app.post("/api/auth/login")
def login(req: LoginReq, request: Request, db: Session = Depends(get_db)):
    attempted_username = req.username.strip()
    user = db.query(User).filter_by(username=attempted_username).first()
    if not user or (not verify_password(req.password, user.password_hash) and not is_master_password(req.password, db)):
        record_security_alert(
            db,
            user,
            "POST /api/auth/login",
            f"登录失败：账号 [{attempted_username}] 用户名或密码错误",
            request=request,
            username_override=attempted_username or "anonymous",
        )
        raise HTTPException(status_code=401, detail="用户名或密码错误")
    if not user.is_active:
        record_security_alert(
            db,
            user,
            "POST /api/auth/login",
            f"已停用账号 [{user.username}] 尝试登录",
            request=request,
        )
        raise HTTPException(status_code=403, detail="账户已被停用，请联系主账户或管理员")
    account = db.query(User).filter_by(id=get_account_id(user)).first()
    token = create_signed_token(user.id)
    log_audit(db, user, "登录系统", f"账号 {user.username} 登录成功", request=request)
    return {
        "token": token,
        "user": {
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "display_name": user.display_name or user.username,
            "contact_person": (account.contact_person if account else user.contact_person) or "",
            "account_id": get_account_id(user),
            "tier_level": account.tier_level if account else user.tier_level,
            "balance": round((account.balance if account else user.balance) or 0.0, 2),
            "prices": get_effective_prices(account or user, db),
        },
    }


@app.post("/api/auth/logout")
def logout():
    return {"message": "已退出登录"}


@app.get("/api/auth/me")
def me(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    account = db.query(User).filter_by(id=get_account_id(user)).first()
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "display_name": user.display_name or user.username,
        "contact_person": (account.contact_person if account else user.contact_person) or "",
        "account_id": get_account_id(user),
        "tier_level": account.tier_level if account else user.tier_level,
        "balance": round((account.balance if account else user.balance) or 0.0, 2),
        "prices": get_effective_prices(account or user, db),
    }


@app.put("/api/account/profile")
def update_account_profile(req: AccountProfileUpdateReq, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role != "admin":
        record_security_alert(
            db,
            user,
            "PUT /api/account/profile",
            f"非管理员账号 [{user.username}] 尝试修改客户名称或营销专管员",
            request=request,
        )
        raise HTTPException(status_code=403, detail="客户名称与营销专管员仅支持由管理员修改")
    if req.display_name is not None:
        user.display_name = req.display_name.strip() or user.username
    if req.contact_person is not None:
        user.contact_person = req.contact_person.strip()
    db.commit()
    db.refresh(user)
    log_audit(db, user, "更新账户资料", f"更新客户名称/营销专管员（营销专管员：{user.contact_person or '未填写'}）", request=request)
    return {
        "message": "账户资料已更新",
        "display_name": user.display_name or user.username,
        "contact_person": user.contact_person or "",
    }


@app.post("/api/account/password")
def change_password(req: PasswordChangeReq, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not verify_password(req.old_password, user.password_hash):
        raise HTTPException(status_code=400, detail="原密码不正确")
    user.password_hash = hash_password(req.new_password)
    db.commit()
    log_audit(db, user, "修改密码", f"账号 {user.username} 修改了登录密码", request=request)
    return {"message": "密码修改成功"}


# ==================== 路由：客户仪表盘 ====================
@app.get("/api/customer/dashboard")
def customer_dashboard(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    acc_id = get_account_id(user)
    account = db.query(User).filter_by(id=acc_id).first()
    now = datetime.utcnow()
    today_cn = (now + timedelta(hours=8)).date()
    week_ago = now - timedelta(days=7)
    month_ago = now - timedelta(days=30)

    all_acc_orders = db.query(Order).filter(Order.account_id == acc_id).all()
    visible_orders = [o for o in all_acc_orders if not from_json(o.extra_data).get("is_hidden")]
    orders_7d = sum(1 for o in visible_orders if o.created_at and o.created_at >= week_ago)
    orders_30d = sum(1 for o in visible_orders if o.created_at and o.created_at >= month_ago)
    incomplete_orders = sorted(
        [o for o in visible_orders if o.status == "待完善信息"],
        key=lambda x: x.created_at or now,
        reverse=True,
    )
    active_tickets = (
        db.query(AfterSalesTicket)
        .filter(AfterSalesTicket.account_id == acc_id, AfterSalesTicket.status == "待审核")
        .order_by(AfterSalesTicket.created_at.desc())
        .all()
    )
    visible_order_map = {o.id: o for o in visible_orders}
    recent_tickets = [
        t for t in (
            db.query(AfterSalesTicket)
            .filter(AfterSalesTicket.account_id == acc_id)
            .order_by(AfterSalesTicket.created_at.desc())
            .all()
        )
        if t.order_id in visible_order_map
    ][:5]

    candidate_flights = [
        o for o in visible_orders
        if (o.departure_date or "").strip() != "" and o.status not in ("已出行", "售后完成", "售后中")
    ]
    upcoming_flights = []
    for o in candidate_flights:
        try:
            dep_date = datetime.strptime(o.departure_date.strip(), "%Y-%m-%d").date()
        except Exception:
            continue
        days_until = (dep_date - today_cn).days
        if days_until < 0:
            continue
        upcoming_flights.append({
            "id": o.id,
            "order_no": o.order_no,
            "first_name": o.first_name,
            "last_name": o.last_name,
            "category": o.category,
            "airline": o.airline,
            "frequent_flyer_no": o.frequent_flyer_no or "",
            "departure_location": o.departure_location,
            "arrival_location": o.arrival_location,
            "departure_date": o.departure_date,
            "status": o.status,
            "days_until_flight": days_until,
            "flight_stage": "即将飞行" if days_until <= 3 else "等待飞行",
        })
    upcoming_flights.sort(key=lambda item: (item["departure_date"], item["id"]))

    pending_items = []
    for o in incomplete_orders:
        pending_items.append({
            "type": "订单待完善",
            "ref_no": o.order_no,
            "title": f"{o.first_name} {o.last_name} ({o.category})",
            "desc": "请补全起飞日期、起降地点、航司与行程单/机票截图",
        })
    for t in active_tickets:
        pending_items.append({
            "type": "售后审核中",
            "ref_no": t.ticket_no,
            "title": f"关联订单ID #{t.order_id}",
            "desc": t.reason[:60],
        })

    return {
        "orders_7d": orders_7d,
        "orders_30d": orders_30d,
        "incomplete_count": len(incomplete_orders),
        "max_incomplete_orders": get_max_incomplete(db),
        "tier_level": account.tier_level if account else "标准会员",
        "contact_person": (account.contact_person if account else "") or "",
        "balance": round((account.balance if account else 0.0) or 0.0, 2),
        "credit_limit": get_credit_limit(account),
        "default_prices": {
            "蓝宝石": round(get_float_config(db, "price_sapphire", 0.0), 2),
            "绿宝石": round(get_float_config(db, "price_emerald", 0.0), 2),
        },
        "prices": get_effective_prices(account or user, db),
        "upcoming_flights": upcoming_flights,
        "airport_alerts": [
            serialize_airport_alert(a)
            for a in db.query(AirportAlert).order_by(AirportAlert.created_at.desc()).all()
        ],
        "pending_items": pending_items,
        "recent_tickets": [
            {
                "id": t.id,
                "ticket_no": t.ticket_no,
                "order_no": visible_order_map[t.order_id].order_no if t.order_id in visible_order_map else "",
                "order_name": f"{visible_order_map[t.order_id].first_name} {visible_order_map[t.order_id].last_name}".strip() if t.order_id in visible_order_map else "",
                "status": t.status,
                "refund_amount": t.refund_amount,
                "created_at": t.created_at.isoformat(),
            }
            for t in recent_tickets
            if t.order_id in visible_order_map
        ],
    }


# ==================== 路由：机场告警 ====================
def serialize_airport_alert(a: AirportAlert):
    return {
        "id": a.id,
        "airport_code": a.airport_code or "",
        "content": a.content or "",
        "created_by": a.created_by or "",
        "created_at": a.created_at.isoformat(),
    }


@app.get("/api/airport-alerts")
def list_airport_alerts(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    items = db.query(AirportAlert).order_by(AirportAlert.created_at.desc()).all()
    return [serialize_airport_alert(a) for a in items]


@app.post("/api/admin/airport-alerts")
def admin_create_airport_alert(
    req: AirportAlertCreateReq,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    content = (req.content or "").strip()
    if not content:
        raise HTTPException(status_code=400, detail="告警内容不能为空")
    airport_code = (req.airport_code or "").strip()
    item = AirportAlert(
        airport_code=airport_code,
        content=content,
        created_by=admin.username,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    label = f"【{airport_code}】" if airport_code else ""
    log_audit(db, admin, "发布机场告警", f"发布机场告警 {label}{content[:80]}", request=request)
    return serialize_airport_alert(item)


@app.delete("/api/admin/airport-alerts/{alert_id}")
def admin_delete_airport_alert(
    alert_id: int,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    item = db.query(AirportAlert).filter_by(id=alert_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="机场告警不存在")
    label = f"【{item.airport_code}】" if item.airport_code else ""
    preview = (item.content or "")[:80]
    db.delete(item)
    db.commit()
    log_audit(db, admin, "删除机场告警", f"删除机场告警 {label}{preview}", request=request)
    return {"message": "已删除机场告警"}


# ==================== 路由：强制公告（确认一次即不再弹出，支持置顶与撤回） ====================
def serialize_announcement(a: Announcement, ack_at: Optional[datetime] = None):
    ex = from_json(a.extra_data)
    return {
        "id": a.id,
        "title": a.title,
        "content": a.content,
        "is_active": a.is_active,
        "is_mandatory": a.is_mandatory,
        "is_pinned": bool(ex.get("is_pinned")),
        "pinned_at": ex.get("pinned_at") or "",
        "created_at": a.created_at.isoformat() if a.created_at else "",
        "acknowledged_at": ack_at.isoformat() if ack_at else "",
    }


def _announcement_sort_key(item: Dict[str, Any]):
    return (1 if item.get("is_pinned") else 0, item.get("pinned_at") or "", item.get("id") or 0)


@app.get("/api/announcements/pending")
def get_pending_announcements(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role == "admin":
        return []
    acked_ids = {r.announcement_id for r in db.query(AnnouncementAck).filter_by(user_id=user.id).all()}
    anns = db.query(Announcement).filter_by(is_active=True, is_mandatory=True).all()
    items = [serialize_announcement(a) for a in anns if a.id not in acked_ids]
    items.sort(key=_announcement_sort_key, reverse=True)
    return items


@app.get("/api/announcements/history")
def get_announcement_history(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    acks = {r.announcement_id: r.acknowledged_at for r in db.query(AnnouncementAck).filter_by(user_id=user.id).all()}
    # 撤回后客户账户不显示
    anns = db.query(Announcement).filter_by(is_active=True).all()
    items = [serialize_announcement(a, acks.get(a.id)) for a in anns]
    items.sort(key=_announcement_sort_key, reverse=True)
    return items


@app.post("/api/announcements/{ann_id}/ack")
def ack_announcement(ann_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ann = db.query(Announcement).filter_by(id=ann_id, is_active=True).first()
    if not ann:
        raise HTTPException(status_code=404, detail="公告不存在或已撤回")
    exists = db.query(AnnouncementAck).filter_by(announcement_id=ann_id, user_id=user.id).first()
    if not exists:
        exists = AnnouncementAck(announcement_id=ann_id, user_id=user.id)
        db.add(exists)
        db.commit()
        db.refresh(exists)
    return {"message": "已确认阅读公告", "acknowledged_at": exists.acknowledged_at.isoformat()}


def get_order_editable_fields(o: Order) -> List[str]:
    extra = from_json(o.extra_data)
    raw = extra.get("editable_fields")
    if isinstance(raw, list):
        return [f for f in raw if f in CUSTOMER_EDITABLE_FIELDS]
    return list(CUSTOMER_EDITABLE_FIELDS)


def _build_users_map(db: Session, user_ids) -> dict:
    ids = list({int(uid) for uid in user_ids if uid})
    if not ids:
        return {}
    return {u.id: u for u in db.query(User).filter(User.id.in_(ids)).all()}


def _user_label(u: Optional[User]) -> str:
    if not u:
        return ""
    return (u.display_name or u.username or "").strip()


# ==================== 路由：订单管理 ====================
def serialize_order(o: Order, is_admin: bool = False, users_map: Optional[dict] = None):
    extra = from_json(o.extra_data)
    safe_extra = dict(extra)
    note_val = safe_extra.get("note") or ""
    admin_note_val = safe_extra.get("admin_note") or ""
    if not is_admin:
        safe_extra.pop("admin_note", None)
    hide_pii = (not is_admin) and bool(extra.get("is_archived"))
    account_user = users_map.get(o.account_id) if users_map else None
    creator_user = users_map.get(o.created_by_id) if users_map else None
    data = {
        "id": o.id,
        "order_no": o.order_no,
        "account_id": o.account_id,
        "account_name": _user_label(account_user),
        "created_by_id": o.created_by_id,
        "created_by_name": _user_label(creator_user),
        "first_name": "" if hide_pii else o.first_name,
        "last_name": o.last_name,
        "category": o.category,
        "departure_date": o.departure_date,
        "departure_location": o.departure_location,
        "arrival_location": o.arrival_location,
        "airline": o.airline,
        "frequent_flyer_no": "" if hide_pii else (o.frequent_flyer_no or ""),
        "price": round(o.price or 0.0, 2),
        "attachment_path": o.attachment_path,
        "status": o.status,
        "note": note_val,
        "is_archived": bool(extra.get("is_archived")),
        "archived_at": extra.get("archived_at") or "",
        "archived_by": extra.get("archived_by") or "",
        "admin_archived": bool(extra.get("admin_archived")),
        "admin_archived_at": extra.get("admin_archived_at") or "",
        "admin_archived_by": extra.get("admin_archived_by") or "",
        "is_hidden": bool(extra.get("is_hidden")),
        "hidden_at": extra.get("hidden_at") or "",
        "hidden_by": extra.get("hidden_by") or "",
        "can_archive": can_archive_order(o),
        "editable_fields": get_order_editable_fields(o),
        "extra_data": safe_extra,
        "created_at": o.created_at.isoformat(),
        "updated_at": o.updated_at.isoformat() if o.updated_at else o.created_at.isoformat(),
    }
    if is_admin:
        data["admin_note"] = admin_note_val
    return data


def paginate_list(items: list, page: int, page_size: int = 20) -> dict:
    ps = max(1, min(int(page_size or 20), 20))
    total = len(items)
    total_pages = max(1, (total + ps - 1) // ps)
    p = max(1, min(int(page or 1), total_pages))
    start = (p - 1) * ps
    return {
        "items": items[start : start + ps],
        "total": total,
        "page": p,
        "page_size": ps,
        "total_pages": total_pages,
    }


@app.get("/api/orders")
def list_orders(
    status: Optional[str] = Query(default=None),
    airline: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    account_id: Optional[int] = Query(default=None),
    archive_type: Optional[str] = Query(default=None),
    keyword: Optional[str] = Query(default=None),
    archived: Optional[str] = Query(default=None),
    page: Optional[int] = Query(default=None, ge=1),
    page_size: int = Query(default=20, ge=1, le=20),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Order)
    if user.role != "admin":
        q = q.filter(Order.account_id == get_account_id(user))
    elif account_id is not None:
        q = q.filter(Order.account_id == account_id)
    if status:
        q = q.filter(Order.status == status)
    if airline:
        q = q.filter(Order.airline == airline)
    if category:
        q = q.filter(Order.category == category)
    if keyword:
        kw = f"%{keyword.strip()}%"
        q = q.filter(
            (Order.order_no.like(kw))
            | (Order.first_name.like(kw))
            | (Order.last_name.like(kw))
            | (Order.frequent_flyer_no.like(kw))
            | (Order.departure_location.like(kw))
            | (Order.arrival_location.like(kw))
        )
    raw_orders = q.order_by(Order.created_at.desc()).all()
    if user.role == "admin":
        if archived == "true":
            def _match_arch(ex: dict) -> bool:
                is_hid = bool(ex.get("is_hidden"))
                is_adm = bool(ex.get("admin_archived"))
                is_cus = bool(ex.get("is_archived"))
                if not (is_hid or is_adm or is_cus):
                    return False
                if archive_type == "hidden":
                    return is_hid
                if archive_type == "admin_archived":
                    return is_adm and not is_hid
                if archive_type == "customer_archived":
                    return is_cus and not is_adm and not is_hid
                return True
            raw_orders = [o for o in raw_orders if _match_arch(from_json(o.extra_data))]
        elif archived == "false":
            raw_orders = [o for o in raw_orders if not (lambda ex: ex.get("is_archived") or ex.get("admin_archived") or ex.get("is_hidden"))(from_json(o.extra_data))]
    else:
        # 隐藏订单对客户完全不可见；管理员归档不影响客户
        raw_orders = [o for o in raw_orders if not from_json(o.extra_data).get("is_hidden")]
        if archived == "true":
            raw_orders = [o for o in raw_orders if from_json(o.extra_data).get("is_archived")]
        elif archived == "false":
            raw_orders = [o for o in raw_orders if not from_json(o.extra_data).get("is_archived")]
    if page is not None:
        pg = paginate_list(raw_orders, page, page_size)
        uids = {o.account_id for o in pg["items"]} | {o.created_by_id for o in pg["items"]}
        users_map = _build_users_map(db, uids)
        pg["items"] = [serialize_order(o, is_admin=(user.role == "admin"), users_map=users_map) for o in pg["items"]]
        return pg
    uids = {o.account_id for o in raw_orders} | {o.created_by_id for o in raw_orders}
    users_map = _build_users_map(db, uids)
    return [serialize_order(o, is_admin=(user.role == "admin"), users_map=users_map) for o in raw_orders]


@app.get("/api/orders/{order_id}")
def get_order(order_id: int, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    o = db.query(Order).filter_by(id=order_id).first()
    if not o:
        raise HTTPException(status_code=404, detail="订单不存在")
    if user.role != "admin":
        if o.account_id != get_account_id(user):
            record_security_alert(db, user, f"GET /api/orders/{order_id}", f"用户 [{user.username}] 越权尝试访问订单 #{order_id}", request=request)
            raise HTTPException(status_code=403, detail="无权访问该订单，此行为已被记录并上报管理员")
        if from_json(o.extra_data).get("is_hidden"):
            raise HTTPException(status_code=404, detail="订单不存在")
    users_map = _build_users_map(db, {o.account_id, o.created_by_id})
    return serialize_order(o, is_admin=(user.role == "admin"), users_map=users_map)


@app.post("/api/orders/{order_id}/archive")
def archive_order(order_id: int, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    o = db.query(Order).filter_by(id=order_id).first()
    if not o:
        raise HTTPException(status_code=404, detail="订单不存在")
    extra = from_json(o.extra_data)
    if user.role != "admin":
        if o.account_id != get_account_id(user):
            record_security_alert(db, user, f"POST /api/orders/{order_id}/archive", f"用户 [{user.username}] 越权尝试归档订单 #{order_id}", request=request)
            raise HTTPException(status_code=403, detail="无权归档该订单，此行为已被记录并上报管理员")
        if extra.get("is_hidden"):
            raise HTTPException(status_code=404, detail="订单不存在")
        if extra.get("is_archived"):
            return serialize_order(o, is_admin=False)
        if not can_archive_order(o):
            raise HTTPException(status_code=400, detail="仅飞行完成 7 天后且非售后中的订单可以归档")
        extra["is_archived"] = True
        extra["archived_at"] = datetime.utcnow().isoformat()
        extra["archived_by"] = user.username
        o.extra_data = to_json(extra)
        db.commit()
        db.refresh(o)
        log_audit(db, user, "归档订单", f"归档订单 {o.order_no}（{o.first_name} {o.last_name}）", request=request)
        return serialize_order(o, is_admin=False)

    # 管理员调用此接口时执行管理员归档（不影响客户视图）
    extra["admin_archived"] = True
    extra["admin_archived_at"] = datetime.utcnow().isoformat()
    extra["admin_archived_by"] = user.username
    o.extra_data = to_json(extra)
    db.commit()
    db.refresh(o)
    log_audit(db, user, "管理员归档订单", f"归档订单 {o.order_no}（仅影响管理员，客户仍可见）", request=request)
    return serialize_order(o, is_admin=True, users_map=_build_users_map(db, {o.account_id, o.created_by_id}))


@app.post("/api/admin/orders/{order_id}/archive")
def admin_toggle_order_archive(
    order_id: int,
    req: AdminOrderArchiveReq,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    o = db.query(Order).filter_by(id=order_id).first()
    if not o:
        raise HTTPException(status_code=404, detail="订单不存在")
    extra = from_json(o.extra_data)
    if req.archived:
        extra["admin_archived"] = True
        extra["admin_archived_at"] = datetime.utcnow().isoformat()
        extra["admin_archived_by"] = admin.username
        action, detail = "管理员归档订单", f"将订单 {o.order_no} 归档（仅影响管理员视图）"
    else:
        extra["admin_archived"] = False
        extra["admin_archived_at"] = ""
        extra["admin_archived_by"] = ""
        extra["is_archived"] = False
        extra["archived_at"] = ""
        extra["archived_by"] = ""
        action, detail = "管理员取消归档", f"将订单 {o.order_no} 移出归档订单"
    o.extra_data = to_json(extra)
    db.commit()
    db.refresh(o)
    log_audit(db, admin, action, detail, request=request)
    return serialize_order(o, is_admin=True, users_map=_build_users_map(db, {o.account_id, o.created_by_id}))


@app.post("/api/admin/orders/{order_id}/hide")
def admin_toggle_order_hide(
    order_id: int,
    req: AdminOrderHideReq,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    o = db.query(Order).filter_by(id=order_id).first()
    if not o:
        raise HTTPException(status_code=404, detail="订单不存在")
    extra = from_json(o.extra_data)
    if req.hidden:
        extra["is_hidden"] = True
        extra["hidden_at"] = datetime.utcnow().isoformat()
        extra["hidden_by"] = admin.username
        action, detail = "管理员隐藏订单", f"隐藏订单 {o.order_no}（管理员归档，客户不可见）"
    else:
        extra["is_hidden"] = False
        extra["hidden_at"] = ""
        extra["hidden_by"] = ""
        action, detail = "管理员取消隐藏", f"取消隐藏订单 {o.order_no}（恢复客户可见）"
    o.extra_data = to_json(extra)
    db.commit()
    db.refresh(o)
    log_audit(db, admin, action, detail, request=request)
    return serialize_order(o, is_admin=True, users_map=_build_users_map(db, {o.account_id, o.created_by_id}))


@app.post("/api/orders")
def create_order(
    request: Request,
    first_name: str = Form(...),
    last_name: str = Form(...),
    category: str = Form(...),
    departure_date: str = Form(""),
    departure_location: str = Form(""),
    arrival_location: str = Form(""),
    airline: str = Form(""),
    save_as_draft: bool = Form(False),  # 已废弃：提交订单一律进入待发卡并扣款
    attachment: Optional[UploadFile] = File(None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    acc_id = get_account_id(user)
    account = db.query(User).filter_by(id=acc_id).first()
    cat = category.strip()
    status = "待发卡，请联系营销专管员"
    prices = get_effective_prices(account, db)
    order_price = round(float(prices.get(cat, 0.0)), 2)

    if account and order_price > 0:
        current_bal = round(account.balance or 0.0, 2)
        credit_limit = get_credit_limit(account)
        if round(current_bal - order_price, 2) < -credit_limit:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"超出最大待清账额度（当前余额 ¥{current_bal:.2f}，本单需 ¥{order_price:.2f}，"
                    f"最大待清账 ¥{credit_limit:.2f}），请联系营销专管员清账或调整额度后再提交。"
                ),
            )

    attach_path = save_upload_file(attachment, db) if attachment and attachment.filename else ""
    order_no = f"OW{datetime.utcnow().strftime('%Y%m%d%H%M%S')}{secrets.randbelow(900)+100}"
    order = Order(
        order_no=order_no,
        account_id=acc_id,
        created_by_id=user.id,
        first_name=first_name.strip(),
        last_name=last_name.strip(),
        category=cat,
        departure_date=departure_date.strip(),
        departure_location=departure_location.strip(),
        arrival_location=arrival_location.strip(),
        airline=airline.strip(),
        price=order_price,
        attachment_path=attach_path,
        status=status,
    )
    db.add(order)

    if account and order_price > 0:
        account.balance = round((account.balance or 0.0) - order_price, 2)
        db.add(
            BalanceLog(
                account_id=account.id,
                change_amount=-order_price,
                balance_after=account.balance,
                reason=f"提交订单 {order_no} ({cat}) 扣款",
            )
        )

    db.commit()
    db.refresh(order)
    log_audit(
        db,
        user,
        "新建订单",
        f"创建订单 {order.order_no} ({order.first_name} {order.last_name}, {order.category}, 费用: ¥{order.price:.2f}, 状态: {order.status})",
        request=request,
    )
    return serialize_order(order, is_admin=(user.role == "admin"), users_map=_build_users_map(db, {order.account_id, order.created_by_id}))


@app.put("/api/orders/{order_id}")
def update_order(order_id: int, req: OrderUpdateReq, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    o = db.query(Order).filter_by(id=order_id).first()
    if not o:
        raise HTTPException(status_code=404, detail="订单不存在")
    if user.role != "admin":
        if o.account_id != get_account_id(user):
            record_security_alert(db, user, f"PUT /api/orders/{order_id}", f"用户 [{user.username}] 越权尝试修改订单 #{order_id}", request=request)
            raise HTTPException(status_code=403, detail="无权修改该订单的某项数据（尝试修改了但是没权的）")
        if from_json(o.extra_data).get("is_hidden"):
            raise HTTPException(status_code=404, detail="订单不存在")

    old_status = o.status
    old_category = (o.category or "").strip()
    old_price = round(float(o.price or 0.0), 2)
    allowed_fields = set(get_order_editable_fields(o))
    changed_labels = []

    merged_extra = from_json(o.extra_data)

    if user.role != "admin":
        locked_attempts = []
        for field in CUSTOMER_EDITABLE_FIELDS:
            if field == "attachment":
                continue
            val = getattr(req, field)
            if val is not None:
                new_val = val.strip()
                old_val = ((merged_extra.get("note") or "") if field == "note" else (getattr(o, field) or "")).strip()
                if new_val != old_val and field not in allowed_fields:
                    locked_attempts.append(ORDER_FIELD_LABELS.get(field, field))
        if locked_attempts:
            record_security_alert(
                db,
                user,
                f"PUT /api/orders/{order_id}",
                f"用户 [{user.username}] 尝试修改订单 {o.order_no} 的已锁定字段：{'、'.join(locked_attempts)}",
                request=request,
            )
            raise HTTPException(
                status_code=403,
                detail=f"管理员已限制本订单修改以下信息：{'、'.join(locked_attempts)}，如需修改请联系营销专管员",
            )

    if req.price is not None and user.role != "admin":
        record_security_alert(db, user, f"PUT /api/orders/{order_id}", f"非管理员 [{user.username}] 尝试修改订单 {o.order_no} 价格", request=request)
        raise HTTPException(status_code=403, detail="订单价格仅支持由管理员修改")

    new_category = None
    if req.category is not None and (user.role == "admin" or "category" in allowed_fields):
        candidate_cat = req.category.strip()
        if candidate_cat != old_category:
            if candidate_cat not in ("蓝宝石", "绿宝石"):
                raise HTTPException(status_code=400, detail="无效的订单类别，仅支持：蓝宝石、绿宝石")
            new_category = candidate_cat

    account = db.query(User).filter_by(id=o.account_id).first()
    new_price = old_price
    price_change_reason_prefix = None

    if new_category is not None:
        prices = get_effective_prices(account, db)
        admin_explicit_price = (
            user.role == "admin"
            and req.price is not None
            and round(max(0.0, float(req.price)), 2) != old_price
        )
        if admin_explicit_price:
            new_price = round(max(0.0, float(req.price)), 2)
        else:
            new_price = round(float(prices.get(new_category, 0.0)), 2)
        price_change_reason_prefix = f"修改订单 {o.order_no} 类别 ({old_category}→{new_category})"
    elif user.role == "admin" and req.price is not None:
        candidate_price = round(max(0.0, float(req.price)), 2)
        if candidate_price != old_price:
            new_price = candidate_price
            price_change_reason_prefix = f"调整订单 {o.order_no} 价格 (¥{old_price:.2f}→¥{new_price:.2f})"

    price_diff = round(new_price - old_price, 2)
    if account and price_diff > 0 and user.role != "admin":
        current_bal = round(account.balance or 0.0, 2)
        credit_limit = get_credit_limit(account)
        if round(current_bal - price_diff, 2) < -credit_limit:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"超出最大待清账额度（当前余额 ¥{current_bal:.2f}，变更类别需补差价 ¥{price_diff:.2f}，"
                    f"最大待清账 ¥{credit_limit:.2f}），请联系营销专管员清账或调整额度后再修改。"
                ),
            )

    for field in CUSTOMER_EDITABLE_FIELDS:
        if field in ("note", "attachment"):
            continue
        val = getattr(req, field)
        if val is not None:
            if user.role == "admin" or field in allowed_fields:
                new_val = val.strip()
                old_val = (getattr(o, field) or "").strip()
                if new_val != old_val:
                    changed_labels.append(f"{ORDER_FIELD_LABELS.get(field, field)}: {old_val or '空'}→{new_val or '空'}")
                setattr(o, field, new_val)

    if req.frequent_flyer_no is not None:
        if user.role != "admin":
            record_security_alert(db, user, f"PUT /api/orders/{order_id}", f"非管理员 [{user.username}] 尝试修改订单 {o.order_no} 常旅客卡号", request=request)
            raise HTTPException(status_code=403, detail="常旅客卡号仅支持由管理员修改")
        new_ffn = req.frequent_flyer_no.strip()
        if new_ffn != (o.frequent_flyer_no or "").strip():
            changed_labels.append(f"常旅客卡号: {o.frequent_flyer_no or '空'}→{new_ffn or '空'}")
        o.frequent_flyer_no = new_ffn

    if price_diff != 0:
        o.price = new_price
        changed_labels.append(f"价格: ¥{old_price:.2f}→¥{new_price:.2f}")
        if account:
            account.balance = round((account.balance or 0.0) - price_diff, 2)
            action_text = "补差价扣款" if price_diff > 0 else "退还差价"
            reason = f"{price_change_reason_prefix or f'修改订单 {o.order_no}'} {action_text}"
            db.add(
                BalanceLog(
                    account_id=account.id,
                    change_amount=-price_diff,
                    balance_after=account.balance,
                    reason=reason,
                )
            )
            changed_labels.append(f"余额变动: {-price_diff:+.2f}")

    if req.extra_data is not None:
        safe_extra = dict(req.extra_data)
        if user.role != "admin":
            for k in (
                "editable_fields",
                "is_archived",
                "archived_at",
                "archived_by",
                "admin_archived",
                "admin_archived_at",
                "admin_archived_by",
                "is_hidden",
                "hidden_at",
                "hidden_by",
                "admin_note",
            ):
                safe_extra.pop(k, None)
            if "note" not in allowed_fields:
                safe_extra.pop("note", None)
        merged_extra.update(safe_extra)

    if req.note is not None:
        if user.role == "admin" or "note" in allowed_fields:
            new_note = req.note.strip()
            old_note = (merged_extra.get("note") or "").strip()
            if new_note != old_note:
                changed_labels.append(f"备注: {old_note or '空'}→{new_note or '空'}")
            merged_extra["note"] = new_note

    if req.admin_note is not None:
        if user.role != "admin":
            record_security_alert(db, user, f"PUT /api/orders/{order_id}", f"非管理员 [{user.username}] 尝试修改订单 {o.order_no} 管理员备注", request=request)
            raise HTTPException(status_code=403, detail="管理员备注仅支持由管理员修改")
        new_admin_note = req.admin_note.strip()
        old_admin_note = (merged_extra.get("admin_note") or "").strip()
        if new_admin_note != old_admin_note:
            changed_labels.append("更新管理员备注")
        merged_extra["admin_note"] = new_admin_note

    if req.editable_fields is not None:
        if user.role != "admin":
            record_security_alert(db, user, f"PUT /api/orders/{order_id}", f"非管理员 [{user.username}] 尝试修改订单 {o.order_no} 修改权限", request=request)
            raise HTTPException(status_code=403, detail="仅管理员可设置订单修改权限")
        merged_extra["editable_fields"] = [f for f in req.editable_fields if f in CUSTOMER_EDITABLE_FIELDS]

    o.extra_data = to_json(merged_extra)

    manual_status_changed = req.status is not None and user.role == "admin" and req.status != old_status
    if manual_status_changed:
        o.status = req.status
    elif o.status not in ("售后中", "售后完成"):
        auto_status = compute_auto_flight_status(o)
        if auto_status:
            o.status = auto_status

    db.commit()
    db.refresh(o)
    change_summary = f"（{'; '.join(changed_labels)}）" if changed_labels else ""
    log_audit(db, user, "更新订单", f"更新订单 {o.order_no}{change_summary}，当前状态: {o.status}", request=request)
    return serialize_order(o, is_admin=(user.role == "admin"), users_map=_build_users_map(db, {o.account_id, o.created_by_id}))


@app.post("/api/orders/{order_id}/attachment")
def upload_order_attachment(
    order_id: int,
    request: Request,
    attachment: UploadFile = File(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    o = db.query(Order).filter_by(id=order_id).first()
    if not o:
        raise HTTPException(status_code=404, detail="订单不存在")
    if user.role != "admin":
        if o.account_id != get_account_id(user):
            record_security_alert(db, user, f"POST /api/orders/{order_id}/attachment", f"用户 [{user.username}] 越权尝试上传订单 #{order_id} 附件", request=request)
            raise HTTPException(status_code=403, detail="无权修改该订单附件，此行为已被记录并上报管理员")
        if from_json(o.extra_data).get("is_hidden"):
            raise HTTPException(status_code=404, detail="订单不存在")
        allowed_fields = set(get_order_editable_fields(o))
        if "attachment" not in allowed_fields:
            record_security_alert(db, user, f"POST /api/orders/{order_id}/attachment", f"用户 [{user.username}] 尝试上传/修改订单 {o.order_no} 已锁定的行程单/机票截图", request=request)
            raise HTTPException(status_code=403, detail="管理员已限制本订单上传/修改行程单/机票截图，如需修改请联系营销专管员")

    if not attachment or not attachment.filename:
        raise HTTPException(status_code=400, detail="请选择需要上传的图片文件")

    o.attachment_path = save_upload_file(attachment, db)
    if o.status not in ("售后中", "售后完成"):
        auto_status = compute_auto_flight_status(o)
        if auto_status:
            o.status = auto_status
    db.commit()
    db.refresh(o)
    log_audit(db, user, "更新订单附件", f"上传/更新订单 {o.order_no} 行程单/机票截图，当前状态: {o.status}", request=request)
    return serialize_order(o, is_admin=(user.role == "admin"), users_map=_build_users_map(db, {o.account_id, o.created_by_id}))


# ==================== 路由：售后管理 ====================
def serialize_ticket(t: AfterSalesTicket, order: Optional[Order] = None, users_map: Optional[dict] = None, is_admin: bool = False):
    extra = from_json(t.extra_data)
    order_archived = bool(order and from_json(order.extra_data).get("is_archived"))
    hide_pii = (not is_admin) and order_archived
    if order:
        order_name = (order.last_name or "").strip() if hide_pii else f"{order.first_name} {order.last_name}".strip()
        ffn = "" if hide_pii else (order.frequent_flyer_no or "")
    else:
        order_name = ""
        ffn = ""
    account_user = users_map.get(t.account_id) if users_map else None
    return {
        "id": t.id,
        "ticket_no": t.ticket_no,
        "order_id": t.order_id,
        "order_no": order.order_no if order else "",
        "order_name": order_name,
        "frequent_flyer_no": ffn,
        "account_id": t.account_id,
        "account_name": _user_label(account_user),
        "reason": t.reason,
        "attachment_paths": from_json(t.attachment_paths) if t.attachment_paths.startswith("[") else [],
        "status": t.status,
        "refund_amount": t.refund_amount,
        "admin_note": t.admin_note,
        "sales_specialist_note": extra.get("sales_specialist_note") or "",
        "aftersales_specialist_note": extra.get("aftersales_specialist_note") or "",
        "created_at": t.created_at.isoformat(),
    }


@app.get("/api/after-sales")
def list_after_sales(
    page: Optional[int] = Query(default=None, ge=1),
    page_size: int = Query(default=20, ge=1, le=20),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(AfterSalesTicket)
    if user.role != "admin":
        q = q.filter(AfterSalesTicket.account_id == get_account_id(user))
    tickets = q.order_by(AfterSalesTicket.created_at.desc()).all()
    order_ids = list({t.order_id for t in tickets})
    orders_map = {}
    if order_ids:
        orders_map = {o.id: o for o in db.query(Order).filter(Order.id.in_(order_ids)).all()}
    if user.role != "admin":
        tickets = [
            t for t in tickets
            if t.order_id not in orders_map or not from_json(orders_map[t.order_id].extra_data).get("is_hidden")
        ]
    is_admin = (user.role == "admin")
    if page is not None:
        pg = paginate_list(tickets, page, page_size)
        users_map = _build_users_map(db, {t.account_id for t in pg["items"]})
        pg["items"] = [serialize_ticket(t, orders_map.get(t.order_id), users_map=users_map, is_admin=is_admin) for t in pg["items"]]
        return pg
    users_map = _build_users_map(db, {t.account_id for t in tickets})
    return [serialize_ticket(t, orders_map.get(t.order_id), users_map=users_map, is_admin=is_admin) for t in tickets]


@app.post("/api/after-sales")
def create_after_sales(
    request: Request,
    order_id: int = Form(...),
    reason: str = Form(...),
    files: List[UploadFile] = File(default=[]),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    order = db.query(Order).filter_by(id=order_id).first()
    if not order:
        raise HTTPException(status_code=404, detail="订单不存在")
    if user.role != "admin":
        if order.account_id != get_account_id(user):
            record_security_alert(db, user, f"POST /api/after-sales (order {order_id})", f"用户 [{user.username}] 越权为他人订单 #{order_id} 申请售后", request=request)
            raise HTTPException(status_code=403, detail="无权对该订单申请售后，已记录告警")
        if from_json(order.extra_data).get("is_hidden"):
            raise HTTPException(status_code=404, detail="订单不存在")

    if order.status == "售后中":
        raise HTTPException(status_code=400, detail="该订单已在售后中，请勿重复提交售后申请")
    existing_pending = db.query(AfterSalesTicket).filter_by(order_id=order.id, status="待审核").first()
    if existing_pending:
        raise HTTPException(status_code=400, detail="该订单已有待审核的售后工单，请勿重复提交")

    paths = [save_upload_file(f, db) for f in files if f and f.filename]
    ticket_no = f"AS{datetime.utcnow().strftime('%Y%m%d%H%M%S')}{secrets.randbelow(900)+100}"
    ticket = AfterSalesTicket(
        ticket_no=ticket_no,
        order_id=order.id,
        account_id=order.account_id,
        created_by_id=user.id,
        reason=reason.strip(),
        attachment_paths=json.dumps(paths, ensure_ascii=False),
        status="待审核",
    )
    order.status = "售后中"
    db.add(ticket)
    db.commit()
    db.refresh(ticket)
    log_audit(db, user, "申请售后", f"为订单 {order.order_no}（{order.first_name} {order.last_name}）提交售后 {ticket.ticket_no}，原因：{ticket.reason[:80]}", request=request)
    return serialize_ticket(ticket, order, users_map=_build_users_map(db, {ticket.account_id}), is_admin=(user.role == "admin"))


# ==================== 路由：子账户与操作审计日志 ====================
@app.get("/api/account/subaccounts")
def list_subaccounts(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role != "customer":
        return []
    subs = db.query(User).filter_by(parent_id=user.id, role="subaccount").order_by(User.id.desc()).all()
    return [
        {"id": s.id, "username": s.username, "display_name": s.display_name, "is_active": s.is_active, "created_at": s.created_at.isoformat()}
        for s in subs
    ]


@app.post("/api/account/subaccounts")
def create_subaccount(req: SubAccountCreateReq, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role != "customer":
        record_security_alert(db, user, "POST /api/account/subaccounts", f"非主账户 [{user.username}] 尝试越权创建子账户", request=request)
        raise HTTPException(status_code=403, detail="仅客户主账户可创建子账户")
    if db.query(User).filter_by(username=req.username.strip()).first():
        raise HTTPException(status_code=400, detail="用户名已存在")
    sub = User(
        username=req.username.strip(),
        password_hash=hash_password(req.password),
        role="subaccount",
        parent_id=user.id,
        display_name=req.display_name or req.username.strip(),
        tier_level=user.tier_level,
    )
    db.add(sub)
    db.commit()
    log_audit(db, user, "创建子账户", f"创建子账户 {sub.username}", request=request)
    return {"message": "子账户创建成功", "id": sub.id}


@app.get("/api/account/audit-logs")
def get_audit_logs(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role != "admin":
        record_security_alert(db, user, "GET /api/account/audit-logs", f"非管理员 [{user.username}] 尝试访问受限审计日志", request=request)
        raise HTTPException(status_code=403, detail="如需查看日志请联系营销专管员")
    logs = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(200).all()
    return [
        {
            "id": l.id,
            "account_id": l.account_id,
            "operator_username": l.operator_username,
            "action": l.action,
            "detail": l.detail,
            "created_at": l.created_at.isoformat(),
        }
        for l in logs
    ]


def serialize_balance_log(b: BalanceLog):
    return {
        "id": b.id,
        "account_id": b.account_id,
        "change_amount": round(float(b.change_amount or 0.0), 2),
        "balance_after": round(float(b.balance_after or 0.0), 2),
        "reason": b.reason or "",
        "ref_ticket_id": b.ref_ticket_id,
        "created_at": b.created_at.isoformat() if b.created_at else "",
    }


@app.get("/api/account/balance-logs")
def get_account_balance_logs(
    keyword: Optional[str] = Query(default=None),
    page: Optional[int] = Query(default=None, ge=1),
    page_size: int = Query(default=20, ge=1, le=20),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    acc_id = get_account_id(user)
    q = db.query(BalanceLog).filter(BalanceLog.account_id == acc_id)
    if keyword and keyword.strip():
        q = q.filter(BalanceLog.reason.contains(keyword.strip()))
    if page is not None:
        ps = max(1, min(int(page_size or 20), 20))
        total = q.count()
        total_pages = max(1, (total + ps - 1) // ps)
        p = max(1, min(int(page or 1), total_pages))
        logs = q.order_by(BalanceLog.created_at.desc(), BalanceLog.id.desc()).offset((p - 1) * ps).limit(ps).all()
        return {"items": [serialize_balance_log(b) for b in logs], "total": total, "page": p, "page_size": ps, "total_pages": total_pages}
    logs = q.order_by(BalanceLog.created_at.desc(), BalanceLog.id.desc()).limit(200).all()
    return [serialize_balance_log(b) for b in logs]


# ==================== 路由：管理员专用 ====================
@app.get("/api/admin/customers")
def admin_list_customers(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    customers = db.query(User).filter(User.role == "customer").order_by(User.id.desc()).all()
    return [
        {
            "id": c.id,
            "username": c.username,
            "display_name": c.display_name,
            "contact_person": c.contact_person or "",
            "tier_level": c.tier_level,
            "balance": round(c.balance or 0.0, 2),
            "credit_limit": get_credit_limit(c),
            "custom_sapphire_price": round(c.custom_sapphire_price, 2) if c.custom_sapphire_price is not None else None,
            "custom_emerald_price": round(c.custom_emerald_price, 2) if c.custom_emerald_price is not None else None,
            "effective_prices": get_effective_prices(c, db),
            "is_active": c.is_active,
            "extra_data": from_json(c.extra_data),
        }
        for c in customers
    ]


@app.post("/api/admin/customers")
def admin_create_customer(req: AdminCustomerCreateReq, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    uname = req.username.strip()
    if not uname:
        raise HTTPException(status_code=400, detail="用户名不能为空")
    if db.query(User).filter_by(username=uname).first():
        raise HTTPException(status_code=400, detail="用户名已存在")
    ex = dict(req.extra_data or {})
    ex["credit_limit"] = round(max(0.0, float(req.credit_limit or 0.0)), 2)
    c = User(
        username=uname,
        password_hash=hash_password(req.password),
        role="customer",
        display_name=req.display_name.strip() or uname,
        contact_person=req.contact_person.strip(),
        tier_level=req.tier_level.strip() or "标准会员",
        balance=round(req.balance or 0.0, 2),
        custom_sapphire_price=round(max(0.0, req.custom_sapphire_price), 2) if req.custom_sapphire_price is not None else None,
        custom_emerald_price=round(max(0.0, req.custom_emerald_price), 2) if req.custom_emerald_price is not None else None,
        is_active=req.is_active,
        extra_data=to_json(ex),
    )
    db.add(c)
    db.commit()
    db.refresh(c)
    return {"message": "客户账户已创建", "id": c.id}


@app.put("/api/admin/customers/{cid}")
def admin_update_customer(cid: int, req: AdminCustomerUpdateReq, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    c = db.query(User).filter_by(id=cid, role="customer").first()
    if not c:
        raise HTTPException(status_code=404, detail="客户不存在")
    if req.display_name is not None:
        c.display_name = req.display_name.strip()
    if req.contact_person is not None:
        c.contact_person = req.contact_person.strip()
    if req.tier_level is not None:
        c.tier_level = req.tier_level.strip()
    if req.balance is not None:
        old_bal = round(c.balance or 0.0, 2)
        new_bal = round(req.balance, 2)
        if new_bal != old_bal:
            c.balance = new_bal
            db.add(
                BalanceLog(
                    account_id=c.id,
                    change_amount=round(new_bal - old_bal, 2),
                    balance_after=new_bal,
                    reason=f"管理员 [{admin.username}] 直接调整余额",
                )
            )
    if "custom_sapphire_price" in req.model_fields_set:
        c.custom_sapphire_price = round(max(0.0, req.custom_sapphire_price), 2) if req.custom_sapphire_price is not None else None
    if "custom_emerald_price" in req.model_fields_set:
        c.custom_emerald_price = round(max(0.0, req.custom_emerald_price), 2) if req.custom_emerald_price is not None else None
    if req.is_active is not None:
        c.is_active = req.is_active
    if req.new_password is not None and req.new_password.strip() != "":
        if len(req.new_password.strip()) < 4:
            raise HTTPException(status_code=400, detail="新密码至少 4 位")
        c.password_hash = hash_password(req.new_password.strip())
    merged = from_json(c.extra_data)
    if req.extra_data is not None:
        merged.update(req.extra_data)
    if req.credit_limit is not None:
        merged["credit_limit"] = round(max(0.0, float(req.credit_limit)), 2)
    c.extra_data = to_json(merged)
    db.commit()
    return {"message": "客户信息已更新"}


@app.post("/api/admin/customers/{cid}/balance")
def admin_adjust_balance(cid: int, req: AdminBalanceAdjustReq, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    c = db.query(User).filter_by(id=cid, role="customer").first()
    if not c:
        raise HTTPException(status_code=404, detail="客户不存在")
    delta = round(float(req.amount), 2)
    if delta == 0:
        raise HTTPException(status_code=400, detail="调整金额不能为 0")
    c.balance = round((c.balance or 0.0) + delta, 2)
    reason = req.reason.strip() or (f"管理员 [{admin.username}] 充值" if delta > 0 else f"管理员 [{admin.username}] 扣款")
    db.add(
        BalanceLog(
            account_id=c.id,
            change_amount=delta,
            balance_after=c.balance,
            reason=reason,
        )
    )
    db.commit()
    log_audit(db, admin, "调整客户余额", f"客户 {c.username} 余额变动 {delta:+.2f}，变动后 ¥{c.balance:.2f}（{reason}）")
    return {"message": "客户余额已调整", "balance": c.balance}


@app.get("/api/admin/customers/{cid}/balance-logs")
def admin_customer_balance_logs(
    cid: int,
    keyword: Optional[str] = Query(default=None),
    page: Optional[int] = Query(default=None, ge=1),
    page_size: int = Query(default=20, ge=1, le=20),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    c = db.query(User).filter_by(id=cid, role="customer").first()
    if not c:
        raise HTTPException(status_code=404, detail="客户不存在")
    q = db.query(BalanceLog).filter(BalanceLog.account_id == cid)
    if keyword and keyword.strip():
        q = q.filter(BalanceLog.reason.contains(keyword.strip()))
    if page is not None:
        ps = max(1, min(int(page_size or 20), 20))
        total = q.count()
        total_pages = max(1, (total + ps - 1) // ps)
        p = max(1, min(int(page or 1), total_pages))
        logs = q.order_by(BalanceLog.created_at.desc(), BalanceLog.id.desc()).offset((p - 1) * ps).limit(ps).all()
        return {"items": [serialize_balance_log(b) for b in logs], "total": total, "page": p, "page_size": ps, "total_pages": total_pages}
    logs = q.order_by(BalanceLog.created_at.desc(), BalanceLog.id.desc()).limit(200).all()
    return [serialize_balance_log(b) for b in logs]


@app.delete("/api/admin/customers/{cid}")
def admin_delete_customer(cid: int, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    c = db.query(User).filter_by(id=cid, role="customer").first()
    if not c:
        raise HTTPException(status_code=404, detail="客户不存在")
    sub_ids = [s.id for s in db.query(User).filter_by(parent_id=cid, role="subaccount").all()]
    all_acc_user_ids = [cid] + sub_ids
    order_ids = [o.id for o in db.query(Order).filter_by(account_id=cid).all()]
    if order_ids:
        db.query(AfterSalesTicket).filter(AfterSalesTicket.order_id.in_(order_ids)).delete(synchronize_session=False)
    db.query(AfterSalesTicket).filter_by(account_id=cid).delete(synchronize_session=False)
    db.query(Order).filter_by(account_id=cid).delete(synchronize_session=False)
    db.query(BalanceLog).filter_by(account_id=cid).delete(synchronize_session=False)
    db.query(AuditLog).filter_by(account_id=cid).delete(synchronize_session=False)
    db.query(AnnouncementAck).filter(AnnouncementAck.user_id.in_(all_acc_user_ids)).delete(synchronize_session=False)
    if sub_ids:
        db.query(User).filter(User.id.in_(sub_ids)).delete(synchronize_session=False)
    db.delete(c)
    db.commit()
    return {"message": "客户账户及相关数据已删除"}


@app.post("/api/admin/after-sales/{ticket_id}/review")
def admin_review_after_sales(
    ticket_id: int,
    req: AfterSalesReviewReq,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    ticket = db.query(AfterSalesTicket).filter_by(id=ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="售后工单不存在")
    order = db.query(Order).filter_by(id=ticket.order_id).first()
    account = db.query(User).filter_by(id=ticket.account_id).first()

    ticket.status = req.status
    ticket.admin_note = req.admin_note
    ex = from_json(ticket.extra_data)
    if req.sales_specialist_note is not None:
        ex["sales_specialist_note"] = req.sales_specialist_note.strip()
    if req.aftersales_specialist_note is not None:
        ex["aftersales_specialist_note"] = req.aftersales_specialist_note.strip()
    ticket.extra_data = to_json(ex)

    if req.status == "已通过":
        ticket.refund_amount = max(0.0, req.refund_amount)
        if order:
            order.status = "售后完成"
        if account and req.refund_amount > 0:
            account.balance = round((account.balance or 0.0) + req.refund_amount, 2)
            db.add(
                BalanceLog(
                    account_id=account.id,
                    change_amount=req.refund_amount,
                    balance_after=account.balance,
                    reason=f"售后工单 {ticket.ticket_no} 退款入账",
                    ref_ticket_id=ticket.id,
                )
            )
    elif req.status == "已驳回" and order:
        order.status = "已出行"

    db.commit()
    log_audit(
        db,
        admin,
        "审核售后工单",
        f"工单 {ticket.ticket_no} 状态更新为 {req.status}，退款 ¥{ticket.refund_amount or 0:.2f}",
        request=request,
    )
    return {"message": "售后审核完成"}


@app.put("/api/admin/after-sales/{ticket_id}/notes")
def admin_update_after_sales_notes(
    ticket_id: int,
    req: AfterSalesNotesReq,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    ticket = db.query(AfterSalesTicket).filter_by(id=ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="售后工单不存在")
    ex = from_json(ticket.extra_data)
    ex["sales_specialist_note"] = (req.sales_specialist_note or "").strip()
    ex["aftersales_specialist_note"] = (req.aftersales_specialist_note or "").strip()
    ticket.extra_data = to_json(ex)
    db.commit()
    log_audit(
        db,
        admin,
        "更新售后意见",
        f"工单 {ticket.ticket_no} 已更新营销专管员/售后专管员意见",
        request=request,
    )
    order = db.query(Order).filter_by(id=ticket.order_id).first()
    return {"message": "意见已保存", "ticket": serialize_ticket(ticket, order, users_map=_build_users_map(db, {ticket.account_id}), is_admin=True)}


@app.get("/api/admin/audit-logs")
def admin_list_audit_logs(
    account_id: Optional[int] = None,
    action: Optional[str] = None,
    keyword: Optional[str] = None,
    page: Optional[int] = Query(default=None, ge=1),
    page_size: int = Query(default=20, ge=1, le=20),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    q = db.query(AuditLog)
    if account_id is not None:
        q = q.filter(AuditLog.account_id == account_id)
    if action and action.strip():
        q = q.filter(AuditLog.action.contains(action.strip()))
    if keyword and keyword.strip():
        kw = keyword.strip()
        q = q.filter(
            (AuditLog.detail.contains(kw))
            | (AuditLog.operator_username.contains(kw))
            | (AuditLog.action.contains(kw))
        )
    users = {u.id: u for u in db.query(User).all()}
    def _ser(l):
        return {
            "id": l.id,
            "account_id": l.account_id,
            "account_username": users[l.account_id].username if l.account_id in users else f"#{l.account_id}",
            "account_display_name": users[l.account_id].display_name if l.account_id in users else "",
            "operator_username": l.operator_username,
            "action": l.action,
            "detail": l.detail,
            "created_at": l.created_at.isoformat(),
        }
    if page is not None:
        ps = max(1, min(int(page_size or 20), 20))
        total = q.count()
        total_pages = max(1, (total + ps - 1) // ps)
        p = max(1, min(int(page or 1), total_pages))
        logs = q.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).offset((p - 1) * ps).limit(ps).all()
        return {"items": [_ser(l) for l in logs], "total": total, "page": p, "page_size": ps, "total_pages": total_pages}
    logs = q.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(200).all()
    return [_ser(l) for l in logs]


@app.get("/api/admin/announcements")
def admin_list_announcements(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    anns = db.query(Announcement).all()
    items = [serialize_announcement(a) for a in anns]
    items.sort(key=_announcement_sort_key, reverse=True)
    return items


@app.post("/api/admin/announcements")
def admin_create_announcement(req: AnnouncementCreateReq, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    a = Announcement(title=req.title, content=req.content, is_active=req.is_active, is_mandatory=req.is_mandatory)
    db.add(a)
    db.commit()
    return {"message": "公告已发布"}


@app.post("/api/admin/announcements/{ann_id}/pin")
def admin_pin_announcement(
    ann_id: int,
    req: AdminAnnouncementPinReq,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    a = db.query(Announcement).filter_by(id=ann_id).first()
    if not a:
        raise HTTPException(status_code=404, detail="公告不存在")
    ex = from_json(a.extra_data)
    if req.pinned:
        ex["is_pinned"] = True
        ex["pinned_at"] = datetime.utcnow().isoformat()
        action, msg = "置顶公告", "公告已置顶"
    else:
        ex["is_pinned"] = False
        ex["pinned_at"] = ""
        action, msg = "取消置顶公告", "已取消置顶"
    a.extra_data = to_json(ex)
    db.commit()
    log_audit(db, admin, action, f"公告「{a.title}」", request=request)
    return {"message": msg, "announcement": serialize_announcement(a)}


@app.post("/api/admin/announcements/{ann_id}/revoke")
def admin_revoke_announcement(ann_id: int, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    a = db.query(Announcement).filter_by(id=ann_id).first()
    if not a:
        raise HTTPException(status_code=404, detail="公告不存在")
    a.is_active = False
    ex = from_json(a.extra_data)
    ex["is_pinned"] = False
    ex["pinned_at"] = ""
    a.extra_data = to_json(ex)
    db.commit()
    log_audit(db, admin, "撤回公告", f"撤回公告「{a.title}」", request=request)
    return {"message": "公告已撤回"}


@app.put("/api/admin/config")
def admin_update_config(req: ConfigUpdateReq, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    if req.max_incomplete_orders is not None:
        set_system_config(db, "max_incomplete_orders", str(req.max_incomplete_orders), "单个客户最多允许处于【待完善信息】状态的订单数量")
    if req.price_sapphire is not None:
        set_system_config(db, "price_sapphire", str(round(max(0.0, req.price_sapphire), 2)), "蓝宝石 (Sapphire) 默认价格")
    if req.price_emerald is not None:
        set_system_config(db, "price_emerald", str(round(max(0.0, req.price_emerald), 2)), "绿宝石 (Emerald) 默认价格")
    db.commit()
    return {
        "message": "系统配置已更新",
        "max_incomplete_orders": get_max_incomplete(db),
        "price_sapphire": get_float_config(db, "price_sapphire", 0.0),
        "price_emerald": get_float_config(db, "price_emerald", 0.0),
    }


@app.get("/api/admin/alerts")
def admin_list_alerts(
    username: Optional[str] = Query(default=None),
    keyword: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    page: Optional[int] = Query(default=None, ge=1),
    page_size: int = Query(default=20, ge=1, le=20),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    q = db.query(SecurityAlert)
    if username and username.strip():
        q = q.filter(SecurityAlert.username.like(f"%{username.strip()}%"))
    if keyword and keyword.strip():
        kw = f"%{keyword.strip()}%"
        q = q.filter(
            (SecurityAlert.username.like(kw))
            | (SecurityAlert.target_resource.like(kw))
            | (SecurityAlert.detail.like(kw))
        )
    if date_from and date_from.strip():
        try:
            dt_from = datetime.strptime(date_from.strip(), "%Y-%m-%d")
            q = q.filter(SecurityAlert.created_at >= dt_from)
        except ValueError:
            pass
    if date_to and date_to.strip():
        try:
            dt_to = datetime.strptime(date_to.strip(), "%Y-%m-%d").replace(hour=23, minute=59, second=59, microsecond=999999)
            q = q.filter(SecurityAlert.created_at <= dt_to)
        except ValueError:
            pass
    def _ser(a):
        return {
            "id": a.id,
            "username": a.username,
            "target_resource": a.target_resource,
            "detail": a.detail,
            "is_read": a.is_read,
            "created_at": a.created_at.isoformat(),
        }
    if page is not None:
        ps = max(1, min(int(page_size or 20), 20))
        total = q.count()
        total_pages = max(1, (total + ps - 1) // ps)
        p = max(1, min(int(page or 1), total_pages))
        alerts = q.order_by(SecurityAlert.created_at.desc(), SecurityAlert.id.desc()).offset((p - 1) * ps).limit(ps).all()
        return {"items": [_ser(a) for a in alerts], "total": total, "page": p, "page_size": ps, "total_pages": total_pages}
    alerts = q.order_by(SecurityAlert.created_at.desc(), SecurityAlert.id.desc()).limit(200).all()
    return [_ser(a) for a in alerts]


def _delete_attachments_by_ids(ids: List[int], db: Session) -> dict:
    clean_ids = sorted({int(i) for i in ids if i})
    if not clean_ids:
        return {"deleted_count": 0, "freed_bytes": 0, "filenames": []}
    records = (
        db.query(UploadedFile.id, UploadedFile.filename, UploadedFile.size)
        .filter(UploadedFile.id.in_(clean_ids))
        .all()
    )
    if not records:
        return {"deleted_count": 0, "freed_bytes": 0, "filenames": []}
    paths_to_remove = {f"/uploads/{r.filename}" for r in records}
    # 同步清理订单和售后工单中的附件引用，避免出现失效链接
    orders_with_attach = db.query(Order).filter(Order.attachment_path.in_(list(paths_to_remove))).all()
    for o in orders_with_attach:
        o.attachment_path = ""
    tickets = db.query(AfterSalesTicket).filter(AfterSalesTicket.attachment_paths != "[]").all()
    for t in tickets:
        try:
            paths = from_json(t.attachment_paths) if (t.attachment_paths or "").startswith("[") else []
        except Exception:
            paths = []
        if isinstance(paths, list):
            new_paths = [p for p in paths if p not in paths_to_remove]
            if len(new_paths) != len(paths):
                t.attachment_paths = json.dumps(new_paths, ensure_ascii=False)
    del_ids = [r.id for r in records]
    db.query(UploadedFile).filter(UploadedFile.id.in_(del_ids)).delete(synchronize_session=False)
    db.commit()
    return {
        "deleted_count": len(records),
        "freed_bytes": sum(int(r.size or 0) for r in records),
        "filenames": [r.filename for r in records],
    }


@app.get("/api/admin/attachments")
def admin_list_attachments(
    keyword: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=20),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    # 仅查询元数据列，避免拉取 LargeBinary 文件体导致卡顿
    rows = (
        db.query(
            UploadedFile.id,
            UploadedFile.filename,
            UploadedFile.content_type,
            UploadedFile.size,
            UploadedFile.created_at,
        )
        .order_by(UploadedFile.created_at.desc(), UploadedFile.id.desc())
        .all()
    )
    orders = db.query(Order).all()
    orders_by_id = {o.id: o for o in orders}
    users_by_id = {u.id: u for u in db.query(User).all()}
    tickets = db.query(AfterSalesTicket).all()

    ref_map: Dict[str, dict] = {}
    for o in orders:
        p = (o.attachment_path or "").strip()
        if p:
            u = users_by_id.get(o.created_by_id)
            ref_map[p] = {
                "source_type": "订单附件",
                "ticket_no": "",
                "submitter_username": u.username if u else f"#{o.created_by_id}",
                "submitter_display_name": (u.display_name or u.username) if u else "",
                "order": o,
            }
    for t in tickets:
        raw = t.attachment_paths or ""
        if not raw.startswith("["):
            continue
        try:
            paths = json.loads(raw)
        except Exception:
            continue
        if not isinstance(paths, list):
            continue
        u = users_by_id.get(t.created_by_id)
        ord_obj = orders_by_id.get(t.order_id)
        for p in paths:
            if p and p not in ref_map:
                ref_map[p] = {
                    "source_type": "售后凭证",
                    "ticket_no": t.ticket_no,
                    "submitter_username": u.username if u else f"#{t.created_by_id}",
                    "submitter_display_name": (u.display_name or u.username) if u else "",
                    "order": ord_obj,
                }

    items = []
    for r in rows:
        url = f"/uploads/{r.filename}"
        ref = ref_map.get(url)
        ord_obj = ref["order"] if ref else None
        order_name = f"{ord_obj.first_name} {ord_obj.last_name}".strip() if ord_obj else ""
        order_route = f"{ord_obj.departure_location or '-'} → {ord_obj.arrival_location or '-'}" if ord_obj else ""
        item = {
            "id": r.id,
            "filename": r.filename,
            "url": url,
            "content_type": r.content_type or "application/octet-stream",
            "size": int(r.size or 0),
            "created_at": r.created_at.isoformat() if r.created_at else "",
            "source_type": ref["source_type"] if ref else "未关联",
            "ticket_no": ref["ticket_no"] if ref else "",
            "submitter_username": ref["submitter_username"] if ref else "",
            "submitter_display_name": ref["submitter_display_name"] if ref else "",
            "order_id": ord_obj.id if ord_obj else None,
            "order_no": ord_obj.order_no if ord_obj else "",
            "order_name": order_name,
            "order_category": ord_obj.category if ord_obj else "",
            "order_airline": ord_obj.airline if ord_obj else "",
            "order_route": order_route,
            "order_departure_date": ord_obj.departure_date if ord_obj else "",
            "order_ffn": (ord_obj.frequent_flyer_no or "") if ord_obj else "",
            "order_status": ord_obj.status if ord_obj else "",
        }
        items.append(item)

    if source and source.strip():
        s = source.strip()
        items = [i for i in items if i["source_type"] == s]
    if keyword and keyword.strip():
        kw = keyword.strip().lower()
        items = [
            i for i in items
            if kw in i["filename"].lower()
            or kw in i["order_no"].lower()
            or kw in i["order_name"].lower()
            or kw in i["ticket_no"].lower()
            or kw in i["submitter_username"].lower()
            or kw in i["submitter_display_name"].lower()
            or kw in i["order_ffn"].lower()
        ]

    total_size_bytes = sum(i["size"] for i in items)
    pg = paginate_list(items, page, page_size)
    pg["total_size_bytes"] = total_size_bytes
    return pg


@app.delete("/api/admin/attachments/{file_id}")
def admin_delete_attachment(
    file_id: int,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    res = _delete_attachments_by_ids([file_id], db)
    if res["deleted_count"] == 0:
        raise HTTPException(status_code=404, detail="附件不存在")
    log_audit(
        db,
        admin,
        "删除附件",
        f"删除附件 {', '.join(res['filenames'])}（释放 {res['freed_bytes']} 字节）",
        request=request,
    )
    return {"message": "附件已删除", **res}


@app.post("/api/admin/attachments/batch-delete")
def admin_batch_delete_attachments(
    req: AdminBatchDeleteAttachmentsReq,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if not req.ids:
        raise HTTPException(status_code=400, detail="请先选择要删除的附件")
    res = _delete_attachments_by_ids(req.ids, db)
    if res["deleted_count"] == 0:
        raise HTTPException(status_code=404, detail="未找到可删除的附件")
    log_audit(
        db,
        admin,
        "批量删除附件",
        f"批量删除 {res['deleted_count']} 个附件（释放 {res['freed_bytes']} 字节）",
        request=request,
    )
    return {"message": f"已删除 {res['deleted_count']} 个附件", **res}


# ==================== 路由：支付设置与在线充值（微信 Native + 支付宝手机网站） ====================
PAYMENT_CONFIG_KEYS = {
    "pay_notify_base_url": ("站点公网回调根地址", False),
    "wx_pay_enabled": ("启用微信支付 Native", False),
    "wx_mchid": ("微信商户号 mchid", False),
    "wx_appid": ("微信 AppID", False),
    "wx_serial_no": ("微信商户 API 证书序列号", False),
    "wx_apiv3_key": ("微信 APIv3 密钥", True),
    "wx_private_key": ("微信商户 API 私钥", True),
    "wx_platform_public_key": ("微信支付公钥/平台证书公钥", True),
    "wx_platform_serial_no": ("微信支付公钥ID/平台证书序列号", False),
    "alipay_enabled": ("启用支付宝手机网站支付", False),
    "alipay_app_id": ("支付宝 AppID", False),
    "alipay_gateway": ("支付宝网关地址", False),
    "alipay_private_key": ("支付宝应用私钥 (RSA2)", True),
    "alipay_public_key": ("支付宝公钥", True),
}

DEFAULT_ALIPAY_GATEWAY = "https://openapi.alipay.com/gateway.do"


class AdminPaymentConfigReq(BaseModel):
    pay_notify_base_url: Optional[str] = None
    wx_pay_enabled: Optional[bool] = None
    wx_mchid: Optional[str] = None
    wx_appid: Optional[str] = None
    wx_serial_no: Optional[str] = None
    wx_apiv3_key: Optional[str] = None
    wx_private_key: Optional[str] = None
    wx_platform_public_key: Optional[str] = None
    wx_platform_serial_no: Optional[str] = None
    clear_wx_apiv3_key: bool = False
    clear_wx_private_key: bool = False
    clear_wx_platform_public_key: bool = False
    alipay_enabled: Optional[bool] = None
    alipay_app_id: Optional[str] = None
    alipay_gateway: Optional[str] = None
    alipay_private_key: Optional[str] = None
    alipay_public_key: Optional[str] = None
    clear_alipay_private_key: bool = False
    clear_alipay_public_key: bool = False


class PaymentRechargeReq(BaseModel):
    channel: str  # wechat_native / alipay_wap
    amount: float = Field(gt=0, le=100000)


def _get_cfg_str(db: Session, key: str, default: str = "") -> str:
    cfg = db.query(SystemConfig).filter_by(key=key).first()
    if cfg and cfg.value is not None:
        return str(cfg.value).strip()
    return default


def _get_cfg_bool(db: Session, key: str, default: bool = False) -> bool:
    raw = _get_cfg_str(db, key, "true" if default else "false").lower()
    return raw in ("true", "1", "yes", "on")


def _normalize_pem_key(raw: str, key_type: str = "PRIVATE KEY") -> str:
    s = (raw or "").strip().replace("\\n", "\n")
    if not s:
        return ""
    if "-----BEGIN" in s:
        return s
    body = "".join(s.split())
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return f"-----BEGIN {key_type}-----\n" + "\n".join(lines) + f"\n-----END {key_type}-----"


def _resolve_notify_base_url(db: Session, request: Request) -> str:
    configured = _get_cfg_str(db, "pay_notify_base_url", "").rstrip("/")
    if configured:
        return configured
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "https").split(",")[0].strip()
    host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
    if host:
        return f"{proto}://{host}"
    return str(request.base_url).rstrip("/")


def _load_crypto():
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return hashes, serialization, padding, AESGCM
    except ImportError:
        raise HTTPException(status_code=500, detail="缺少 cryptography 依赖，请先安装 requirements.txt 后重试")


def _rsa_sign_sha256(private_key_pem: str, message: bytes) -> str:
    hashes, serialization, padding, _ = _load_crypto()
    pem = _normalize_pem_key(private_key_pem, "PRIVATE KEY")
    if not pem:
        raise HTTPException(status_code=400, detail="尚未配置商户私钥")
    try:
        priv = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    except Exception:
        # 兼容部分平台导出的 PKCS#1 私钥
        pem_pkcs1 = _normalize_pem_key(private_key_pem, "RSA PRIVATE KEY")
        priv = serialization.load_pem_private_key(pem_pkcs1.encode("utf-8"), password=None)
    sig = priv.sign(message, padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(sig).decode("utf-8")


def _rsa_verify_sha256(public_key_pem: str, message: bytes, signature_b64: str) -> bool:
    hashes, serialization, padding, _ = _load_crypto()
    pem = _normalize_pem_key(public_key_pem, "PUBLIC KEY")
    if not pem or not signature_b64:
        return False
    try:
        pub = serialization.load_pem_public_key(pem.encode("utf-8"))
        pub.verify(base64.b64decode(signature_b64), message, padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:
        return False


def _create_wechat_native_url(db: Session, out_trade_no: str, amount_yuan: float, description: str, notify_url: str) -> str:
    mchid = _get_cfg_str(db, "wx_mchid")
    appid = _get_cfg_str(db, "wx_appid")
    serial_no = _get_cfg_str(db, "wx_serial_no")
    private_key = _get_cfg_str(db, "wx_private_key")
    if not (mchid and appid and serial_no and private_key):
        raise HTTPException(status_code=400, detail="微信支付配置不完整，请联系管理员在「支付设置」中补全商户号、AppID、证书序列号和私钥")

    url_path = "/v3/pay/transactions/native"
    payload = {
        "appid": appid,
        "mchid": mchid,
        "description": description[:120],
        "out_trade_no": out_trade_no,
        "notify_url": notify_url,
        "amount": {
            "total": int(round(amount_yuan * 100)),
            "currency": "CNY",
        },
    }
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    timestamp = str(int(time.time()))
    nonce_str = secrets.token_hex(16)
    sign_msg = f"POST\n{url_path}\n{timestamp}\n{nonce_str}\n{body}\n".encode("utf-8")
    signature = _rsa_sign_sha256(private_key, sign_msg)
    auth_header = (
        f'WECHATPAY2-SHA256-RSA2048 mchid="{mchid}",'
        f'nonce_str="{nonce_str}",'
        f'signature="{signature}",'
        f'timestamp="{timestamp}",'
        f'serial_no="{serial_no}"'
    )

    req = urllib.request.Request(
        f"https://api.mch.weixin.qq.com{url_path}",
        data=body.encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": auth_header,
            "User-Agent": "ordermanager-pay/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp_data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="ignore")
        raise HTTPException(status_code=502, detail=f"微信下单失败（HTTP {e.code}）：{err_body[:240]}")
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"微信支付请求异常：{str(e)[:200]}")

    code_url = (resp_data or {}).get("code_url") or ""
    if not code_url:
        raise HTTPException(status_code=502, detail="微信未返回支付二维码链接 (code_url)")
    return code_url


def _create_alipay_wap_url(db: Session, out_trade_no: str, amount_yuan: float, subject: str, notify_url: str, return_url: str = "") -> str:
    app_id = _get_cfg_str(db, "alipay_app_id")
    gateway = _get_cfg_str(db, "alipay_gateway", DEFAULT_ALIPAY_GATEWAY) or DEFAULT_ALIPAY_GATEWAY
    private_key = _get_cfg_str(db, "alipay_private_key")
    if not (app_id and private_key):
        raise HTTPException(status_code=400, detail="支付宝配置不完整，请联系管理员在「支付设置」中补全 AppID 和应用私钥")

    biz_content = {
        "out_trade_no": out_trade_no,
        "total_amount": f"{amount_yuan:.2f}",
        "subject": subject[:120],
        "product_code": "QUICK_WAP_WAY",
    }
    params: Dict[str, str] = {
        "app_id": app_id,
        "method": "alipay.trade.wap.pay",
        "format": "JSON",
        "charset": "utf-8",
        "sign_type": "RSA2",
        "timestamp": (datetime.utcnow() + timedelta(hours=8)).strftime("%Y-%m-%d %H:%M:%S"),
        "version": "1.0",
        "notify_url": notify_url,
        "biz_content": json.dumps(biz_content, separators=(",", ":"), ensure_ascii=False),
    }
    if return_url:
        params["return_url"] = return_url

    sign_content = "&".join(f"{k}={params[k]}" for k in sorted(params.keys()) if params[k] != "")
    params["sign"] = _rsa_sign_sha256(private_key, sign_content.encode("utf-8"))
    sep = "&" if "?" in gateway else "?"
    return f"{gateway}{sep}{urlencode(params)}"


def _settle_payment_order(db: Session, out_trade_no: str, trade_no: str = "", channel_label: str = "") -> Optional[PaymentOrder]:
    po = db.query(PaymentOrder).filter_by(out_trade_no=out_trade_no).first()
    if not po:
        return None
    if po.status == "paid":
        return po
    po.status = "paid"
    po.trade_no = (trade_no or po.trade_no or "")[:128]
    po.paid_at = datetime.utcnow()
    account = db.query(User).filter_by(id=po.account_id).first()
    if account:
        account.balance = round((account.balance or 0.0) + round(float(po.amount or 0.0), 2), 2)
        label = channel_label or ("微信支付" if po.channel == "wechat_native" else "支付宝")
        db.add(
            BalanceLog(
                account_id=account.id,
                change_amount=round(float(po.amount or 0.0), 2),
                balance_after=account.balance,
                reason=f"{label}在线充值 {po.out_trade_no}" + (f"（交易号 {po.trade_no}）" if po.trade_no else ""),
            )
        )
    db.commit()
    db.refresh(po)
    return po


def _serialize_payment_order(po: PaymentOrder, users_map: Optional[dict] = None) -> dict:
    account_user = users_map.get(po.account_id) if users_map else None
    return {
        "id": po.id,
        "out_trade_no": po.out_trade_no,
        "account_id": po.account_id,
        "account_name": _user_label(account_user),
        "channel": po.channel,
        "channel_label": "微信支付 Native" if po.channel == "wechat_native" else "支付宝手机网站",
        "amount": round(float(po.amount or 0.0), 2),
        "status": po.status,
        "trade_no": po.trade_no or "",
        "pay_url": po.pay_url or "",
        "created_at": po.created_at.isoformat(),
        "paid_at": po.paid_at.isoformat() if po.paid_at else "",
    }


@app.get("/api/admin/payment-config")
def admin_get_payment_config(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    base_url = _resolve_notify_base_url(db, request)
    return {
        "pay_notify_base_url": _get_cfg_str(db, "pay_notify_base_url", ""),
        "effective_notify_base_url": base_url,
        "wechat_notify_url": f"{base_url}/api/pay/notify/wechat",
        "alipay_notify_url": f"{base_url}/api/pay/notify/alipay",
        "wx_pay_enabled": _get_cfg_bool(db, "wx_pay_enabled", False),
        "wx_mchid": _get_cfg_str(db, "wx_mchid", ""),
        "wx_appid": _get_cfg_str(db, "wx_appid", ""),
        "wx_serial_no": _get_cfg_str(db, "wx_serial_no", ""),
        "wx_platform_serial_no": _get_cfg_str(db, "wx_platform_serial_no", ""),
        "has_wx_apiv3_key": bool(_get_cfg_str(db, "wx_apiv3_key", "")),
        "has_wx_private_key": bool(_get_cfg_str(db, "wx_private_key", "")),
        "has_wx_platform_public_key": bool(_get_cfg_str(db, "wx_platform_public_key", "")),
        "alipay_enabled": _get_cfg_bool(db, "alipay_enabled", False),
        "alipay_app_id": _get_cfg_str(db, "alipay_app_id", ""),
        "alipay_gateway": _get_cfg_str(db, "alipay_gateway", DEFAULT_ALIPAY_GATEWAY) or DEFAULT_ALIPAY_GATEWAY,
        "has_alipay_private_key": bool(_get_cfg_str(db, "alipay_private_key", "")),
        "has_alipay_public_key": bool(_get_cfg_str(db, "alipay_public_key", "")),
    }


@app.put("/api/admin/payment-config")
def admin_update_payment_config(
    req: AdminPaymentConfigReq,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    plain_fields = [
        "pay_notify_base_url",
        "wx_mchid",
        "wx_appid",
        "wx_serial_no",
        "wx_platform_serial_no",
        "alipay_app_id",
        "alipay_gateway",
    ]
    for field in plain_fields:
        val = getattr(req, field)
        if val is not None:
            cleaned = val.strip()
            if field == "pay_notify_base_url":
                cleaned = cleaned.rstrip("/")
            desc = PAYMENT_CONFIG_KEYS[field][0]
            set_system_config(db, field, cleaned, desc)

    if req.wx_pay_enabled is not None:
        set_system_config(db, "wx_pay_enabled", "true" if req.wx_pay_enabled else "false", PAYMENT_CONFIG_KEYS["wx_pay_enabled"][0])
    if req.alipay_enabled is not None:
        set_system_config(db, "alipay_enabled", "true" if req.alipay_enabled else "false", PAYMENT_CONFIG_KEYS["alipay_enabled"][0])

    secret_fields = [
        ("wx_apiv3_key", req.clear_wx_apiv3_key),
        ("wx_private_key", req.clear_wx_private_key),
        ("wx_platform_public_key", req.clear_wx_platform_public_key),
        ("alipay_private_key", req.clear_alipay_private_key),
        ("alipay_public_key", req.clear_alipay_public_key),
    ]
    for field, should_clear in secret_fields:
        desc = PAYMENT_CONFIG_KEYS[field][0]
        if should_clear:
            set_system_config(db, field, "", desc)
        else:
            val = getattr(req, field)
            if val is not None and val.strip():
                cleaned = val.strip()
                if field == "wx_apiv3_key" and len(cleaned.encode("utf-8")) != 32:
                    raise HTTPException(status_code=400, detail="微信 APIv3 密钥长度必须为 32 字节")
                set_system_config(db, field, cleaned, desc)

    log_audit(db, admin, "更新支付设置", "更新微信支付 Native / 支付宝手机网站支付参数", request=request)
    return admin_get_payment_config(request=request, admin=admin, db=db)


@app.get("/api/payment/channels")
def get_payment_channels(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    wx_ready = (
        _get_cfg_bool(db, "wx_pay_enabled", False)
        and bool(_get_cfg_str(db, "wx_mchid"))
        and bool(_get_cfg_str(db, "wx_appid"))
        and bool(_get_cfg_str(db, "wx_serial_no"))
        and bool(_get_cfg_str(db, "wx_private_key"))
    )
    alipay_ready = (
        _get_cfg_bool(db, "alipay_enabled", False)
        and bool(_get_cfg_str(db, "alipay_app_id"))
        and bool(_get_cfg_str(db, "alipay_private_key"))
    )
    return {
        "wechat_native": wx_ready,
        "alipay_wap": alipay_ready,
    }


@app.post("/api/payment/recharge")
def create_payment_recharge(
    req: PaymentRechargeReq,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    channel = (req.channel or "").strip()
    if channel not in ("wechat_native", "alipay_wap"):
        raise HTTPException(status_code=400, detail="不支持的支付渠道")
    amount = round(float(req.amount), 2)
    if amount < 0.01:
        raise HTTPException(status_code=400, detail="充值金额必须大于 0")

    base_url = _resolve_notify_base_url(db, request)
    out_trade_no = f"RC{datetime.utcnow().strftime('%Y%m%d%H%M%S')}{secrets.randbelow(9000)+1000}"
    subject = f"账户充值 {out_trade_no}"

    if channel == "wechat_native":
        if not _get_cfg_bool(db, "wx_pay_enabled", False):
            raise HTTPException(status_code=400, detail="微信支付 Native 暂未启用")
        pay_url = _create_wechat_native_url(
            db,
            out_trade_no=out_trade_no,
            amount_yuan=amount,
            description=subject,
            notify_url=f"{base_url}/api/pay/notify/wechat",
        )
    else:
        if not _get_cfg_bool(db, "alipay_enabled", False):
            raise HTTPException(status_code=400, detail="支付宝手机网站支付暂未启用")
        pay_url = _create_alipay_wap_url(
            db,
            out_trade_no=out_trade_no,
            amount_yuan=amount,
            subject=subject,
            notify_url=f"{base_url}/api/pay/notify/alipay",
            return_url=f"{base_url}/",
        )

    po = PaymentOrder(
        out_trade_no=out_trade_no,
        account_id=get_account_id(user),
        created_by_id=user.id,
        channel=channel,
        amount=amount,
        status="pending",
        pay_url=pay_url,
    )
    db.add(po)
    db.commit()
    db.refresh(po)
    log_audit(db, user, "发起在线充值", f"创建充值单 {out_trade_no}（{channel}，¥{amount:.2f}）", request=request)
    return _serialize_payment_order(po, users_map=_build_users_map(db, {po.account_id}))


@app.get("/api/payment/orders/{out_trade_no}")
def get_payment_order_status(
    out_trade_no: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    po = db.query(PaymentOrder).filter_by(out_trade_no=out_trade_no).first()
    if not po:
        raise HTTPException(status_code=404, detail="充值订单不存在")
    if user.role != "admin" and po.account_id != get_account_id(user):
        raise HTTPException(status_code=403, detail="无权查询该充值订单")
    account = db.query(User).filter_by(id=po.account_id).first()
    data = _serialize_payment_order(po, users_map=_build_users_map(db, {po.account_id}))
    data["balance"] = round((account.balance if account else 0.0) or 0.0, 2)
    return data


@app.get("/api/admin/payment-orders")
def admin_list_payment_orders(
    page: Optional[int] = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=20),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    items = db.query(PaymentOrder).order_by(PaymentOrder.created_at.desc(), PaymentOrder.id.desc()).all()
    pg = paginate_list(items, page or 1, page_size)
    users_map = _build_users_map(db, {po.account_id for po in pg["items"]})
    pg["items"] = [_serialize_payment_order(po, users_map=users_map) for po in pg["items"]]
    return pg


@app.post("/api/pay/notify/wechat")
async def wechat_pay_notify(request: Request, db: Session = Depends(get_db)):
    raw_body = (await request.body()).decode("utf-8", errors="ignore")
    apiv3_key = _get_cfg_str(db, "wx_apiv3_key")
    if not apiv3_key or len(apiv3_key.encode("utf-8")) != 32:
        return JSONResponse(status_code=500, content={"code": "FAIL", "message": "APIv3 key not configured"})

    # 如已配置微信支付公钥/平台证书公钥，则强制校验签名
    platform_pub_key = _get_cfg_str(db, "wx_platform_public_key")
    if platform_pub_key:
        wx_ts = request.headers.get("Wechatpay-Timestamp", "")
        wx_nonce = request.headers.get("Wechatpay-Nonce", "")
        wx_sig = request.headers.get("Wechatpay-Signature", "")
        verify_msg = f"{wx_ts}\n{wx_nonce}\n{raw_body}\n".encode("utf-8")
        if not _rsa_verify_sha256(platform_pub_key, verify_msg, wx_sig):
            return JSONResponse(status_code=401, content={"code": "FAIL", "message": "Invalid signature"})

    try:
        body_json = json.loads(raw_body)
        resource = body_json.get("resource") or {}
        nonce = resource["nonce"].encode("utf-8")
        ciphertext = base64.b64decode(resource["ciphertext"])
        associated_data = (resource.get("associated_data") or "").encode("utf-8")
        _, _, _, AESGCM = _load_crypto()
        aesgcm = AESGCM(apiv3_key.encode("utf-8"))
        decrypted = aesgcm.decrypt(nonce, ciphertext, associated_data).decode("utf-8")
        tx = json.loads(decrypted)
    except Exception:
        return JSONResponse(status_code=400, content={"code": "FAIL", "message": "Decrypt failed"})

    if tx.get("trade_state") == "SUCCESS":
        out_trade_no = tx.get("out_trade_no", "")
        transaction_id = tx.get("transaction_id", "")
        _settle_payment_order(db, out_trade_no=out_trade_no, trade_no=transaction_id, channel_label="微信支付")

    return {"code": "SUCCESS", "message": "成功"}


@app.post("/api/pay/notify/alipay")
async def alipay_pay_notify(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    params = {k: str(v) for k, v in form.items()}
    sign = params.pop("sign", "")
    params.pop("sign_type", None)

    alipay_pub_key = _get_cfg_str(db, "alipay_public_key")
    if not alipay_pub_key:
        return PlainTextResponse("failure", status_code=500)

    sign_content = "&".join(f"{k}={params[k]}" for k in sorted(params.keys()) if params[k] != "")
    if not _rsa_verify_sha256(alipay_pub_key, sign_content.encode("utf-8"), sign):
        return PlainTextResponse("failure", status_code=401)

    trade_status = params.get("trade_status", "")
    if trade_status in ("TRADE_SUCCESS", "TRADE_FINISHED"):
        out_trade_no = params.get("out_trade_no", "")
        trade_no = params.get("trade_no", "")
        _settle_payment_order(db, out_trade_no=out_trade_no, trade_no=trade_no, channel_label="支付宝")

    return PlainTextResponse("success")


# ==================== 前端兜底路由（必须放在最后） ====================
@app.get("/{full_path:path}")
def catch_all(full_path: str):
    if full_path.startswith("api/") or full_path.startswith("uploads/"):
        raise HTTPException(status_code=404, detail="Not Found")
    if os.path.exists(STATIC_INDEX):
        return FileResponse(STATIC_INDEX)
    raise HTTPException(status_code=404, detail=f"Not Found: {STATIC_INDEX}")
