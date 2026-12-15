import os
from datetime import datetime, timedelta
from typing import Optional
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, ForeignKey
from sqlalchemy.orm import declarative_base, sessionmaker, Session, relationship
from jose import jwt, JWTError
from passlib.context import CryptContext

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./warehouse.db")
SECRET_KEY = os.getenv("SECRET_KEY", "CHANGE_THIS_SECRET_BEFORE_DEPLOYMENT")
ALGORITHM = "HS256"
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/login")

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(80), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), default="member")
    created_at = Column(DateTime, default=datetime.utcnow)

class Item(Base):
    __tablename__ = "items"
    id = Column(Integer, primary_key=True)
    code = Column(String(80), unique=True, nullable=False)
    name = Column(String(200), nullable=False)
    unit = Column(String(40), default="عدد")
    stock = Column(Float, default=0)
    min_stock = Column(Float, default=0)
    target_stock = Column(Float, default=0)
    location = Column(String(120), default="")
    updated_at = Column(DateTime, default=datetime.utcnow)

class Movement(Base):
    __tablename__ = "movements"
    id = Column(Integer, primary_key=True)
    item_id = Column(Integer, ForeignKey("items.id"), nullable=False)
    kind = Column(String(20), nullable=False)
    quantity = Column(Float, nullable=False)
    note = Column(String(500), default="")
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    item = relationship("Item")
    user = relationship("User")

Base.metadata.create_all(bind=engine)
app = FastAPI(title="سامانه کنترل موجودی انبار")
app.mount("/static", StaticFiles(directory="static"), name="static")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = int(payload.get("sub"))
    except (JWTError, TypeError, ValueError):
        raise HTTPException(status_code=401, detail="نشست معتبر نیست")
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="کاربر پیدا نشد")
    return user

def admin_only(user=Depends(current_user)):
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="فقط مدیر سامانه مجاز است")
    return user

class AuthIn(BaseModel):
    username: str = Field(min_length=3, max_length=80)
    password: str = Field(min_length=8, max_length=128)

class ItemIn(BaseModel):
    code: str
    name: str
    unit: str = "عدد"
    stock: float = 0
    min_stock: float = 0
    target_stock: float = 0
    location: str = ""

class MovementIn(BaseModel):
    item_id: int
    kind: str
    quantity: float = Field(gt=0)
    note: str = ""

@app.get("/")
def home():
    return FileResponse("static/index.html")

@app.post("/api/register")
def register(data: AuthIn, db: Session = Depends(get_db)):
    if db.query(User).filter(User.username == data.username).first():
        raise HTTPException(400, "این نام کاربری قبلاً ثبت شده است")
    count = db.query(User).count()
    user = User(username=data.username, password_hash=pwd_context.hash(data.password),
                role="admin" if count == 0 else "member")
    db.add(user); db.commit(); db.refresh(user)
    return {"message": "حساب ساخته شد", "role": user.role}

@app.post("/api/login")
def login(data: AuthIn, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == data.username).first()
    if not user or not pwd_context.verify(data.password, user.password_hash):
        raise HTTPException(401, "نام کاربری یا رمز عبور اشتباه است")
    token = jwt.encode({"sub": str(user.id), "exp": datetime.utcnow()+timedelta(hours=12)}, SECRET_KEY, algorithm=ALGORITHM)
    return {"access_token": token, "token_type": "bearer", "username": user.username, "role": user.role}

@app.get("/api/me")
def me(user=Depends(current_user)):
    return {"username": user.username, "role": user.role}

@app.get("/api/items")
def list_items(db: Session = Depends(get_db), user=Depends(current_user)):
    return db.query(Item).order_by(Item.name).all()

@app.post("/api/items")
def add_item(data: ItemIn, db: Session = Depends(get_db), user=Depends(current_user)):
    if db.query(Item).filter(Item.code == data.code).first():
        raise HTTPException(400, "کد کالا تکراری است")
    if min(data.stock, data.min_stock, data.target_stock) < 0:
        raise HTTPException(400, "مقادیر نمی‌توانند منفی باشند")
    item = Item(**data.model_dump(), updated_at=datetime.utcnow())
    db.add(item); db.commit(); db.refresh(item)
    return item

@app.put("/api/items/{item_id}")
def update_item(item_id: int, data: ItemIn, db: Session = Depends(get_db), user=Depends(current_user)):
    item = db.query(Item).filter(Item.id == item_id).first()
    if not item: raise HTTPException(404, "کالا پیدا نشد")
    duplicate = db.query(Item).filter(Item.code == data.code, Item.id != item_id).first()
    if duplicate: raise HTTPException(400, "کد کالا تکراری است")
    for k,v in data.model_dump().items(): setattr(item,k,v)
    item.updated_at = datetime.utcnow()
    db.commit(); db.refresh(item)
    return item

@app.delete("/api/items/{item_id}")
def delete_item(item_id: int, db: Session = Depends(get_db), user=Depends(admin_only)):
    item = db.query(Item).filter(Item.id == item_id).first()
    if not item: raise HTTPException(404, "کالا پیدا نشد")
    db.delete(item); db.commit()
    return {"message":"حذف شد"}

@app.post("/api/movements")
def movement(data: MovementIn, db: Session = Depends(get_db), user=Depends(current_user)):
    if data.kind not in ("in", "out"): raise HTTPException(400, "نوع گردش نامعتبر است")
    item = db.query(Item).filter(Item.id == data.item_id).first()
    if not item: raise HTTPException(404, "کالا پیدا نشد")
    if data.kind == "out" and data.quantity > item.stock:
        raise HTTPException(400, "موجودی برای این خروج کافی نیست")
    item.stock += data.quantity if data.kind == "in" else -data.quantity
    item.updated_at = datetime.utcnow()
    row = Movement(item_id=item.id, kind=data.kind, quantity=data.quantity, note=data.note, user_id=user.id)
    db.add(row); db.commit()
    return {"message":"گردش ثبت شد", "stock":item.stock}

@app.get("/api/alerts")
def alerts(db: Session = Depends(get_db), user=Depends(current_user)):
    items = db.query(Item).filter(Item.stock < Item.min_stock).order_by(Item.stock).all()
    result=[]
    for i in items:
        target = i.target_stock if i.target_stock > 0 else i.min_stock
        result.append({"id":i.id,"code":i.code,"name":i.name,"stock":i.stock,"min_stock":i.min_stock,
                       "unit":i.unit,"location":i.location,"suggested_qty":max(0,target-i.stock),
                       "severity":"تمام‌شده" if i.stock <= 0 else "زیر حداقل"})
    return result

@app.get("/api/movements")
def movements(db: Session = Depends(get_db), user=Depends(current_user)):
    rows = db.query(Movement).order_by(Movement.created_at.desc()).limit(100).all()
    return [{"id":r.id,"item":r.item.name,"code":r.item.code,"kind":r.kind,"quantity":r.quantity,
             "note":r.note,"username":r.user.username,"created_at":r.created_at.isoformat()} for r in rows]

@app.get("/api/users")
def users(db: Session = Depends(get_db), user=Depends(admin_only)):
    return [{"id":u.id,"username":u.username,"role":u.role} for u in db.query(User).order_by(User.id).all()]
