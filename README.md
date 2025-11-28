# python-app.pyam
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session
from database import engine, SessionLocal, Base
from models import User
import auth, schemas

Base.metadata.create_all(bind=engine)

app = FastAPI(title="User Auth API")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@app.post("/register")
def register(user: schemas.UserCreate, db: Session = Depends(get_db)):
    exists = db.query(User).filter(User.username == user.username).first()
    if exists:
        raise HTTPException(status_code=400, detail="Username already exists")

    hashed_pw = auth.hash_password(user.password)
    new_user = User(username=user.username, email=user.email, password=hashed_pw)

    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return {"message": "User created successfully"}

@app.post("/login")
def login(request: schemas.UserLogin, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == request.username).first()

    if not user or not auth.verify_password(request.password, user.password):
        raise HTTPException(status_code=400, detail="Invalid username or password")

    token = auth.create_token({"username": user.username})

    return {"access_token": token, "token_type": "bearer"}
