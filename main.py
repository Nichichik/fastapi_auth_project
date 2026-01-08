from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session
import models, schemas
from database import engine, get_db, SessionLocal
from sqlalchemy import text
import auth
from typing import List
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import jwt, JWTError


models.Base.metadata.create_all(bind=engine)
app = FastAPI(title="Custom Auth System")


@app.on_event("startup")
def startup_populate_db():
    db = SessionLocal()
    try:
        if not db.query(models.Role).first():
            db.add_all([
                models.Role(id=1, name="admin"),
                models.Role(id=2, name="manager"),
                models.Role(id=3, name="user"),
                models.Role(id=4, name="guest")
            ])
            db.commit()
            print("Базовые роли созданы!")

        if not db.query(models.Permission).filter(models.Permission.resource == "orders").first():
            db.add_all([
                models.Permission(role_id=3, resource="orders", can_read=True, can_read_all=False),
                models.Permission(role_id=1, resource="orders", can_read=True, can_read_all=True, can_delete_all=True)
            ])
            db.commit()
            print("Права на заказы созданы!")

        if not db.query(models.Permission).filter(models.Permission.resource == "users").first():
            db.add(models.Permission(role_id=1, resource="users", can_read=True, can_read_all=True))
            db.commit()
            print("Права на управление пользователями созданы!")

        if not db.query(models.User).first():
            hashed_pass = auth.hash_password("Pass1234!")
            db.add_all([
                models.User(id=1, email="admin@test.com", full_name="Главный Админ", hashed_password=hashed_pass, role_id=1),
                models.User(id=2, email="user@test.com", full_name="Обычный Юзер", hashed_password=hashed_pass, role_id=3)
            ])
            db.commit()
            print("Тестовые пользователи созданы!")

            if not db.query(models.Order).first():
                db.add_all([
                    models.Order(item_name="iPhone 15", price=100000, owner_id=2),
                    models.Order(item_name="MacBook Pro", price=200000, owner_id=2),
                    models.Order(item_name="Секретный сейф", price=50000, owner_id=1)
                ])
                db.commit()
                print(">>> СИСТЕМА ГОТОВА: Тестовые заказы загружены!")

    except Exception as e:
        print(f"Ошибка при наполнении базы: {e}")
    finally:
        db.close()


@app.get("/")
def home():
    return {"message": "Система авторизации работает"}


@app.post("/register", response_model=schemas.UserOut)
def register_user(user: schemas.UserCreate, db: Session = Depends(get_db)):
    db_user = db.query(models.User).filter(models.User.email == user.email).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Email уже зарегистрирован")

    hashed_pass = auth.hash_password(user.password)
    new_user = models.User(
        email=user.email,
        full_name=user.full_name,
        hashed_password=hashed_pass,
        role_id=1
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user


@app.post("/login", response_model=schemas.Token)
def login(user_credentials: schemas.UserLogin, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == user_credentials.email).first()

    if not user or not auth.verify_password(user_credentials.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Неверный email или пароль")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Ваш аккаунт удален. Доступ запрещен.")

    access_token = auth.create_access_token(data={"sub": user.email})
    return {"access_token": access_token, "token_type": "bearer"}


security = HTTPBearer()


def get_current_user(creds: HTTPAuthorizationCredentials = Depends(security), db: Session = Depends(get_db)):
    token = creds.credentials

    credentials_exception = HTTPException(
        status_code=401,
        detail="Не удалось проверить учетные данные",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, auth.SECRET_KEY, algorithms=[auth.ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception

    user = db.query(models.User).filter(models.User.email == email).first()
    if user is None:
        raise credentials_exception
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Аккаунт деактивирован")
    return user


@app.get("/users/me", response_model=schemas.UserOut)
def read_users_me(current_user: models.User = Depends(get_current_user)):
    return current_user


@app.patch("/users/me", response_model=schemas.UserOut)
def update_user_me(
        obj_in: schemas.UserUpdate,
        current_user: models.User = Depends(get_current_user),
        db: Session = Depends(get_db)
):
    if obj_in.full_name:
        current_user.full_name = obj_in.full_name
    if obj_in.email:
        email_exists = db.query(models.User).filter(models.User.email == obj_in.email).first()
        if email_exists and email_exists.id != current_user.id:
            raise HTTPException(status_code=400, detail="Этот Email уже занят")
        current_user.email = obj_in.email

    db.commit()
    db.refresh(current_user)
    return current_user


@app.delete("/users/me")
def delete_user_me(
        current_user: models.User = Depends(get_current_user),
        db: Session = Depends(get_db)
):
    current_user.is_active = False
    db.commit()
    return {"message": "Аккаунт деактивирован. Вы больше не сможете войти."}


def check_permission(resource: str, action: str):
    def decorator(current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
        permission = db.query(models.Permission).filter(
            models.Permission.role_id == current_user.role_id,
            models.Permission.resource == resource
        ).first()

        if not permission or not getattr(permission, f"can_{action}", False):
            raise HTTPException(status_code=403, detail="Доступ запрещен (недостаточно прав)")

        return permission

    return decorator


@app.get("/orders")
def get_orders(
        current_user: models.User = Depends(get_current_user),
        perm: models.Permission = Depends(check_permission("orders", "read")),
        db: Session = Depends(get_db)
):
    query = db.query(models.Order)

    if not perm.can_read_all:
        query = query.filter(models.Order.owner_id == current_user.id)

    return query.all()


@app.get("/users", response_model=List[schemas.UserOut])
def get_all_users(
        current_user: models.User = Depends(get_current_user),
        perm: models.Permission = Depends(check_permission("users", "read")),
        db: Session = Depends(get_db)
):
    if perm.can_read_all:
        users = db.query(models.User).all()
        return users

    raise HTTPException(status_code=403, detail="Только админ может видеть список всех пользователей")


@app.get("/permissions", response_model=List[schemas.PermissionOut])
def get_all_permissions(
        current_user: models.User = Depends(get_current_user),
        db: Session = Depends(get_db)
):
    if current_user.role_id != 1:
        raise HTTPException(status_code=403, detail="Только админ может управлять правами")

    return db.query(models.Permission).all()


@app.patch("/permissions/{perm_id}")
def update_permission(
        perm_id: int,
        can_read: bool = None,
        can_read_all: bool = None,
        can_create: bool = None,
        can_update: bool = None,
        can_delete: bool = None,
        current_user: models.User = Depends(get_current_user),
        db: Session = Depends(get_db)
):
    if current_user.role_id != 1:
        raise HTTPException(status_code=403, detail="Только админ может менять права")

    perm = db.query(models.Permission).filter(models.Permission.id == perm_id).first()
    if not perm:
        raise HTTPException(status_code=404, detail="Правило не найдено")

    if can_read is not None: perm.can_read = can_read
    if can_read_all is not None: perm.can_read_all = can_read_all
    if can_create is not None: perm.can_create = can_create
    if can_update is not None: perm.can_update = can_update
    if can_delete is not None: perm.can_delete = can_delete

    db.commit()
    return {"message": "Все права успешно обновлены", "permission": perm}


@app.post("/logout")
def logout(current_user: models.User = Depends(get_current_user)):
    return {"message": f"Пользователь {current_user.email} успешно вышел из системы"}