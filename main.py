import sqlite3
import shortuuid
from passlib.hash import pbkdf2_sha256
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from pydantic import BaseModel
from typing import Annotated

app = FastAPI()

app.add_middleware(SessionMiddleware, secret_key="fgskeufhJSJFHeoWHFIDFUJfklsf")

templates = Jinja2Templates(directory="Pages")


# ─────────────────────────────────────────
# БАЗА ДАННЫХ
# ─────────────────────────────────────────

def get_db():
    conn = sqlite3.connect("chat.db")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            user_id  TEXT    PRIMARY KEY,
            username TEXT    UNIQUE NOT NULL,
            password TEXT    NOT NULL,
            email    TEXT    UNIQUE NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            message_id  INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id   TEXT NOT NULL,
            receiver_id TEXT NOT NULL,
            text        TEXT    NOT NULL,
            is_read     INTEGER DEFAULT 0,
            created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (sender_id)   REFERENCES users(user_id),
            FOREIGN KEY (receiver_id) REFERENCES users(user_id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS contacts (
            user_id    TEXT NOT NULL,
            contact_id TEXT NOT NULL,
            FOREIGN KEY (user_id)    REFERENCES users(user_id),
            FOREIGN KEY (contact_id) REFERENCES users(user_id)
        )
    """)

    conn.commit()
    conn.close()


init_db()


# ─────────────────────────────────────────
# ФУНКЦИИ ДЛЯ РАБОТЫ С БД
# ─────────────────────────────────────────


def get_user(username: str):
    """Возвращает все данные о пользователе с таким именем"""
    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()
    conn.close()
    return user


def get_username_by_id(user_id: str):
    conn = get_db()
    user = conn.execute(
        "SELECT username FROM users WHERE user_id = ?", (user_id,)
    ).fetchone()
    conn.close()
    return user


def get_id_by_username(username: str):
    conn = get_db()
    user = conn.execute(
        "SELECT user_id FROM users WHERE username = ?", (username,)
    ).fetchone()
    conn.close()
    return user['user_id']


def create_user(username: str, password: str, email: str) -> bool:
    conn = get_db()
    try:
        conn.execute(
            """INSERT INTO users (user_id, username, password, email)
               VALUES (?, ?, ?, ?)""",
            (shortuuid.uuid(), username, pbkdf2_sha256.hash(password), email)
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()


def save_message(sender_id: str, receiver_id: str, text: str):
    conn = get_db()
    conn.execute(
        "INSERT INTO messages (sender_id, receiver_id, text) VALUES (?, ?, ?)",
        (sender_id, receiver_id, text)
    )
    conn.commit()
    conn.close()


def get_messages_between(sender_id: str, receiver_id: str, limit: int = 50):
    '''
    Получение переписки пользователей
    '''
    conn = get_db()
    messages = conn.execute("""
        SELECT messages.message_id,
               messages.text,
               messages.created_at,
               messages.is_read,
               sender.username   AS sender_name,
               receiver.username AS receiver_name
        FROM messages
        JOIN users AS sender   ON sender.user_id = messages.sender_id
        JOIN users AS receiver ON receiver.user_id = messages.receiver_id
        WHERE (messages.sender_id = ? AND messages.receiver_id = ?)
           OR (messages.sender_id = ? AND messages.receiver_id = ?)
        ORDER BY messages.created_at
        LIMIT ?
    """, (sender_id, receiver_id, receiver_id, sender_id, limit)).fetchall()
    conn.close()
    return messages


def add_contact(a_user_id: str, b_user_id: str):
    """
    Взаимно добавляет контакты пользователей в бд
    """
    conn = get_db()
    conn.execute(
        "INSERT INTO contacts (user_id, contact_id) VALUES (?, ?), (?, ?)",
        (a_user_id, b_user_id, b_user_id, a_user_id)
    )
    conn.commit()
    conn.close()


def get_contacts(user_id: str):
    """
    Возвращает контакты пользователя
    """
    conn = get_db()
    contacts = conn.execute("""
        SELECT users.user_id, users.username
        FROM contacts
        JOIN users ON users.user_id = contacts.contact_id
        WHERE contacts.user_id = ?
    """, (user_id,)).fetchall()
    conn.close()
    return contacts


def contact_exist(a_user_id: str, b_user_id: str) -> bool:
    """
    Проверка наличия контактов
    """
    conn = get_db()
    contacts = conn.execute("""
        SELECT user_id, contact_id FROM contacts
        WHERE (user_id=? and contact_id=?) or (contact_id=? and user_id=?)
        """, (a_user_id, b_user_id, a_user_id, b_user_id,)).fetchall()
    conn.close()
    if contacts:
        return True
    return False


# ─────────────────────────────────────────
# МОДЕЛИ ДАННЫХ
# ─────────────────────────────────────────

class MessageInput(BaseModel):
    text: str


class AddContactID(BaseModel):
    contact_id: str


# ─────────────────────────────────────────
# РОУТЫ — СТРАНИЦЫ
# ─────────────────────────────────────────


@app.get("/")
async def root():
    return RedirectResponse(url="/login/")


@app.get("/login/", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request})


@app.post("/login/")
async def login(
    request: Request,
    username: Annotated[str, Form()],
    password: Annotated[str, Form()]
               ):
    user = get_user(username)
    if user and pbkdf2_sha256.verify(password, user["password"]):
        request.session["username"] = username
        return RedirectResponse(url="/chat/", status_code=303)
    return RedirectResponse(url="/error/?msg=Неверный+логин+или+пароль", status_code=303)


@app.get("/register/", response_class=HTMLResponse)
async def register_page(request: Request):
    return templates.TemplateResponse("register.html", {"request": request})


@app.post("/register/")
async def register(
    request: Request,
    username: Annotated[str, Form()],
    email: Annotated[str, Form()],
    password: Annotated[str, Form()],
    password2: Annotated[str, Form()]
):
    if password != password2:
        return RedirectResponse(url="/error/?msg=Пароли+не+совпадают", status_code=303)
    success = create_user(username, password, email)
    if success:
        return RedirectResponse(url="/login/", status_code=303)
    return RedirectResponse(url="/error/?msg=Такой+логин+или+почта+уже+заняты", status_code=303)


@app.get("/chat/", response_class=HTMLResponse)
async def chat_page(request: Request):
    username = request.session.get("username")
    user_id = get_id_by_username(str(username))
    if not username:
        return RedirectResponse(url="/login/")
    return templates.TemplateResponse("chat.html", {"request": request, "username": username, 'userid': user_id})  # передали данные Jinja


@app.get("/error/", response_class=HTMLResponse)
async def error_page(request: Request):
    return templates.TemplateResponse("error.html", {"request": request})


@app.get("/logout/")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/login/", status_code=303)


# ─────────────────────────────────────────
# РОУТЫ — API ДЛЯ FETCH
# ─────────────────────────────────────────

@app.post("/messages/{receiver_id}")
async def post_message(request: Request, receiver_id: str, message: MessageInput):
    """
    receiver_id — из URL: /messages/2 значит отправляем пользователю
    sender_id   — из сессии: кто сейчас залогинен
    """
    username = request.session.get("username")
    if not username:
        return {"error": "не авторизован"}

    sender = get_user(username)       # получаем объект отправителя
    save_message(sender["user_id"], receiver_id, message.text)
    return {"ok": True}


@app.get("/messages/{receiver_id}")
async def get_messages_route(request: Request, receiver_id: str):
    """
    Возвращает переписку между текущим пользователем и receiver_id.
    JOIN в get_messages_between даёт нам username — фронтенд покажет имя,
    а не id.
    """
    username = request.session.get("username")
    if not username:
        return {"error": "не авторизован"}

    sender = get_user(username)
    msgs = get_messages_between(sender['user_id'], receiver_id)

    return [
        {
            "username":  m["sender_name"],   # имя отправителя для отображения
            "text":      m["text"],
            "time":      m["created_at"],
            "is_read":   m["is_read"]
        }
        for m in msgs
    ]


@app.get("/contacts/")
async def get_contacts_route(request: Request):
    """
    Возвращает список контактов текущего пользователя.
    Фронтенд вызывает это при загрузке страницы чтобы нарисовать сайдбар.
    """
    username = request.session.get("username")
    if not username:
        return {"error": "не авторизован"}

    user = get_user(username)
    contacts = get_contacts(user["user_id"])
    return [{"id": c["user_id"], "username": c["username"]} for c in contacts]


@app.post("/contacts/add/")
async def add_new_contact(id: AddContactID, request: Request):
    if get_username_by_id(id.contact_id):
        adder = get_user(str(request.session.get("username")))
        if adder['user_id'] != id.contact_id:
            if (not contact_exist(id.contact_id, adder['user_id'])):
                add_contact(id.contact_id, adder['user_id'])
                return {"ok": True}
            else:
                return {"ok": False, "error": "Этот контакт уже добавлен"}
        else:
            return {"ok": False, "error": "Нельзя добавить себя"}
    return {"ok": False, "error": "Пользователь не найден"}
