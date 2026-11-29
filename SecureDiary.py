# -*- coding: cp949 -*-

from flask import (
    Flask, request, redirect,
    render_template_string, abort,
    session, g
)

from datetime import date, timedelta
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from authlib.integrations.flask_client import OAuth
from urllib.parse import urlencode
from dotenv import load_dotenv

import sqlite3
import os
import json
import base64
import calendar
import threading
import secrets
import hmac


# ==========================================
# 환경 설정 파일 불러오기
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env", override=True)


# ==========================================
# 서비스 A, B 생성
# ==========================================

app = Flask(__name__)
tracker = Flask("MindTracker")


# ==========================================
# Keycloak 설정
# ==========================================

ISSUER = os.environ["KEYCLOAK_ISSUER"]

DISCOVERY_URL = (
    ISSUER + "/.well-known/openid-configuration"
)

LOGOUT_URL = (
    ISSUER + "/protocol/openid-connect/logout"
)

DIARY_CLIENT_ID = os.environ["DIARY_CLIENT_ID"]
TRACKER_CLIENT_ID = os.environ["TRACKER_CLIENT_ID"]

DIARY_CLIENT_SECRET = os.environ["DIARY_CLIENT_SECRET"]
TRACKER_CLIENT_SECRET = os.environ["TRACKER_CLIENT_SECRET"]

DIARY_PORT = int(os.environ["DIARY_PORT"])
TRACKER_PORT = int(os.environ["TRACKER_PORT"])

DIARY_URL = f"http://localhost:{DIARY_PORT}"
TRACKER_URL = f"http://localhost:{TRACKER_PORT}"


# ==========================================
# 데이터베이스 및 암호화 키 경로
# ==========================================

DB_PATH = BASE_DIR / "secure_diary_sso.db"
KEY_PATH = BASE_DIR / "aes_sso.key"


# ==========================================
# 로그인 세션 저장
# ==========================================

AUTH_SESSIONS = {}

AUTH_LOCK = threading.RLock()


# ==========================================
# 감정 종류
# ==========================================

emotions = [
    "행복",
    "평온",
    "보통",
    "슬픔",
    "화남"
]

emoji = {
    "행복": "&#128522;",
    "평온": "&#128524;",
    "보통": "&#128528;",
    "슬픔": "&#128546;",
    "화남": "&#128545;"
}

colors = {
    "행복": "#89aa92",
    "평온": "#939dc3",
    "보통": "#aaaaaa",
    "슬픔": "#c8a0aa",
    "화남": "#d98282"
}


# ==========================================
# AES-256 암호화 키 생성
# ==========================================

def load_key():

    if KEY_PATH.exists():
        return KEY_PATH.read_bytes()

    if DB_PATH.exists():
        raise RuntimeError(
            "암호화 키가 없습니다."
        )

    key = AESGCM.generate_key(
        bit_length=256
    )

    KEY_PATH.write_bytes(key)

    return key


key = load_key()

aes = AESGCM(key)


# ==========================================
# 데이터 암호화
# ==========================================

def encrypt_data(data):

    plaintext = json.dumps(
        data,
        ensure_ascii=False
    ).encode("utf-8")

    nonce = os.urandom(12)

    owner = g.user["sub"].encode("utf-8")

    ciphertext = aes.encrypt(
        nonce,
        plaintext,
        owner
    )

    return nonce, ciphertext


# ==========================================
# 데이터 복호화 및 무결성 검증
# ==========================================

def decrypt_data(nonce, ciphertext):

    try:

        owner = g.user["sub"].encode("utf-8")

        plaintext = aes.decrypt(
            nonce,
            ciphertext,
            owner
        )

        return json.loads(
            plaintext.decode("utf-8")
        )

    except (InvalidTag, ValueError):

        return None


# ==========================================
# 데이터베이스 생성
# ==========================================

def init_db():

    conn = sqlite3.connect(DB_PATH)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS diaries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner TEXT NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL
        )
    """)

    conn.commit()
    conn.close()


init_db()


# ==========================================
# 전체 일기 조회
# ==========================================

def get_diaries():

    conn = sqlite3.connect(DB_PATH)

    conn.row_factory = sqlite3.Row

    rows = conn.execute("""
        SELECT *
        FROM diaries
        WHERE owner = ?
        ORDER BY id DESC
    """, (
        g.user["sub"],
    )).fetchall()

    conn.close()

    diaries = []

    for row in rows:

        data = decrypt_data(
            row["nonce"],
            row["ciphertext"]
        )

        cipher = base64.b64encode(
            row["ciphertext"]
        ).decode("ascii")

        if data is None:

            diaries.append({
                "id": row["id"],
                "valid": False,
                "ciphertext": cipher
            })

        else:

            data["id"] = row["id"]
            data["valid"] = True
            data["ciphertext"] = cipher

            diaries.append(data)

    diaries.sort(
        key=lambda diary: diary.get("date", ""),
        reverse=True
    )

    return diaries


# ==========================================
# 특정 일기 조회
# ==========================================

def get_diary(diary_id):

    for diary in get_diaries():

        if diary["id"] == diary_id:

            return diary

    return None


# ==========================================
# 입력값 검증
# ==========================================

def get_form_data():

    title = request.form["title"].strip()
    content = request.form["content"].strip()
    emotion = request.form["emotion"]
    diary_date = request.form["diary_date"]

    if not title or not content:

        abort(
            400,
            "제목과 내용을 입력해주세요."
        )

    if emotion not in emotions:

        abort(
            400,
            "잘못된 감정입니다."
        )

    try:

        diary_date = date.fromisoformat(
            diary_date
        ).isoformat()

    except ValueError:

        abort(
            400,
            "잘못된 날짜입니다."
        )

    return {
        "title": title,
        "content": content,
        "emotion": emotion,
        "date": diary_date
    }


# ==========================================
# 공통 웹사이트 디자인
# ==========================================

CSS = """
<style>

body {
    background: var(--background);
    font-family: Arial, sans-serif;
    max-width: 800px;
    margin: 40px auto;
    padding: 20px;
}

.header {
    background: var(--primary);
    color: white;
    padding: 25px;
    border-radius: 15px;
    margin-bottom: 20px;
}

.header h1 {
    margin: 0;
}

.card {
    background: white;
    padding: 25px;
    border-radius: 12px;
    margin-bottom: 20px;
}

input, textarea, select {
    width: 100%;
    padding: 12px;
    margin: 10px 0 20px;
    border: 1px solid #cccccc;
    border-radius: 6px;
    box-sizing: border-box;
    font-size: 15px;
}

textarea {
    height: 150px;
    resize: vertical;
}

button {
    width: 100%;
    padding: 14px;
    background: var(--primary);
    color: white;
    border: none;
    border-radius: 6px;
    cursor: pointer;
    font-size: 16px;
}

button:hover {
    opacity: 0.85;
}

a {
    color: var(--primary);
    text-decoration: none;
}

hr {
    border: none;
    border-top: 2px solid #dddddd;
    margin: 20px 0;
}

.diary {
    padding: 15px 0;
    border-bottom: 1px solid #dddddd;
}

.diary-date {
    color: #777777;
    font-size: 14px;
}

.diary-content {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
}

.security-status {
    color: #35634b;
    font-size: 14px;
    font-weight: bold;
}

.error-status {
    color: #c0392b;
    font-weight: bold;
}

.cipher-box {
    background: #f2f4f2;
    padding: 15px;
    border-radius: 8px;
    margin-top: 10px;
    overflow-wrap: anywhere;
    font-family: monospace;
    font-size: 13px;
}

details {
    margin-top: 15px;
}

summary {
    color: var(--primary);
    cursor: pointer;
}

.actions {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-top: 15px;
}

.edit-button {
    background: #35634b;
    color: white;
    padding: 8px 20px;
    border-radius: 6px;
}

.delete-button {
    background: #c45c5c;
    padding: 8px 20px;
    width: auto;
}

.cancel-button {
    display: block;
    text-align: center;
    background: #eeeeee;
    color: #555555;
    padding: 12px;
    border-radius: 6px;
    margin-top: 10px;
}

.logout-button {
    background: #c45c5c;
    width: auto;
    padding: 10px 20px;
}

.user-info {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 15px;
    flex-wrap: wrap;
}

.google-button {
    background: #4285f4;
    color: white;
    padding: 15px;
    border-radius: 8px;
}

.month-control {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 20px;
}

.month-control a {
    background: #ededf5;
    padding: 10px 15px;
    border-radius: 6px;
}

table {
    width: 100%;
    table-layout: fixed;
    border-collapse: separate;
    border-spacing: 4px;
}

th {
    color: #777777;
    padding: 12px 0;
}

td {
    height: 75px;
    text-align: center;
    vertical-align: top;
    border-radius: 10px;
}

td a {
    display: block;
    min-height: 65px;
    padding: 5px;
}

td a:hover {
    background: #eeeeff;
    border-radius: 10px;
}

.today {
    background: #dfe1ef;
    font-weight: bold;
}

.selected {
    outline: 2px solid #4b506f;
}

.day-number {
    font-size: 17px;
    margin-bottom: 5px;
}

.emoji {
    font-size: 23px;
}

.stat-row {
    display: flex;
    align-items: center;
    gap: 12px;
    margin: 20px 0;
}

.stat-label {
    width: 45px;
}

.bar-background {
    background: #e6e6ec;
    height: 16px;
    border-radius: 20px;
    flex: 1;
    overflow: hidden;
}

.bar {
    height: 16px;
    border-radius: 20px;
}

.percentage {
    width: 65px;
    text-align: right;
}

</style>
"""


# ==========================================
# 로그인 화면
# ==========================================

LOGIN_HTML = """

<!DOCTYPE html>

<html>

<head>

    <meta charset="UTF-8">

    <title>{{ name }}</title>

    {{ css | safe }}

</head>

<body style="
    --primary: {{ primary }};
    --background: {{ background }};
">

    <div class="header">

        <h1>{{ name }}</h1>

        <p>{{ subtitle }}</p>

    </div>

    <div class="card">

        <h2>{{ message }}</h2>

        <p>
            Google 계정으로 로그인하여
            서비스를 이용하세요.
        </p>

        <p class="security-status">
            Keycloak SSO 인증 적용
        </p>

        <form action="/login" method="GET">

            <button class="google-button">

                Google 계정으로 로그인

            </button>

        </form>

    </div>

</body>

</html>

"""


# ==========================================
# Keycloak SSO 설정
# ==========================================

def configure_sso(
    web,
    client_id,
    client_secret,
    port,
    name,
    subtitle,
    primary,
    background,
    other
):

    if not client_secret:

        raise RuntimeError(
            client_id.upper()
            + "_CLIENT_SECRET 설정을 확인하세요."
        )

    # 서비스별 독립적인 Flask 세션 설정

    web.config.update(

        SECRET_KEY=secrets.token_hex(32),

        SESSION_COOKIE_NAME=client_id + "_session",

        SESSION_COOKIE_HTTPONLY=True,

        SESSION_COOKIE_SAMESITE="Lax",

        SESSION_COOKIE_SECURE=False

    )

    origin = f"http://localhost:{port}"


    # OAuth 클라이언트 등록

    oauth = OAuth(web)

    oidc = oauth.register(

        name="keycloak",

        client_id=client_id,

        client_secret=client_secret,

        server_metadata_url=DISCOVERY_URL,

        client_kwargs={

            "scope": "openid profile email",

            "code_challenge_method": "S256"

        }

    )


    # 로그인 페이지 출력

    def login_page(message="로그인이 필요합니다."):

        return render_template_string(

            LOGIN_HTML,

            css=CSS,

            name=name,

            subtitle=subtitle,

            primary=primary,

            background=background,

            other=other,

            message=message

        )


    # 현재 서비스 세션 및 쿠키 삭제

    def clear_local_session():

        handle = session.get("handle")

        with AUTH_LOCK:

            AUTH_SESSIONS.pop(handle, None)

        session.clear()


    # ======================================
    # 모든 요청에 대한 자체 세션 확인
    # ======================================

    @web.before_request
    def check_login():

        g.user = None
        g.auth = None

        if request.endpoint in (
            "login",
            "callback",
            "static"
        ):

            return None

        handle = session.get("handle")

        with AUTH_LOCK:

            record = AUTH_SESSIONS.get(handle)

        if record is not None:

            if record["client_id"] != client_id:

                record = None

        if record is not None:

            g.user = record["user"]
            g.auth = record

        elif handle:

            clear_local_session()


        # 인증되지 않은 경우 로그인 화면으로 이동

        if g.user is None:

            clear_local_session()

            if request.method == "GET" and request.path == "/":

                return login_page()

            return redirect("/", code=303)


        # POST 요청의 CSRF 검증

        if request.method == "POST":

            csrf = request.form.get(
                "csrf_token", ""
            )

            expected = session.get(
                "csrf_token", ""
            )

            if not csrf or not expected:

                abort(403)

            if not hmac.compare_digest(
                csrf,
                expected
            ):

                abort(403)

        return None


    # ======================================
    # 로그인 요청
    # ======================================

    @web.route("/login")
    def login():

        clear_local_session()

        callback_url = origin + "/callback"

        return oidc.authorize_redirect(

            redirect_uri=callback_url,

            kc_idp_hint="google"

        )


    # ======================================
    # 인증 응답 처리
    # ======================================

    @web.route("/callback")
    def callback():

        try:

            token = oidc.authorize_access_token()

            userinfo = token.get("userinfo")

            if not userinfo:

                abort(401)

            if not userinfo.get("sub"):

                abort(401)

            if not token.get("access_token"):

                abort(401)

            if not token.get("id_token"):

                abort(401)

            user = {

                "sub": userinfo["sub"],

                "name": (
                    userinfo.get("name")
                    or userinfo.get("preferred_username")
                    or userinfo.get("email")
                    or "사용자"
                ),

                "email": userinfo.get("email", "")

            }

            handle = secrets.token_urlsafe(32)

            record = {

                "client_id": client_id,

                "user": user,

                "access_token": token["access_token"],

                "id_token": token["id_token"],

                "sid": userinfo.get("sid")

            }

            with AUTH_LOCK:

                AUTH_SESSIONS[handle] = record

            session.clear()

            session["handle"] = handle

            session["csrf_token"] = secrets.token_urlsafe(32)

            return redirect("/")

        except Exception as error:

            web.logger.warning(
                "OIDC callback failed: %s",
                type(error).__name__
            )

            clear_local_session()

            return login_page(
                "로그인에 실패했습니다. 다시 시도해주세요."
            ), 401


    # ======================================
    # 로그아웃
    # ======================================

    @web.route("/logout", methods=["GET"])
    def logout():

        record = g.auth

        id_token = record["id_token"]

        # 현재 서비스의 세션 및 쿠키 삭제

        clear_local_session()

        # Keycloak 로그아웃 요청

        params = {

            "client_id": client_id,

            "id_token_hint": id_token,

            "post_logout_redirect_uri": origin + "/"

        }

        return redirect(

            LOGOUT_URL + "?" + urlencode(params)

        )


    # ======================================
    # 인증 화면 캐시 방지
    # ======================================

    @web.after_request
    def prevent_cache(response):

        response.headers["Cache-Control"] = (
            "no-store, no-cache, must-revalidate"
        )

        response.headers["Pragma"] = "no-cache"

        return response


# ==========================================
# 서비스 A 인증 등록
# ==========================================

configure_sso(

    web=app,

    client_id=DIARY_CLIENT_ID,

    client_secret=DIARY_CLIENT_SECRET,

    port=DIARY_PORT,

    name="Secure Diary",

    subtitle="나만의 안전한 일기장",

    primary="#35634b",

    background="#f1f5ef",

    other=TRACKER_URL

)


# ==========================================
# 서비스 B 인증 등록
# ==========================================

configure_sso(

    web=tracker,

    client_id=TRACKER_CLIENT_ID,

    client_secret=TRACKER_CLIENT_SECRET,

    port=TRACKER_PORT,

    name="Mind Tracker",

    subtitle="나의 감정 돌아보기",

    primary="#4b506f",

    background="#f4f4f9",

    other=DIARY_URL

)


# ==========================================
# 서비스 A : 보안 일기장
# ==========================================

@app.route("/")
def home():

    diaries = get_diaries()

    edit_id = request.args.get(
        "edit",
        type=int
    )

    edit_diary = None

    if edit_id is not None:

        edit_diary = get_diary(edit_id)

        if edit_diary is None:

            abort(404)

        if not edit_diary["valid"]:

            abort(400)

    return render_template_string("""

    <!DOCTYPE html>

    <html>

    <head>

        <meta charset="UTF-8">

        <title>Secure Diary</title>

        {{ css | safe }}

    </head>

    <body style="
        --primary: #35634b;
        --background: #f1f5ef;
    ">

        <div class="header">

            <h1>Secure Diary</h1>

            <p>나만의 안전한 일기장</p>

            <p>AES-256-GCM 암호화 적용</p>

        </div>


        <div class="card">

            <div class="user-info">

                <div>

                    <strong>{{ user.name }}님</strong>

                    <p>{{ user.email }}</p>

                    <p class="security-status">

                        Keycloak SSO 인증 완료

                    </p>

                </div>

                <form action="/logout" method="GET">

                    <button class="logout-button">

                        로그아웃

                    </button>

                </form>

            </div>

        </div>


        <div class="card">

            {% if edit_diary %}

                <h2>일기 수정</h2>

                <form action="/update/{{ edit_diary.id }}"
                      method="POST">

            {% else %}

                <h2>일기 작성</h2>

                <form action="/save"
                      method="POST">

            {% endif %}


                <input type="hidden"
                       name="csrf_token"
                       value="{{ csrf_token }}">


                <label>작성 날짜</label>

                <input type="date"
                       name="diary_date"
                       value="{{ edit_diary.date if edit_diary else today }}"
                       required>


                <label>제목</label>

                <input type="text"
                       name="title"
                       value="{{ edit_diary.title if edit_diary else '' }}"
                       placeholder="일기 제목을 입력하세요."
                       required>


                <label>일기 내용</label>

                <textarea name="content"
                          placeholder="오늘 하루는 어땠나요?"
                          required>{{ edit_diary.content if edit_diary else '' }}</textarea>


                <label>오늘의 감정</label>

                <select name="emotion">

                    {% for emotion in emotions %}

                        <option value="{{ emotion }}"

                            {% if edit_diary and edit_diary.emotion == emotion %}

                                selected

                            {% endif %}>

                            {{ emoji[emotion] | safe }}

                            {{ emotion }}

                        </option>

                    {% endfor %}

                </select>


                {% if edit_diary %}

                    <button type="submit">

                        암호화하여 수정 완료

                    </button>

                    <a href="/" class="cancel-button">

                        수정 취소

                    </a>

                {% else %}

                    <button type="submit">

                        암호화하여 저장하기

                    </button>

                {% endif %}

            </form>

        </div>


        <div class="card">

            <h2>작성한 일기</h2>

            <p class="security-status">

                SQLite 데이터베이스 연결 완료

            </p>

            <p class="security-status">

                AES-256-GCM 암호화 적용

            </p>

            <p class="security-status">

                사용자별 접근 권한 적용

            </p>

            <p>전체 일기: {{ diaries | length }}개</p>

            <hr>


            {% for diary in diaries %}

                <div class="diary">

                    {% if diary.valid %}

                        <h3>{{ diary.title }}</h3>

                        <p class="diary-date">

                            {{ diary.date }}

                        </p>

                        <p class="diary-content">{{ diary.content }}</p>

                        <p>

                            {{ emoji[diary.emotion] | safe }}

                            {{ diary.emotion }}

                        </p>

                        <p class="security-status">

                            복호화 및 무결성 검증 성공

                        </p>

                    {% else %}

                        <h3>복호화 실패</h3>

                        <p class="error-status">

                            무결성 검증 실패

                        </p>

                    {% endif %}


                    <details>

                        <summary>

                            저장된 암호문 확인

                        </summary>

                        <div class="cipher-box">

                            {{ diary.ciphertext }}

                        </div>

                    </details>


                    <div class="actions">

                        {% if diary.valid %}

                            <a href="/?edit={{ diary.id }}"
                               class="edit-button">

                                수정

                            </a>

                        {% endif %}


                        <form action="/delete/{{ diary.id }}"
                              method="POST"
                              onsubmit="return confirm('일기를 삭제하시겠습니까?');">

                            <input type="hidden"
                                   name="csrf_token"
                                   value="{{ csrf_token }}">

                            <button type="submit"
                                    class="delete-button">

                                삭제

                            </button>

                        </form>

                    </div>

                </div>

            {% else %}

                <p>작성된 일기가 없습니다.</p>

            {% endfor %}

        </div>

    </body>

    </html>

    """,

    css=CSS,

    diaries=diaries,

    edit_diary=edit_diary,

    today=date.today().isoformat(),

    emotions=emotions,

    emoji=emoji,

    user=g.user,

    csrf_token=session["csrf_token"],

    tracker_url=TRACKER_URL

    )


# ==========================================
# 일기 저장
# ==========================================

@app.route("/save", methods=["POST"])
def save():

    data = get_form_data()

    nonce, ciphertext = encrypt_data(data)

    conn = sqlite3.connect(DB_PATH)

    conn.execute("""
        INSERT INTO diaries (
            owner,
            nonce,
            ciphertext
        )
        VALUES (?, ?, ?)
    """, (
        g.user["sub"],
        nonce,
        ciphertext
    ))

    conn.commit()
    conn.close()

    return redirect("/")


# ==========================================
# 일기 수정
# ==========================================

@app.route("/update/<int:diary_id>", methods=["POST"])
def update(diary_id):

    diary = get_diary(diary_id)

    if diary is None:

        abort(404)

    if not diary["valid"]:

        abort(400)

    data = get_form_data()

    nonce, ciphertext = encrypt_data(data)

    conn = sqlite3.connect(DB_PATH)

    conn.execute("""
        UPDATE diaries
        SET nonce = ?,
            ciphertext = ?
        WHERE id = ?
        AND owner = ?
    """, (
        nonce,
        ciphertext,
        diary_id,
        g.user["sub"]
    ))

    conn.commit()
    conn.close()

    return redirect("/")


# ==========================================
# 일기 삭제
# ==========================================

@app.route("/delete/<int:diary_id>", methods=["POST"])
def delete(diary_id):

    conn = sqlite3.connect(DB_PATH)

    conn.execute("""
        DELETE FROM diaries
        WHERE id = ?
        AND owner = ?
    """, (
        diary_id,
        g.user["sub"]
    ))

    conn.commit()
    conn.close()

    return redirect("/")


# ==========================================
# 감정 통계 계산
# ==========================================

def calculate_statistics(diaries):

    counts = {
        emotion: 0
        for emotion in emotions
    }

    for diary in diaries:

        emotion = diary["emotion"]

        if emotion in counts:

            counts[emotion] += 1

    total = sum(counts.values())

    percentages = {}

    for emotion in emotions:

        if total > 0:

            percentages[emotion] = round(
                counts[emotion] / total * 100,
                1
            )

        else:

            percentages[emotion] = 0

    return counts, percentages, total


# ==========================================
# 서비스 B : 감정 달력
# ==========================================

@tracker.route("/")
def tracker_home():

    today = date.today()


    # 사용자별 일기 데이터 조회

    all_diaries = get_diaries()


    # 무결성 검증에 성공한 일기만 사용

    diaries = [
        diary for diary in all_diaries
        if diary["valid"]
    ]

    invalid_count = (
        len(all_diaries) - len(diaries)
    )


    # 조회할 연도와 월

    year = request.args.get(
        "year",
        today.year,
        type=int
    )

    month = request.args.get(
        "month",
        today.month,
        type=int
    )

    if not 1 <= year <= 9999:

        return redirect("/")

    if not 1 <= month <= 12:

        return redirect("/")


    # 달력 생성

    weeks = calendar.monthcalendar(
        year,
        month
    )

    selected_month = f"{year:04d}-{month:02d}"


    # 해당 월의 일기 조회

    monthly_diaries = [
        diary for diary in diaries
        if diary["date"].startswith(
            selected_month
        )
    ]


    # 날짜별 감정 기록

    daily_emotions = {}

    for diary in monthly_diaries:

        day = int(diary["date"][-2:])

        if day not in daily_emotions:

            daily_emotions[day] = []

        daily_emotions[day].append(
            diary["emotion"]
        )


    # 월간 감정 통계

    monthly_counts, monthly_percentages, monthly_total = \
        calculate_statistics(monthly_diaries)


    # 최근 7일간 감정 통계

    week_start = today - timedelta(days=6)

    weekly_diaries = [
        diary for diary in diaries
        if week_start.isoformat()
        <= diary["date"]
        <= today.isoformat()
    ]

    weekly_counts, weekly_percentages, weekly_total = \
        calculate_statistics(weekly_diaries)


    # 이전 달 계산

    if month == 1:

        prev_year = year - 1
        prev_month = 12

    else:

        prev_year = year
        prev_month = month - 1


    # 다음 달 계산

    if month == 12:

        next_year = year + 1
        next_month = 1

    else:

        next_year = year
        next_month = month + 1


    # 선택한 날짜 확인

    selected_day = request.args.get(
        "day",
        type=int
    )

    if selected_day is not None:

        max_day = calendar.monthrange(
            year,
            month
        )[1]

        if not 1 <= selected_day <= max_day:

            abort(400)

        selected_diaries = [
            diary for diary in monthly_diaries
            if int(diary["date"][-2:])
            == selected_day
        ]

    else:

        selected_diaries = monthly_diaries


    # 오늘 날짜 강조

    if year == today.year and month == today.month:

        today_day = today.day

    else:

        today_day = 0


    # 통계 데이터

    statistics = [

        {
            "title": "월간 감정 통계",
            "counts": monthly_counts,
            "percentages": monthly_percentages,
            "total": monthly_total
        },

        {
            "title": "주간 감정 통계 (최근 7일)",
            "counts": weekly_counts,
            "percentages": weekly_percentages,
            "total": weekly_total
        }

    ]

    return render_template_string("""

    <!DOCTYPE html>

    <html>

    <head>

        <meta charset="UTF-8">

        <title>Mind Tracker</title>

        {{ css | safe }}

    </head>

    <body style="
        --primary: #4b506f;
        --background: #f4f4f9;
    ">

        <div class="header">

            <h1>Mind Tracker</h1>

            <p>나의 감정 돌아보기</p>

        </div>


        <div class="card">

            <div class="user-info">

                <div>

                    <strong>{{ user.name }}님</strong>

                    <p>{{ user.email }}</p>

                    <p class="security-status">

                        Keycloak SSO 인증 완료

                    </p>

                </div>

                <form action="/logout" method="GET">

                    <button class="logout-button">

                        로그아웃

                    </button>

                </form>

            </div>

            <p class="security-status">

                AES 암호화 데이터 연동 완료

            </p>

            {% if invalid_count > 0 %}

                <p class="error-status">

                    무결성 검증 실패:
                    {{ invalid_count }}개의 일기가
                    통계에서 제외되었습니다.

                </p>

            {% endif %}

        </div>


        <div class="card">

            <div class="month-control">

                {% if prev_year >= 1 %}

                    <a href="/?year={{ prev_year }}&month={{ prev_month }}">

                        &lt;

                    </a>

                {% endif %}

                <h2>

                    {{ year }}년 {{ month }}월 감정 기록

                </h2>

                {% if next_year <= 9999 %}

                    <a href="/?year={{ next_year }}&month={{ next_month }}">

                        &gt;

                    </a>

                {% endif %}

            </div>

            <table>

                <tr>

                    <th>월</th>
                    <th>화</th>
                    <th>수</th>
                    <th>목</th>
                    <th>금</th>
                    <th>토</th>
                    <th>일</th>

                </tr>

                {% for week in weeks %}

                    <tr>

                        {% for day in week %}

                            {% if day == 0 %}

                                <td></td>

                            {% else %}

                                <td class="

                                    {% if day == today_day %}

                                        today

                                    {% endif %}

                                    {% if day == selected_day %}

                                        selected

                                    {% endif %}

                                ">

                                    <a href="/?year={{ year }}&month={{ month }}&day={{ day }}">

                                        <div class="day-number">

                                            {{ day }}

                                        </div>

                                        {% if day in daily_emotions %}

                                            {% for emotion in daily_emotions[day] %}

                                                <span class="emoji">

                                                    {{ emoji[emotion] | safe }}

                                                </span>

                                            {% endfor %}

                                        {% endif %}

                                    </a>

                                </td>

                            {% endif %}

                        {% endfor %}

                    </tr>

                {% endfor %}

            </table>

        </div>


        {% for stat in statistics %}

            <div class="card">

                <h2>{{ stat.title }}</h2>

                <p>작성한 일기: {{ stat.total }}개</p>

                <hr>

                {% for emotion in emotions %}

                    <div class="stat-row">

                        <span class="stat-label">

                            {{ emotion }}

                        </span>

                        <div class="bar-background">

                            <div class="bar"
                                 style="
                                    width: {{ stat.percentages[emotion] }}%;
                                    background: {{ colors[emotion] }};
                                 ">

                            </div>

                        </div>

                        <span class="percentage">

                            {{ stat.percentages[emotion] }}%

                        </span>

                    </div>

                {% endfor %}

            </div>

        {% endfor %}


        <div class="card">

            {% if selected_day is not none %}

                <h2>

                    {{ month }}월 {{ selected_day }}일 일기

                </h2>

                <a href="/?year={{ year }}&month={{ month }}">

                    이번 달 전체 일기 보기

                </a>

            {% else %}

                <h2>이번 달 전체 일기</h2>

            {% endif %}

            <hr>

            {% for diary in selected_diaries %}

                <div class="diary">

                    <h3>{{ diary.title }}</h3>

                    <p class="diary-date">

                        {{ diary.date }}

                    </p>

                    <p class="diary-content">{{ diary.content }}</p>

                    <p>

                        {{ emoji[diary.emotion] | safe }}

                        {{ diary.emotion }}

                    </p>

                    <p class="security-status">

                        복호화 및 무결성 검증 성공

                    </p>

                </div>

            {% else %}

                <p>작성된 일기가 없습니다.</p>

            {% endfor %}

        </div>

    </body>

    </html>

    """,

    css=CSS,

    year=year,

    month=month,

    weeks=weeks,

    prev_year=prev_year,

    prev_month=prev_month,

    next_year=next_year,

    next_month=next_month,

    today_day=today_day,

    daily_emotions=daily_emotions,

    selected_day=selected_day,

    selected_diaries=selected_diaries,

    emotions=emotions,

    emoji=emoji,

    colors=colors,

    statistics=statistics,

    invalid_count=invalid_count,

    user=g.user,

    csrf_token=session["csrf_token"],

    diary_url=DIARY_URL

    )


# ==========================================
# 두 웹 서비스 동시 실행
# ==========================================

if __name__ == "__main__":

    print("======================================")

    print("Secure Diary :", DIARY_URL)
    print("Mind Tracker :", TRACKER_URL)
    print("Keycloak     :", ISSUER)

    print("======================================")


    # 서비스 B 실행

    threading.Thread(

        target=tracker.run,

        kwargs={

            "host": "127.0.0.1",

            "port": TRACKER_PORT,

            "use_reloader": False

        },

        daemon=True

    ).start()


    # 서비스 A 실행

    app.run(

        host="127.0.0.1",

        port=DIARY_PORT,

        use_reloader=False

    )