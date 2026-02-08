from dotenv import load_dotenv
load_dotenv()
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
import os
from datetime import datetime, timedelta, timezone

import psycopg
from psycopg.rows import dict_row

from jose import jwt, JWTError
from passlib.context import CryptContext


DATABASE_URL = os.getenv("DATABASE_URL")

# JWT settings from .env (with safe defaults)
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "change-me")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "60"))

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

app = FastAPI(title="Clothing Store API", version="0.1")


# -------------------------------------------------------------------
# Database helper
# -------------------------------------------------------------------
def get_conn():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not set. Check your .env and environment variables.")
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


# -------------------------------------------------------------------
# Auth helpers
# -------------------------------------------------------------------
def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return pwd_context.verify(password, password_hash)


def create_access_token(data: dict, expires_minutes: int = JWT_EXPIRE_MINUTES) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def get_customer_by_email(conn, email: str):
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT customer_id, email, password_hash, role, first_name, last_name
            FROM customers
            WHERE email = %s;
            """,
            (email,)
        )
        return cur.fetchone()


def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        user_id = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return payload  # {sub, role, email, exp}
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")


def require_admin(user=Depends(get_current_user)):
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    return user


# -------------------------------------------------------------------
# Root
# -------------------------------------------------------------------
@app.get("/")
def get_root():
    return {"msg": "Clothing Store v0.1"}


# -------------------------------------------------------------------
# Auth endpoints
# -------------------------------------------------------------------
@app.post("/auth/register", status_code=201)
def register(payload: dict):
    """
    Creates a customer account with hashed password.
    NOTE: role is ALWAYS created as 'user'.
    Promote a user to admin via DbGate (UPDATE customers SET role='admin' ...).
    Payload example:
    {
      "email": "user@test.com",
      "password": "1234",
      "first_name": "User",
      "last_name": "One"
    }
    """
    email = payload.get("email")
    password = payload.get("password")
    first_name = payload.get("first_name")
    last_name = payload.get("last_name")

    if not email or not password or not first_name or not last_name:
        raise HTTPException(status_code=400, detail="Missing email/password/first_name/last_name")

    role = "user"
    pw_hash = hash_password(password)

    with get_conn() as conn, conn.cursor() as cur:
        # avoid duplicate emails
        cur.execute("SELECT 1 FROM customers WHERE email = %s;", (email,))
        if cur.fetchone():
            raise HTTPException(status_code=409, detail="Email already exists")

        cur.execute(
            """
            INSERT INTO customers (email, password_hash, role, first_name, last_name)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING customer_id, email, role, first_name, last_name;
            """,
            (email, pw_hash, role, first_name, last_name)
        )
        row = cur.fetchone()
        conn.commit()
        return row


@app.post("/auth/login")
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    """
    OAuth2 form expects:
    - username: email
    - password: password
    """
    email = form_data.username
    password = form_data.password

    with get_conn() as conn:
        user = get_customer_by_email(conn, email)

    if not user or not user.get("password_hash"):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if not verify_password(password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_access_token(
        {"sub": str(user["customer_id"]), "role": user["role"], "email": user["email"]}
    )
    return {"access_token": token, "token_type": "bearer"}


# -------------------------------------------------------------------
# Categories
# -------------------------------------------------------------------
@app.get("/categories")
def get_categories():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT category_id, name FROM categories ORDER BY category_id;")
        return cur.fetchall()


@app.get("/categories/{category_id}")
def get_category(category_id: int):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT category_id, name FROM categories WHERE category_id = %s;",
            (category_id,)
        )
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Category not found")
        return row


# Admin-only create
@app.post("/categories", status_code=201)
def create_category(data: dict, _admin=Depends(require_admin)):
    name = data.get("name")
    if not name:
        raise HTTPException(status_code=400, detail="Missing 'name'")

    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO categories (name) VALUES (%s) RETURNING category_id, name;",
            (name,)
        )
        row = cur.fetchone()
        conn.commit()
        return row


# -------------------------------------------------------------------
# Products (JOIN)
# -------------------------------------------------------------------
@app.get("/products")
def get_products():
    query = """
        SELECT
            p.product_id,
            p.name AS product_name,
            c.name AS category_name
        FROM products p
        JOIN categories c
          ON p.category_id = c.category_id
        ORDER BY p.product_id;
    """
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(query)
        return cur.fetchall()


# -------------------------------------------------------------------
# Orders (transaction + stock decrement)
# -------------------------------------------------------------------
@app.post("/orders", status_code=201)
def create_order(payload: dict):
    customer_id = payload.get("customer_id")
    items = payload.get("items")

    if not customer_id:
        raise HTTPException(status_code=400, detail="Missing customer_id")
    if not items or not isinstance(items, list):
        raise HTTPException(status_code=400, detail="Missing items list")

    conn = get_conn()
    try:
        conn.autocommit = False

        with conn.cursor() as cur:
            # 1) Create order
            cur.execute(
                "INSERT INTO orders (customer_id) VALUES (%s) RETURNING order_id;",
                (customer_id,)
            )
            order_id = cur.fetchone()["order_id"]

            # 2) Process items
            for item in items:
                product_id = int(item.get("product_id", 0))
                quantity = int(item.get("quantity", 0))

                if product_id <= 0 or quantity <= 0:
                    raise HTTPException(
                        status_code=400,
                        detail="Each item must have valid product_id and quantity"
                    )

                # Lock product row
                cur.execute(
                    "SELECT stock FROM products WHERE product_id = %s FOR UPDATE;",
                    (product_id,)
                )
                product = cur.fetchone()

                if not product:
                    raise HTTPException(
                        status_code=404,
                        detail=f"Product {product_id} not found"
                    )

                if product["stock"] < quantity:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Insufficient stock for product {product_id}"
                    )

                # Decrement stock
                cur.execute(
                    "UPDATE products SET stock = stock - %s WHERE product_id = %s;",
                    (quantity, product_id)
                )

                # Insert order item
                cur.execute(
                    """
                    INSERT INTO order_items (order_id, product_id, quantity)
                    VALUES (%s, %s, %s);
                    """,
                    (order_id, product_id, quantity)
                )

            conn.commit()

            return {
                "order_id": order_id,
                "customer_id": customer_id,
                "items": items
            }

    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()


# -------------------------------------------------------------------
# Analytics (aggregates + joins) - ADMIN ONLY (easy RBAC screenshots)
# -------------------------------------------------------------------
@app.get("/analytics/top-products")
def analytics_top_products(_admin=Depends(require_admin)):
    query = """
        SELECT
          p.product_id,
          p.name AS product_name,
          SUM(oi.quantity) AS total_units_sold
        FROM order_items oi
        JOIN products p ON p.product_id = oi.product_id
        GROUP BY p.product_id, p.name
        ORDER BY total_units_sold DESC
        LIMIT 5;
    """
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(query)
        return cur.fetchall()


@app.get("/analytics/category-sales")
def analytics_category_sales(_admin=Depends(require_admin)):
    query = """
        SELECT
          c.category_id,
          c.name AS category_name,
          SUM(oi.quantity) AS total_units_sold
        FROM order_items oi
        JOIN products p ON p.product_id = oi.product_id
        JOIN categories c ON c.category_id = p.category_id
        GROUP BY c.category_id, c.name
        ORDER BY total_units_sold DESC;
    """
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(query)
        return cur.fetchall()


@app.get("/analytics/top-customers")
def analytics_top_customers(_admin=Depends(require_admin)):
    query = """
        SELECT
          cu.customer_id,
          cu.first_name || ' ' || cu.last_name AS customer_name,
          COUNT(o.order_id) AS total_orders
        FROM orders o
        JOIN customers cu ON cu.customer_id = o.customer_id
        GROUP BY cu.customer_id, cu.first_name, cu.last_name
        ORDER BY total_orders DESC
        LIMIT 10;
    """
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(query)
        return cur.fetchall()
