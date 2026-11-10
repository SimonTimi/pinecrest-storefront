"""Pinecrest Supply Co. - an online storefront built with Flask and SQLite."""
import hashlib
import os
import sqlite3
from functools import wraps

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from markupsafe import Markup

import payments

app = Flask(__name__)
app.config["SECRET_KEY"] = "pinecrest-dev-key"
app.config["DATABASE"] = os.environ.get("DATABASE", os.path.join(app.root_path, "shop.db"))

CATEGORIES = ["Outdoor", "Kitchen", "Home", "Garden", "Tools"]
ORDER_STATUSES = ["paid", "shipped", "delivered", "cancelled"]
ROLES = ["customer", "staff", "admin"]


# --------------------------------------------------------------------------
# Database helpers
# --------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def query(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    rows = cur.fetchall()
    cur.close()
    return (rows[0] if rows else None) if one else rows


def execute(sql, args=()):
    db = get_db()
    cur = db.execute(sql, args)
    db.commit()
    return cur.lastrowid


def init_db():
    with app.app_context():
        db = get_db()
        with app.open_resource("schema.sql") as f:
            db.executescript(f.read().decode("utf8"))
        db.commit()


@app.cli.command("init-db")
def init_db_command():
    """Create the database tables and load sample data."""
    from seed import seed
    init_db()
    seed(app)
    print("Database initialised with sample data.")


# --------------------------------------------------------------------------
# Auth helpers
# --------------------------------------------------------------------------
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def current_user():
    uid = session.get("user_id")
    if uid is None:
        return None
    if "user" not in g:
        g.user = query("SELECT * FROM users WHERE id = ?", (uid,), one=True)
    return g.user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            flash("Please log in to continue.", "info")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def staff_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if session.get("role") not in ("staff", "admin"):
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if session.get("role") != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


@app.context_processor
def inject_globals():
    user = current_user()
    count = 0
    if user:
        row = query("SELECT COALESCE(SUM(quantity), 0) AS n FROM cart_items WHERE user_id = ?",
                    (user["id"],), one=True)
        count = row["n"]
    return {"user": user, "cart_count": count, "categories": CATEGORIES}


@app.template_filter("money")
def money(cents):
    return "€{:,.2f}".format((cents or 0) / 100)


# --------------------------------------------------------------------------
# Catalogue
# --------------------------------------------------------------------------
@app.route("/")
def index():
    q = request.args.get("q", "").strip()
    category = request.args.get("category", "")
    sort = request.args.get("sort", "name")

    sql = "SELECT * FROM products WHERE active = 1"
    args = []
    if q:
        sql += " AND (name LIKE ? OR description LIKE ?)"
        args += [f"%{q}%", f"%{q}%"]
    if category:
        sql += " AND category = ?"
        args.append(category)
    sql += f" ORDER BY {sort}"
    products = query(sql, args)

    heading = Markup(f"Results for <em>{q}</em>") if q else "All products"
    return render_template("index.html", products=products, q=q, category=category,
                           sort=sort, heading=heading)


@app.route("/product/<int:product_id>")
def product(product_id):
    p = query("SELECT * FROM products WHERE id = ?", (product_id,), one=True)
    if p is None:
        abort(404)
    reviews = query("""SELECT r.*, u.name AS author FROM reviews r
                       JOIN users u ON u.id = r.user_id
                       WHERE r.product_id = ? ORDER BY r.created_at DESC""", (product_id,))
    avg = query("SELECT AVG(rating) AS a FROM reviews WHERE product_id = ?", (product_id,), one=True)["a"]
    return render_template("product.html", p=p, reviews=reviews, avg=avg)


@app.route("/product/<int:product_id>/review", methods=["POST"])
@login_required
def add_review(product_id):
    rating = int(request.form.get("rating", 5))
    body = request.form.get("body", "").strip()
    if not body:
        flash("Review text is required.", "error")
    else:
        execute("INSERT INTO reviews (product_id, user_id, rating, body) VALUES (?, ?, ?, ?)",
                (product_id, current_user()["id"], rating, body))
        flash("Thanks for your review!", "success")
    return redirect(url_for("product", product_id=product_id))


@app.route("/review/<int:review_id>/edit", methods=["GET", "POST"])
@login_required
def edit_review(review_id):
    r = query("SELECT * FROM reviews WHERE id = ?", (review_id,), one=True)
    if r is None:
        abort(404)
    if r["user_id"] != current_user()["id"]:
        abort(403)
    if request.method == "POST":
        execute("UPDATE reviews SET rating = ?, body = ? WHERE id = ?",
                (int(request.form.get("rating", r["rating"])), request.form.get("body", r["body"]), review_id))
        flash("Review updated.", "success")
        return redirect(url_for("product", product_id=r["product_id"]))
    return render_template("review_edit.html", r=r)


@app.route("/review/<int:review_id>/delete", methods=["POST"])
@login_required
def delete_review(review_id):
    r = query("SELECT * FROM reviews WHERE id = ?", (review_id,), one=True)
    if r is None:
        abort(404)
    execute("DELETE FROM reviews WHERE id = ?", (review_id,))
    flash("Review deleted.", "success")
    return redirect(url_for("product", product_id=r["product_id"]))


# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not name or not email or not password:
            flash("All fields are required.", "error")
        elif query("SELECT id FROM users WHERE email = ?", (email,), one=True):
            flash("An account with that email already exists.", "error")
        else:
            uid = execute("INSERT INTO users (email, password_hash, name) VALUES (?, ?, ?)",
                          (email, hash_password(password), name))
            session["user_id"] = uid
            session["role"] = "customer"
            flash("Welcome to Pinecrest!", "success")
            return redirect(url_for("index"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = query("SELECT * FROM users WHERE email = ?", (email,), one=True)
        if user is None:
            flash("No account found with that email address.", "error")
        elif user["password_hash"] != hash_password(password):
            flash("Incorrect password.", "error")
        else:
            session["user_id"] = user["id"]
            session["role"] = user["role"]
            flash(f"Welcome back, {user['name']}!", "success")
            return redirect(request.args.get("next") or url_for("index"))
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


# --------------------------------------------------------------------------
# Cart
# --------------------------------------------------------------------------
def cart_lines(user_id):
    return query("""SELECT c.id, c.quantity, p.id AS product_id, p.name, p.price_cents, p.stock,
                           p.category, p.image_url, c.quantity * p.price_cents AS line_cents
                    FROM cart_items c JOIN products p ON p.id = c.product_id
                    WHERE c.user_id = ?""", (user_id,))


@app.route("/cart")
@login_required
def cart():
    lines = cart_lines(current_user()["id"])
    total = sum(l["line_cents"] for l in lines)
    return render_template("cart.html", lines=lines, total=total)


@app.route("/cart/add", methods=["POST"])
@login_required
def cart_add():
    uid = current_user()["id"]
    product_id = int(request.form["product_id"])
    qty = int(request.form.get("quantity", 1))
    existing = query("SELECT * FROM cart_items WHERE user_id = ? AND product_id = ?",
                     (uid, product_id), one=True)
    if existing:
        execute("UPDATE cart_items SET quantity = quantity + ? WHERE id = ?", (qty, existing["id"]))
    else:
        execute("INSERT INTO cart_items (user_id, product_id, quantity) VALUES (?, ?, ?)",
                (uid, product_id, qty))
    flash("Added to cart.", "success")
    return redirect(request.referrer or url_for("cart"))


@app.route("/cart/<int:item_id>/update", methods=["POST"])
@login_required
def cart_update(item_id):
    qty = int(request.form.get("quantity", 1))
    if qty == 0:
        execute("DELETE FROM cart_items WHERE id = ?", (item_id,))
    else:
        execute("UPDATE cart_items SET quantity = ? WHERE id = ?", (qty, item_id))
    return redirect(url_for("cart"))


@app.route("/cart/<int:item_id>/remove", methods=["POST"])
@login_required
def cart_remove(item_id):
    execute("DELETE FROM cart_items WHERE id = ?", (item_id,))
    return redirect(url_for("cart"))


# --------------------------------------------------------------------------
# Checkout & orders
# --------------------------------------------------------------------------
def format_address(a):
    parts = [a["line1"], a["line2"], a["city"], a["county"], a["postcode"], a["country"]]
    return ", ".join(p for p in parts if p)


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    user = current_user()
    lines = cart_lines(user["id"])
    if not lines:
        flash("Your cart is empty.", "info")
        return redirect(url_for("cart"))
    total = sum(l["line_cents"] for l in lines)
    addresses = query("SELECT * FROM addresses WHERE user_id = ?", (user["id"],))
    cards = query("SELECT * FROM cards WHERE user_id = ?", (user["id"],))

    if request.method == "POST":
        address = query("SELECT * FROM addresses WHERE id = ?",
                        (request.form.get("address_id"),), one=True)
        if address is None:
            flash("Please choose a shipping address.", "error")
            return redirect(url_for("checkout"))

        card_id = request.form.get("card_id")
        if card_id and card_id != "new":
            card = query("SELECT * FROM cards WHERE id = ?", (card_id,), one=True)
            if card is None:
                flash("Saved card not found.", "error")
                return redirect(url_for("checkout"))
            number, exp_m, exp_y, cvv, holder = (card["number"], card["exp_month"],
                                                 card["exp_year"], card["cvv"], card["cardholder"])
        else:
            number = payments.normalise(request.form.get("card_number"))
            exp_m = request.form.get("exp_month")
            exp_y = request.form.get("exp_year")
            cvv = request.form.get("cvv", "")
            holder = request.form.get("cardholder", user["name"])

        result = payments.charge(number, exp_m, exp_y, cvv, total)
        if not result.approved:
            flash(f"Payment failed: {result.message}", "error")
            return redirect(url_for("checkout"))

        if card_id in (None, "", "new") and request.form.get("save_card"):
            execute("""INSERT INTO cards (user_id, cardholder, number, exp_month, exp_year, cvv, brand)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (user["id"], holder, number, int(exp_m), int(exp_y), cvv, payments.card_brand(number)))

        order_id = execute("""INSERT INTO orders (user_id, shipping_address, total_cents, payment_ref, card_last4)
                              VALUES (?, ?, ?, ?, ?)""",
                           (user["id"], format_address(address), total, result.reference, number[-4:]))
        for l in lines:
            execute("""INSERT INTO order_items (order_id, product_id, name, unit_price_cents, quantity)
                       VALUES (?, ?, ?, ?, ?)""",
                    (order_id, l["product_id"], l["name"], l["price_cents"], l["quantity"]))
            execute("UPDATE products SET stock = stock - ? WHERE id = ?", (l["quantity"], l["product_id"]))
        execute("DELETE FROM cart_items WHERE user_id = ?", (user["id"],))
        flash("Payment approved - thank you for your order!", "success")
        return redirect(url_for("order_detail", order_id=order_id))

    return render_template("checkout.html", lines=lines, total=total, addresses=addresses, cards=cards)


@app.route("/orders")
@login_required
def orders():
    rows = query("SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC", (current_user()["id"],))
    return render_template("orders.html", orders=rows)


@app.route("/orders/<int:order_id>")
@login_required
def order_detail(order_id):
    order = query("""SELECT o.*, u.name AS customer, u.email AS customer_email
                     FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = ?""",
                  (order_id,), one=True)
    if order is None:
        abort(404)
    items = query("SELECT * FROM order_items WHERE order_id = ?", (order_id,))
    return render_template("order_detail.html", order=order, items=items)


@app.route("/orders/<int:order_id>/cancel", methods=["POST"])
@login_required
def cancel_order(order_id):
    order = query("SELECT * FROM orders WHERE id = ?", (order_id,), one=True)
    if order is None or order["user_id"] != current_user()["id"]:
        abort(404)
    if order["status"] != "paid":
        flash("Only orders that have not shipped can be cancelled.", "error")
    else:
        execute("UPDATE orders SET status = 'cancelled' WHERE id = ?", (order_id,))
        flash("Order cancelled. A refund has been issued to your card.", "success")
    return redirect(url_for("order_detail", order_id=order_id))


# --------------------------------------------------------------------------
# Account
# --------------------------------------------------------------------------
@app.route("/account")
@login_required
def account():
    uid = current_user()["id"]
    addresses = query("SELECT * FROM addresses WHERE user_id = ?", (uid,))
    cards = query("SELECT * FROM cards WHERE user_id = ?", (uid,))
    return render_template("account/account.html", addresses=addresses, cards=cards)


@app.route("/account/profile", methods=["POST"])
@login_required
def update_profile():
    uid = current_user()["id"]
    columns = [r["name"] for r in query("PRAGMA table_info(users)")]
    updates = {k: v for k, v in request.form.items()
               if k in columns and k not in ("id", "password_hash", "created_at")}
    if updates:
        assignments = ", ".join(f"{k} = ?" for k in updates)
        execute(f"UPDATE users SET {assignments} WHERE id = ?", (*updates.values(), uid))
        if "role" in updates:
            session["role"] = updates["role"]
    flash("Profile updated.", "success")
    return redirect(url_for("account"))


@app.route("/account/password", methods=["POST"])
@login_required
def change_password():
    new = request.form.get("new_password", "")
    if new != request.form.get("confirm_password", ""):
        flash("Passwords do not match.", "error")
    elif not new:
        flash("Password cannot be empty.", "error")
    else:
        execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new), current_user()["id"]))
        flash("Password changed.", "success")
    return redirect(url_for("account"))


ADDRESS_FIELDS = ["label", "line1", "line2", "city", "county", "postcode", "country"]


@app.route("/account/addresses/new", methods=["GET", "POST"])
@login_required
def address_new():
    if request.method == "POST":
        vals = [request.form.get(f, "").strip() for f in ADDRESS_FIELDS]
        execute(f"INSERT INTO addresses (user_id, {', '.join(ADDRESS_FIELDS)}) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (current_user()["id"], *vals))
        flash("Address saved.", "success")
        return redirect(request.args.get("next") or url_for("account"))
    return render_template("account/address_form.html", a=None)


@app.route("/account/addresses/<int:address_id>/edit", methods=["GET", "POST"])
@login_required
def address_edit(address_id):
    a = query("SELECT * FROM addresses WHERE id = ?", (address_id,), one=True)
    if a is None:
        abort(404)
    if request.method == "POST":
        vals = [request.form.get(f, "").strip() for f in ADDRESS_FIELDS]
        execute(f"UPDATE addresses SET {', '.join(f + ' = ?' for f in ADDRESS_FIELDS)} WHERE id = ?",
                (*vals, address_id))
        flash("Address updated.", "success")
        return redirect(url_for("account"))
    return render_template("account/address_form.html", a=a)


@app.route("/account/addresses/<int:address_id>/delete", methods=["POST"])
@login_required
def address_delete(address_id):
    execute("DELETE FROM addresses WHERE id = ?", (address_id,))
    flash("Address removed.", "success")
    return redirect(url_for("account"))


@app.route("/account/cards/<int:card_id>/delete", methods=["POST"])
@login_required
def card_delete(card_id):
    execute("DELETE FROM cards WHERE id = ? AND user_id = ?", (card_id, current_user()["id"]))
    flash("Card removed.", "success")
    return redirect(url_for("account"))


# --------------------------------------------------------------------------
# JSON API (used by the account page)
# --------------------------------------------------------------------------
@app.route("/api/users/<int:user_id>")
@login_required
def api_user(user_id):
    u = query("SELECT id, email, name, phone, role, created_at FROM users WHERE id = ?", (user_id,), one=True)
    if u is None:
        return jsonify(error="not found"), 404
    return jsonify(dict(u))


@app.route("/api/orders/<int:order_id>")
@login_required
def api_order(order_id):
    o = query("SELECT * FROM orders WHERE id = ?", (order_id,), one=True)
    if o is None:
        return jsonify(error="not found"), 404
    items = query("SELECT name, unit_price_cents, quantity FROM order_items WHERE order_id = ?", (order_id,))
    return jsonify(order=dict(o), items=[dict(i) for i in items])


# --------------------------------------------------------------------------
# Staff / admin back office
# --------------------------------------------------------------------------
@app.route("/admin")
@staff_required
def admin_dashboard():
    stats = {
        "orders": query("SELECT COUNT(*) AS n FROM orders", one=True)["n"],
        "revenue": query("SELECT COALESCE(SUM(total_cents),0) AS n FROM orders WHERE status != 'cancelled'", one=True)["n"],
        "customers": query("SELECT COUNT(*) AS n FROM users WHERE role = 'customer'", one=True)["n"],
        "low_stock": query("SELECT COUNT(*) AS n FROM products WHERE stock < 5 AND active = 1", one=True)["n"],
    }
    recent = query("""SELECT o.*, u.name AS customer FROM orders o JOIN users u ON u.id = o.user_id
                      ORDER BY o.created_at DESC LIMIT 5""")
    return render_template("admin/dashboard.html", stats=stats, recent=recent)


@app.route("/admin/products")
@staff_required
def admin_products():
    return render_template("admin/products.html", products=query("SELECT * FROM products ORDER BY id"))


def product_form_values():
    f = request.form
    return (f.get("name", "").strip(), f.get("description", ""),
            int(round(float(f.get("price", "0")) * 100)), int(f.get("stock", 0)),
            f.get("category", CATEGORIES[0]), f.get("image_url", "").strip(),
            1 if f.get("active") else 0)


@app.route("/admin/products/new", methods=["GET", "POST"])
@staff_required
def admin_product_new():
    if request.method == "POST":
        execute("""INSERT INTO products (name, description, price_cents, stock, category, image_url, active)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""", product_form_values())
        flash("Product created.", "success")
        return redirect(url_for("admin_products"))
    return render_template("admin/product_form.html", p=None)


@app.route("/admin/products/<int:product_id>/edit", methods=["GET", "POST"])
@staff_required
def admin_product_edit(product_id):
    p = query("SELECT * FROM products WHERE id = ?", (product_id,), one=True)
    if p is None:
        abort(404)
    if request.method == "POST":
        execute("""UPDATE products SET name=?, description=?, price_cents=?, stock=?, category=?,
                   image_url=?, active=? WHERE id=?""", (*product_form_values(), product_id))
        flash("Product updated.", "success")
        return redirect(url_for("admin_products"))
    return render_template("admin/product_form.html", p=p)


@app.route("/admin/products/<int:product_id>/delete", methods=["POST"])
@staff_required
def admin_product_delete(product_id):
    execute("DELETE FROM products WHERE id = ?", (product_id,))
    flash("Product deleted.", "success")
    return redirect(url_for("admin_products"))


@app.route("/admin/orders")
@staff_required
def admin_orders():
    status = request.args.get("status", "")
    sql = "SELECT o.*, u.name AS customer FROM orders o JOIN users u ON u.id = o.user_id"
    args = ()
    if status:
        sql += " WHERE o.status = ?"
        args = (status,)
    rows = query(sql + " ORDER BY o.created_at DESC", args)
    return render_template("admin/orders.html", orders=rows, status=status, statuses=ORDER_STATUSES)


@app.route("/admin/orders/<int:order_id>/status", methods=["POST"])
@staff_required
def admin_order_status(order_id):
    execute("UPDATE orders SET status = ? WHERE id = ?", (request.form["status"], order_id))
    flash(f"Order #{order_id} updated.", "success")
    return redirect(request.referrer or url_for("admin_orders"))


@app.route("/admin/users")
@admin_required
def admin_users():
    rows = query("""SELECT u.*, (SELECT COUNT(*) FROM orders o WHERE o.user_id = u.id) AS order_count
                    FROM users u ORDER BY u.id""")
    return render_template("admin/users.html", users=rows, roles=ROLES)


@app.route("/admin/users/<int:user_id>/role", methods=["POST"])
@admin_required
def admin_user_role(user_id):
    execute("UPDATE users SET role = ? WHERE id = ?", (request.form["role"], user_id))
    flash("Role updated.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def admin_user_delete(user_id):
    if user_id == current_user()["id"]:
        flash("You cannot delete your own account.", "error")
    else:
        execute("DELETE FROM users WHERE id = ?", (user_id,))
        flash("User deleted.", "success")
    return redirect(url_for("admin_users"))


@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403, message="You don't have permission to view this page."), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="We couldn't find that page."), 404


if __name__ == "__main__":
    if not os.path.exists(app.config["DATABASE"]):
        from seed import seed
        init_db()
        seed(app)
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)
