"""Load synthetic sample data. All people, addresses and cards are fictional;
card numbers are public sandbox test numbers that cannot be charged.

v1: passwords meet the US-05 policy and are stored as Argon2id hashes; saved
cards are AES-256-GCM encrypted and no CVV is stored (US-04).
"""

# Product photos live in static/products/ (resized JPEGs); paths are site-relative.
PRODUCT_IMAGES = {
    "Trailhead 30L Daypack": "trailhead-30l-daypack.jpg",
    "Summit Insulated Bottle": "summit-insulated-bottle.jpg",
    "Ridgeline Camping Stove": "ridgeline-camping-stove.jpg",
    "Cast Iron Skillet 26cm": "cast-iron-skillet.jpg",
    "Oak Chopping Board": "oak-chopping-board.jpg",
    "Pour-Over Coffee Set": "pour-over-coffee-set.jpg",
    "Wool Throw Blanket": "wool-throw-blanket.jpg",
    "Linen Cushion Cover": "linen-cushion-cover.jpg",
    "Beeswax Candle Trio": "beeswax-candle-trio.jpg",
    "Raised Garden Planter": "raised-garden-planter.jpg",
    "Hori Hori Garden Knife": "hori-hori-garden-knife.jpg",
    "Folding Pruning Saw": "folding-pruning-saw.jpg",
    "Cordless Drill Kit": "cordless-drill-kit.jpg",
    "Precision Screwdriver Set": "precision-screwdriver-set.jpg",
}


def image_path(name):
    filename = PRODUCT_IMAGES.get(name)
    return f"/static/products/{filename}" if filename else None


def seed(conn, hash_password, card_cipher):
    def execute(sql, args=()):
        return conn.execute(sql, args).lastrowid

    if True:
        users = [
            ("admin@pinecrest.test", "Pinecrest-Admin-2026", "Aoife Admin", "+353 1 555 0100", "admin"),
            ("staff@pinecrest.test", "Pinecrest-Staff-2026", "Seán Staff", "+353 1 555 0101", "staff"),
            ("alice@example.test", "Alice-Murphy-Dublin", "Alice Murphy", "+353 87 555 0102", "customer"),
            ("bob@example.test", "Bob-Kelly-Cork-26", "Bob Kelly", "+353 86 555 0103", "customer"),
            ("carol@example.test", "Carol-Byrne-Galway", "Carol Byrne", "+353 85 555 0104", "customer"),
        ]
        ids = {}
        for email, pw, name, phone, role in users:
            ids[email] = execute(
                "INSERT INTO users (email, password_hash, name, phone, role) VALUES (?, ?, ?, ?, ?)",
                (email, hash_password(pw), name, phone, role))

        products = [
            ("Trailhead 30L Daypack", "Lightweight ripstop daypack with hydration sleeve and rain cover.", 6499, 25, "Outdoor"),
            ("Summit Insulated Bottle", "750ml double-wall steel bottle. Keeps drinks cold for 24 hours.", 2899, 60, "Outdoor"),
            ("Ridgeline Camping Stove", "Compact canister stove with piezo ignition. Boils 1L in 3.5 min.", 4999, 12, "Outdoor"),
            ("Cast Iron Skillet 26cm", "Pre-seasoned cast iron pan for stovetop, oven and campfire.", 3999, 30, "Kitchen"),
            ("Oak Chopping Board", "End-grain oak board, oiled and ready to use.", 4499, 8, "Kitchen"),
            ("Pour-Over Coffee Set", "Ceramic dripper, glass carafe and 100 filters.", 3499, 3, "Kitchen"),
            ("Wool Throw Blanket", "Irish lambswool throw, 130 x 180cm, herringbone weave.", 8999, 15, "Home"),
            ("Linen Cushion Cover", "Stonewashed linen cover, 45 x 45cm, hidden zip.", 2499, 40, "Home"),
            ("Beeswax Candle Trio", "Hand-poured beeswax pillar candles with cotton wicks.", 1999, 4, "Home"),
            ("Raised Garden Planter", "Larch planter 120 x 60cm with liner. Self-assembly.", 11999, 6, "Garden"),
            ("Hori Hori Garden Knife", "Stainless steel digging knife with depth markings and sheath.", 3299, 22, "Garden"),
            ("Folding Pruning Saw", "Pull-cut 21cm blade with locking handle.", 2799, 18, "Tools"),
            ("Cordless Drill Kit", "18V drill driver with two batteries, charger and case.", 12999, 9, "Tools"),
            ("Precision Screwdriver Set", "32-piece magnetic bit set for electronics repair.", 1899, 35, "Tools"),
        ]
        for name, desc, price, stock, cat in products:
            execute("""INSERT INTO products (name, description, price_cents, stock, category, image_url)
                       VALUES (?, ?, ?, ?, ?, ?)""", (name, desc, price, stock, cat, image_path(name)))

        alice, bob, carol = ids["alice@example.test"], ids["bob@example.test"], ids["carol@example.test"]

        addresses = [
            (alice, "Home", "12 Fitzwilliam Lane", "Apt 3", "Dublin", "Dublin", "D02 XY12", "Ireland"),
            (bob, "Home", "4 Shandon Street", "", "Cork", "Cork", "T23 AB45", "Ireland"),
            (bob, "Work", "Unit 7, Harbour Business Park", "", "Cork", "Cork", "T12 CD67", "Ireland"),
            (carol, "Home", "88 Eyre Square", "", "Galway", "Galway", "H91 EF89", "Ireland"),
        ]
        for a in addresses:
            execute("""INSERT INTO addresses (user_id, label, line1, line2, city, county, postcode, country)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""", a)

        cards = [
            (alice, "Alice Murphy", "4242424242424242", 12, 2029, "Visa"),
            (bob, "Bob Kelly", "5555555555554444", 6, 2028, "Mastercard"),
        ]
        for uid, holder, number, m, y, brand in cards:
            execute("""INSERT INTO cards (user_id, cardholder, number_enc, last4, exp_month, exp_year, brand)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (uid, holder, card_cipher.encrypt(number, uid), number[-4:], m, y, brand))

        orders = [
            (alice, "12 Fitzwilliam Lane, Apt 3, Dublin, Dublin, D02 XY12, Ireland", "delivered", "4242",
             [(1, "Trailhead 30L Daypack", 6499, 1), (2, "Summit Insulated Bottle", 2899, 2)], "2026-10-02 14:21:00"),
            (bob, "4 Shandon Street, Cork, Cork, T23 AB45, Ireland", "shipped", "4444",
             [(13, "Cordless Drill Kit", 12999, 1)], "2026-10-20 09:05:00"),
            (alice, "12 Fitzwilliam Lane, Apt 3, Dublin, Dublin, D02 XY12, Ireland", "paid", "4242",
             [(7, "Wool Throw Blanket", 8999, 1), (9, "Beeswax Candle Trio", 1999, 2)], "2026-11-03 18:47:00"),
            (carol, "88 Eyre Square, Galway, Galway, H91 EF89, Ireland", "paid", "1881",
             [(4, "Cast Iron Skillet 26cm", 3999, 1)], "2026-11-06 11:30:00"),
        ]
        for i, (uid, addr, status, last4, items, created) in enumerate(orders, start=1):
            total = sum(p * q for _, _, p, q in items)
            oid = execute("""INSERT INTO orders (user_id, shipping_address, total_cents, status, payment_ref,
                             card_last4, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                          (uid, addr, total, status, f"SBX-SEED{i:04d}", last4, created))
            for pid, name, price, qty in items:
                execute("""INSERT INTO order_items (order_id, product_id, name, unit_price_cents, quantity)
                           VALUES (?, ?, ?, ?, ?)""", (oid, pid, name, price, qty))

        reviews = [
            (1, alice, 5, "Comfortable on long hikes and the rain cover actually works."),
            (1, bob, 4, "Good pack, wish the hip belt pockets were a bit bigger."),
            (4, carol, 5, "Heavy but brilliant. Steaks come out perfect."),
            (13, bob, 4, "Plenty of power for DIY jobs around the house."),
        ]
        for r in reviews:
            execute("INSERT INTO reviews (product_id, user_id, rating, body) VALUES (?, ?, ?, ?)", r)
