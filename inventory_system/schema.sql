-- Inventory Management System - Database Schema (SQLite)

CREATE TABLE IF NOT EXISTS users (
    user_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username            VARCHAR(50) UNIQUE NOT NULL,
    password            VARCHAR(255) NOT NULL,
    role                VARCHAR(20) NOT NULL CHECK(role IN ('Admin','Staff','User')),
    must_change_password INTEGER NOT NULL DEFAULT 0,
    is_active           INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS categories (
    category_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    category_name   VARCHAR(100) NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS suppliers (
    supplier_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    supplier_name   VARCHAR(100) NOT NULL,
    phone           VARCHAR(20),
    email           VARCHAR(100),
    address         TEXT
);

CREATE TABLE IF NOT EXISTS products (
    product_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    product_name    VARCHAR(100) NOT NULL,
    category_id     INTEGER,
    supplier_id     INTEGER,
    barcode         VARCHAR(100),
    unit            VARCHAR(30),
    price           DECIMAL(10,2) NOT NULL DEFAULT 0,
    quantity        INTEGER NOT NULL DEFAULT 0,
    reorder_level   INTEGER NOT NULL DEFAULT 5,
    FOREIGN KEY (category_id) REFERENCES categories(category_id) ON DELETE SET NULL,
    FOREIGN KEY (supplier_id) REFERENCES suppliers(supplier_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS activity_log (
    log_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER,
    username        VARCHAR(50),
    action          VARCHAR(50) NOT NULL,
    description     TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS stock_in (
    stockin_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id      INTEGER NOT NULL,
    quantity        INTEGER NOT NULL,
    date_received   DATE NOT NULL,
    supplier_id     INTEGER,
    user_id         INTEGER,
    recorded_by_name VARCHAR(50),
    request_id      INTEGER,
    voided          INTEGER NOT NULL DEFAULT 0,
    void_reason     TEXT,
    voided_at       TEXT,
    voided_by       INTEGER,
    voided_by_name  VARCHAR(50),
    FOREIGN KEY (product_id) REFERENCES products(product_id) ON DELETE CASCADE,
    FOREIGN KEY (supplier_id) REFERENCES suppliers(supplier_id) ON DELETE SET NULL,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS stock_out (
    stockout_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id      INTEGER NOT NULL,
    quantity        INTEGER NOT NULL,
    customer        VARCHAR(100),
    date_out        DATE NOT NULL,
    user_id         INTEGER,
    recorded_by_name VARCHAR(50),
    request_id      INTEGER,
    voided          INTEGER NOT NULL DEFAULT 0,
    void_reason     TEXT,
    voided_at       TEXT,
    voided_by       INTEGER,
    voided_by_name  VARCHAR(50),
    FOREIGN KEY (product_id) REFERENCES products(product_id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS price_history (
    history_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id      INTEGER NOT NULL,
    old_price       DECIMAL(10,2) NOT NULL,
    new_price       DECIMAL(10,2) NOT NULL,
    changed_date    DATE NOT NULL,
    user_id         INTEGER,
    recorded_by_name VARCHAR(50),
    FOREIGN KEY (product_id) REFERENCES products(product_id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL
);

-- Stock requests raised by 'User' accounts. Nothing leaves inventory until a
-- Staff/Admin approves the request; the resulting Stock Out is linked back here.
CREATE TABLE IF NOT EXISTS stock_requests (
    request_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    requester_id        INTEGER,
    requester_name      VARCHAR(50),
    requisitioner       VARCHAR(100),
    status              VARCHAR(10) NOT NULL DEFAULT 'Pending'
                        CHECK(status IN ('Pending','Approved','Rejected')),
    created_at          TEXT NOT NULL,
    decided_by          INTEGER,
    decided_by_name     VARCHAR(50),
    decided_at          TEXT,
    decision_note       TEXT,
    stockout_request_id INTEGER,
    received_at         TEXT,
    fulfillment_status  TEXT,
    FOREIGN KEY (requester_id) REFERENCES users(user_id) ON DELETE SET NULL,
    FOREIGN KEY (decided_by) REFERENCES users(user_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS stock_request_items (
    item_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id      INTEGER NOT NULL,
    product_id      INTEGER NOT NULL,
    quantity        INTEGER NOT NULL,
    FOREIGN KEY (request_id) REFERENCES stock_requests(request_id) ON DELETE CASCADE,
    FOREIGN KEY (product_id) REFERENCES products(product_id) ON DELETE CASCADE
);

-- Pop-up alerts. recipient_user_id NULL = everyone on Staff/Admin; a number =
-- just that one person (e.g. telling a User their request was approved).
CREATE TABLE IF NOT EXISTS notifications (
    notif_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    message             TEXT NOT NULL,
    link                TEXT,
    request_id          INTEGER,
    created_by          INTEGER,
    created_at          TEXT NOT NULL,
    recipient_user_id   INTEGER,
    stock_request_id    INTEGER,
    title               TEXT,
    link_label          TEXT,
    FOREIGN KEY (created_by) REFERENCES users(user_id) ON DELETE SET NULL
);

-- Per-person read state, so one person reading an alert doesn't hide it for everyone else.
CREATE TABLE IF NOT EXISTS notification_reads (
    notif_id        INTEGER NOT NULL,
    user_id         INTEGER NOT NULL,
    PRIMARY KEY (notif_id, user_id),
    FOREIGN KEY (notif_id) REFERENCES notifications(notif_id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);
