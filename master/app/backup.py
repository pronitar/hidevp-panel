import hashlib
import io
import os
import json
import sqlite3
import tempfile
import time
import zipfile
from contextlib import ExitStack, closing
from pathlib import Path

from . import openvpn
from .db import DATA, DB_PATH, SCHEMA, MIGRATIONS, conn, get_setting, migrate_users, reserve_user_ids, init_service_modes

BACKUP_DIR = DATA / "backups"
KEEP_AUTO = 10
PERIODS = {"day": 86400, "week": 7 * 86400, "month": 30 * 86400}
ACCESS_SETTINGS = ("web_port", "web_path", "listen_host", "public_url", "admin_allow", "legacy_http", "ip_https")
MAX_SIZE = 100 * 1024 * 1024
PARTS = {
    "users": ("users", "devices"),
    "servers": ("nodes",),
    "vpns": ("vpns",),
    "stats": (),
    "payments": ("payments", "crypto_invoices", "manual_payments", "ext_payments", "archived_users", "payment_reviews"),
    "promos": ("promos", "promo_uses"),
    "notices": ("notices", "notice_msgs"),
    "settings": ("settings",),
}
ALL_PARTS = tuple(PARTS)
TRAFFIC_COLS = ("used_up", "used_down")


class BackupError(Exception):
    pass


def _version() -> str:
    root = Path(__file__).resolve().parents[2]
    for p in (root / "src" / "VERSION", root / "VERSION"):
        if p.exists():
            return p.read_text().strip()
    return "?"


def counts(c: sqlite3.Connection) -> dict:
    out = {}
    for t in ("users", "nodes", "vpns", "promos", "payments"):
        try:
            out[t] = c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        except sqlite3.Error:
            out[t] = 0
    return out


def clean_parts(parts) -> tuple:
    if not parts:
        return ALL_PARTS
    if isinstance(parts, str):
        parts = parts.split(",")
    sel = {p.strip() for p in parts if p and p.strip() in PARTS}
    if not sel:
        raise BackupError("Выберите, что сохранить в копии")
    if "vpns" in sel:
        sel.add("servers")
    return tuple(p for p in ALL_PARTS if p in sel)


def _strip(c: sqlite3.Connection, parts: tuple):
    # Only a complete replacement may carry a network identity. VACUUM below removes free pages.
    for table in ("openvpn_profiles", "openvpn_members", "openvpn_networks"):
        c.execute(f"DELETE FROM {table}")
    keep = {t for p in parts for t in PARTS[p]}
    if "stats" in parts:
        keep.add("users")
    for t in {t for ts in PARTS.values() for t in ts} - keep:
        c.execute(f"DELETE FROM {t}")
    c.execute("DELETE FROM sessions")
    c.execute("DELETE FROM admins")
    if "users" not in parts and "stats" in parts:
        cols = [r[1] for r in c.execute("PRAGMA table_info(users)")
                if r[1] not in ("id", "tg_id", "uuid", "token", *TRAFFIC_COLS)]
        c.execute(f"UPDATE users SET {', '.join(col + '=NULL' for col in cols)}")
    elif "users" in parts and "stats" not in parts:
        c.execute("UPDATE users SET used_up=0, used_down=0")
    c.commit()


REFERENCE_KEYS = {"users": "uuid", "promos": "code", "payments": "tg_charge_id"}


def _reference_ids(c: sqlite3.Connection, table: str) -> dict:
    key = REFERENCE_KEYS[table]
    return {row_id: hashlib.sha256((value.lower() if table == "promos" else value).encode()).hexdigest()
            for row_id, value in c.execute(f"SELECT id, {key} FROM {table}") if value}


def _backup_refs(c: sqlite3.Connection, parts: tuple) -> dict:
    dependencies = {"users": {"payments", "promos"}, "promos": {"users", "payments"}, "payments": {"promos"}}
    return {table: list(_reference_ids(c, table).items()) for table, needed_by in dependencies.items()
            if table not in parts and needed_by.intersection(parts)}


def make_zip(parts=None) -> bytes:
    parts = clean_parts(parts)
    with tempfile.TemporaryDirectory() as td:
        dst_path = Path(td) / "panel.db"
        dst = sqlite3.connect(dst_path)
        conn().backup(dst)
        refs = _backup_refs(dst, parts)
        if parts != ALL_PARTS:
            _strip(dst, parts)
            dst.execute("VACUUM")
        n = counts(dst)
        dst.close()
        meta = {"app": "hidevp-panel", "version": _version(), "created": time.time(),
                "public_url": get_setting("public_url"), "counts": n, "parts": list(parts)}
        if refs:
            meta["references"] = refs
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(dst_path, "panel.db")
            z.writestr("meta.json", json.dumps(meta, ensure_ascii=False, indent=2))
        return buf.getvalue()


def auto_backup(reason: str = "auto", parts=None) -> Path:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(BACKUP_DIR, 0o700)
    path = BACKUP_DIR / f"hidevp-{reason}-{time.strftime('%Y%m%d-%H%M%S')}-{int(time.time() * 1000) % 1000:03d}.zip"
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(make_zip(parts))
    tmp.replace(path)
    keep = KEEP_AUTO
    if reason == "scheduled":
        try:
            keep = max(1, min(100, int(get_setting("backup_keep") or 10)))
        except ValueError:
            pass
    files = sorted(BACKUP_DIR.glob(f"hidevp-{reason}-*.zip"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in files[keep:]:
        old.unlink(missing_ok=True)
    return path


def schedule() -> dict:
    period = get_setting("backup_auto") or "off"
    files = sorted(BACKUP_DIR.glob("hidevp-scheduled-*.zip"), key=lambda p: p.stat().st_mtime, reverse=True) \
        if BACKUP_DIR.exists() else []
    last = files[0].stat().st_mtime if files else 0
    nxt = (last + PERIODS[period] if last else time.time()) if period in PERIODS else 0
    return {"auto": period, "keep": int(get_setting("backup_keep") or 10), "last": last, "next": nxt,
            "count": len(files)}


def scheduled_due() -> bool:
    st = schedule()
    return st["auto"] in PERIODS and time.time() >= st["next"]


def list_backups() -> list[dict]:
    if not BACKUP_DIR.exists():
        return []
    out = []
    for p in sorted(BACKUP_DIR.glob("hidevp-*.zip"), key=lambda p: p.stat().st_mtime, reverse=True):
        meta = {}
        try:
            with zipfile.ZipFile(p) as z:
                meta = json.loads(z.read("meta.json"))
        except Exception:
            pass
        out.append({"name": p.name, "size": p.stat().st_size, "created": p.stat().st_mtime,
                    "version": meta.get("version", "?"), "counts": meta.get("counts", {}),
                    "parts": meta.get("parts") or list(ALL_PARTS)})
    return out


def _open_upload(data: bytes, td: str) -> tuple[sqlite3.Connection, dict]:
    if len(data) > MAX_SIZE:
        raise BackupError("Файл слишком большой")
    path = Path(td) / "restore.db"
    meta = {}
    if data[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                if "panel.db" not in z.namelist():
                    raise BackupError("В архиве нет panel.db — это не резервная копия HideVP")
                if z.getinfo("panel.db").file_size > 1024 * 1024 * 1024:
                    raise BackupError("Файл слишком большой")
                path.write_bytes(z.read("panel.db"))
                if "meta.json" in z.namelist():
                    meta = json.loads(z.read("meta.json"))
        except zipfile.BadZipFile:
            raise BackupError("Повреждённый архив")
    elif data[:16] == b"SQLite format 3\x00":
        path.write_bytes(data)
    else:
        raise BackupError("Неизвестный формат файла. Нужен .zip, скачанный в разделе «Резервная копия»")
    try:
        src = sqlite3.connect(path)
        src.row_factory = sqlite3.Row
        tables = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    except sqlite3.Error:
        raise BackupError("Файл базы повреждён")
    if not {"settings", "users", "nodes"} <= tables:
        raise BackupError("Это не база HideVP (нет нужных таблиц)")
    for kind, name in src.execute("SELECT type, name FROM sqlite_master WHERE type IN ('trigger','view')").fetchall():
        src.execute(f'DROP {kind.upper()} IF EXISTS "{name.replace(chr(34), "")}"')
    src.executescript(SCHEMA)
    for table, col, sql in MIGRATIONS:
        cols = {r[1] for r in src.execute(f"PRAGMA table_info({table})")}
        if col not in cols:
            src.execute(sql)
    src.commit()
    return src, meta


def _cols(c, table) -> list[str]:
    return [r[1] for r in c.execute(f"PRAGMA table_info({table})")]


def restore(data: bytes, mode: str) -> dict:
    if mode not in ("replace", "merge"):
        raise BackupError("Неизвестный режим восстановления")
    with tempfile.TemporaryDirectory() as td, ExitStack() as stack:
        src, meta = _open_upload(data, td)
        stack.callback(src.close)
        parts = clean_parts(meta.get("parts")) if meta.get("parts") else ALL_PARTS
        if "settings" in parts:
            init_service_modes(src)
            src.commit()
        stack.enter_context(openvpn.restore_lock)
        dst = conn()
        full_replace = mode == "replace" and parts == ALL_PARTS
        if not full_replace and src.execute("SELECT 1 FROM openvpn_networks LIMIT 1").fetchone():
            raise BackupError("Для переноса OpenVPN нужна полная копия и режим замены. Частичные копии не содержат ключей OpenVPN.")
        if dst.execute("SELECT 1 FROM openvpn_networks LIMIT 1").fetchone():
            if full_replace:
                if dst.execute("""SELECT 1 FROM openvpn_networks WHERE enabled=1 OR error<>''
                                  OR synced_hash<>? LIMIT 1""", (openvpn._digest([]),)).fetchone():
                    raise BackupError("Отключите все сети OpenVPN и дождитесь подтверждения узлов перед заменой базы")
            elif {"users", "servers", "vpns"}.intersection(parts):
                raise BackupError("Нельзя менять владельцев или узлы при существующих сетях OpenVPN. "
                                  "Используйте полную копию и режим замены после отключения сетей.")
        if full_replace:
            # Never reactivate an older grant after restoring an earlier snapshot.
            src.execute("UPDATE openvpn_profiles SET revoked=1")
            src.execute("""UPDATE openvpn_networks SET enabled=0,synced_hash='',synced_at=0,
                           error='',sessions_known=0,online='[]'""")
            src.commit()
            if any(src.execute(f"PRAGMA foreign_key_check({table})").fetchone()
                   for table in ("openvpn_members", "openvpn_profiles", "openvpn_networks")):
                raise BackupError("Нарушена привязка OpenVPN в копии")
        before = auto_backup("before-restore")
        floor = dst.execute("SELECT seq FROM sqlite_sequence WHERE name='users'").fetchone()[0]
        if mode == "replace" and parts == ALL_PARTS:
            migrate_users(src, floor)
        keep_settings = {k: get_setting(k) for k in ACCESS_SETTINGS}
        keep_settings["legacy_http"] = keep_settings["legacy_http"] or "0"
        if not keep_settings["admin_allow"].strip():
            keep_settings["admin_allow"] = "local"
        admins = [dict(r) for r in dst.execute("SELECT * FROM admins")]
        sessions = [dict(r) for r in dst.execute("SELECT * FROM sessions")]
        if mode == "replace" and parts != ALL_PARTS:
            stats = _replace_parts(src, dst, parts, meta.get("references") or {})
        elif mode == "replace":
            src.backup(dst)
            dst.execute("DELETE FROM admins")
            dst.execute("DELETE FROM sessions")
            for a in admins:
                dst.execute("INSERT INTO admins(id,username,pass_hash) VALUES(?,?,?)", (a["id"], a["username"], a["pass_hash"]))
            for se in sessions:
                dst.execute("INSERT OR IGNORE INTO sessions(token,admin_id,created) VALUES(?,?,?)", (se["token"], se["admin_id"], se["created"]))
            stats = counts(dst)
        else:
            with closing(sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)) as merge_db:
                merge_db.row_factory = sqlite3.Row
                merge_db.execute("PRAGMA foreign_keys=ON")
                stats = _merge(src, merge_db, parts, meta.get("references") or {})
        if "users" in parts:
            from .core import login_codes
            login_codes.clear()
        for k, v in keep_settings.items():
            if v or k in ("admin_allow", "ip_https"):
                dst.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
    return {"mode": mode, "parts": list(parts), "stats": stats, "auto_backup": before.name, "from_version": meta.get("version", "?"),
            "from_created": meta.get("created", 0)}


def _copy_table(src: sqlite3.Connection, dst: sqlite3.Connection, table: str):
    have = set(_cols(src, table))
    cols = [c for c in _cols(dst, table) if c in have]
    if not cols:
        return
    rows = [tuple(r) for r in src.execute(f"SELECT {', '.join(cols)} FROM {table}")]
    if rows:
        dst.executemany(f"INSERT INTO {table}({', '.join(cols)}) VALUES({', '.join('?' * len(cols))})", rows)


def _find_user(dst: sqlite3.Connection, r: dict):
    ex = None
    if r.get("tg_id"):
        ex = dst.execute("SELECT id FROM users WHERE tg_id=?", (r["tg_id"],)).fetchone()
    if not ex:
        ex = dst.execute("SELECT id FROM users WHERE uuid=? OR token=?", (r["uuid"], r["token"])).fetchone()
    return ex


def _traffic_only(src: sqlite3.Connection, dst: sqlite3.Connection) -> int:
    n = 0
    for r in src.execute("SELECT * FROM users"):
        ex = _find_user(dst, dict(r))
        if ex:
            dst.execute("UPDATE users SET used_up=?, used_down=? WHERE id=?", (r["used_up"] or 0, r["used_down"] or 0, ex[0]))
            n += 1
    return n


def _replace_parts(src: sqlite3.Connection, dst: sqlite3.Connection, parts: tuple, refs: dict) -> dict:
    dst.execute("PRAGMA foreign_keys=OFF")
    dst.execute("BEGIN")
    try:
        traffic = []
        current = _reference_ids(dst, "users")
        incoming = _reference_ids(src, "users") if "users" in parts else dict(refs.get("users", []))
        # Replacement keeps numeric keys. Refuse ambiguous ownership across parts.
        for part, tables in (("payments", ("payments", "manual_payments", "crypto_invoices", "ext_payments",
                                           "payment_reviews")), ("promos", ("promos", "promo_uses"))):
            if ("users" in parts) == (part in parts):
                continue
            origin = src if part in parts else dst
            for table in tables:
                for uid, in origin.execute(f"SELECT DISTINCT user_id FROM {table} WHERE user_id>0"):
                    if current.get(uid) != incoming.get(uid):
                        raise BackupError("Разные владельцы одного номера. Используйте объединение копий.")
        if "users" in parts and "stats" not in parts:
            traffic = dst.execute("SELECT used_up, used_down, uuid FROM users WHERE uuid IS NOT NULL").fetchall()
        marks = ",".join("?" * len(ACCESS_SETTINGS))
        for part in parts:
            for t in PARTS[part]:
                if t == "settings":
                    dst.execute(f"DELETE FROM settings WHERE key NOT IN ({marks})", ACCESS_SETTINGS)
                    for r in src.execute(f"SELECT key, value FROM settings WHERE key NOT IN ({marks})", ACCESS_SETTINGS):
                        dst.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", (r["key"], r["value"]))
                    continue
                dst.execute(f"DELETE FROM {t}")
                _copy_table(src, dst, t)
        dst.executemany("UPDATE users SET used_up=?, used_down=? WHERE uuid=?", [tuple(r) for r in traffic])
        if dst.execute("SELECT 1 FROM archived_users JOIN users USING(id)").fetchone():
            raise BackupError("Номер пользователя уже в архиве. Используйте объединение копий.")
        reserve_user_ids(dst)
        if "stats" in parts and "users" not in parts:
            _traffic_only(src, dst)
        dst.execute("DELETE FROM vpns WHERE node_id NOT IN (SELECT id FROM nodes)")
        dst.execute("COMMIT")
    except Exception:
        dst.execute("ROLLBACK")
        raise
    finally:
        dst.execute("PRAGMA foreign_keys=ON")
    return counts(dst)


def _merge(src: sqlite3.Connection, dst: sqlite3.Connection, parts: tuple, refs: dict) -> dict:
    st = {"settings": 0, "nodes_new": 0, "nodes_upd": 0, "vpns_new": 0, "vpns_upd": 0, "users_new": 0,
          "users_upd": 0, "promos_new": 0, "promos_upd": 0, "payments_new": 0, "traffic_upd": 0,
          "devices": 0, "orders": 0, "notices": 0, "notice_msgs": 0, "promo_uses": 0}

    columns = {table: _cols(dst, table) for part in parts for table in PARTS[part]}

    def upsert(table, row: dict, existing_id):
        cols = [c for c in columns[table] if c != "id" and c in row]
        if existing_id:
            dst.execute(f"UPDATE {table} SET {', '.join(c + '=?' for c in cols)} WHERE id=?",
                        (*[row[c] for c in cols], existing_id))
            return existing_id
        cur = dst.execute(f"INSERT INTO {table}({', '.join(cols)}) VALUES({', '.join('?' * len(cols))})",
                          [row[c] for c in cols])
        return cur.lastrowid

    def match(table, **key):
        where = " AND ".join(f"{column} IS ?" for column in key)
        row = dst.execute(f"SELECT id FROM {table} WHERE {where}", tuple(key.values())).fetchone()
        return row["id"] if row else None

    def rows(table, part):
        return src.execute(f"SELECT * FROM {table}") if part in parts else ()

    def reference_map(table):
        if not refs.get(table):
            return {}
        dest_ids = {value: row_id for row_id, value in _reference_ids(dst, table).items()}
        return {source_id: dest_ids[value] for source_id, value in refs[table] if value in dest_ids}

    dst.execute("BEGIN IMMEDIATE")
    try:
        for r in rows("settings", "settings"):
            if r["key"] in ACCESS_SETTINGS:
                continue
            dst.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (r["key"], r["value"]))
            st["settings"] += 1
        node_map = {}
        for r in rows("nodes", "servers"):
            r = dict(r)
            ex = dst.execute("SELECT id FROM nodes WHERE host=? AND port=?", (r["host"], r["port"])).fetchone()
            node_map[r["id"]] = upsert("nodes", r, ex[0] if ex else None)
            st["nodes_upd" if ex else "nodes_new"] += 1
        vpn_map, upstreams = {}, {}
        for r in rows("vpns", "vpns"):
            r = dict(r)
            nid = node_map.get(r["node_id"])
            if not nid:
                continue
            r["node_id"] = nid
            existing = match("vpns", node_id=nid, port=r["port"])
            vid = upsert("vpns", r, existing)
            vpn_map[r["id"]] = vid
            upstreams[vid] = r.get("upstream_id")
            st["vpns_upd" if existing else "vpns_new"] += 1
        dst.executemany("UPDATE vpns SET upstream_id=? WHERE id=?",
                        [(vpn_map.get(upstream, 0), vid) for vid, upstream in upstreams.items()])
        promo_map = reference_map("promos")
        promo_owners = {}
        for r in rows("promos", "promos"):
            r = dict(r)
            ex = dst.execute("SELECT id FROM promos WHERE code=? COLLATE NOCASE", (r["code"],)).fetchone()
            promo_map[r["id"]] = upsert("promos", r, ex[0] if ex else None)
            promo_owners[promo_map[r["id"]]] = r.get("user_id")
            st["promos_upd" if ex else "promos_new"] += 1
        user_map = reference_map("users")
        referrals = {}
        for r in rows("users", "users"):
            r = dict(r)
            ex = _find_user(dst, r)
            if "stats" not in parts:
                for c in TRAFFIC_COLS:
                    r.pop(c, None)
            if r.get("phone"):
                dst.execute("UPDATE users SET phone='' WHERE phone=? AND id!=?", (r["phone"], ex[0] if ex else -1))
            if "promos" in parts or "promos" in refs:
                r["promo_id"] = promo_map.get(r.get("promo_id")) or 0
            else:
                r.pop("promo_id", None)
            uid = upsert("users", r, ex[0] if ex else None)
            user_map[r["id"]] = uid
            referrals[uid] = r.get("ref_by")
            st["users_upd" if ex else "users_new"] += 1
        dst.executemany("UPDATE users SET ref_by=? WHERE id=?",
                        [(user_map.get(ref, 0), uid) for uid, ref in referrals.items()])
        dst.executemany("UPDATE promos SET user_id=? WHERE id=?",
                        [(user_map.get(owner, -1) if owner else 0, pid) for pid, owner in promo_owners.items()])
        for r in rows("devices", "users"):
            r = dict(r)
            r["user_id"] = user_map.get(r["user_id"])
            if r["user_id"]:
                upsert("devices", r, match("devices", user_id=r["user_id"], hwid=r["hwid"]))
                st["devices"] += 1
        if "stats" in parts and "users" not in parts:
            st["traffic_upd"] = _traffic_only(src, dst)
        for archived in rows("archived_users", "payments"):
            existing = match("archived_users", uuid=archived["uuid"])
            if not existing:
                dst.execute("UPDATE sqlite_sequence SET seq=seq+1 WHERE name='users'")
                existing = dst.execute("SELECT seq FROM sqlite_sequence WHERE name='users'").fetchone()[0]
                dst.execute("INSERT INTO archived_users(id,uuid,tg_id,deleted) VALUES(?,?,?,?)",
                            (existing, archived["uuid"], archived["tg_id"], archived["deleted"]))
            user_map[archived["id"]] = existing
        pay_map = reference_map("payments")
        charge_map = {}
        for table in ("crypto_invoices", "manual_payments", "ext_payments"):
            for r in rows(table, "payments"):
                r = dict(r)
                r["user_id"] = user_map.get(r["user_id"])
                r["promo_id"] = promo_map.get(r.get("promo_id")) or 0
                if table == "crypto_invoices":
                    key = {"invoice_id": r["invoice_id"]}
                elif table == "ext_payments" and r["ext_id"]:
                    key = {"provider": r["provider"], "ext_id": r["ext_id"]}
                else:
                    key = {k: r[k] for k in ("user_id", "created", "amount", "months")}
                    if table == "ext_payments":
                        key["provider"] = r["provider"]
                existing = match(table, **key)
                order_id = existing or upsert(table, r, None)
                st["orders"] += int(existing is None)
                if table == "manual_payments":
                    charge_map[f"manual:{r['id']}"] = f"manual:{order_id}"
                elif table == "ext_payments" and not r["ext_id"]:
                    charge_map[f"{r['provider']}:{r['id']}"] = f"{r['provider']}:{order_id}"
        for review in rows("payment_reviews", "payments"):
            review = dict(review)
            review["user_id"] = user_map.get(review["user_id"])
            review["charge"] = charge_map.get(review["charge"], review["charge"])
            if not match("payment_reviews", charge=review["charge"]):
                upsert("payment_reviews", review, None)
        for r in rows("payments", "payments"):
            r = dict(r)
            r["user_id"] = user_map.get(r["user_id"])
            r["promo_id"] = promo_map.get(r.get("promo_id")) or 0
            r["tg_charge_id"] = charge_map.get(r["tg_charge_id"], r["tg_charge_id"])
            key = ({"tg_charge_id": r["tg_charge_id"]} if r["tg_charge_id"] else
                   {k: r[k] for k in ("tg_charge_id", "user_id", "created", "amount", "months", "method")})
            existing = match("payments", **key)
            pay_map[r["id"]] = existing or upsert("payments", r, None)
            st["payments_new"] += int(existing is None)
        for r in rows("promo_uses", "promos"):
            r = dict(r)
            pid = pay_map.get(r["payment_id"])
            promo_id = promo_map.get(r["promo_id"])
            if pid and promo_id and not match("promo_uses", payment_id=pid):
                r.update(payment_id=pid, user_id=user_map.get(r["user_id"]), promo_id=promo_id)
                upsert("promo_uses", r, None)
                st["promo_uses"] += 1
        notice_map = {}
        for r in rows("notices", "notices"):
            r = dict(r)
            key = {"created": r["created"]} if r["created"] else {"created": r["created"], "text": r["text"]}
            notice_map[r["id"]] = upsert("notices", r, match("notices", **key))
            st["notices"] += 1
        for r in rows("notice_msgs", "notices"):
            r = dict(r)
            r["notice_id"] = notice_map.get(r["notice_id"])
            if r["notice_id"]:
                key = {k: r[k] for k in ("notice_id", "chat_id", "message_id")}
                upsert("notice_msgs", r, match("notice_msgs", **key))
                st["notice_msgs"] += 1
        dst.execute("COMMIT")
    except Exception:
        dst.execute("ROLLBACK")
        raise
    return st


def read_backup(name: str) -> bytes:
    p = BACKUP_DIR / Path(name).name
    if not p.exists() or not p.name.startswith("hidevp-"):
        raise BackupError("Резервная копия не найдена")
    return p.read_bytes()
