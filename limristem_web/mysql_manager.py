import pymysql
import json
import os
import re
import threading
import time

try:
    from .validation import is_valid_db_identifier, is_valid_db_host, is_valid_db_collation
except ImportError:
    from validation import is_valid_db_identifier, is_valid_db_host, is_valid_db_collation


PROTECTED_DATABASES = frozenset({
    'information_schema',
    'mysql',
    'performance_schema',
    'sys',
})

PROTECTED_USERS = frozenset({
    'root',
    'mariadb.sys',
    'mysql',
    'mysql.sys',
    'mysql.session',
    'mysql.infoschema',
    'debian-sys-maint',
})

TENANT_SAFE_PRIVS = (
    "SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, INDEX, ALTER, "
    "CREATE TEMPORARY TABLES, LOCK TABLES, REFERENCES, CREATE VIEW, "
    "SHOW VIEW, CREATE ROUTINE, ALTER ROUTINE, EXECUTE, TRIGGER"
)

PREFERRED_COLLATIONS = (
    'utf8mb4_unicode_ci',
    'utf8mb4_general_ci',
    'utf8mb4_uca1400_ai_ci',
    'utf8mb4_0900_ai_ci',
    'utf8mb4_bin',
    'utf8mb3_unicode_ci',
    'utf8mb3_general_ci',
    'latin1_swedish_ci',
    'ascii_general_ci',
)


def _load_mysql_config():
    paths = [
        os.path.join(os.path.dirname(__file__), 'instance/mysql_config.json'),
        "/opt/limristem-web/instance/mysql_config.json"
    ]
    for config_path in paths:
        if os.path.exists(config_path):
            with open(config_path, 'r') as f:
                return json.load(f), None
    return None, "MySQL config not found"


def _quote_identifier(name):
    return f"`{name}`"


def _unescape_grant_db(db_name):
    if not db_name:
        return ""
    return db_name.replace(r"\_", "_").replace(r"\%", "%")


def _resolve_collation(cursor, collation):
    collation = (collation or '').strip()
    if not is_valid_db_collation(collation):
        return None, None, "Invalid collation"
    cursor.execute("SHOW COLLATION WHERE Collation = %s", (collation,))
    row = cursor.fetchone()
    if not row:
        return None, None, f"Unsupported collation: {collation}"
    charset = row.get('Charset')
    resolved_collation = row.get('Collation')
    if not is_valid_db_collation(charset) or not is_valid_db_collation(resolved_collation):
        return None, None, "Invalid server collation metadata"
    return charset, resolved_collation, None


def get_connection():
    conf, err = _load_mysql_config()
    if not conf:
        return None, err

    try:
        connect_kwargs = dict(
            host=conf.get('host', '127.0.0.1'),
            port=int(conf.get('port', 3306)),
            user=conf['user'],
            password=conf['password'],
            charset='utf8mb4',
            cursorclass=pymysql.cursors.DictCursor
        )
        if conf.get('socket'):
            connect_kwargs['unix_socket'] = conf['socket']
        conn = pymysql.connect(**connect_kwargs)
        return conn, None
    except Exception as e:
        return None, str(e)


def list_databases():
    conn, err = get_connection()
    if not conn: return [], err
    
    try:
        with conn.cursor() as cursor:
            cursor.execute("SHOW DATABASES")
            dbs = sorted(
                d['Database']
                for d in cursor.fetchall()
                if d['Database'].lower() not in PROTECTED_DATABASES
            )
        conn.close()
        return dbs, None
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        return [], str(e)


def list_databases_detailed():
    conn, err = get_connection()
    if not conn:
        return [], err

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT SCHEMA_NAME, DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME "
                "FROM information_schema.SCHEMATA ORDER BY SCHEMA_NAME"
            )
            schemata = [
                r for r in cursor.fetchall()
                if r['SCHEMA_NAME'].lower() not in PROTECTED_DATABASES
            ]

            cursor.execute(
                "SELECT TABLE_SCHEMA, COUNT(*) AS tbl_count, "
                "COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) AS size_bytes "
                "FROM information_schema.TABLES GROUP BY TABLE_SCHEMA"
            )
            stats_by_db = {
                r['TABLE_SCHEMA']: {
                    'table_count': int(r['tbl_count'] or 0),
                    'size_bytes': int(r['size_bytes'] or 0),
                }
                for r in cursor.fetchall()
            }

            users_by_db = {}
            try:
                cursor.execute("SELECT Db, User, Host FROM mysql.db ORDER BY User, Host")
                for row in cursor.fetchall():
                    u = row.get('User') or ''
                    if not u or u.lower() in PROTECTED_USERS:
                        continue
                    db_key = _unescape_grant_db(row.get('Db'))
                    users_by_db.setdefault(db_key, []).append({
                        'user': u,
                        'host': row.get('Host') or 'localhost',
                    })
            except Exception:
                pass

            detailed = []
            for s in schemata:
                name = s['SCHEMA_NAME']
                st = stats_by_db.get(name, {'table_count': 0, 'size_bytes': 0})
                detailed.append({
                    'name': name,
                    'charset': s.get('DEFAULT_CHARACTER_SET_NAME') or 'utf8mb4',
                    'collation': s.get('DEFAULT_COLLATION_NAME') or 'utf8mb4_unicode_ci',
                    'table_count': st['table_count'],
                    'size_bytes': st['size_bytes'],
                    'users': users_by_db.get(name, []),
                })
        conn.close()
        return detailed, None
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        return [], str(e)


_collations_lock = threading.Lock()
_collations_cache = {'ts': 0.0, 'data': None}
_COLLATIONS_CACHE_TTL = 600.0


def _fetch_collations_with_cursor(cursor):
    now = time.time()
    with _collations_lock:
        if _collations_cache['data'] is not None and (now - _collations_cache['ts']) < _COLLATIONS_CACHE_TTL:
            return list(_collations_cache['data'])

    placeholders = ", ".join(["%s"] * len(PREFERRED_COLLATIONS))
    cursor.execute(
        f"SHOW COLLATION WHERE Collation IN ({placeholders})",
        PREFERRED_COLLATIONS,
    )
    found = {r['Collation'] for r in cursor.fetchall() if r.get('Collation')}
    available = [c for c in PREFERRED_COLLATIONS if c in found] or list(PREFERRED_COLLATIONS)
    with _collations_lock:
        _collations_cache['ts'] = time.time()
        _collations_cache['data'] = list(available)
    return available


def list_collations():
    now = time.time()
    with _collations_lock:
        if _collations_cache['data'] is not None and (now - _collations_cache['ts']) < _COLLATIONS_CACHE_TTL:
            return list(_collations_cache['data']), None

    conn, err = get_connection()
    if not conn:
        return list(PREFERRED_COLLATIONS), err

    try:
        with conn.cursor() as cursor:
            available = _fetch_collations_with_cursor(cursor)
        conn.close()
        return available, None
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        return list(PREFERRED_COLLATIONS), str(e)


def get_databases_overview():
    """Fetch databases (with stats/grants), users (with grants), and collations in a single DB connection."""
    conn, err = get_connection()
    if not conn:
        return [], [], list(PREFERRED_COLLATIONS), err

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT SCHEMA_NAME, DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME "
                "FROM information_schema.SCHEMATA ORDER BY SCHEMA_NAME"
            )
            schemata = [
                r for r in cursor.fetchall()
                if r['SCHEMA_NAME'].lower() not in PROTECTED_DATABASES
            ]

            cursor.execute(
                "SELECT TABLE_SCHEMA, COUNT(*) AS tbl_count, "
                "COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) AS size_bytes "
                "FROM information_schema.TABLES GROUP BY TABLE_SCHEMA"
            )
            stats_by_db = {
                r['TABLE_SCHEMA']: {
                    'table_count': int(r['tbl_count'] or 0),
                    'size_bytes': int(r['size_bytes'] or 0),
                }
                for r in cursor.fetchall()
            }

            cursor.execute("SELECT User, Host FROM mysql.user WHERE User != '' ORDER BY User, Host")
            raw_users = [
                u for u in cursor.fetchall()
                if (u.get('User') or '').lower() not in PROTECTED_USERS
            ]

            users_by_db = {}
            dbs_by_user = {}
            try:
                cursor.execute("SELECT Db, User, Host FROM mysql.db ORDER BY Db, User, Host")
                for row in cursor.fetchall():
                    u = row.get('User') or ''
                    if not u or u.lower() in PROTECTED_USERS:
                        continue
                    h = row.get('Host') or 'localhost'
                    db_key = _unescape_grant_db(row.get('Db'))
                    if not db_key or db_key.lower() in PROTECTED_DATABASES:
                        continue
                    users_by_db.setdefault(db_key, []).append({'user': u, 'host': h})
                    ukey = (u, h)
                    dbs_by_user.setdefault(ukey, [])
                    if db_key not in dbs_by_user[ukey]:
                        dbs_by_user[ukey].append(db_key)
            except Exception:
                pass

            detailed = []
            for s in schemata:
                name = s['SCHEMA_NAME']
                st = stats_by_db.get(name, {'table_count': 0, 'size_bytes': 0})
                detailed.append({
                    'name': name,
                    'charset': s.get('DEFAULT_CHARACTER_SET_NAME') or 'utf8mb4',
                    'collation': s.get('DEFAULT_COLLATION_NAME') or 'utf8mb4_unicode_ci',
                    'table_count': st['table_count'],
                    'size_bytes': st['size_bytes'],
                    'users': users_by_db.get(name, []),
                })

            users = [
                {
                    'User': u['User'],
                    'Host': u['Host'],
                    'databases': dbs_by_user.get((u['User'], u['Host']), []),
                }
                for u in raw_users
            ]

            collations = _fetch_collations_with_cursor(cursor)
        conn.close()
        return detailed, users, collations, None
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        return [], [], list(PREFERRED_COLLATIONS), str(e)


def list_users():
    conn, err = get_connection()
    if not conn: return [], err
    
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT User, Host FROM mysql.user WHERE User != '' ORDER BY User, Host")
            raw_users = [
                u for u in cursor.fetchall()
                if (u.get('User') or '').lower() not in PROTECTED_USERS
            ]

            dbs_by_user = {}
            try:
                cursor.execute("SELECT Db, User, Host FROM mysql.db ORDER BY Db")
                for row in cursor.fetchall():
                    key = (row.get('User') or '', row.get('Host') or '')
                    db_name = _unescape_grant_db(row.get('Db'))
                    if db_name and db_name.lower() not in PROTECTED_DATABASES:
                        dbs_by_user.setdefault(key, [])
                        if db_name not in dbs_by_user[key]:
                            dbs_by_user[key].append(db_name)
            except Exception:
                pass

            users = []
            for u in raw_users:
                key = (u['User'], u['Host'])
                users.append({
                    'User': u['User'],
                    'Host': u['Host'],
                    'databases': dbs_by_user.get(key, []),
                })
        conn.close()
        return users, None
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        return [], str(e)


def create_database(name, collation=None):
    conn, err = get_connection()
    if not conn: return False, err
    
    name = (name or '').strip()
    if not is_valid_db_identifier(name) or name.lower() in PROTECTED_DATABASES:
        conn.close()
        return False, "Invalid or reserved database name"
    
    try:
        with conn.cursor() as cursor:
            if collation:
                charset, resolved_col, col_err = _resolve_collation(cursor, collation)
                if col_err:
                    conn.close()
                    return False, col_err
                cursor.execute(
                    f"CREATE DATABASE {_quote_identifier(name)} "
                    f"CHARACTER SET {charset} COLLATE {resolved_col}"
                )
            else:
                cursor.execute(f"CREATE DATABASE {_quote_identifier(name)}")
        conn.commit()
        conn.close()
        return True, "Database created"
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        return False, str(e)


def update_database(old_name, new_name=None, collation=None, tenant_safe=False):
    conn, err = get_connection()
    if not conn:
        return False, err

    old_name = (old_name or '').strip()
    new_name = (new_name or old_name).strip()
    collation = (collation or '').strip()

    if not is_valid_db_identifier(old_name) or old_name.lower() in PROTECTED_DATABASES:
        conn.close()
        return False, "Invalid or protected source database name"
    if not is_valid_db_identifier(new_name) or new_name.lower() in PROTECTED_DATABASES:
        conn.close()
        return False, "Invalid or reserved target database name"

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT SCHEMA_NAME, DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME "
                "FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = %s",
                (old_name,),
            )
            schema_row = cursor.fetchone()
            if not schema_row:
                conn.close()
                return False, f"Database '{old_name}' not found"

            if collation:
                target_charset, target_collation, col_err = _resolve_collation(cursor, collation)
                if col_err:
                    conn.close()
                    return False, col_err
            else:
                target_charset = schema_row['DEFAULT_CHARACTER_SET_NAME'] or 'utf8mb4'
                target_collation = schema_row['DEFAULT_COLLATION_NAME'] or 'utf8mb4_unicode_ci'

            if new_name == old_name:
                cursor.execute(
                    f"ALTER DATABASE {_quote_identifier(old_name)} "
                    f"CHARACTER SET {target_charset} COLLATE {target_collation}"
                )
                conn.commit()
                conn.close()
                return True, f"Database '{old_name}' updated"

            cursor.execute(
                "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = %s",
                (new_name,),
            )
            if cursor.fetchone():
                conn.close()
                return False, f"Target database '{new_name}' already exists"

            cursor.execute(
                "SELECT COUNT(*) AS cnt FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = %s",
                (old_name,),
            )
            if int((cursor.fetchone() or {}).get('cnt') or 0) > 0:
                conn.close()
                return False, "Cannot rename database containing triggers; export and re-import instead."

            cursor.execute(
                "SELECT COUNT(*) AS cnt FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = %s",
                (old_name,),
            )
            if int((cursor.fetchone() or {}).get('cnt') or 0) > 0:
                conn.close()
                return False, "Cannot rename database containing stored routines; export and re-import instead."

            cursor.execute(
                "SELECT COUNT(*) AS cnt FROM information_schema.EVENTS WHERE EVENT_SCHEMA = %s",
                (old_name,),
            )
            if int((cursor.fetchone() or {}).get('cnt') or 0) > 0:
                conn.close()
                return False, "Cannot rename database containing scheduled events; export and re-import instead."

            cursor.execute(
                "SELECT TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s",
                (old_name,),
            )
            objects = cursor.fetchall()
            base_tables = [o['TABLE_NAME'] for o in objects if o['TABLE_TYPE'] == 'BASE TABLE']
            views = [o['TABLE_NAME'] for o in objects if o['TABLE_TYPE'] == 'VIEW']
            if views:
                conn.close()
                return False, "Cannot rename database containing views; export and re-import instead."

            cursor.execute(
                "SELECT User, Host FROM mysql.db WHERE Db = %s OR Db = %s",
                (old_name, old_name.replace("_", r"\_")),
            )
            grantees = [
                (r['User'], r['Host'])
                for r in cursor.fetchall()
                if (r.get('User') or '').lower() not in PROTECTED_USERS
            ]

            cursor.execute(
                f"CREATE DATABASE {_quote_identifier(new_name)} "
                f"CHARACTER SET {target_charset} COLLATE {target_collation}"
            )

            moved_tables = []
            try:
                cursor.execute("SET FOREIGN_KEY_CHECKS = 0")
                for tbl in base_tables:
                    if "`" in tbl:
                        raise ValueError(f"Unsupported table name: {tbl}")
                    cursor.execute(
                        f"RENAME TABLE {_quote_identifier(old_name)}.{_quote_identifier(tbl)} "
                        f"TO {_quote_identifier(new_name)}.{_quote_identifier(tbl)}"
                    )
                    moved_tables.append(tbl)
                cursor.execute("SET FOREIGN_KEY_CHECKS = 1")
            except Exception as move_err:
                try:
                    cursor.execute("SET FOREIGN_KEY_CHECKS = 0")
                    for tbl in reversed(moved_tables):
                        cursor.execute(
                            f"RENAME TABLE {_quote_identifier(new_name)}.{_quote_identifier(tbl)} "
                            f"TO {_quote_identifier(old_name)}.{_quote_identifier(tbl)}"
                        )
                    cursor.execute("SET FOREIGN_KEY_CHECKS = 1")
                    cursor.execute(f"DROP DATABASE IF EXISTS {_quote_identifier(new_name)}")
                    conn.commit()
                except Exception:
                    pass
                conn.close()
                return False, f"Failed to rename database: {move_err}"

            grant_clause = TENANT_SAFE_PRIVS if tenant_safe else "ALL PRIVILEGES"
            for u_name, u_host in grantees:
                try:
                    cursor.execute(
                        f"GRANT {grant_clause} ON {_quote_identifier(new_name)}.* TO %s@%s",
                        (u_name, u_host),
                    )
                    try:
                        cursor.execute(
                            f"REVOKE ALL PRIVILEGES ON {_quote_identifier(old_name)}.* FROM %s@%s",
                            (u_name, u_host),
                        )
                    except Exception:
                        pass
                except Exception:
                    pass

            cursor.execute(f"DROP DATABASE {_quote_identifier(old_name)}")
            cursor.execute(
                "DELETE FROM mysql.db WHERE Db = %s OR Db = %s",
                (old_name, old_name.replace("_", r"\_")),
            )
            cursor.execute("FLUSH PRIVILEGES")
        conn.commit()
        conn.close()
        return True, f"Database renamed from '{old_name}' to '{new_name}'"
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        return False, str(e)


def delete_database(name):
    conn, err = get_connection()
    if not conn:
        return False, err

    name = (name or '').strip()
    if not is_valid_db_identifier(name) or name.lower() in PROTECTED_DATABASES:
        conn.close()
        return False, "Invalid or protected database name"

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = %s",
                (name,),
            )
            if not cursor.fetchone():
                conn.close()
                return False, f"Database '{name}' not found"

            cursor.execute(f"DROP DATABASE {_quote_identifier(name)}")
            try:
                cursor.execute(
                    "DELETE FROM mysql.db WHERE Db = %s OR Db = %s",
                    (name, name.replace("_", r"\_")),
                )
                cursor.execute("FLUSH PRIVILEGES")
            except Exception:
                pass
        conn.commit()
        conn.close()
        return True, f"Database '{name}' deleted"
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        return False, str(e)


def create_user(username, password, host='localhost'):
    conn, err = get_connection()
    if not conn: return False, err
    
    username = (username or '').strip()
    host = (host or 'localhost').strip()
    if not is_valid_db_identifier(username) or username.lower() in PROTECTED_USERS:
        conn.close()
        return False, "Invalid or reserved username"
    if not is_valid_db_host(host):
        conn.close()
        return False, "Invalid host"
    if not password:
        conn.close()
        return False, "Password is required"
    if len(password) < 10 or len(password) > 128:
        conn.close()
        return False, "Password must be between 10 and 128 characters"
    
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "CREATE USER %s@%s IDENTIFIED BY %s",
                (username, host, password),
            )
            cursor.execute("FLUSH PRIVILEGES")
        conn.commit()
        conn.close()
        return True, f"User '{username}'@'{host}' created"
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        return False, str(e)


def update_user(old_username, old_host='localhost', new_username=None, new_host=None, new_password=None, databases=None):
    conn, err = get_connection()
    if not conn:
        return False, err

    old_username = (old_username or '').strip()
    old_host = (old_host or 'localhost').strip()
    new_username = (new_username or old_username).strip()
    new_host = (new_host or old_host).strip()

    if not is_valid_db_identifier(old_username) or old_username.lower() in PROTECTED_USERS:
        conn.close()
        return False, "Invalid or protected username"
    if not is_valid_db_host(old_host):
        conn.close()
        return False, "Invalid current host"
    if not is_valid_db_identifier(new_username) or new_username.lower() in PROTECTED_USERS:
        conn.close()
        return False, "Invalid or reserved new username"
    if not is_valid_db_host(new_host):
        conn.close()
        return False, "Invalid new host"
    if new_password and (len(new_password) < 10 or len(new_password) > 128):
        conn.close()
        return False, "Password must be between 10 and 128 characters"

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT User, Host FROM mysql.user WHERE User = %s AND Host = %s",
                (old_username, old_host),
            )
            if not cursor.fetchone():
                conn.close()
                return False, f"User '{old_username}'@'{old_host}' not found"

            target_username = old_username
            target_host = old_host

            if (new_username, new_host) != (old_username, old_host):
                cursor.execute(
                    "SELECT User, Host FROM mysql.user WHERE User = %s AND Host = %s",
                    (new_username, new_host),
                )
                if cursor.fetchone():
                    conn.close()
                    return False, f"User '{new_username}'@'{new_host}' already exists"
                cursor.execute(
                    "RENAME USER %s@%s TO %s@%s",
                    (old_username, old_host, new_username, new_host),
                )
                target_username = new_username
                target_host = new_host

            if new_password:
                cursor.execute(
                    "ALTER USER %s@%s IDENTIFIED BY %s",
                    (target_username, target_host, new_password),
                )

            if databases is not None:
                cursor.execute("SHOW DATABASES")
                existing_dbs = {
                    d['Database']
                    for d in cursor.fetchall()
                    if d['Database'].lower() not in PROTECTED_DATABASES
                }
                desired_dbs = {
                    d.strip()
                    for d in databases
                    if d and d.strip() in existing_dbs and is_valid_db_identifier(d.strip())
                }
                cursor.execute(
                    "SELECT Db FROM mysql.db WHERE User = %s AND Host = %s",
                    (target_username, target_host),
                )
                current_dbs = {
                    _unescape_grant_db(r['Db'])
                    for r in cursor.fetchall()
                    if _unescape_grant_db(r['Db']).lower() not in PROTECTED_DATABASES
                }

                for db_to_grant in sorted(desired_dbs - current_dbs):
                    cursor.execute(
                        f"GRANT ALL PRIVILEGES ON {_quote_identifier(db_to_grant)}.* TO %s@%s",
                        (target_username, target_host),
                    )
                for db_to_revoke in sorted(current_dbs - desired_dbs):
                    if is_valid_db_identifier(db_to_revoke):
                        try:
                            cursor.execute(
                                f"REVOKE ALL PRIVILEGES ON {_quote_identifier(db_to_revoke)}.* FROM %s@%s",
                                (target_username, target_host),
                            )
                        except Exception:
                            cursor.execute(
                                "DELETE FROM mysql.db WHERE User = %s AND Host = %s AND (Db = %s OR Db = %s)",
                                (target_username, target_host, db_to_revoke, db_to_revoke.replace("_", r"\_")),
                            )

            cursor.execute("FLUSH PRIVILEGES")
        conn.commit()
        conn.close()
        return True, f"User '{target_username}'@'{target_host}' updated"
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        return False, str(e)


def delete_user(username, host='localhost'):
    conn, err = get_connection()
    if not conn:
        return False, err

    username = (username or '').strip()
    host = (host or 'localhost').strip()
    if not is_valid_db_identifier(username) or username.lower() in PROTECTED_USERS:
        conn.close()
        return False, "Invalid or protected username"
    if not is_valid_db_host(host):
        conn.close()
        return False, "Invalid host"

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT User, Host FROM mysql.user WHERE User = %s AND Host = %s",
                (username, host),
            )
            if not cursor.fetchone():
                conn.close()
                return False, f"User '{username}'@'{host}' not found"

            cursor.execute("DROP USER %s@%s", (username, host))
            cursor.execute("FLUSH PRIVILEGES")
        conn.commit()
        conn.close()
        return True, f"User '{username}'@'{host}' deleted"
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        return False, str(e)


def grant_privileges(dbname, username, host='localhost', tenant_safe=False):
    conn, err = get_connection()
    if not conn: return False, err
    
    dbname = (dbname or '').strip()
    username = (username or '').strip()
    host = (host or 'localhost').strip()
    if not is_valid_db_identifier(dbname) or dbname.lower() in PROTECTED_DATABASES:
        conn.close()
        return False, "Invalid or protected database name"
    if not is_valid_db_identifier(username) or username.lower() in PROTECTED_USERS:
        conn.close()
        return False, "Invalid or protected username"
    if not is_valid_db_host(host):
        conn.close()
        return False, "Invalid host"
    
    try:
        with conn.cursor() as cursor:
            if tenant_safe:
                cursor.execute(
                    f"GRANT {TENANT_SAFE_PRIVS} ON {_quote_identifier(dbname)}.* TO %s@%s",
                    (username, host),
                )
            else:
                cursor.execute(
                    f"GRANT ALL PRIVILEGES ON {_quote_identifier(dbname)}.* TO %s@%s",
                    (username, host),
                )
            cursor.execute("FLUSH PRIVILEGES")
        conn.commit()
        conn.close()
        return True, f"Privileges granted to '{username}'@'{host}' on '{dbname}'"
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        return False, str(e)


def revoke_privileges(dbname, username, host='localhost'):
    conn, err = get_connection()
    if not conn:
        return False, err

    dbname = (dbname or '').strip()
    username = (username or '').strip()
    host = (host or 'localhost').strip()
    if not is_valid_db_identifier(dbname) or dbname.lower() in PROTECTED_DATABASES:
        conn.close()
        return False, "Invalid or protected database name"
    if not is_valid_db_identifier(username) or username.lower() in PROTECTED_USERS:
        conn.close()
        return False, "Invalid or protected username"
    if not is_valid_db_host(host):
        conn.close()
        return False, "Invalid host"

    try:
        with conn.cursor() as cursor:
            try:
                cursor.execute(
                    f"REVOKE ALL PRIVILEGES ON {_quote_identifier(dbname)}.* FROM %s@%s",
                    (username, host),
                )
            except pymysql.err.OperationalError as op_err:
                if op_err.args and op_err.args[0] == 1141:
                    cursor.execute(
                        "DELETE FROM mysql.db WHERE User = %s AND Host = %s AND (Db = %s OR Db = %s)",
                        (username, host, dbname, dbname.replace("_", r"\_")),
                    )
                else:
                    raise
            cursor.execute("FLUSH PRIVILEGES")
        conn.commit()
        conn.close()
        return True, f"Privileges revoked from '{username}'@'{host}' on '{dbname}'"
    except Exception as e:
        try:
            conn.close()
        except Exception:
            pass
        return False, str(e)

import subprocess

def install_mariadb_system():
    """Installs MariaDB Server via apt-get and secures it."""
    try:
        # Install
        subprocess.run(["apt-get", "update"], check=True)
        subprocess.run(["apt-get", "install", "-y", "mariadb-server"], check=True)
        
        # Wait for MySQL to be ready
        max_retries = 30
        for i in range(max_retries):
            try:
                subprocess.run(["mysql", "-e", "SELECT 1"], check=True, capture_output=True)
                break
            except subprocess.CalledProcessError:
                if i == max_retries - 1:
                     raise
                time.sleep(1)

        # Secure
        # Generate a strong random password (24 bytes -> ~32 char base64)
        password = subprocess.run(
            ["openssl", "rand", "-base64", "24"],
            capture_output=True,
            text=True,
        ).stdout.strip()
        # Strip characters that can break shell/sql fallbacks while remaining high-entropy
        password = password.replace("'", "").replace('"', "").replace("\\", "").replace(" ", "")
        if len(password) < 16:
            raise ValueError("Failed to generate a secure MariaDB root password")
        
        # Run SQL commands to secure
        # 1. Set Password (using socket auth which works initially)
        # Use ALTER USER for compatibility with modern MariaDB on current Debian releases.
        # Note: This might disable socket auth, so subsequent commands need credentials.
        # Use pymysql with socket authentication to avoid leaking password in process list
        try:
             # On Debian, socket is usually at /run/mysqld/mysqld.sock
             socket_path = "/run/mysqld/mysqld.sock"
             if not os.path.exists(socket_path):
                 socket_path = "/var/run/mysqld/mysqld.sock"
             
             conn = pymysql.connect(user='root', unix_socket=socket_path)
             with conn.cursor() as cursor:
                 cursor.execute("ALTER USER 'root'@'localhost' IDENTIFIED BY %s", (password,))
             conn.commit()
             conn.close()
        except Exception:
             # Fallback to subprocess with stdin if pymysql fails (though pymysql is preferred)
             # Passing via stdin avoids leaking password
             # Validate password charset to prevent SQL injection
             import re
             if not re.match(r'^[A-Za-z0-9+/=]+$', password):
                 raise ValueError("Generated password contains unsafe characters for SQL interpolation")
             p = subprocess.Popen(["mysql"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
             stdout, stderr = p.communicate(input=f"ALTER USER 'root'@'localhost' IDENTIFIED BY '{password}';")
             if p.returncode != 0:
                 raise subprocess.CalledProcessError(p.returncode, "mysql", output=stdout, stderr=stderr)
        
        # 2. Perform Cleanup (using new credentials via pymysql)
        # This avoids putting password in process list via subprocess arguments
        conn = pymysql.connect(host='127.0.0.1', user='root', password=password)
        with conn.cursor() as cursor:
            cursor.execute("DELETE FROM mysql.user WHERE User='';")
            cursor.execute("DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');")
            cursor.execute("DROP DATABASE IF EXISTS test;")
            cursor.execute("DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%';")
            cursor.execute("FLUSH PRIVILEGES;")
        conn.commit()
        conn.close()
            
        # Configure bind-address
        conf_file = "/etc/mysql/mariadb.conf.d/50-server.cnf"
        if os.path.exists(conf_file):
            subprocess.run(["sed", "-i", "s/^bind-address.*/bind-address = 127.0.0.1/", conf_file], check=True)
            subprocess.run(["systemctl", "restart", "mariadb"], check=True)
            
        # Save Config
        configure_mysql_connection(password)
        
        return True, "MariaDB Installed", password
    except subprocess.CalledProcessError as e:
        return False, f"Install failed: {e}", None
    except Exception as e:
        return False, str(e), None

def configure_mysql_connection(password):
    """Saves the MySQL configuration to json."""
    config = {
        "host": "127.0.0.1",
        "user": "root",
        "password": password
    }
    
    # Try finding instance path relative to app root
    # Ideally passed from app context, but for manager simplicity we guess standard locations
    paths = [
        os.path.join(os.path.dirname(__file__), 'instance/mysql_config.json'),
        "/opt/limristem-web/instance/mysql_config.json"
    ]
    
    saved = False
    for path in paths:
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'w') as f:
                json.dump(config, f)
            # Secure the file (600)
            os.chmod(path, 0o600)
            saved = True
        except:
            pass
            
    return saved
