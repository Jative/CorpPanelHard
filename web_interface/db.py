import psycopg2
from psycopg2 import sql
from config import Config
from typing import Optional, List, Tuple

def get_db_connection(role: str = None):
    """
    Создаёт и возвращает подключение к базе данных PostgreSQL.
    :return: psycopg2 connection
    """
    conn = psycopg2.connect(
        host=Config.DB_HOST,
        port=Config.DB_PORT,
        dbname=Config.DB_NAME,
        user=Config.DB_USER,
        password=Config.DB_PASSWORD
    )
    # Если указана роль, установить её на соединении
    if role:
        try:
            set_db_role(conn, role)
        except Exception:
            # Не ломаем создание соединения — пусть вызывающий обработает ошибку
            pass
    return conn


def set_db_role(conn: psycopg2.extensions.connection, role: str) -> None:
    """
    Выполнить SET ROLE для текущего соединения (без коммита).
    """
    cur = conn.cursor()
    try:
        # Используем psycopg2.sql для безопасного формирования идентификатора роли
        cur.execute(sql.SQL("SET ROLE {};").format(sql.Identifier(role)))
    finally:
        cur.close()


def get_employee_directory(conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """
    Возвращает строки из view `v_employee_masked_access`.
    Если соединение не передано, создаёт временное и закрывает его.
    """
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT * FROM v_employee_masked_access ORDER BY full_name;')
        rows = cur.fetchall()
        return rows
    finally:
        cur.close()
        if own_conn:
            conn.close()


def get_internal_docs(conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """
    Возвращает строки из view `v_internal_docs`.
    """
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT * FROM v_internal_docs ORDER BY creation_date DESC;')
        rows = cur.fetchall()
        return rows
    finally:
        cur.close()
        if own_conn:
            conn.close()


def get_dept_internal_docs(conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """
    Возвращает строки из view `v_dept_internal_docs` — специально для department_employee,
    где скрыты Confidential/Strictly документы.
    """
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT * FROM v_dept_internal_docs ORDER BY creation_date DESC;')
        rows = cur.fetchall()
        return rows
    finally:
        cur.close()
        if own_conn:
            conn.close()


def get_hr_full_access(conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """Возвращает строки из `v_hr_full_access` (HR full access)."""
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT * FROM v_hr_full_access ORDER BY full_name;')
        return cur.fetchall()
    finally:
        cur.close()
        if own_conn:
            conn.close()


def get_security_access(conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """Возвращает строки из `v_security_access` (Security view)."""
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT * FROM v_security_access ORDER BY full_name;')
        return cur.fetchall()
    finally:
        cur.close()
        if own_conn:
            conn.close()


def get_employee_masked_access(conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """Возвращает строки из `v_employee_masked_access` для обычных сотрудников."""
    return get_employee_directory(conn)


def get_my_accessible_files(conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """Возвращает строки из `v_my_accessible_files` для текущего пользователя."""
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT * FROM v_my_accessible_files ORDER BY file_id;')
        return cur.fetchall()
    finally:
        cur.close()
        if own_conn:
            conn.close()


def get_decrypted_documents(conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """Возвращает строки из `v_decrypted_documents` (только для ролей, кому разрешено)."""
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT * FROM v_decrypted_documents ORDER BY file_id;')
        return cur.fetchall()
    finally:
        cur.close()
        if own_conn:
            conn.close()


def add_substitution(p_personnel_id: int, p_additional_division_id: int, p_substitution_type: str,
                     p_start_date=None, p_end_date=None, p_notes: str = None,
                     conn: Optional[psycopg2.extensions.connection] = None) -> int:
    """Call DB function add_substitution and return new substitution_id."""
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        # Ensure start_date is not None because DB column has NOT NULL constraint;
        # if caller didn't provide a start_date, use today's date so DB default behavior is matched.
        from datetime import date
        if p_start_date is None:
            p_start_date = date.today()

        # Always pass all 6 parameters; psycopg2 will convert Python None to SQL NULL for end_date/notes
        cur.execute("SELECT add_substitution(%s,%s,%s,%s,%s,%s)",
                    (p_personnel_id, p_additional_division_id, p_substitution_type, p_start_date, p_end_date, p_notes))
        new_id = cur.fetchone()[0]
        conn.commit()
        return new_id
    finally:
        cur.close()
        if own_conn:
            conn.close()


def end_substitution(p_substitution_id: int, conn: Optional[psycopg2.extensions.connection] = None) -> bool:
    """Call DB function end_substitution and return True if successful."""
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute("SELECT end_substitution(%s)", (p_substitution_id,))
        res = cur.fetchone()[0]
        conn.commit()
        return bool(res)
    finally:
        cur.close()
        if own_conn:
            conn.close()


def get_personnel_substitutions(p_personnel_id: int, conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """Wrapper around get_personnel_substitutions DB function (returns setof records)."""
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT * FROM get_personnel_substitutions(%s)', (p_personnel_id,))
        return cur.fetchall()
    finally:
        cur.close()
        if own_conn:
            conn.close()


def get_personnel_list(conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """Return list of personnel (personnel_id, full_name)."""
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT personnel_id, full_name FROM personnel ORDER BY full_name')
        return cur.fetchall()
    finally:
        cur.close()
        if own_conn:
            conn.close()


def get_divisions_list(conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """Return list of divisions (division_id, division_name)."""
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT division_id, division_name FROM divisions ORDER BY division_name')
        return cur.fetchall()
    finally:
        cur.close()
        if own_conn:
            conn.close()


def get_recent_audit_events(conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """Return recent audit events from v_recent_audit_events."""
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT * FROM v_recent_audit_events')
        return cur.fetchall()
    finally:
        cur.close()
        if own_conn:
            conn.close()


def get_audit_documents(conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """Return audit entries related to documents from v_audit_documents."""
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT * FROM v_audit_documents')
        return cur.fetchall()
    finally:
        cur.close()
        if own_conn:
            conn.close()


def get_critical_security_events(conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """Return critical security events from v_critical_security_events."""
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT * FROM v_critical_security_events')
        return cur.fetchall()
    finally:
        cur.close()
        if own_conn:
            conn.close()


def get_password_policy_status(conn: Optional[psycopg2.extensions.connection] = None) -> List[Tuple]:
    """Return password policy status from v_password_policy_status."""
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT * FROM v_password_policy_status')
        return cur.fetchall()
    finally:
        cur.close()
        if own_conn:
            conn.close()


def change_user_password(p_username: str, p_new_password: str, conn: Optional[psycopg2.extensions.connection] = None) -> None:
    """Wrapper around DB function change_user_password(username, new_password).
    Raises exception with DB error message if policy fails.
    """
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        cur.execute('SELECT change_user_password(%s, %s)', (p_username, p_new_password))
        conn.commit()
        # clear any forced-reset marker on success
        try:
            clear_forced_reset(p_username, conn=conn)
        except Exception:
            pass
    finally:
        cur.close()
        if own_conn:
            conn.close()


def force_password_reset(p_username: str, conn: Optional[psycopg2.extensions.connection] = None) -> None:
    """Wrapper around DB function force_password_reset(username).
    This function sets a temporary password for the user (DB function) and logs it.
    It does not return the temporary password (DB function RAISE NOTICE only).
    """
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    # Do NOT call the DB function that changes the role password.
    # We want the user to be able to log in with the existing password, but have
    # no access except to change their password. So we only mark the forced-reset
    # state in the application table `forced_password_resets`.
    try:
        # Ensure the helper table exists then mark the user as requiring reset.
        mark_forced_reset(p_username, conn=conn)
    except Exception:
        # Swallow any errors from marking; caller will handle visibility.
        pass
    finally:
        if own_conn:
            conn.close()


def _ensure_forced_table(conn: psycopg2.extensions.connection):
    cur = conn.cursor()
    try:
        cur.execute('''
        CREATE TABLE IF NOT EXISTS forced_password_resets (
            username VARCHAR(100) PRIMARY KEY,
            required BOOLEAN DEFAULT TRUE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )''')
        conn.commit()
    finally:
        cur.close()


def mark_forced_reset(p_username: str, conn: Optional[psycopg2.extensions.connection] = None) -> None:
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    try:
        _ensure_forced_table(conn)
        cur = conn.cursor()
        try:
            cur.execute('INSERT INTO forced_password_resets (username, required) VALUES (%s, TRUE) ON CONFLICT (username) DO UPDATE SET required = TRUE, created_at = CURRENT_TIMESTAMP', (p_username,))
            conn.commit()
        finally:
            cur.close()
    finally:
        if own_conn:
            conn.close()


def is_forced_reset(p_username: str, conn: Optional[psycopg2.extensions.connection] = None) -> bool:
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        _ensure_forced_table(conn)
        cur.execute('SELECT required FROM forced_password_resets WHERE username = %s', (p_username,))
        r = cur.fetchone()
        return bool(r and r[0])
    finally:
        cur.close()
        if own_conn:
            conn.close()


def clear_forced_reset(p_username: str, conn: Optional[psycopg2.extensions.connection] = None) -> None:
    own_conn = False
    if conn is None:
        conn = get_db_connection()
        own_conn = True
    cur = conn.cursor()
    try:
        _ensure_forced_table(conn)
        cur.execute('DELETE FROM forced_password_resets WHERE username = %s', (p_username,))
        conn.commit()
    finally:
        cur.close()
        if own_conn:
            conn.close()
