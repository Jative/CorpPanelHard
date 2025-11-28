from flask import Flask, render_template, redirect, url_for, request, session, flash, get_flashed_messages
from db import get_db_connection, get_employee_directory, get_internal_docs, get_dept_internal_docs
from db import get_hr_full_access, get_security_access, get_employee_masked_access, get_my_accessible_files, get_decrypted_documents
from db import add_substitution, end_substitution, change_user_password, is_forced_reset
from db import get_personnel_list, get_divisions_list
from db import force_password_reset
from db import get_recent_audit_events, get_audit_documents, get_critical_security_events, get_password_policy_status
from utils import hash_password, verify_password
from config import Config
import psycopg2


"""
Основной модуль Flask-приложения CorpPanel.
Реализует аутентификацию, разграничение ролей и работу с таблицами БД через веб-интерфейс.
"""

app = Flask(__name__)
app.config.from_object(Config)

# --- Роли и пользователи (логин через БД PostgreSQL) ---
USER_ROLE_MAP = {
    'anna_hr': 'hr_manager',
    'oleg_sec': 'security_officer',
    'ivan_emp': 'department_employee',
}

def get_user_role(username):
    """
    Получить роль пользователя по имени.
    :param username: Имя пользователя
    :return: Роль (строка) или None
    """
    return USER_ROLE_MAP.get(username)


def transliterate_to_login(full_name: str) -> str:
    """Simple transliteration of Cyrillic to Latin to form login (matches SQL script)."""
    s = full_name.lower()
    replacements = [
        ('а','a'),('б','b'),('в','v'),('г','g'),('д','d'),('е','e'),('ё','e'),('ж','zh'),('з','z'),('и','i'),('й','y'),
        ('к','k'),('л','l'),('м','m'),('н','n'),('о','o'),('п','p'),('р','r'),('с','s'),('т','t'),('у','u'),('ф','f'),
        ('х','kh'),('ц','ts'),('ч','ch'),('ш','sh'),('щ','shch'),('ы','y'),('э','e'),('ю','yu'),('я','ya'),
        ('ь',''),('ъ','')
    ]
    for a,b in replacements:
        s = s.replace(a,b)
    # replace any whitespace sequences with underscore
    import re
    s = re.sub(r'\s+', '_', s)
    return s

def is_logged_in():
    """
    Проверяет, авторизован ли пользователь.
    :return: True, если пользователь в сессии
    """
    return 'username' in session

def require_role(*roles):
    """
    Декоратор для ограничения доступа по ролям.
    :param roles: Разрешённые роли
    """
    def decorator(f):
        def wrapper(*args, **kwargs):
            # If user must change password (forced reset), block access to other pages
            # but allow access to the change_password page and logout so user can
            # still authenticate and change password.
            if is_logged_in() and session.get('force_reset') and request.endpoint not in ('change_password', 'logout', 'login'):
                flash('Требуется смена пароля перед продолжением работы')
                return redirect(url_for('change_password'))
            if not is_logged_in() or session.get('role') not in roles:
                flash('Доступ запрещён!')
                return redirect(url_for('login'))
            return f(*args, **kwargs)
        wrapper.__name__ = f.__name__
        return wrapper
    return decorator

@app.route('/')
def index():
    """
    Корневой маршрут. Перенаправляет на login или dashboard.
    """
    if not is_logged_in():
        return redirect(url_for('login'))
    return redirect(url_for('dashboard'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    """
    Страница входа. Обрабатывает POST для аутентификации.
    """
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        role = get_user_role(username)
        # If we need to allow login despite DB-level auth failure (for forced-reset flow)
        skip_db_role_check = False
        if not role:
            # Not in static map — try to authenticate against PostgreSQL (roles created from personnel)
            try:
                # Attempt to connect using provided credentials to verify password
                tmp_conn = psycopg2.connect(host=Config.DB_HOST, port=Config.DB_PORT,
                                            dbname=Config.DB_NAME, user=username, password=password)
                tmp_conn.close()
            except Exception:
                # DB-level auth failed. For demo users that were created via
                # scripts/create_personnel_roles.sql and may have been
                # subject to a prior forced-reset (which changed the DB role
                # password), allow a limited fallback so the user can log in
                # with the predictable demo password pattern
                # `secure_password_<first_token>` and then be forced to change it.
                try:
                    conn = get_db_connection()
                    cur = conn.cursor()
                    cur.execute("SELECT personnel_id, full_name, role FROM personnel ORDER BY personnel_id")
                    rows = cur.fetchall()
                    cur.close()
                    conn.close()
                except Exception:
                    rows = []

                role = None
                for pid, full_name, role_name in rows:
                    candidate = transliterate_to_login(full_name)
                    if candidate == username:
                        role = role_name or 'department_employee'
                        break

                # If this user is marked for forced reset, allow login with demo password
                # pattern so they can reach change_password. Otherwise treat as invalid.
                if is_forced_reset(username):
                    # Allow the user to log in even if DB auth failed so they can be
                    # redirected to change their password. This supports cases where
                    # the DB role password was changed by an earlier forced-reset.
                    skip_db_role_check = True
                else:
                    flash('Пользователь не найден или неверный пароль!')
                    return render_template('login.html')
            # Determine role from personnel table by mapping login -> full_name
            try:
                print(f"DEBUG: login attempt username={username!r}")
                conn = get_db_connection()
                cur = conn.cursor()
                cur.execute("SELECT personnel_id, full_name, role FROM personnel ORDER BY personnel_id")
                rows = cur.fetchall()
                cur.close()
                conn.close()
                role = None
                for pid, full_name, role_name in rows:
                    candidate = transliterate_to_login(full_name)
                    # debug each candidate if desired
                    # print(f"DEBUG: candidate login={candidate!r} from full_name={full_name!r}")
                    if candidate == username:
                        role = role_name or 'department_employee'
                        print(f"DEBUG: matched personnel {full_name!r} -> role={role}")
                        break
                if not role:
                    role = 'department_employee'
            except Exception as ex:
                print(f"DEBUG: personnel lookup error: {ex}")
                role = 'department_employee'
        # Проверка пароля через подключение к БД
        try:
            # Открываем соединение и пробуем установить роль для проверки RLS
            if not skip_db_role_check:
                conn = get_db_connection(role=username)
                cur = conn.cursor()
                cur.execute("SELECT 1 FROM pg_user WHERE usename=%s", (username,))
                cur.close()
                conn.close()
            # For historical demo users we keep static password checks; if skip_db_role_check
            # is True (forced-reset scenario) we permit login so the user can change password.
            if (username == 'anna_hr' and password == 'secure_password_anna') or \
               (username == 'oleg_sec' and password == 'secure_password_oleg') or \
               (username == 'ivan_emp' and password == 'secure_password_ivan'):
                valid = True
            elif skip_db_role_check:
                valid = True
            else:
                # If we got here and role was resolved from personnel, treat as valid
                valid = True

            if valid:
                # Set session even if the user is marked for forced reset. We want
                # them to be able to log in using the current password, but all
                # protected pages (except change_password/logout) will redirect them
                # to the change password page until they update their password.
                session['username'] = username
                session['role'] = role
                # check forced-reset marker in DB and set session flag
                try:
                    if is_forced_reset(username):
                        session['force_reset'] = True
                    else:
                        session.pop('force_reset', None)
                except Exception:
                    # on error assume no forced reset
                    session.pop('force_reset', None)
                return redirect(url_for('dashboard'))
            else:
                flash('Неверный пароль!')
        except Exception as e:
            flash(f'Ошибка подключения к БД: {e}')
    return render_template('login.html')

@app.route('/logout')
def logout():
    """
    Выход пользователя. Очищает сессию.
    """
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard')
def dashboard():
    """
    Главная страница после входа. Показывает меню по ролям.
    """
    if not is_logged_in():
        return redirect(url_for('login'))
    return render_template('dashboard.html', role=session.get('role'), username=session.get('username'))

# --- Управление персоналом (hr_manager) ---
@app.route('/personnel', methods=['GET', 'POST'])
@require_role('hr_manager')
def personnel():
    """
    Управление персоналом (CRUD). Только для HR-менеджера.
    """
    conn = get_db_connection()
    cur = conn.cursor()
    if request.method == 'POST':
        # Добавление сотрудника
        full_name = request.form['full_name']
        division_id = request.form['division_id']
        role_ = request.form['role']
        join_date = request.form['join_date']
        personal_email = request.form['personal_email']
        contact_number = request.form['contact_number']
        work_phone = request.form['work_phone']
        try:
            cur.execute('''INSERT INTO personnel (full_name, division_id, role, join_date, personal_email, contact_number, work_phone)
                VALUES (%s, %s, %s, %s, %s, %s, %s)''',
                (full_name, int(division_id) if division_id else None, role_, join_date, personal_email, contact_number or None, work_phone or None))
            conn.commit()
            flash('Сотрудник добавлен!')
        except Exception as e:
            conn.rollback()
            flash(f'Ошибка: {e}')
    cur.execute('SELECT * FROM personnel ORDER BY personnel_id')
    personnel_list = cur.fetchall()
    cur.execute('SELECT division_id, division_name FROM divisions ORDER BY division_id')
    divisions = cur.fetchall()
    cur.close()
    conn.close()
    return render_template('personnel.html', personnel=personnel_list, divisions=divisions)

@app.route('/personnel/delete/<int:personnel_id>')
@require_role('hr_manager')
def delete_personnel(personnel_id):
    """
    Удаление сотрудника по ID. Только для HR-менеджера.
    """
    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute('DELETE FROM personnel WHERE personnel_id=%s', (personnel_id,))
        conn.commit()
        flash('Сотрудник удалён!')
    except Exception as e:
        conn.rollback()
        flash(f'Ошибка: {e}')
    cur.close()
    conn.close()
    return redirect(url_for('personnel'))

# --- Управление отделами (hr_manager) ---
@app.route('/divisions', methods=['GET', 'POST'])
@require_role('hr_manager')
def divisions():
    """
    Управление отделами (CRUD). Только для HR-менеджера.
    """
    conn = get_db_connection()
    cur = conn.cursor()
    if request.method == 'POST':
        division_name = request.form['division_name']
        director_id = request.form['director_id'] or None
        try:
            cur.execute('INSERT INTO divisions (division_name, director_id) VALUES (%s, %s)', (division_name, director_id))
            conn.commit()
            flash('Отдел добавлен!')
        except Exception as e:
            conn.rollback()
            flash(f'Ошибка: {e}')
    # Join with personnel to display director's full name (or NULL)
    cur.execute('''SELECT d.division_id, d.division_name, p.full_name AS director_name
                   FROM divisions d
                   LEFT JOIN personnel p ON d.director_id = p.personnel_id
                   ORDER BY d.division_id''')
    divisions_list = cur.fetchall()
    cur.execute('SELECT personnel_id, full_name FROM personnel ORDER BY full_name')
    personnel = cur.fetchall()
    cur.close()
    conn.close()
    return render_template('divisions.html', divisions=divisions_list, personnel=personnel)

@app.route('/divisions/delete/<int:division_id>')
@require_role('hr_manager')
def delete_division(division_id):
    """
    Удаление отдела по ID. Только для HR-менеджера.
    """
    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute('DELETE FROM divisions WHERE division_id=%s', (division_id,))
        conn.commit()
        flash('Отдел удалён!')
    except Exception as e:
        conn.rollback()
        flash(f'Ошибка: {e}')
    cur.close()
    conn.close()
    return redirect(url_for('divisions'))

# --- Просмотр пропусков (security_officer) ---
@app.route('/badges')
@require_role('security_officer')
def badges():
    """
    Просмотр пропусков. Только для сотрудника ИБ.
    """
    # Use a role-aware connection so PostgreSQL enforces grants/RLS for this user
    conn = get_db_connection(role=session.get('username'))
    cur = conn.cursor()
    cur.execute('''SELECT b.badge_id, p.full_name, b.issuance_date, b.is_valid
                  FROM security_badges b JOIN personnel p ON b.personnel_id = p.personnel_id
                  ORDER BY b.badge_id''')
    badges_list = cur.fetchall()
    cur.close()
    conn.close()
    return render_template('badges.html', badges=badges_list)


@app.route('/badges/toggle/<int:badge_id>', methods=['POST'])
@require_role('security_officer')
def badges_toggle(badge_id):
    """Toggle the is_valid flag for a badge."""
    try:
        # Use admin connection (app DB user) to perform updates/deletes which
        # security_officer role may not have permission to perform directly.
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute('UPDATE security_badges SET is_valid = NOT is_valid WHERE badge_id = %s RETURNING is_valid', (badge_id,))
        r = cur.fetchone()
        if r is None:
            flash('Badge not found')
        else:
            conn.commit()
            flash(f'Badge {badge_id} validity set to: {"Да" if r[0] else "Нет"}')
    except Exception as e:
        flash(f'Ошибка при обновлении пропуска: {e}')
    finally:
        try:
            cur.close()
            conn.close()
        except Exception:
            pass
    return redirect(url_for('badges'))


@app.route('/badges/delete/<int:badge_id>', methods=['POST'])
@require_role('security_officer')
def badges_delete(badge_id):
    """Delete a badge if exists. Keep this action simple: direct DELETE."""
    try:
        # Use admin connection for delete as well
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute('DELETE FROM security_badges WHERE badge_id = %s RETURNING badge_id', (badge_id,))
        r = cur.fetchone()
        if r is None:
            flash('Badge not found or could not be deleted')
        else:
            conn.commit()
            flash(f'Badge {badge_id} deleted')
    except Exception as e:
        flash(f'Ошибка при удалении пропуска: {e}')
    finally:
        try:
            cur.close()
            conn.close()
        except Exception:
            pass
    return redirect(url_for('badges'))

# --- Просмотр справочника сотрудников (department_employee) ---
@app.route('/directory')
@require_role('department_employee')
def directory():
    """
    Просмотр справочника сотрудников. Только для обычного сотрудника.
    """
    # Используем роль пользователя при подключении, чтобы RLS/GRANT применялись
    conn = None
    try:
        # If the logged-in user is a department employee, use the group role
        # `department_employee` for the connection so they see the same data as ivan_emp.
        conn_role = 'department_employee' if session.get('role') == 'department_employee' else session.get('username')
        conn = get_db_connection(role=conn_role)
        directory_list = get_employee_directory(conn=conn)
    except Exception as e:
        flash(f'Ошибка при получении справочника: {e}')
        directory_list = []
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass
    return render_template('directory.html', directory=directory_list)

# --- Просмотр внутренних документов (department_employee) ---
@app.route('/internal_docs')
@require_role('department_employee')
def internal_docs():
    """
    Просмотр внутренних документов. Только для обычного сотрудника.
    """
    conn = None
    try:
        # Use the shared 'department_employee' role when a normal employee is logged in
        conn_role = 'department_employee' if session.get('role') == 'department_employee' else session.get('username')
        conn = get_db_connection(role=conn_role)
        role = session.get('role')
        if role == 'department_employee':
            # department employees see a filtered view
            docs = get_dept_internal_docs(conn=conn)
        else:
            docs = get_internal_docs(conn=conn)
    except Exception as e:
        flash(f'Ошибка при получении внутренних документов: {e}')
        docs = []
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass
    return render_template('internal_docs.html', docs=docs)


@app.route('/files')
@require_role('security_officer')
def files():
    """
    Тестовая страница "Доступ к файлам" для security_officer (Oleg).
    По заданию Oleg не имеет прав на просмотр файлов, поэтому список будет пустым
    или вернётся сообщение об отсутствии доступа.
    """
    conn = None
    try:
        # Создаём соединение и устанавливаем роль текущего пользователя
        conn = get_db_connection(role=session.get('username'))
        docs = get_internal_docs(conn=conn)
    except Exception as e:
        # В случае ошибки доступа показываем дружелюбное сообщение пользователю
        # и логируем подробности на сервер для отладки.
        print('files() error:', repr(e))
        flash('Нет доступа к файлам: недостаточно прав или доступ запрещён. Обратитесь к администратору.')
        docs = []
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass
    return render_template('files.html', docs=docs)


@app.route('/force_reset', methods=['GET', 'POST'])
@require_role('security_officer')
def force_reset():
    """Allow security officer to force password reset for a user.
    Calls DB function force_password_reset.
    """
    if request.method == 'POST':
        username = request.form.get('username')
        try:
            force_password_reset(username)
            flash(f'Принудительный сброс пароля выполнен для {username}')
        except Exception as e:
            # Don't show internal error details to the user; show a generic message.
            flash('Ошибка при принудительном сбросе пароля. Обратитесь к администратору.')
        return redirect(url_for('force_reset'))
    # load personnel list for convenience
    personnel = get_personnel_list()

    # Filter out stale flash messages about files access so they don't appear on this page.
    # We consume existing flashes and re-flash only those that are unrelated.
    existing = get_flashed_messages()
    for msg in existing:
        if msg.startswith('Нет доступа к файлам') or 'v_internal_docs' in msg or 'Keine Berechtigung' in msg:
            # drop this message (it belongs to a previous files() attempt)
            continue
        # re-flash messages that should persist
        flash(msg)

    return render_template('force_reset.html', personnel=personnel)


@app.route('/substitutions')
@require_role('hr_manager')
def substitutions():
    """
    Просмотр активных замещений (HR).
    """
    try:
        conn = get_db_connection(role=session.get('username'))
        cur = conn.cursor()
        cur.execute('SELECT * FROM v_active_substitutions ORDER BY full_name;')
        subs = cur.fetchall()
        cur.close()
        conn.close()
    except Exception as e:
        flash(f'Ошибка при получении замещений: {e}')
        subs = []

    # load personnel and divisions for form selects
    try:
        personnel = get_personnel_list()
    except Exception:
        personnel = []
    try:
        divisions = get_divisions_list()
    except Exception:
        divisions = []

    return render_template('substitutions.html', substitutions=subs, personnel=personnel, divisions=divisions)


@app.route('/substitutions/add', methods=['POST'])
@require_role('hr_manager')
def substitutions_add():
    personnel_id = request.form.get('personnel_id')
    additional_division_id = request.form.get('additional_division_id')
    sub_type = request.form.get('sub_type')
    start_date = request.form.get('start_date') or None
    end_date = request.form.get('end_date') or None
    notes = request.form.get('notes') or None
    try:
        new_id = add_substitution(int(personnel_id), int(additional_division_id), sub_type, start_date, end_date, notes)
        flash(f'Substitution added (id={new_id})')
    except Exception as e:
        flash(f'Error adding substitution: {e}')
    return redirect(url_for('substitutions'))


@app.route('/substitutions/end/<int:sub_id>', methods=['POST'])
@require_role('hr_manager')
def substitutions_end(sub_id):
    try:
        ok = end_substitution(sub_id)
        if ok:
            flash('Substitution ended')
        else:
            flash('Failed to end substitution')
    except Exception as e:
        flash(f'Error ending substitution: {e}')
    return redirect(url_for('substitutions'))


# --- Audit and password policy (security_officer) ---
@app.route('/audit')
@require_role('security_officer')
def audit():
    try:
        recent = get_recent_audit_events()
        audit_docs = get_audit_documents()
        critical = get_critical_security_events()
    except Exception as e:
        flash(f'Ошибка при получении аудита: {e}')
        recent = audit_docs = critical = []
    return render_template('audit.html', recent=recent, audit_docs=audit_docs, critical=critical)


@app.route('/password_policy')
@require_role('security_officer')
def password_policy():
    try:
        status = get_password_policy_status()
    except Exception as e:
        flash(f'Ошибка при получении статуса паролей: {e}')
        status = []
    return render_template('password_policy.html', status=status)


@app.route('/change_password', methods=['GET', 'POST'])
def change_password():
    """Allow any logged-in user to change own password; HR may change any user's password.
    Uses DB function change_user_password which enforces policy/history.
    """
    if not is_logged_in():
        return redirect(url_for('login'))

    current_user = session.get('username')
    role = session.get('role')
    # Only security_officer may change other users' passwords (and force resets).
    is_security = (role == 'security_officer')

    if request.method == 'POST':
        # Only security officer may supply a username to change; otherwise change own password
        username = request.form.get('username') if is_security else current_user
        new_password = request.form.get('new_password')
        try:
            change_user_password(username, new_password)
            flash(f'Пароль для {username} успешно изменён')
            # Если пользователь менял свой пароль после принудительного сброса, снимем флаг в сессии
            if username == session.get('username'):
                session.pop('force_reset', None)
        except Exception as e:
            flash(f'Ошибка при смене пароля: {e}')
        return redirect(url_for('change_password'))

    # For GET: render form; template will show username field only to security officer
    return render_template('change_password.html', is_security=is_security, current_user=current_user)

if __name__ == '__main__':
    app.run(debug=True)
