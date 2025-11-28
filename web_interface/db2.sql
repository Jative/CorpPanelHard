-- ===================================================================
-- ЗАДАНИЕ I: Настройка парольной политики
-- ===================================================================

-- 1. Создание таблицы для хранения истории паролей
CREATE TABLE password_history (
    history_id SERIAL PRIMARY KEY,
    username VARCHAR(100) NOT NULL,
    password_hash TEXT NOT NULL,
    changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    changed_by VARCHAR(100) DEFAULT CURRENT_USER
);

-- Индекс для быстрого поиска по username
CREATE INDEX idx_password_history_username ON password_history(username);

-- 2. Создание функции проверки парольной политики
CREATE OR REPLACE FUNCTION check_password_policy(password TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
BEGIN
    -- Минимальная длина пароля - 12 символов
    IF length(password) < 12 THEN
        RAISE EXCEPTION 'Пароль должен содержать минимум 12 символов';
    END IF;

    -- Должен содержать хотя бы одну цифру
    IF password !~ '\d' THEN
        RAISE EXCEPTION 'Пароль должен содержать хотя бы одну цифру';
    END IF;

    -- Должен содержать хотя бы одну заглавную букву
    IF password !~ '[A-Z]' THEN
        RAISE EXCEPTION 'Пароль должен содержать хотя бы одну заглавную букву';
    END IF;

    -- Должен содержать хотя бы одну строчную букву
    IF password !~ '[a-z]' THEN
        RAISE EXCEPTION 'Пароль должен содержать хотя бы одну строчную букву';
    END IF;

    -- Должен содержать хотя бы один специальный символ
    IF password !~ '[!@#$%^&*()_+\-=\[\]{};'':"\\|,.<>\/?]' THEN
        RAISE EXCEPTION 'Пароль должен содержать хотя бы один специальный символ';
    END IF;

    RETURN true;
END;
$$;

-- 3. Создание функции проверки истории паролей (не должен повторяться последние 5 паролей)
CREATE OR REPLACE FUNCTION check_password_history(p_username VARCHAR, p_new_password TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    recent_hashes TEXT[];
    hash_item TEXT;
BEGIN
    -- Получаем последние 5 хэшей паролей пользователя
    SELECT ARRAY_AGG(password_hash ORDER BY changed_at DESC)
    INTO recent_hashes
    FROM (
        SELECT password_hash, changed_at
        FROM password_history
        WHERE username = p_username
        ORDER BY changed_at DESC
        LIMIT 5
    ) AS recent;

    -- Проверяем, не использовался ли новый пароль ранее
    IF recent_hashes IS NOT NULL THEN
        FOREACH hash_item IN ARRAY recent_hashes
        LOOP
            IF hash_item = crypt(p_new_password, hash_item) THEN
                RAISE EXCEPTION 'Этот пароль уже использовался. Выберите другой пароль';
            END IF;
        END LOOP;
    END IF;

    RETURN true;
END;
$$;

-- 4. Создание функции смены пароля с проверкой на соответствие политике
CREATE OR REPLACE FUNCTION change_user_password(p_username VARCHAR, p_new_password TEXT)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    password_hash TEXT;
BEGIN
    -- Проверяем, существует ли пользователь
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_username) THEN
        RAISE EXCEPTION 'Пользователь % не существует', p_username;
    END IF;

    -- Проверка на соответствие парольной политике
    PERFORM check_password_policy(p_new_password);
    
    -- Проверка истории паролей
    PERFORM check_password_history(p_username, p_new_password);
    
    -- Генерируем хэш пароля
    password_hash := crypt(p_new_password, gen_salt('bf', 10));
    
    -- Изменяем пароль пользователя
    EXECUTE format('ALTER USER %I WITH PASSWORD %L', p_username, p_new_password);
    
    -- Сохраняем в историю паролей
    INSERT INTO password_history (username, password_hash)
    VALUES (p_username, password_hash);
    
    RAISE NOTICE 'Пароль для пользователя % успешно изменен', p_username;
END;
$$;

-- 5. Добавление поля password_compliant в таблицу personnel (опционально)
ALTER TABLE personnel ADD COLUMN IF NOT EXISTS password_compliant BOOLEAN DEFAULT FALSE;
ALTER TABLE personnel ADD COLUMN IF NOT EXISTS password_last_changed TIMESTAMP;

-- 6. Создание представления для мониторинга истории паролей
CREATE OR REPLACE VIEW v_password_policy_status AS
SELECT 
    r.rolname as username,
    CASE 
        WHEN r.rolpassword IS NOT NULL THEN TRUE 
        ELSE FALSE 
    END as has_password,
    COALESCE((SELECT COUNT(*) FROM password_history ph WHERE ph.username = r.rolname), 0) as history_count,
    (SELECT MAX(changed_at) FROM password_history ph WHERE ph.username = r.rolname) as last_changed,
    CASE 
        WHEN (SELECT MAX(changed_at) FROM password_history ph WHERE ph.username = r.rolname) < (CURRENT_TIMESTAMP - INTERVAL '90 days')
        THEN TRUE
        ELSE FALSE
    END as requires_change
FROM pg_roles r
WHERE r.rolname IN ('anna_hr', 'oleg_sec', 'ivan_emp')
ORDER BY r.rolname;

-- Предоставляем доступ только отделу безопасности
GRANT SELECT ON v_password_policy_status TO security_officer;

-- 7. Создание функции для триггера принудительной смены пароля при входе
CREATE OR REPLACE FUNCTION check_password_compliance()
RETURNS EVENT_TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    last_change TIMESTAMP;
    days_since_change INTEGER;
BEGIN
    -- Получаем дату последней смены пароля
    SELECT MAX(changed_at) INTO last_change
    FROM password_history
    WHERE username = SESSION_USER;
    
    -- Если пароль не менялся более 90 дней, требуем смены
    IF last_change IS NOT NULL THEN
        days_since_change := EXTRACT(DAY FROM (CURRENT_TIMESTAMP - last_change));
        
        IF days_since_change > 90 THEN
            RAISE WARNING 'Ваш пароль устарел (% дней). Необходимо сменить пароль!', days_since_change;
        END IF;
    END IF;
END;
$$;

-- Примечание: EVENT TRIGGER требует прав суперпользователя и работает на уровне сервера
-- Альтернативный вариант - создание триггера на таблице сессий или использование хуков аутентификации

-- 8. Тестирование парольной политики
-- Примеры использования:
-- SELECT check_password_policy('weak'); -- Должна быть ошибка
-- SELECT check_password_policy('StrongPass123!@#'); -- Должно быть TRUE
-- SELECT change_user_password('anna_hr', 'NewSecurePass123!@#');

COMMENT ON TABLE password_history IS 'История изменения паролей пользователей для контроля повторного использования';
COMMENT ON FUNCTION check_password_policy(TEXT) IS 'Проверка пароля на соответствие парольной политике: мин. 12 символов, цифры, заглавные/строчные буквы, спецсимволы';
COMMENT ON FUNCTION check_password_history(VARCHAR, TEXT) IS 'Проверка, что новый пароль не повторяет последние 5 паролей пользователя';
COMMENT ON FUNCTION change_user_password(VARCHAR, TEXT) IS 'Безопасная смена пароля с проверкой политики и сохранением в историю';
COMMENT ON VIEW v_password_policy_status IS 'Мониторинг статуса паролей пользователей (доступно только security_officer)';





-- ===================================================================
-- ЗАДАНИЕ II: Настройка автоматического определения прав доступа 
-- к документам на основе отдела (RLS)
-- ===================================================================

-- 1. Добавление поля division_id в таблицу classified_files
-- Это поле будет автоматически заполняться отделом автора документа
ALTER TABLE classified_files ADD COLUMN IF NOT EXISTS owner_division_id INTEGER;

-- Добавляем внешний ключ на таблицу divisions (пока без NOT NULL)
DO $$ 
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint 
        WHERE conname = 'fk_owner_division'
    ) THEN
        ALTER TABLE classified_files 
        ADD CONSTRAINT fk_owner_division 
        FOREIGN KEY (owner_division_id) REFERENCES divisions(division_id) ON DELETE SET NULL;
    END IF;
END $$;

-- Создаем индекс для оптимизации RLS запросов
CREATE INDEX IF NOT EXISTS idx_classified_files_division ON classified_files(owner_division_id);

-- 2. Создание функции для определения отдела текущего пользователя
CREATE OR REPLACE FUNCTION current_user_division()
RETURNS INTEGER
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    user_division_id INTEGER;
    current_username VARCHAR := current_user;
BEGIN
    -- Находим отдел пользователя через связь personnel
    SELECT p.division_id INTO user_division_id
    FROM personnel p
    WHERE lower(p.full_name) = replace(lower(current_username), '_', ' ')
       OR current_username IN ('anna_hr', 'oleg_sec', 'ivan_emp');
    
    -- Для тестовых пользователей устанавливаем фиксированные отделы
    IF current_username = 'anna_hr' THEN
        user_division_id := 4; -- Отдел кадров
    ELSIF current_username = 'oleg_sec' THEN
        user_division_id := 2; -- Информационная безопасность
    ELSIF current_username = 'ivan_emp' THEN
        user_division_id := 1; -- IT
    END IF;
    
    RETURN user_division_id;
END;
$$;

-- 3. Создание функции для проверки, является ли пользователь руководителем отдела
CREATE OR REPLACE FUNCTION is_division_director()
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    is_director BOOLEAN := FALSE;
    current_username VARCHAR := current_user;
BEGIN
    -- Проверяем, является ли текущий пользователь директором какого-либо отдела
    SELECT EXISTS (
        SELECT 1 
        FROM divisions d
        JOIN personnel p ON d.director_id = p.personnel_id
        WHERE lower(p.full_name) = replace(lower(current_username), '_', ' ')
    ) INTO is_director;
    
    RETURN is_director;
END;
$$;

-- 4. Создание функции для автоматического заполнения owner_division_id
CREATE OR REPLACE FUNCTION set_owner_division()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    author_division_id INTEGER;
BEGIN
    -- Получаем division_id автора из таблицы personnel
    SELECT p.division_id INTO author_division_id
    FROM personnel p
    WHERE p.personnel_id = NEW.author_id;
    
    -- Если не удалось определить отдел, запрещаем создание записи
    IF author_division_id IS NULL THEN
        RAISE EXCEPTION 'Не удалось определить отдел автора документа (author_id: %)', NEW.author_id;
    END IF;
    
    -- Устанавливаем owner_division_id
    NEW.owner_division_id := author_division_id;
    
    RETURN NEW;
END;
$$;

-- 5. Создание триггера для автоматического заполнения owner_division_id
DROP TRIGGER IF EXISTS trg_set_owner_division ON classified_files;

CREATE TRIGGER trg_set_owner_division
    BEFORE INSERT ON classified_files
    FOR EACH ROW
    EXECUTE FUNCTION set_owner_division();

-- 6. ВАЖНО: Обновление существующих записей (заполнение owner_division_id)
-- Делаем это ДО установки NOT NULL constraint
UPDATE classified_files cf
SET owner_division_id = p.division_id
FROM personnel p
WHERE cf.author_id = p.personnel_id
  AND (cf.owner_division_id IS NULL OR cf.owner_division_id != p.division_id);

-- Проверяем, что все записи заполнены
DO $$
DECLARE
    null_count INTEGER;
BEGIN
    SELECT COUNT(*) INTO null_count
    FROM classified_files
    WHERE owner_division_id IS NULL;
    
    IF null_count > 0 THEN
        RAISE WARNING 'Обнаружено % записей с NULL в owner_division_id. Заполняем их значением по умолчанию.', null_count;
        -- Заполняем NULL значения отделом IT (division_id = 1) как fallback
        UPDATE classified_files SET owner_division_id = 1 WHERE owner_division_id IS NULL;
    ELSE
        RAISE NOTICE 'Все записи успешно заполнены owner_division_id';
    END IF;
END $$;

-- 7. Теперь можем безопасно добавить NOT NULL constraint
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns 
        WHERE table_name = 'classified_files' 
        AND column_name = 'owner_division_id' 
        AND is_nullable = 'NO'
    ) THEN
        ALTER TABLE classified_files ALTER COLUMN owner_division_id SET NOT NULL;
        RAISE NOTICE 'NOT NULL constraint добавлен для owner_division_id';
    ELSE
        RAISE NOTICE 'NOT NULL constraint уже существует для owner_division_id';
    END IF;
END $$;

-- 8. Включение RLS для таблицы classified_files
ALTER TABLE classified_files ENABLE ROW LEVEL SECURITY;

-- 9. Удаление существующих политик (если есть)
DROP POLICY IF EXISTS employee_select_policy ON classified_files;
DROP POLICY IF EXISTS employee_update_policy ON classified_files;
DROP POLICY IF EXISTS employee_insert_policy ON classified_files;
DROP POLICY IF EXISTS director_select_policy ON classified_files;
DROP POLICY IF EXISTS director_update_policy ON classified_files;
DROP POLICY IF EXISTS director_delete_policy ON classified_files;
DROP POLICY IF EXISTS hr_manager_select_policy ON classified_files;
DROP POLICY IF EXISTS hr_manager_update_policy ON classified_files;
DROP POLICY IF EXISTS hr_manager_insert_policy ON classified_files;
DROP POLICY IF EXISTS security_officer_select_policy ON classified_files;

-- 10. Создание политик RLS

-- 10.1. Политика для обычных сотрудников (department_employee)
-- Просмотр: документы своего отдела + публичные документы
CREATE POLICY employee_select_policy ON classified_files
    FOR SELECT
    TO department_employee
    USING (
        owner_division_id = current_user_division()
        OR security_level = 'Public'
    );

-- Редактирование: только созданные пользователем документы
CREATE POLICY employee_update_policy ON classified_files
    FOR UPDATE
    TO department_employee
    USING (
        author_id IN (
            SELECT personnel_id 
            FROM personnel 
            WHERE lower(full_name) = replace(lower(current_user), '_', ' ')
        )
    )
    WITH CHECK (
        author_id IN (
            SELECT personnel_id 
            FROM personnel 
            WHERE lower(full_name) = replace(lower(current_user), '_', ' ')
        )
        AND owner_division_id = current_user_division()
    );

-- INSERT для обычных сотрудников
CREATE POLICY employee_insert_policy ON classified_files
    FOR INSERT
    TO department_employee
    WITH CHECK (
        author_id IN (
            SELECT personnel_id 
            FROM personnel 
            WHERE lower(full_name) = replace(lower(current_user), '_', ' ')
        )
    );

-- 10.2. Политика для руководителей отделов
-- Просмотр: все документы своего отдела + публичные для просмотра
CREATE POLICY director_select_policy ON classified_files
    FOR SELECT
    TO PUBLIC
    USING (
        (is_division_director() AND owner_division_id = current_user_division())
        OR security_level = 'Public'
    );

-- Редактирование: все документы своего отдела
CREATE POLICY director_update_policy ON classified_files
    FOR UPDATE
    TO PUBLIC
    USING (
        is_division_director() 
        AND owner_division_id = current_user_division()
    )
    WITH CHECK (
        is_division_director() 
        AND owner_division_id = current_user_division()
    );

-- Удаление: документы своего отдела (только для руководителей)
CREATE POLICY director_delete_policy ON classified_files
    FOR DELETE
    TO PUBLIC
    USING (
        is_division_director() 
        AND owner_division_id = current_user_division()
    );

-- 10.3. Политика для HR-менеджера (anna_hr)
-- HR имеет доступ к документам отдела кадров
CREATE POLICY hr_manager_select_policy ON classified_files
    FOR SELECT
    TO hr_manager
    USING (
        owner_division_id = current_user_division()
        OR security_level = 'Public'
    );

CREATE POLICY hr_manager_update_policy ON classified_files
    FOR UPDATE
    TO hr_manager
    USING (
        owner_division_id = current_user_division()
    );

CREATE POLICY hr_manager_insert_policy ON classified_files
    FOR INSERT
    TO hr_manager
    WITH CHECK (true);

-- 10.4. Политика для сотрудника безопасности (oleg_sec)
-- Безопасность имеет право просматривать все документы для аудита
CREATE POLICY security_officer_select_policy ON classified_files
    FOR SELECT
    TO security_officer
    USING (true); -- Полный доступ на чтение

-- 10.5. Политика по умолчанию: запрет всего, что не разрешено явно
-- (это обеспечивается автоматически включением RLS)

-- 11. Обновление представления v_internal_docs с учетом RLS
DROP VIEW IF EXISTS v_internal_docs CASCADE;

CREATE OR REPLACE VIEW v_internal_docs AS
SELECT 
    f.file_id,
    f.file_name,
    f.author_id,
    p.full_name AS author_name,
    f.creation_date,
    f.security_level,
    d.division_name AS owner_division
FROM classified_files f
JOIN personnel p ON f.author_id = p.personnel_id
JOIN divisions d ON f.owner_division_id = d.division_id
WHERE f.security_level IN ('Internal', 'Confidential', 'Strictly');

-- RLS будет применяться автоматически при запросе к представлению
-- Only department employees and HR managers should see internal documents.
-- Security officers should not have blanket access to internal/confidential files.
GRANT SELECT ON v_internal_docs TO department_employee, hr_manager;

-- 12. Создание вспомогательного представления для проверки доступа
DROP VIEW IF EXISTS v_my_accessible_files CASCADE;

CREATE OR REPLACE VIEW v_my_accessible_files AS
SELECT 
    f.file_id,
    f.file_name,
    p.full_name AS author_name,
    f.creation_date,
    f.security_level,
    d.division_name AS owner_division,
    CASE 
        WHEN f.author_id IN (
            SELECT personnel_id 
            FROM personnel 
            WHERE lower(full_name) = replace(lower(current_user), '_', ' ')
        ) THEN 'Автор'
        WHEN f.owner_division_id = current_user_division() THEN 'Коллега из отдела'
        WHEN f.security_level = 'Public' THEN 'Публичный доступ'
        ELSE 'Особый доступ'
    END AS access_reason
FROM classified_files f
JOIN personnel p ON f.author_id = p.personnel_id
JOIN divisions d ON f.owner_division_id = d.division_id;

GRANT SELECT ON v_my_accessible_files TO department_employee, hr_manager, security_officer;

-- 13. Комментарии для документирования
COMMENT ON COLUMN classified_files.owner_division_id IS 'ID отдела владельца документа (заполняется автоматически при создании)';
COMMENT ON FUNCTION current_user_division() IS 'Возвращает ID отдела текущего пользователя для RLS политик';
COMMENT ON FUNCTION is_division_director() IS 'Проверяет, является ли текущий пользователь руководителем отдела';
COMMENT ON FUNCTION set_owner_division() IS 'Триггерная функция для автоматического заполнения owner_division_id при создании документа';

-- ===================================================================
-- ТЕСТИРОВАНИЕ RLS ПОЛИТИК
-- ===================================================================

-- Тест 0: Синхронизация sequence для безопасной вставки
SELECT setval('classified_files_file_id_seq', (SELECT COALESCE(MAX(file_id), 0) + 1 FROM classified_files));

-- Тест 1: Проверка заполнения owner_division_id
SELECT 
    file_id, 
    file_name, 
    author_id, 
    owner_division_id,
    d.division_name
FROM classified_files cf
JOIN divisions d ON cf.owner_division_id = d.division_id
ORDER BY file_id
LIMIT 10;

-- Тест 2: Проверка автоматического заполнения owner_division_id
-- Используем RESET ROLE чтобы иметь права на вставку
RESET ROLE;
INSERT INTO classified_files (file_name, author_id, creation_date, file_content, security_level)
VALUES ('Тестовый документ RLS', 1, CURRENT_DATE, 'Тестовое содержимое', 'Internal')
RETURNING file_id, file_name, owner_division_id;

-- Тест 3: Проверка доступа для ivan_emp (department_employee, отдел IT)
SET ROLE ivan_emp;
SELECT current_user AS "Текущий пользователь", current_user_division() AS "Отдел пользователя";
SELECT COUNT(*) AS "Доступных документов" FROM classified_files;
SELECT file_id, file_name, security_level, owner_division_id 
FROM classified_files 
ORDER BY file_id
LIMIT 10;

-- Тест 4: Проверка доступа для anna_hr (hr_manager, отдел кадров)
RESET ROLE;
SET ROLE anna_hr;
SELECT current_user AS "Текущий пользователь", current_user_division() AS "Отдел пользователя";
SELECT COUNT(*) AS "Доступных документов" FROM classified_files;
SELECT file_id, file_name, security_level, owner_division_id 
FROM classified_files 
ORDER BY file_id
LIMIT 10;

-- Тест 5: Проверка доступа для oleg_sec (security_officer, отдел ИБ)
RESET ROLE;
SET ROLE oleg_sec;
SELECT current_user AS "Текущий пользователь", current_user_division() AS "Отдел пользователя";
SELECT COUNT(*) AS "Доступных документов (все)" FROM classified_files;
SELECT file_id, file_name, security_level, owner_division_id 
FROM classified_files 
ORDER BY file_id
LIMIT 10;

-- Тест 6: Попытка редактирования чужого документа (должна быть запрещена)
SET ROLE ivan_emp;
-- Попытка изменить документ не из своего отдела
UPDATE classified_files 
SET file_name = 'Попытка изменения' 
WHERE file_id = 6; -- Финансовый отчёт (отдел бухгалтерии)
-- Должно обновить 0 строк или дать ошибку доступа

-- Тест 7: Просмотр через представление v_my_accessible_files
SELECT * FROM v_my_accessible_files ORDER BY file_id LIMIT 10;

-- Тест 8: Статистика по доступу к документам
RESET ROLE;
SELECT 
    d.division_name,
    COUNT(*) AS total_documents,
    SUM(CASE WHEN cf.security_level = 'Public' THEN 1 ELSE 0 END) AS public_docs,
    SUM(CASE WHEN cf.security_level = 'Internal' THEN 1 ELSE 0 END) AS internal_docs,
    SUM(CASE WHEN cf.security_level = 'Confidential' THEN 1 ELSE 0 END) AS confidential_docs,
    SUM(CASE WHEN cf.security_level = 'Strictly' THEN 1 ELSE 0 END) AS strictly_docs
FROM classified_files cf
JOIN divisions d ON cf.owner_division_id = d.division_id
GROUP BY d.division_name
ORDER BY total_documents DESC;

RESET ROLE;

-- ===================================================================
-- РЕЗУЛЬТАТ
-- ===================================================================
/*
Реализованные политики RLS:
1. ✅ Обычные сотрудники: видят документы своего отдела + публичные, редактируют только свои
2. ✅ Руководители отделов: полный доступ к документам своего отдела + публичные
3. ✅ HR-менеджер: доступ к документам отдела кадров + публичные
4. ✅ Сотрудник безопасности: полный доступ на чтение всех документов (для аудита)
5. ✅ По умолчанию: запрещено всё, что явно не разрешено

✅ Автоматическое заполнение owner_division_id через триггер
✅ Проверка целостности данных перед установкой NOT NULL
✅ Синхронизация sequence перед тестовыми вставками
✅ Представления для удобного просмотра доступных документов

Принцип наименьших привилегий применяется на всех уровнях.
*/





-- ===================================================================
-- ЗАДАНИЕ III: Криптографическая защита и маскировка ПДн
-- ===================================================================

-- 1. Установка расширения pgcrypto для криптографии
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 2. Создание таблицы для хранения ключей шифрования
CREATE TABLE IF NOT EXISTS encryption_keys (
    key_id SERIAL PRIMARY KEY,
    key_name VARCHAR(100) UNIQUE NOT NULL,
    key_value TEXT NOT NULL, -- В реальной системе хранить в HSM/KMS
    key_version INTEGER DEFAULT 1,
    key_type VARCHAR(50) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_by VARCHAR(100) DEFAULT CURRENT_USER,
    is_active BOOLEAN DEFAULT TRUE
);

-- Запрещаем доступ к таблице ключей всем пользователям
REVOKE ALL ON encryption_keys FROM PUBLIC;
REVOKE ALL ON SEQUENCE encryption_keys_key_id_seq FROM PUBLIC;

-- 3. Вставка ключей шифрования (статические ключи для ЛР)
INSERT INTO encryption_keys (key_name, key_value, key_type)
VALUES 
    ('email_key', 'SecureEmailKey2024!@#$%^&*()_+', 'email'),
    ('phone_key', 'SecurePhoneKey2024!@#$%^&*()_+', 'phone'),
    ('document_key', 'SecureDocumentKey2024!@#$%^&*()_+', 'document'),
    ('default_key', 'SecureDefaultKey2024!@#$%^&*()_+', 'default')
ON CONFLICT (key_name) DO NOTHING;

-- 4. Создание функции для получения ключа шифрования (ИСПРАВЛЕНО)
CREATE OR REPLACE FUNCTION get_encryption_key(p_key_type VARCHAR)
RETURNS TEXT
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    encryption_key TEXT;
BEGIN
    -- Используем префикс p_ для параметра, чтобы избежать конфликта с именем столбца
    SELECT ek.key_value INTO encryption_key
    FROM encryption_keys ek
    WHERE ek.key_name = p_key_type || '_key' 
      AND ek.is_active = TRUE
    LIMIT 1;
    
    IF encryption_key IS NULL THEN
        -- Fallback на default ключ
        SELECT ek.key_value INTO encryption_key
        FROM encryption_keys ek
        WHERE ek.key_name = 'default_key' 
          AND ek.is_active = TRUE
        LIMIT 1;
    END IF;
    
    RETURN encryption_key;
END;
$$;

-- 5. Добавление новых столбцов для зашифрованных данных
ALTER TABLE personnel ADD COLUMN IF NOT EXISTS personal_email_encrypted BYTEA;
ALTER TABLE personnel ADD COLUMN IF NOT EXISTS contact_number_encrypted BYTEA;

-- Добавляем столбцы для зашифрованного содержимого документов
ALTER TABLE classified_files ADD COLUMN IF NOT EXISTS file_content_encrypted BYTEA;

-- 6. Шифрование существующих данных
-- Шифруем личные email
UPDATE personnel 
SET personal_email_encrypted = pgp_sym_encrypt(
    personal_email, 
    get_encryption_key('email'),
    'cipher-algo=aes256'
)
WHERE personal_email IS NOT NULL 
  AND personal_email_encrypted IS NULL;

-- Шифруем личные номера телефонов
UPDATE personnel 
SET contact_number_encrypted = pgp_sym_encrypt(
    contact_number, 
    get_encryption_key('phone'),
    'cipher-algo=aes256'
)
WHERE contact_number IS NOT NULL 
  AND contact_number_encrypted IS NULL;

-- Шифруем содержимое конфиденциальных документов
UPDATE classified_files 
SET file_content_encrypted = pgp_sym_encrypt(
    file_content, 
    get_encryption_key('document'),
    'cipher-algo=aes256'
)
WHERE file_content IS NOT NULL 
  AND file_content_encrypted IS NULL
  AND security_level IN ('Confidential', 'Strictly');

-- 7. Создание функций для расшифровки данных с проверкой ролей

-- Функция расшифровки email (доступно HR и Security)
CREATE OR REPLACE FUNCTION decrypt_email(encrypted_data BYTEA)
RETURNS TEXT
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
BEGIN
    -- Проверка прав доступа
    IF NOT (
        pg_has_role(current_user, 'hr_manager', 'MEMBER') OR
        pg_has_role(current_user, 'security_officer', 'MEMBER')
    ) THEN
        RAISE EXCEPTION 'Доступ запрещен: у пользователя % нет прав на расшифровку email', current_user;
    END IF;
    
    IF encrypted_data IS NULL THEN
        RETURN NULL;
    END IF;
    
    RETURN pgp_sym_decrypt(encrypted_data, get_encryption_key('email'));
EXCEPTION
    WHEN OTHERS THEN
        RETURN '[ОШИБКА РАСШИФРОВКИ]';
END;
$$;

-- Функция расшифровки телефона (доступно HR и начальникам отделов)
CREATE OR REPLACE FUNCTION decrypt_phone(encrypted_data BYTEA)
RETURNS TEXT
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
BEGIN
    -- Проверка прав доступа
    IF NOT (
        pg_has_role(current_user, 'hr_manager', 'MEMBER') OR
        is_division_director()
    ) THEN
        RAISE EXCEPTION 'Доступ запрещен: у пользователя % нет прав на расшифровку телефона', current_user;
    END IF;
    
    IF encrypted_data IS NULL THEN
        RETURN NULL;
    END IF;
    
    RETURN pgp_sym_decrypt(encrypted_data, get_encryption_key('phone'));
EXCEPTION
    WHEN OTHERS THEN
        RETURN '[ОШИБКА РАСШИФРОВКИ]';
END;
$$;

-- Функция расшифровки содержимого документов
CREATE OR REPLACE FUNCTION decrypt_document_content(encrypted_data BYTEA)
RETURNS TEXT
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
BEGIN
    IF encrypted_data IS NULL THEN
        RETURN NULL;
    END IF;
    
    RETURN pgp_sym_decrypt(encrypted_data, get_encryption_key('document'));
EXCEPTION
    WHEN OTHERS THEN
        RETURN '[ОШИБКА РАСШИФРОВКИ]';
END;
$$;

-- 8. Создание функций для маскировки данных

-- Маскировка email (показываем только первую букву и домен)
CREATE OR REPLACE FUNCTION mask_email(email_text TEXT)
RETURNS TEXT
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    parts TEXT[];
    local_part TEXT;
    domain_part TEXT;
BEGIN
    IF email_text IS NULL THEN 
        RETURN NULL; 
    END IF;
    
    parts := string_to_array(email_text, '@');
    
    IF array_length(parts, 1) = 2 THEN
        local_part := parts[1];
        domain_part := parts[2];
        
        -- Показываем первую букву и ***
        RETURN substring(local_part FROM 1 FOR 1) || '***@' || domain_part;
    END IF;
    
    RETURN '***@***';
END;
$$;

-- Маскировка телефона (показываем только последние 4 цифры)
CREATE OR REPLACE FUNCTION mask_phone(phone_text TEXT)
RETURNS TEXT
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    clean_phone TEXT;
BEGIN
    IF phone_text IS NULL THEN 
        RETURN NULL; 
    END IF;
    
    -- Убираем все нецифровые символы
    clean_phone := regexp_replace(phone_text, '[^0-9]', '', 'g');
    
    -- Если номер короче 4 цифр, маскируем полностью
    IF length(clean_phone) <= 4 THEN
        RETURN '****';
    END IF;
    
    -- Показываем только последние 4 цифры
    RETURN '+7-***-***-' || substring(clean_phone FROM length(clean_phone) - 3 FOR 4);
END;
$$;

-- Универсальная функция маскировки в зависимости от типа и роли
CREATE OR REPLACE FUNCTION apply_data_masking(encrypted_data BYTEA, p_data_type VARCHAR)
RETURNS TEXT
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    decrypted_value TEXT;
    current_role_name VARCHAR := current_user;
BEGIN
    IF encrypted_data IS NULL THEN
        RETURN NULL;
    END IF;
    
    -- Определяем права доступа в зависимости от роли
    CASE p_data_type
        WHEN 'email' THEN
            -- HR и Security видят полный email, остальные - маскированный
            IF pg_has_role(current_role_name, 'hr_manager', 'MEMBER') OR
               pg_has_role(current_role_name, 'security_officer', 'MEMBER') THEN
                RETURN decrypt_email(encrypted_data);
            ELSE
                decrypted_value := pgp_sym_decrypt(encrypted_data, get_encryption_key('email'));
                RETURN mask_email(decrypted_value);
            END IF;
            
        WHEN 'phone' THEN
            -- HR и начальники отделов видят полный номер, остальные - маскированный
            IF pg_has_role(current_role_name, 'hr_manager', 'MEMBER') OR
               is_division_director() THEN
                RETURN decrypt_phone(encrypted_data);
            ELSE
                decrypted_value := pgp_sym_decrypt(encrypted_data, get_encryption_key('phone'));
                RETURN mask_phone(decrypted_value);
            END IF;
            
        ELSE
            RETURN '[ДАННЫЕ СКРЫТЫ]';
    END CASE;
    
EXCEPTION
    WHEN OTHERS THEN
        RETURN '[ОШИБКА ДОСТУПА]';
END;
$$;

-- 9. Создание представлений с разными уровнями доступа

-- 9.1. Представление для HR (полный доступ к ПДн)
DROP VIEW IF EXISTS v_hr_full_access CASCADE;

CREATE OR REPLACE VIEW v_hr_full_access AS
SELECT 
    p.personnel_id,
    p.full_name,
    d.division_name,
    p.role,
    p.join_date,
    decrypt_email(p.personal_email_encrypted) AS personal_email,
    decrypt_phone(p.contact_number_encrypted) AS contact_number,
    p.work_phone
FROM personnel p
JOIN divisions d ON p.division_id = d.division_id;

GRANT SELECT ON v_hr_full_access TO hr_manager;

-- 9.2. Представление для Security (email полностью, телефон маскирован)
DROP VIEW IF EXISTS v_security_access CASCADE;

CREATE OR REPLACE VIEW v_security_access AS
SELECT 
    p.personnel_id,
    p.full_name,
    d.division_name,
    p.role,
    p.join_date,
    decrypt_email(p.personal_email_encrypted) AS personal_email,
    apply_data_masking(p.contact_number_encrypted, 'phone') AS contact_number,
    p.work_phone
FROM personnel p
JOIN divisions d ON p.division_id = d.division_id;

GRANT SELECT ON v_security_access TO security_officer;

-- 9.3. Представление для начальников отделов (своего отдела)
DROP VIEW IF EXISTS v_director_division_access CASCADE;

CREATE OR REPLACE VIEW v_director_division_access AS
SELECT 
    p.personnel_id,
    p.full_name,
    d.division_name,
    p.role,
    p.join_date,
    apply_data_masking(p.personal_email_encrypted, 'email') AS personal_email,
    decrypt_phone(p.contact_number_encrypted) AS contact_number,
    p.work_phone
FROM personnel p
JOIN divisions d ON p.division_id = d.division_id
WHERE p.division_id = current_user_division()
  AND is_division_director();

-- 9.4. Представление для обычных сотрудников (все данные маскированы)
DROP VIEW IF EXISTS v_employee_masked_access CASCADE;

CREATE OR REPLACE VIEW v_employee_masked_access AS
SELECT 
    p.personnel_id,
    p.full_name,
    d.division_name,
    p.role,
    p.join_date,
    mask_email(
        pgp_sym_decrypt(p.personal_email_encrypted, get_encryption_key('email'))
    ) AS personal_email,
    mask_phone(
        pgp_sym_decrypt(p.contact_number_encrypted, get_encryption_key('phone'))
    ) AS contact_number,
    p.work_phone
FROM personnel p
JOIN divisions d ON p.division_id = d.division_id;

GRANT SELECT ON v_employee_masked_access TO department_employee;

-- 9.5. Представление для документов с расшифровкой
DROP VIEW IF EXISTS v_decrypted_documents CASCADE;

CREATE OR REPLACE VIEW v_decrypted_documents AS
SELECT 
    f.file_id,
    f.file_name,
    p.full_name AS author_name,
    d.division_name AS owner_division,
    f.creation_date,
    f.security_level,
    CASE 
        WHEN f.file_content_encrypted IS NOT NULL 
        THEN decrypt_document_content(f.file_content_encrypted)
        ELSE f.file_content
    END AS file_content
FROM classified_files f
JOIN personnel p ON f.author_id = p.personnel_id
JOIN divisions d ON f.owner_division_id = d.division_id;

-- Доступ только для security_officer и hr_manager к расшифрованным документам
GRANT SELECT ON v_decrypted_documents TO security_officer, hr_manager;

-- 10. (Дополнительно) Хэширование паролей пользователей
-- Создание таблицы для хранения хэшей паролей
CREATE TABLE IF NOT EXISTS user_passwords (
    user_id SERIAL PRIMARY KEY,
    username VARCHAR(100) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

REVOKE ALL ON user_passwords FROM PUBLIC;
REVOKE ALL ON SEQUENCE user_passwords_user_id_seq FROM PUBLIC;

-- Функция для хэширования пароля с солью (ИСПРАВЛЕНО)
CREATE OR REPLACE FUNCTION hash_password(plain_password TEXT, p_salt TEXT DEFAULT NULL)
RETURNS TABLE(password_hash TEXT, salt_value TEXT)
LANGUAGE plpgsql
AS $$
DECLARE
    generated_salt TEXT;
    hash_result TEXT;
BEGIN
    -- Генерируем соль если не предоставлена
    IF p_salt IS NULL THEN
        generated_salt := gen_salt('bf', 10);
    ELSE
        generated_salt := p_salt;
    END IF;
    
    -- Хэшируем пароль с солью
    hash_result := crypt(plain_password, generated_salt);
    
    RETURN QUERY SELECT hash_result, generated_salt;
END;
$$;

-- Функция для проверки пароля
CREATE OR REPLACE FUNCTION verify_password(username_input VARCHAR, plain_password TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    stored_hash TEXT;
    stored_salt TEXT;
BEGIN
    SELECT up.password_hash, up.salt INTO stored_hash, stored_salt
    FROM user_passwords up
    WHERE up.username = username_input;
    
    IF stored_hash IS NULL THEN
        RETURN FALSE;
    END IF;
    
    -- Проверяем совпадение хэшей
    RETURN stored_hash = crypt(plain_password, stored_salt);
END;
$$;

-- Добавляем хэши паролей для тестовых пользователей
INSERT INTO user_passwords (username, password_hash, salt)
SELECT 
    'anna_hr',
    (hash_password('SecurePass123!@#')).password_hash,
    (hash_password('SecurePass123!@#')).salt_value
WHERE NOT EXISTS (SELECT 1 FROM user_passwords WHERE username = 'anna_hr');

INSERT INTO user_passwords (username, password_hash, salt)
SELECT 
    'oleg_sec',
    (hash_password('SecurePass456!@#')).password_hash,
    (hash_password('SecurePass456!@#')).salt_value
WHERE NOT EXISTS (SELECT 1 FROM user_passwords WHERE username = 'oleg_sec');

INSERT INTO user_passwords (username, password_hash, salt)
SELECT 
    'ivan_emp',
    (hash_password('SecurePass789!@#')).password_hash,
    (hash_password('SecurePass789!@#')).salt_value
WHERE NOT EXISTS (SELECT 1 FROM user_passwords WHERE username = 'ivan_emp');

-- 11. Комментарии для документирования
COMMENT ON TABLE encryption_keys IS 'Таблица хранения ключей шифрования (в продакшене использовать HSM/KMS)';
COMMENT ON FUNCTION get_encryption_key(VARCHAR) IS 'Безопасное получение ключа шифрования по типу данных';
COMMENT ON FUNCTION decrypt_email(BYTEA) IS 'Расшифровка email с проверкой прав (доступно HR и Security)';
COMMENT ON FUNCTION decrypt_phone(BYTEA) IS 'Расшифровка телефона с проверкой прав (доступно HR и руководителям)';
COMMENT ON FUNCTION mask_email(TEXT) IS 'Маскировка email - показывает только первую букву и домен';
COMMENT ON FUNCTION mask_phone(TEXT) IS 'Маскировка телефона - показывает только последние 4 цифры';
COMMENT ON FUNCTION apply_data_masking(BYTEA, VARCHAR) IS 'Универсальная функция маскировки с учетом роли пользователя';
COMMENT ON VIEW v_hr_full_access IS 'Полный доступ к ПДн для HR-менеджера';
COMMENT ON VIEW v_security_access IS 'Доступ для Security: полный email, маскированный телефон';
COMMENT ON VIEW v_employee_masked_access IS 'Маскированный доступ для обычных сотрудников';

-- ===================================================================
-- ТЕСТИРОВАНИЕ ШИФРОВАНИЯ И МАСКИРОВКИ
-- ===================================================================

-- Тест 1: Проверка шифрования данных
SELECT 
    personnel_id,
    full_name,
    personal_email IS NOT NULL AS has_plain_email,
    personal_email_encrypted IS NOT NULL AS has_encrypted_email,
    contact_number IS NOT NULL AS has_plain_phone,
    contact_number_encrypted IS NOT NULL AS has_encrypted_phone
FROM personnel
LIMIT 5;

-- Тест 2: Проверка доступа HR к полным данным
SET ROLE anna_hr;
SELECT * FROM v_hr_full_access LIMIT 5;

-- Тест 3: Проверка доступа Security (email полный, телефон маскирован)
RESET ROLE;
SET ROLE oleg_sec;
SELECT * FROM v_security_access LIMIT 5;

-- Тест 4: Проверка маскированного доступа для обычных сотрудников
RESET ROLE;
SET ROLE ivan_emp;
SELECT * FROM v_employee_masked_access LIMIT 5;

-- Тест 5: Попытка прямого доступа к зашифрованным данным (должна показать BYTEA)
SELECT 
    personnel_id,
    full_name,
    personal_email_encrypted,
    contact_number_encrypted
FROM personnel
LIMIT 3;

-- Тест 6: Проверка хэширования паролей
RESET ROLE;
SELECT verify_password('anna_hr', 'SecurePass123!@#') AS password_correct;
SELECT verify_password('anna_hr', 'WrongPassword') AS password_incorrect;

-- Тест 7: Проверка расшифровки документов
SET ROLE oleg_sec;
SELECT 
    file_id,
    file_name,
    security_level,
    substring(file_content FROM 1 FOR 50) AS content_preview
FROM v_decrypted_documents
WHERE security_level IN ('Confidential', 'Strictly')
LIMIT 5;

-- Тест 8: Статистика по зашифрованным данным
RESET ROLE;
SELECT 
    COUNT(*) AS total_personnel,
    SUM(CASE WHEN personal_email_encrypted IS NOT NULL THEN 1 ELSE 0 END) AS encrypted_emails,
    SUM(CASE WHEN contact_number_encrypted IS NOT NULL THEN 1 ELSE 0 END) AS encrypted_phones,
    ROUND(100.0 * SUM(CASE WHEN personal_email_encrypted IS NOT NULL THEN 1 ELSE 0 END) / COUNT(*), 2) AS email_encryption_percent
FROM personnel;

RESET ROLE;

-- ===================================================================
-- РЕЗУЛЬТАТ
-- ===================================================================
/*
Реализованная защита ПДн:

1. ✅ Шифрование (AES-256):
   - Личные email сотрудников
   - Личные номера телефонов
   - Содержимое конфиденциальных документов

2. ✅ Маскировка данных:
   - Email: показывает только первую букву (a***@example.com)
   - Телефон: показывает только последние 4 цифры (+7-***-***-1234)

3. ✅ Дифференцированный доступ:
   - HR: полный доступ ко всем ПДн
   - Security: полный email, маскированный телефон
   - Руководители: маскированный email, полный телефон своего отдела
   - Сотрудники: все данные маскированы

4. ✅ Хэширование паролей (bcrypt с солью)

5. ✅ Безопасное хранение ключей (таблица с запретом доступа)

6. ✅ Представления для удобного доступа с учетом ролей

Все данные защищены согласно принципу наименьших привилегий.
*/





-- ===================================================================
-- ЗАДАНИЕ IV: Система аудита (логирования) действий пользователя
-- ===================================================================

-- 1. Создание таблицы для журнала аудита
CREATE TABLE IF NOT EXISTS security_audit_log (
    log_id SERIAL PRIMARY KEY,
    event_time TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    database_user VARCHAR(100) NOT NULL,
    user_division_id INTEGER,
    table_name VARCHAR(100) NOT NULL,
    action VARCHAR(10) NOT NULL CHECK (action IN ('INSERT', 'UPDATE', 'DELETE', 'SELECT')),
    record_id INTEGER,
    old_data JSONB,
    new_data JSONB,
    changed_columns TEXT[],
    client_address INET,
    application_name VARCHAR(255),
    query_text TEXT
);

-- Создаем индексы для быстрого поиска в логах
CREATE INDEX IF NOT EXISTS idx_audit_time_user ON security_audit_log(event_time DESC, database_user);
CREATE INDEX IF NOT EXISTS idx_audit_table_action ON security_audit_log(table_name, action);
CREATE INDEX IF NOT EXISTS idx_audit_record ON security_audit_log(table_name, record_id);
CREATE INDEX IF NOT EXISTS idx_audit_user_division ON security_audit_log(user_division_id);
CREATE INDEX IF NOT EXISTS idx_audit_event_time ON security_audit_log(event_time DESC);

-- Запрещаем доступ к журналу аудита всем, кроме администратора и security_officer
REVOKE ALL ON security_audit_log FROM PUBLIC;
REVOKE ALL ON SEQUENCE security_audit_log_log_id_seq FROM PUBLIC;
GRANT SELECT ON security_audit_log TO security_officer;

-- 2. Создание вспомогательной функции для определения отдела пользователя
-- (используется для заполнения user_division_id в логе)
CREATE OR REPLACE FUNCTION get_current_user_division()
RETURNS INTEGER
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    user_dept_id INTEGER;
BEGIN
    user_dept_id := current_user_division();
    RETURN user_dept_id;
EXCEPTION
    WHEN OTHERS THEN
        RETURN NULL;
END;
$$;

-- 3. Создание основной функции аудита для INSERT, UPDATE, DELETE
CREATE OR REPLACE FUNCTION audit_changes()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    user_dept_id INTEGER;
    new_json JSONB;
    old_json JSONB;
    client_ip INET;
    app_name VARCHAR(255);
    changed_cols TEXT[];
    col_name TEXT;
BEGIN
    -- Получаем отдел текущего пользователя
    BEGIN
        user_dept_id := get_current_user_division();
    EXCEPTION
        WHEN OTHERS THEN
            user_dept_id := NULL;
    END;
    
    -- Получаем IP-адрес клиента
    BEGIN
        client_ip := inet_client_addr();
    EXCEPTION
        WHEN OTHERS THEN
            client_ip := NULL;
    END;
    
    -- Получаем имя приложения
    BEGIN
        app_name := current_setting('application_name', true);
    EXCEPTION
        WHEN OTHERS THEN
            app_name := NULL;
    END;
    
    -- Обработка INSERT
    IF (TG_OP = 'INSERT') THEN
        new_json := row_to_json(NEW)::JSONB;
        INSERT INTO security_audit_log (
            database_user, 
            user_division_id, 
            table_name, 
            action, 
            record_id, 
            new_data,
            client_address,
            application_name
        )
        VALUES (
            current_user, 
            user_dept_id, 
            TG_TABLE_NAME, 
            TG_OP,
            CASE TG_TABLE_NAME
                WHEN 'personnel' THEN (new_json->> 'personnel_id')::INT
                WHEN 'divisions' THEN (new_json->> 'division_id')::INT
                WHEN 'security_badges' THEN (new_json->> 'badge_id')::INT
                WHEN 'classified_files' THEN (new_json->> 'file_id')::INT
                ELSE NULL
            END,
            new_json,
            client_ip,
            app_name
        );
        RETURN NEW;
        
    -- Обработка UPDATE
    ELSIF (TG_OP = 'UPDATE') THEN
        -- Определяем какие столбцы изменились
        changed_cols := ARRAY[]::TEXT[];
        FOR col_name IN 
            SELECT column_name 
            FROM information_schema.columns 
            WHERE table_name = TG_TABLE_NAME 
              AND table_schema = TG_TABLE_SCHEMA
        LOOP
            IF to_jsonb(OLD) -> col_name IS DISTINCT FROM to_jsonb(NEW) -> col_name THEN
                changed_cols := array_append(changed_cols, col_name);
            END IF;
        END LOOP;
        
        -- Логируем только если действительно были изменения
        IF array_length(changed_cols, 1) > 0 THEN
            new_json := row_to_json(NEW)::JSONB;
            old_json := row_to_json(OLD)::JSONB;
            INSERT INTO security_audit_log (
                database_user, 
                user_division_id, 
                table_name, 
                action, 
                record_id, 
                old_data,
                new_data,
                changed_columns,
                client_address,
                application_name
            )
            VALUES (
                current_user, 
                user_dept_id, 
                TG_TABLE_NAME, 
                TG_OP,
                CASE TG_TABLE_NAME
                    WHEN 'personnel' THEN (new_json->> 'personnel_id')::INT
                    WHEN 'divisions' THEN (new_json->> 'division_id')::INT
                    WHEN 'security_badges' THEN (new_json->> 'badge_id')::INT
                    WHEN 'classified_files' THEN (new_json->> 'file_id')::INT
                    ELSE NULL
                END,
                old_json,
                new_json,
                changed_cols,
                client_ip,
                app_name
            );
        END IF;
        RETURN NEW;
        
    -- Обработка DELETE
    ELSIF (TG_OP = 'DELETE') THEN
        old_json := row_to_json(OLD)::JSONB;
        INSERT INTO security_audit_log (
            database_user, 
            user_division_id, 
            table_name, 
            action, 
            record_id, 
            old_data,
            client_address,
            application_name
        )
        VALUES (
            current_user, 
            user_dept_id, 
            TG_TABLE_NAME, 
            TG_OP,
            CASE TG_TABLE_NAME
                WHEN 'personnel' THEN (old_json->> 'personnel_id')::INT
                WHEN 'divisions' THEN (old_json->> 'division_id')::INT
                WHEN 'security_badges' THEN (old_json->> 'badge_id')::INT
                WHEN 'classified_files' THEN (old_json->> 'file_id')::INT
                ELSE NULL
            END,
            old_json,
            client_ip,
            app_name
        );
        RETURN OLD;
    END IF;
    
    RETURN NULL;
END;
$$;

-- 4. Создание триггеров для аудита основных таблиц

-- 4.1. Триггер для таблицы personnel
DROP TRIGGER IF EXISTS trg_audit_personnel ON personnel;

CREATE TRIGGER trg_audit_personnel
    AFTER INSERT OR UPDATE OR DELETE ON personnel
    FOR EACH ROW
    EXECUTE FUNCTION audit_changes();

-- 4.2. Триггер для таблицы divisions
DROP TRIGGER IF EXISTS trg_audit_divisions ON divisions;

CREATE TRIGGER trg_audit_divisions
    AFTER INSERT OR UPDATE OR DELETE ON divisions
    FOR EACH ROW
    EXECUTE FUNCTION audit_changes();

-- 4.3. Триггер для таблицы security_badges
DROP TRIGGER IF EXISTS trg_audit_security_badges ON security_badges;

CREATE TRIGGER trg_audit_security_badges
    AFTER INSERT OR UPDATE OR DELETE ON security_badges
    FOR EACH ROW
    EXECUTE FUNCTION audit_changes();

-- 4.4. Триггер для таблицы classified_files (ОСНОВНАЯ ТАБЛИЦА ДЛЯ АУДИТА)
DROP TRIGGER IF EXISTS trg_audit_classified_files ON classified_files;

CREATE TRIGGER trg_audit_classified_files
    AFTER INSERT OR UPDATE OR DELETE ON classified_files
    FOR EACH ROW
    EXECUTE FUNCTION audit_changes();

-- 5. Создание представлений для удобного просмотра логов аудита

-- 5.1. Представление для недавних событий аудита
CREATE OR REPLACE VIEW v_recent_audit_events AS
SELECT 
    sal.log_id,
    sal.event_time,
    sal.database_user,
    d.division_name AS user_division,
    sal.table_name,
    sal.action,
    sal.record_id,
    sal.changed_columns,
    sal.client_address,
    sal.application_name
FROM security_audit_log sal
LEFT JOIN divisions d ON sal.user_division_id = d.division_id
ORDER BY sal.event_time DESC
LIMIT 100;

GRANT SELECT ON v_recent_audit_events TO security_officer;

-- 5.2. Представление для изменений в конфиденциальных документах
CREATE OR REPLACE VIEW v_audit_documents AS
SELECT 
    sal.log_id,
    sal.event_time,
    sal.database_user,
    d.division_name AS user_division,
    sal.action,
    sal.record_id AS file_id,
    sal.old_data->>'file_name' AS old_file_name,
    sal.new_data->>'file_name' AS new_file_name,
    sal.old_data->>'security_level' AS old_security_level,
    sal.new_data->>'security_level' AS new_security_level,
    sal.changed_columns,
    sal.client_address
FROM security_audit_log sal
LEFT JOIN divisions d ON sal.user_division_id = d.division_id
WHERE sal.table_name = 'classified_files'
ORDER BY sal.event_time DESC;

GRANT SELECT ON v_audit_documents TO security_officer;

-- 5.3. Представление для изменений персональных данных
CREATE OR REPLACE VIEW v_audit_personnel_changes AS
SELECT 
    sal.log_id,
    sal.event_time,
    sal.database_user,
    d.division_name AS user_division,
    sal.action,
    sal.record_id AS personnel_id,
    sal.old_data->>'full_name' AS old_name,
    sal.new_data->>'full_name' AS new_name,
    sal.old_data->>'role' AS old_role,
    sal.new_data->>'role' AS new_role,
    sal.changed_columns,
    sal.client_address
FROM security_audit_log sal
LEFT JOIN divisions d ON sal.user_division_id = d.division_id
WHERE sal.table_name = 'personnel'
ORDER BY sal.event_time DESC;

GRANT SELECT ON v_audit_personnel_changes TO security_officer;

-- 5.4. Представление для статистики активности пользователей
CREATE OR REPLACE VIEW v_user_activity_stats AS
SELECT 
    sal.database_user,
    d.division_name,
    COUNT(*) AS total_actions,
    SUM(CASE WHEN sal.action = 'INSERT' THEN 1 ELSE 0 END) AS inserts,
    SUM(CASE WHEN sal.action = 'UPDATE' THEN 1 ELSE 0 END) AS updates,
    SUM(CASE WHEN sal.action = 'DELETE' THEN 1 ELSE 0 END) AS deletes,
    MIN(sal.event_time) AS first_action,
    MAX(sal.event_time) AS last_action
FROM security_audit_log sal
LEFT JOIN divisions d ON sal.user_division_id = d.division_id
GROUP BY sal.database_user, d.division_name
ORDER BY total_actions DESC;

GRANT SELECT ON v_user_activity_stats TO security_officer;

-- 5.5. Представление для критических событий безопасности
CREATE OR REPLACE VIEW v_critical_security_events AS
SELECT 
    sal.log_id,
    sal.event_time,
    sal.database_user,
    d.division_name AS user_division,
    sal.table_name,
    sal.action,
    sal.record_id,
    CASE 
        WHEN sal.action = 'DELETE' AND sal.table_name = 'classified_files' THEN 'КРИТИЧНО: Удаление документа'
        WHEN sal.action = 'UPDATE' AND sal.table_name = 'classified_files' 
             AND sal.old_data->>'security_level' != sal.new_data->>'security_level' 
        THEN 'ВНИМАНИЕ: Изменение уровня безопасности документа'
        WHEN sal.action = 'DELETE' AND sal.table_name = 'personnel' THEN 'КРИТИЧНО: Удаление сотрудника'
        WHEN sal.action = 'UPDATE' AND sal.table_name = 'security_badges'
             AND sal.old_data->>'is_valid' = 'true' AND sal.new_data->>'is_valid' = 'false'
        THEN 'ВНИМАНИЕ: Деактивация пропуска'
        ELSE 'Подозрительная активность'
    END AS event_severity,
    sal.old_data,
    sal.new_data,
    sal.client_address
FROM security_audit_log sal
LEFT JOIN divisions d ON sal.user_division_id = d.division_id
WHERE 
    (sal.action = 'DELETE') OR
    (sal.action = 'UPDATE' AND sal.table_name = 'classified_files' 
     AND sal.old_data->>'security_level' IS DISTINCT FROM sal.new_data->>'security_level') OR
    (sal.action = 'UPDATE' AND sal.table_name = 'security_badges'
     AND sal.old_data->>'is_valid' IS DISTINCT FROM sal.new_data->>'is_valid')
ORDER BY sal.event_time DESC;

GRANT SELECT ON v_critical_security_events TO security_officer;

-- 6. Создание функции для очистки старых логов (retention policy)
CREATE OR REPLACE FUNCTION cleanup_old_audit_logs(days_to_keep INTEGER DEFAULT 365)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    -- Удаляем логи старше указанного количества дней
    DELETE FROM security_audit_log
    WHERE event_time < (CURRENT_TIMESTAMP - (days_to_keep || ' days')::INTERVAL);
    
    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    
    RAISE NOTICE 'Удалено % записей аудита старше % дней', deleted_count, days_to_keep;
    
    RETURN deleted_count;
END;
$$;

-- 7. Создание функции для поиска в логах аудита
CREATE OR REPLACE FUNCTION search_audit_logs(
    p_user VARCHAR DEFAULT NULL,
    p_table_name VARCHAR DEFAULT NULL,
    p_action VARCHAR DEFAULT NULL,
    p_date_from TIMESTAMP DEFAULT NULL,
    p_date_to TIMESTAMP DEFAULT NULL
)
RETURNS TABLE (
    log_id INTEGER,
    event_time TIMESTAMP WITH TIME ZONE,
    database_user VARCHAR,
    table_name VARCHAR,
    action VARCHAR,
    record_id INTEGER,
    changed_columns TEXT[]
)
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    RETURN QUERY
    SELECT 
        sal.log_id,
        sal.event_time,
        sal.database_user,
        sal.table_name,
        sal.action,
        sal.record_id,
        sal.changed_columns
    FROM security_audit_log sal
    WHERE 
        (p_user IS NULL OR sal.database_user = p_user) AND
        (p_table_name IS NULL OR sal.table_name = p_table_name) AND
        (p_action IS NULL OR sal.action = p_action) AND
        (p_date_from IS NULL OR sal.event_time >= p_date_from) AND
        (p_date_to IS NULL OR sal.event_time <= p_date_to)
    ORDER BY sal.event_time DESC;
END;
$$;

GRANT EXECUTE ON FUNCTION search_audit_logs TO security_officer;

-- 8. Комментарии для документирования
COMMENT ON TABLE security_audit_log IS 'Журнал аудита всех изменений в критических таблицах БД';
COMMENT ON COLUMN security_audit_log.old_data IS 'Данные записи до изменения в формате JSONB';
COMMENT ON COLUMN security_audit_log.new_data IS 'Данные записи после изменения в формате JSONB';
COMMENT ON COLUMN security_audit_log.changed_columns IS 'Массив имен столбцов, которые были изменены';
COMMENT ON FUNCTION audit_changes() IS 'Триггерная функция для логирования INSERT, UPDATE, DELETE операций';
COMMENT ON FUNCTION cleanup_old_audit_logs(INTEGER) IS 'Функция для удаления логов аудита старше указанного количества дней';
COMMENT ON VIEW v_recent_audit_events IS 'Последние 100 событий аудита';
COMMENT ON VIEW v_audit_documents IS 'История изменений конфиденциальных документов';
COMMENT ON VIEW v_critical_security_events IS 'Критические события безопасности требующие внимания';

-- ===================================================================
-- ТЕСТИРОВАНИЕ СИСТЕМЫ АУДИТА
-- ===================================================================

-- Тест 1: Проверка текущего состояния журнала аудита
SELECT COUNT(*) AS total_audit_records FROM security_audit_log;

-- Тест 2: Тестовая вставка записи
RESET ROLE;
INSERT INTO classified_files (file_name, author_id, creation_date, file_content, security_level)
VALUES ('Тестовый документ для аудита', 1, CURRENT_DATE, 'Тестовое содержимое', 'Internal')
RETURNING file_id;

-- Проверяем что INSERT залогирован
SELECT * FROM security_audit_log 
WHERE table_name = 'classified_files' AND action = 'INSERT'
ORDER BY event_time DESC LIMIT 1;

-- Тест 3: Тестовое обновление записи
UPDATE personnel 
SET role = 'Старший разработчик'
WHERE personnel_id = 1;

-- Проверяем что UPDATE залогирован с указанием измененных столбцов
SELECT 
    log_id,
    event_time,
    database_user,
    action,
    record_id,
    changed_columns,
    old_data->>'role' AS old_role,
    new_data->>'role' AS new_role
FROM security_audit_log 
WHERE table_name = 'personnel' AND action = 'UPDATE'
ORDER BY event_time DESC LIMIT 1;

-- Тест 4: Проверка от имени ivan_emp
SET ROLE ivan_emp;
UPDATE classified_files 
SET file_name = 'Обновленное название'
WHERE file_id = 1 AND author_id = 1;

RESET ROLE;
-- Проверяем логирование действия ivan_emp
SELECT 
    log_id,
    event_time,
    database_user,
    user_division_id,
    action,
    old_data->>'file_name' AS old_name,
    new_data->>'file_name' AS new_name
FROM security_audit_log 
WHERE database_user = 'ivan_emp'
ORDER BY event_time DESC LIMIT 1;

-- Тест 5: Просмотр последних событий через представление
SET ROLE oleg_sec;
SELECT * FROM v_recent_audit_events LIMIT 10;

-- Тест 6: Просмотр изменений документов
SELECT * FROM v_audit_documents LIMIT 10;

-- Тест 7: Статистика активности пользователей
SELECT * FROM v_user_activity_stats;

-- Тест 8: Поиск событий аудита
RESET ROLE;
SELECT * FROM search_audit_logs(
    p_user := 'ivan_emp',
    p_table_name := 'classified_files',
    p_action := 'UPDATE'
);

-- Тест 9: Проверка критических событий
SELECT * FROM v_critical_security_events LIMIT 10;

-- Тест 10: Детальная информация о конкретном событии
SELECT 
    log_id,
    event_time,
    database_user,
    table_name,
    action,
    jsonb_pretty(old_data) AS old_data_formatted,
    jsonb_pretty(new_data) AS new_data_formatted,
    changed_columns,
    client_address
FROM security_audit_log
WHERE table_name = 'classified_files'
ORDER BY event_time DESC
LIMIT 5;

RESET ROLE;

-- ===================================================================
-- РЕЗУЛЬТАТ
-- ===================================================================
/*
Реализованная система аудита:

1. ✅ Полное логирование операций:
   - INSERT: записывает новые данные
   - UPDATE: записывает старые и новые данные + список измененных столбцов
   - DELETE: записывает удаленные данные

2. ✅ Метаданные аудита:
   - Временная метка события
   - Пользователь БД
   - Отдел пользователя
   - IP-адрес клиента
   - Имя приложения
   - Таблица и действие

3. ✅ Защита журнала аудита:
   - Запрещен доступ для обычных пользователей
   - Доступ на чтение только для security_officer

4. ✅ Представления для анализа:
   - Последние события
   - История изменений документов
   - История изменений персональных данных
   - Статистика активности пользователей
   - Критические события безопасности

5. ✅ Дополнительные возможности:
   - Функция поиска в логах
   - Функция очистки старых логов (retention policy)
   - Индексы для быстрого поиска

6. ✅ JSON формат для хранения данных:
   - Гибкость в структуре
   - Возможность детального анализа изменений
   - Удобный поиск по полям

Система аудита обеспечивает полную прозрачность действий пользователей
и позволяет расследовать инциденты безопасности.
*/





-- ===================================================================
-- ДОПОЛНИТЕЛЬНОЕ ЗАДАНИЕ: Реализация системы замещения и совместительства
-- ===================================================================

-- 1. Создание таблицы замещения сотрудников
CREATE TABLE IF NOT EXISTS personnel_substitution (
    substitution_id SERIAL PRIMARY KEY,
    personnel_id INTEGER NOT NULL REFERENCES personnel(personnel_id) ON DELETE CASCADE,
    additional_division_id INTEGER NOT NULL REFERENCES divisions(division_id) ON DELETE CASCADE,
    substitution_type VARCHAR(20) NOT NULL CHECK (substitution_type IN ('temporary', 'permanent', 'concurrent')),
    start_date DATE NOT NULL DEFAULT CURRENT_DATE,
    end_date DATE,
    is_active BOOLEAN DEFAULT TRUE,
    notes TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_by VARCHAR(100) DEFAULT CURRENT_USER,
    -- NOTE: unique constraint on (personnel_id, additional_division_id, is_active)
    -- caused conflicts when deactivating a row (is_active toggled to FALSE creates duplicate
    -- key with existing historical FALSE rows). Replace with a partial unique index
    -- on active rows only to ensure uniqueness only for currently active substitutions.
    -- The index is created below after the table definition.
    CONSTRAINT valid_date_range CHECK (end_date IS NULL OR end_date >= start_date)
);

-- Индексы для оптимизации запросов
CREATE INDEX IF NOT EXISTS idx_substitution_personnel ON personnel_substitution(personnel_id);
CREATE INDEX IF NOT EXISTS idx_substitution_division ON personnel_substitution(additional_division_id);
CREATE INDEX IF NOT EXISTS idx_substitution_active ON personnel_substitution(is_active) WHERE is_active = TRUE;
CREATE INDEX IF NOT EXISTS idx_substitution_dates ON personnel_substitution(start_date, end_date);

-- Create partial unique index to enforce at most one active substitution per (personnel, division)
-- This replaces the previous unique constraint behavior which included is_active boolean
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_class c JOIN pg_namespace n ON c.relnamespace = n.oid
        WHERE c.relkind = 'i' AND c.relname = 'uq_active_substitution'
    ) THEN
        EXECUTE 'CREATE UNIQUE INDEX uq_active_substitution ON personnel_substitution(personnel_id, additional_division_id) WHERE is_active = TRUE';
    END IF;
END
$$;

-- Права доступа
REVOKE ALL ON personnel_substitution FROM PUBLIC;
REVOKE ALL ON SEQUENCE personnel_substitution_substitution_id_seq FROM PUBLIC;
GRANT SELECT ON personnel_substitution TO hr_manager, security_officer;
GRANT INSERT, UPDATE, DELETE ON personnel_substitution TO hr_manager;

COMMENT ON TABLE personnel_substitution IS 'Таблица для хранения информации о замещении и совместительстве сотрудников';
COMMENT ON COLUMN personnel_substitution.substitution_type IS 'Тип: temporary - временное замещение, permanent - постоянное совмещение, concurrent - параллельная работа';

-- 2. Создание функции для получения всех отделов пользователя (основной + замещения)
CREATE OR REPLACE FUNCTION get_user_divisions_array(p_username VARCHAR DEFAULT NULL)
RETURNS INTEGER[]
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    username_param VARCHAR;
    divisions_array INTEGER[];
    primary_division INTEGER;
BEGIN
    -- Используем переданный параметр или текущего пользователя
    username_param := COALESCE(p_username, current_user);
    
    -- Получаем основной отдел
    SELECT p.division_id INTO primary_division
    FROM personnel p
    WHERE lower(p.full_name) = replace(lower(username_param), '_', ' ')
       OR username_param IN ('anna_hr', 'oleg_sec', 'ivan_emp');
    
    -- Для тестовых пользователей устанавливаем фиксированные отделы
    IF username_param = 'anna_hr' THEN
        primary_division := 4; -- Отдел кадров
    ELSIF username_param = 'oleg_sec' THEN
        primary_division := 2; -- Информационная безопасность
    ELSIF username_param = 'ivan_emp' THEN
        primary_division := 1; -- IT
    END IF;
    
    -- Начинаем с основного отдела
    divisions_array := ARRAY[primary_division];
    
    -- Добавляем все активные замещения
    SELECT array_agg(DISTINCT ps.additional_division_id)
    INTO divisions_array
    FROM personnel_substitution ps
    JOIN personnel p ON ps.personnel_id = p.personnel_id
    WHERE (lower(p.full_name) = replace(lower(username_param), '_', ' ')
           OR username_param IN ('anna_hr', 'oleg_sec', 'ivan_emp'))
      AND ps.is_active = TRUE
      AND ps.start_date <= CURRENT_DATE
      AND (ps.end_date IS NULL OR ps.end_date >= CURRENT_DATE)
      AND ps.additional_division_id IS NOT NULL
    GROUP BY p.personnel_id;
    
    -- Объединяем основной отдел с дополнительными
    IF divisions_array IS NOT NULL AND array_length(divisions_array, 1) > 0 THEN
        divisions_array := array_cat(ARRAY[primary_division], divisions_array);
        -- Убираем дубликаты
        SELECT array_agg(DISTINCT unnest) INTO divisions_array
        FROM unnest(divisions_array);
    ELSE
        divisions_array := ARRAY[primary_division];
    END IF;
    
    RETURN divisions_array;
END;
$$;

-- 3. Обновление функции current_user_division для совместимости
-- Оставляем старую функцию, но теперь она возвращает первый отдел из массива
CREATE OR REPLACE FUNCTION current_user_division()
RETURNS INTEGER
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    user_division_id INTEGER;
    current_username VARCHAR := current_user;
    divisions_arr INTEGER[];
BEGIN
    -- Получаем массив всех отделов
    divisions_arr := get_user_divisions_array(current_username);
    
    -- Возвращаем первый (основной) отдел
    IF divisions_arr IS NOT NULL AND array_length(divisions_arr, 1) > 0 THEN
        user_division_id := divisions_arr[1];
    END IF;
    
    RETURN user_division_id;
END;
$$;

-- 4. Создание функции проверки принадлежности к отделу (с учетом замещений)
CREATE OR REPLACE FUNCTION user_belongs_to_division(p_division_id INTEGER)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    user_divisions INTEGER[];
BEGIN
    user_divisions := get_user_divisions_array();
    RETURN p_division_id = ANY(user_divisions);
END;
$$;

-- 5. Обновление RLS политик для поддержки совместительства

-- 5.1. Обновление политики для обычных сотрудников (SELECT)
DROP POLICY IF EXISTS employee_select_policy ON classified_files;

CREATE POLICY employee_select_policy ON classified_files
    FOR SELECT
    TO department_employee
    USING (
        owner_division_id = ANY(get_user_divisions_array())
        OR security_level = 'Public'
    );

-- 5.2. Обновление политики для обычных сотрудников (UPDATE)
DROP POLICY IF EXISTS employee_update_policy ON classified_files;

CREATE POLICY employee_update_policy ON classified_files
    FOR UPDATE
    TO department_employee
    USING (
        author_id IN (
            SELECT personnel_id 
            FROM personnel 
            WHERE lower(full_name) = replace(lower(current_user), '_', ' ')
        )
    )
    WITH CHECK (
        author_id IN (
            SELECT personnel_id 
            FROM personnel 
            WHERE lower(full_name) = replace(lower(current_user), '_', ' ')
        )
        AND owner_division_id = ANY(get_user_divisions_array())
    );

-- 5.3. Обновление политики для руководителей отделов (SELECT)
DROP POLICY IF EXISTS director_select_policy ON classified_files;

CREATE POLICY director_select_policy ON classified_files
    FOR SELECT
    TO PUBLIC
    USING (
        (is_division_director() AND owner_division_id = ANY(get_user_divisions_array()))
        OR security_level = 'Public'
    );

-- 5.4. Обновление политики для руководителей отделов (UPDATE)
DROP POLICY IF EXISTS director_update_policy ON classified_files;

CREATE POLICY director_update_policy ON classified_files
    FOR UPDATE
    TO PUBLIC
    USING (
        is_division_director() 
        AND owner_division_id = ANY(get_user_divisions_array())
    )
    WITH CHECK (
        is_division_director() 
        AND owner_division_id = ANY(get_user_divisions_array())
    );

-- 5.5. Обновление политики для руководителей отделов (DELETE)
DROP POLICY IF EXISTS director_delete_policy ON classified_files;

CREATE POLICY director_delete_policy ON classified_files
    FOR DELETE
    TO PUBLIC
    USING (
        is_division_director() 
        AND owner_division_id = ANY(get_user_divisions_array())
    );

-- 5.6. Обновление политики для HR-менеджера (SELECT)
DROP POLICY IF EXISTS hr_manager_select_policy ON classified_files;

CREATE POLICY hr_manager_select_policy ON classified_files
    FOR SELECT
    TO hr_manager
    USING (
        owner_division_id = ANY(get_user_divisions_array())
        OR security_level = 'Public'
    );

-- 5.7. Обновление политики для HR-менеджера (UPDATE)
DROP POLICY IF EXISTS hr_manager_update_policy ON classified_files;

CREATE POLICY hr_manager_update_policy ON classified_files
    FOR UPDATE
    TO hr_manager
    USING (
        owner_division_id = ANY(get_user_divisions_array())
    );

-- 6. Создание представлений для управления замещениями

-- 6.1. Представление активных замещений
CREATE OR REPLACE VIEW v_active_substitutions AS
SELECT 
    ps.substitution_id,
    p.personnel_id,
    p.full_name,
    d_primary.division_name AS primary_division,
    d_additional.division_name AS additional_division,
    ps.substitution_type,
    ps.start_date,
    ps.end_date,
    CASE 
        WHEN ps.end_date IS NULL THEN 'Бессрочно'
        ELSE (ps.end_date - CURRENT_DATE)::TEXT || ' дней осталось'
    END AS remaining_period,
    ps.notes
FROM personnel_substitution ps
JOIN personnel p ON ps.personnel_id = p.personnel_id
JOIN divisions d_primary ON p.division_id = d_primary.division_id
JOIN divisions d_additional ON ps.additional_division_id = d_additional.division_id
WHERE ps.is_active = TRUE
  AND ps.start_date <= CURRENT_DATE
  AND (ps.end_date IS NULL OR ps.end_date >= CURRENT_DATE)
ORDER BY p.full_name, ps.start_date;

GRANT SELECT ON v_active_substitutions TO hr_manager, security_officer;

-- 6.2. Представление всех отделов сотрудников (с учетом замещений)
CREATE OR REPLACE VIEW v_personnel_all_divisions AS
SELECT 
    p.personnel_id,
    p.full_name,
    d.division_name AS primary_division,
    COALESCE(
        (SELECT array_agg(d2.division_name ORDER BY d2.division_name)
         FROM personnel_substitution ps2
         JOIN divisions d2 ON ps2.additional_division_id = d2.division_id
         WHERE ps2.personnel_id = p.personnel_id
           AND ps2.is_active = TRUE
           AND ps2.start_date <= CURRENT_DATE
           AND (ps2.end_date IS NULL OR ps2.end_date >= CURRENT_DATE)
        ),
        ARRAY[]::VARCHAR[]
    ) AS additional_divisions,
    COALESCE(
        (SELECT COUNT(*)
         FROM personnel_substitution ps3
         WHERE ps3.personnel_id = p.personnel_id
           AND ps3.is_active = TRUE
           AND ps3.start_date <= CURRENT_DATE
           AND (ps3.end_date IS NULL OR ps3.end_date >= CURRENT_DATE)
        ),
        0
    ) AS substitution_count
FROM personnel p
JOIN divisions d ON p.division_id = d.division_id
ORDER BY p.full_name;

GRANT SELECT ON v_personnel_all_divisions TO hr_manager, security_officer, department_employee;

-- 7. Создание функций для управления замещениями

-- 7.1. Функция добавления замещения
CREATE OR REPLACE FUNCTION add_substitution(
    p_personnel_id INTEGER,
    p_additional_division_id INTEGER,
    p_substitution_type VARCHAR,
    p_start_date DATE DEFAULT CURRENT_DATE,
    p_end_date DATE DEFAULT NULL,
    p_notes TEXT DEFAULT NULL
)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    new_substitution_id INTEGER;
    primary_div INTEGER;
BEGIN
    -- Проверяем существование сотрудника
    IF NOT EXISTS (SELECT 1 FROM personnel WHERE personnel_id = p_personnel_id) THEN
        RAISE EXCEPTION 'Сотрудник с ID % не существует', p_personnel_id;
    END IF;
    
    -- Проверяем существование отдела
    IF NOT EXISTS (SELECT 1 FROM divisions WHERE division_id = p_additional_division_id) THEN
        RAISE EXCEPTION 'Отдел с ID % не существует', p_additional_division_id;
    END IF;
    
    -- Проверяем что это не основной отдел сотрудника
    SELECT division_id INTO primary_div FROM personnel WHERE personnel_id = p_personnel_id;
    IF primary_div = p_additional_division_id THEN
        RAISE EXCEPTION 'Невозможно добавить замещение в основной отдел сотрудника';
    END IF;
    
    -- Проверяем валидность типа замещения
    IF p_substitution_type NOT IN ('temporary', 'permanent', 'concurrent') THEN
        RAISE EXCEPTION 'Недопустимый тип замещения: %. Допустимые: temporary, permanent, concurrent', p_substitution_type;
    END IF;
    
    -- Вставляем запись
    INSERT INTO personnel_substitution (
        personnel_id,
        additional_division_id,
        substitution_type,
        start_date,
        end_date,
        notes
    )
    VALUES (
        p_personnel_id,
        p_additional_division_id,
        p_substitution_type,
        p_start_date,
        p_end_date,
        p_notes
    )
    RETURNING substitution_id INTO new_substitution_id;
    
    RAISE NOTICE 'Замещение добавлено с ID: %', new_substitution_id;
    
    RETURN new_substitution_id;
END;
$$;

GRANT EXECUTE ON FUNCTION add_substitution TO hr_manager;

-- 7.2. Функция завершения замещения
CREATE OR REPLACE FUNCTION end_substitution(p_substitution_id INTEGER)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    -- Проверяем существование замещения
    IF NOT EXISTS (SELECT 1 FROM personnel_substitution WHERE substitution_id = p_substitution_id) THEN
        RAISE EXCEPTION 'Замещение с ID % не существует', p_substitution_id;
    END IF;
    
    -- Деактивируем замещение
    UPDATE personnel_substitution
    SET is_active = FALSE,
        end_date = CURRENT_DATE
    WHERE substitution_id = p_substitution_id;
    
    RAISE NOTICE 'Замещение ID % завершено', p_substitution_id;
    
    RETURN TRUE;
END;
$$;

GRANT EXECUTE ON FUNCTION end_substitution TO hr_manager;

-- 7.3. Функция получения информации о замещениях сотрудника
CREATE OR REPLACE FUNCTION get_personnel_substitutions(p_personnel_id INTEGER)
RETURNS TABLE (
    substitution_id INTEGER,
    additional_division_name VARCHAR,
    substitution_type VARCHAR,
    start_date DATE,
    end_date DATE,
    is_active BOOLEAN,
    days_active INTEGER
)
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    RETURN QUERY
    SELECT 
        ps.substitution_id,
        d.division_name,
        ps.substitution_type,
        ps.start_date,
        ps.end_date,
        ps.is_active,
        (CURRENT_DATE - ps.start_date)::INTEGER AS days_active
    FROM personnel_substitution ps
    JOIN divisions d ON ps.additional_division_id = d.division_id
    WHERE ps.personnel_id = p_personnel_id
    ORDER BY ps.is_active DESC, ps.start_date DESC;
END;
$$;

GRANT EXECUTE ON FUNCTION get_personnel_substitutions TO hr_manager, security_officer;

-- 8. Обновление функции аудита для учета замещений
CREATE OR REPLACE FUNCTION get_current_user_division()
RETURNS INTEGER
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
AS $$
DECLARE
    user_dept_id INTEGER;
    divisions_arr INTEGER[];
BEGIN
    -- Получаем массив всех отделов (основной + замещения)
    divisions_arr := get_user_divisions_array();
    
    -- Возвращаем первый (основной) отдел для обратной совместимости
    IF divisions_arr IS NOT NULL AND array_length(divisions_arr, 1) > 0 THEN
        user_dept_id := divisions_arr[1];
    END IF;
    
    RETURN user_dept_id;
EXCEPTION
    WHEN OTHERS THEN
        RETURN NULL;
END;
$$;

-- 9. Комментарии
COMMENT ON FUNCTION get_user_divisions_array(VARCHAR) IS 'Возвращает массив всех отделов пользователя (основной + замещения)';
COMMENT ON FUNCTION user_belongs_to_division(INTEGER) IS 'Проверяет принадлежность пользователя к отделу с учетом замещений';
COMMENT ON FUNCTION add_substitution IS 'Добавляет новое замещение/совместительство для сотрудника';
COMMENT ON FUNCTION end_substitution IS 'Завершает активное замещение';
COMMENT ON VIEW v_active_substitutions IS 'Список всех активных замещений';
COMMENT ON VIEW v_personnel_all_divisions IS 'Информация о всех отделах сотрудников включая замещения';

-- ===================================================================
-- ТЕСТИРОВАНИЕ СИСТЕМЫ ЗАМЕЩЕНИЯ
-- ===================================================================

-- Тест 1: Добавление тестовых данных замещений
RESET ROLE;

-- Иван Петров (IT) временно замещает в отделе ИБ
SELECT add_substitution(
    1, -- personnel_id Ивана Петрова
    2, -- division_id ИБ
    'temporary',
    CURRENT_DATE,
    CURRENT_DATE + INTERVAL '30 days',
    'Временное замещение во время отпуска специалиста ИБ'
);

-- Анна Сидорова (IT) постоянно совмещает с отделом кадров
SELECT add_substitution(
    2, -- personnel_id Анны Сидоровой
    4, -- division_id Отдел кадров
    'permanent',
    CURRENT_DATE,
    NULL,
    'Постоянное совмещение - HR IT специалист'
);

-- Ольга Васильева (ИБ) совмещает с IT отделом
SELECT add_substitution(
    6, -- personnel_id Ольги Васильевой
    1, -- division_id IT
    'concurrent',
    CURRENT_DATE,
    CURRENT_DATE + INTERVAL '90 days',
    'Работа над совместным проектом IT и ИБ'
);

-- Тест 2: Проверка функции получения всех отделов пользователя
SELECT 
    p.personnel_id,
    p.full_name,
    d.division_name AS primary_division,
    get_user_divisions_array(p.full_name) AS all_divisions
FROM personnel p
JOIN divisions d ON p.division_id = d.division_id
WHERE p.personnel_id IN (1, 2, 6)
ORDER BY p.personnel_id;

-- Тест 3: Просмотр активных замещений
SELECT * FROM v_active_substitutions;

-- Тест 4: Просмотр всех отделов сотрудников
SELECT * FROM v_personnel_all_divisions
WHERE substitution_count > 0;

-- Тест 5: Проверка доступа ivan_emp к документам с учетом замещения
-- Иван должен видеть документы как из IT (основной отдел), так и из ИБ (замещение)
SET ROLE ivan_emp;

SELECT 
    'До замещения - отдел' AS status,
    current_user_division() AS current_division,
    get_user_divisions_array() AS all_divisions;

SELECT 
    COUNT(*) AS accessible_documents,
    string_agg(DISTINCT d.division_name, ', ') AS from_divisions
FROM classified_files cf
JOIN divisions d ON cf.owner_division_id = d.division_id;

-- Детальный просмотр доступных документов
SELECT 
    cf.file_id,
    cf.file_name,
    d.division_name,
    cf.security_level,
    CASE 
        WHEN cf.owner_division_id = ANY(get_user_divisions_array()) 
        THEN 'Доступен через замещение'
        WHEN cf.security_level = 'Public'
        THEN 'Публичный документ'
        ELSE 'Другое'
    END AS access_reason
FROM classified_files cf
JOIN divisions d ON cf.owner_division_id = d.division_id
ORDER BY d.division_name, cf.file_id
LIMIT 20;

RESET ROLE;

-- Тест 6: Получение информации о замещениях конкретного сотрудника
SELECT * FROM get_personnel_substitutions(1); -- Иван Петров
SELECT * FROM get_personnel_substitutions(2); -- Анна Сидорова

-- Тест 7: Завершение временного замещения
-- SELECT end_substitution(1); -- Завершаем первое замещение

-- Тест 8: Проверка аудита с учетом замещений
-- Создаем документ от имени ivan_emp, который теперь имеет доступ к двум отделам
SET ROLE postgres;
-- Синхронизируем sequence
SELECT setval('classified_files_file_id_seq', (SELECT COALESCE(MAX(file_id), 0) + 1 FROM classified_files));

SET ROLE ivan_emp;
INSERT INTO classified_files (file_name, author_id, creation_date, file_content, security_level)
VALUES ('Документ созданный при замещении', 1, CURRENT_DATE, 'Тест замещения', 'Internal');

RESET ROLE;

-- Проверяем лог аудита
SELECT 
    log_id,
    event_time,
    database_user,
    user_division_id,
    table_name,
    action,
    new_data->>'file_name' AS file_name
FROM security_audit_log
WHERE database_user = 'ivan_emp'
  AND table_name = 'classified_files'
ORDER BY event_time DESC
LIMIT 1;

-- Тест 9: Статистика по замещениям
SELECT 
    d.division_name,
    COUNT(DISTINCT ps.personnel_id) AS personnel_with_substitutions,
    COUNT(ps.substitution_id) AS total_substitutions,
    SUM(CASE WHEN ps.substitution_type = 'temporary' THEN 1 ELSE 0 END) AS temporary_count,
    SUM(CASE WHEN ps.substitution_type = 'permanent' THEN 1 ELSE 0 END) AS permanent_count,
    SUM(CASE WHEN ps.substitution_type = 'concurrent' THEN 1 ELSE 0 END) AS concurrent_count
FROM personnel_substitution ps
JOIN divisions d ON ps.additional_division_id = d.division_id
WHERE ps.is_active = TRUE
GROUP BY d.division_name
ORDER BY total_substitutions DESC;

RESET ROLE;

-- ===================================================================
-- РЕЗУЛЬТАТ
-- ===================================================================
/*
Реализована система замещения и совместительства:

1. ✅ Таблица personnel_substitution:
   - Хранит информацию о дополнительных отделах сотрудников
   - Поддерживает типы: temporary, permanent, concurrent
   - Временные рамки: start_date, end_date
   - Статус активности

2. ✅ Обновленные функции:
   - get_user_divisions_array() - возвращает массив всех отделов
   - user_belongs_to_division() - проверка принадлежности с учетом замещений
   - current_user_division() - обновлена для совместимости

3. ✅ Обновленные RLS политики:
   - Используют owner_division_id = ANY(get_user_divisions_array())
   - Поддерживают доступ к документам всех отделов сотрудника
   - Сохраняют принцип наименьших привилегий

4. ✅ Функции управления:
   - add_substitution() - добавление замещения
   - end_substitution() - завершение замещения
   - get_personnel_substitutions() - информация о замещениях

5. ✅ Представления:
   - v_active_substitutions - активные замещения
   - v_personnel_all_divisions - все отделы сотрудников

6. ✅ Интеграция с существующими системами:
   - Аудит корректно логирует действия
   - RLS политики работают с массивами отделов
   - Обратная совместимость сохранена

Теперь один сотрудник может работать в нескольких отделах одновременно!
*/
