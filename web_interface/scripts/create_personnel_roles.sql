-- Создать/обновить роли в PostgreSQL для всех записей в таблице personnel
-- Логин: lower(replace(full_name, ' ', '_'))
-- Пароль: secure_password_<первое_слово_логина>
-- Скрипт можно запустить как postgres: psql -U postgres -d lab2 -f scripts/create_personnel_roles.sql

-- This script now transliterates Cyrillic characters to Latin when forming logins.
-- It creates/updates roles with login = lower(transliterate(full_name) with spaces->underscores)
DO $$
DECLARE
    r RECORD;
    login TEXT;
    pwd TEXT;

    -- simple transliteration helper: maps common Cyrillic letters to Latin approximations
    FUNCTION translit(s TEXT) RETURNS TEXT AS $$
    DECLARE
        t TEXT := s;
    BEGIN
        -- lowercase first to simplify replacements
        t := lower(t);
        -- basic Cyrillic -> Latin replacements (expand as needed)
        t := replace(t, 'а', 'a');
        t := replace(t, 'б', 'b');
        t := replace(t, 'в', 'v');
        t := replace(t, 'г', 'g');
        t := replace(t, 'д', 'd');
        t := replace(t, 'е', 'e');
        t := replace(t, 'ё', 'e');
        t := replace(t, 'ж', 'zh');
        t := replace(t, 'з', 'z');
        t := replace(t, 'и', 'i');
        t := replace(t, 'й', 'y');
        t := replace(t, 'к', 'k');
        t := replace(t, 'л', 'l');
        t := replace(t, 'м', 'm');
        t := replace(t, 'н', 'n');
        t := replace(t, 'о', 'o');
        t := replace(t, 'п', 'p');
        t := replace(t, 'р', 'r');
        t := replace(t, 'с', 's');
        t := replace(t, 'т', 't');
        t := replace(t, 'у', 'u');
        t := replace(t, 'ф', 'f');
        t := replace(t, 'х', 'kh');
        t := replace(t, 'ц', 'ts');
        t := replace(t, 'ч', 'ch');
        t := replace(t, 'ш', 'sh');
        t := replace(t, 'щ', 'shch');
        t := replace(t, 'ы', 'y');
        t := replace(t, 'э', 'e');
        t := replace(t, 'ю', 'yu');
        t := replace(t, 'я', 'ya');
        t := replace(t, 'ь', '');
        t := replace(t, 'ъ', '');
        RETURN t;
    END;
    $$ LANGUAGE plpgsql;

BEGIN
    FOR r IN SELECT full_name, role FROM personnel LOOP
        -- generate login by transliterating and replacing spaces with underscores
        login := regexp_replace(translit(r.full_name), '\s+', '_', 'g');
        pwd := 'secure_password_' || split_part(login, '_', 1);

        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = login) THEN
            EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L', login, pwd);
            RAISE NOTICE 'Created role % with password %', login, pwd;
        ELSE
            EXECUTE format('ALTER ROLE %I WITH PASSWORD %L', login, pwd);
            RAISE NOTICE 'Updated password for role %', login;
        END IF;

        -- Ensure department_employee default membership: give everyone the department_employee role
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'department_employee') THEN
            EXECUTE format('GRANT %I TO %I', 'department_employee', login);
        END IF;

        -- If personnel.role names a known role (hr_manager, security_officer), also grant it
        IF r.role IS NOT NULL THEN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r.role) THEN
                EXECUTE format('GRANT %I TO %I', r.role, login);
                RAISE NOTICE 'Granted role % to %', r.role, login;
            END IF;
        END IF;
    END LOOP;
END
$$;
