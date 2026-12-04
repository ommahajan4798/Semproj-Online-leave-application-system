-- ==========================================================
-- Online Leave Application System - Supabase Database Schema
-- Run this complete script in your Supabase SQL Editor:
-- (Supabase Dashboard -> Project -> SQL Editor -> New Query -> Run)
-- ==========================================================

-- Enable pgcrypto for secure password hashing and random tokens
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;

-- 1. Create table for Leave Applications
CREATE TABLE IF NOT EXISTS public.leave_applications (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    student_name TEXT NOT NULL,
    prn TEXT NOT NULL,
    department TEXT NOT NULL,
    year TEXT NOT NULL,
    leave_type TEXT NOT NULL,
    from_date DATE NOT NULL,
    to_date DATE NOT NULL,
    reason TEXT NOT NULL,
    document_url TEXT,
    status TEXT NOT NULL DEFAULT 'Pending',
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now())
);

-- Ensure document_url column exists on pre-existing tables
ALTER TABLE public.leave_applications
ADD COLUMN IF NOT EXISTS document_url TEXT;

-- 2. Create table for Registered Students (unique PRN prevents duplicates)
CREATE TABLE IF NOT EXISTS public.students (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    prn TEXT UNIQUE NOT NULL,
    student_name TEXT NOT NULL,
    department TEXT DEFAULT 'Computer Engineering',
    year TEXT DEFAULT 'Third Year',
    password TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now())
);

-- 3. Create table for Admins
CREATE TABLE IF NOT EXISTS public.admins (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    full_name TEXT NOT NULL DEFAULT 'Admin',
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now())
);

-- 4. Create table for Authenticated Sessions
CREATE TABLE IF NOT EXISTS public.user_sessions (
    token UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    role TEXT NOT NULL CHECK (role IN ('student', 'admin')),
    identifier TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now()),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (timezone('utc'::text, now()) + INTERVAL '24 hours')
);

-- 5. Insert Default Admin Credentials (hashed with bcrypt)
INSERT INTO public.admins (username, password, full_name)
VALUES ('rcpit', extensions.crypt('Admin@123', extensions.gen_salt('bf')), 'RCPIT Administrator')
ON CONFLICT (username) DO NOTHING;

-- 6. Insert Sample Student Credentials (hashed with bcrypt)
INSERT INTO public.students (prn, student_name, department, year, password)
VALUES
    ('123456789', 'John Doe', 'Computer Engineering', 'Third Year', extensions.crypt('Student@123', extensions.gen_salt('bf'))),
    ('PRN12345', 'John Doe', 'Computer Engineering', 'Third Year', extensions.crypt('Student@123', extensions.gen_salt('bf')))
ON CONFLICT (prn) DO NOTHING;

-- 7. Insert Sample Leave Application if table is empty
INSERT INTO public.leave_applications (student_name, prn, department, year, leave_type, from_date, to_date, reason, status)
SELECT 'John Doe', '123456789', 'Computer Engineering', 'Third Year', 'Medical Leave', CURRENT_DATE, CURRENT_DATE + INTERVAL '2 days', 'Viral fever and doctor consultation', 'Pending'
WHERE NOT EXISTS (SELECT 1 FROM public.leave_applications);

-- ==========================================================
-- ROW LEVEL SECURITY (RLS) HARDENING
-- ==========================================================
-- Enable RLS on all tables
ALTER TABLE public.leave_applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.students ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.admins ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_sessions ENABLE ROW LEVEL SECURITY;

-- Drop old permissive policies so anon cannot directly read/modify tables
DROP POLICY IF EXISTS "Public select leave_applications" ON public.leave_applications;
DROP POLICY IF EXISTS "Public insert leave_applications" ON public.leave_applications;
DROP POLICY IF EXISTS "Public update leave_applications" ON public.leave_applications;
DROP POLICY IF EXISTS "Public delete leave_applications" ON public.leave_applications;

DROP POLICY IF EXISTS "Public select students" ON public.students;
DROP POLICY IF EXISTS "Public insert students" ON public.students;

DROP POLICY IF EXISTS "Public select admins" ON public.admins;

-- With RLS enabled and no direct anon/authenticated table policies,
-- all direct PostgREST table reads/writes (especially passwords, other students'
-- records, and admin status updates) are blocked. All authorized operations
-- run through the SECURITY DEFINER RPC functions below.

-- ==========================================================
-- PASSWORD HELPER & RPC FUNCTIONS (SECURITY DEFINER)
-- ==========================================================

CREATE OR REPLACE FUNCTION public._verify_password(p_plain TEXT, p_stored TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
BEGIN
    IF p_stored IS NULL OR p_plain IS NULL THEN
        RETURN FALSE;
    END IF;

    IF p_stored LIKE '$2a$%' OR p_stored LIKE '$2b$%' OR p_stored LIKE '$2y$%' THEN
        RETURN extensions.crypt(p_plain, p_stored) = p_stored;
    END IF;

    RETURN p_plain = p_stored;
END;
$$;

-- Student Login (auto-registers new 9-digit PRN on first login, verifies password for existing)
CREATE OR REPLACE FUNCTION public.student_login_or_register(p_prn TEXT, p_password TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_student RECORD;
    v_token UUID;
    v_clean_prn TEXT := trim(COALESCE(p_prn, ''));
BEGIN
    IF v_clean_prn !~ '^[0-9]{9}$' THEN
        RETURN jsonb_build_object('success', false, 'error', 'PRN must be a 9-digit number.');
    END IF;

    IF length(trim(COALESCE(p_password, ''))) = 0 THEN
        RETURN jsonb_build_object('success', false, 'error', 'Please enter your password.');
    END IF;

    SELECT id, prn, student_name, department, year, password
    INTO v_student
    FROM public.students
    WHERE prn = v_clean_prn;

    IF FOUND THEN
        IF NOT public._verify_password(p_password, v_student.password) THEN
            RETURN jsonb_build_object('success', false, 'error', 'Invalid password for this PRN.');
        END IF;

        -- Upgrade legacy plain-text password to bcrypt hash transparently
        IF NOT (v_student.password LIKE '$2a$%' OR v_student.password LIKE '$2b$%' OR v_student.password LIKE '$2y$%') THEN
            UPDATE public.students
            SET password = extensions.crypt(p_password, extensions.gen_salt('bf'))
            WHERE id = v_student.id;
        END IF;
    ELSE
        INSERT INTO public.students (prn, student_name, department, year, password)
        VALUES (
            v_clean_prn,
            'Student ' || v_clean_prn,
            'Computer Engineering',
            'Third Year',
            extensions.crypt(p_password, extensions.gen_salt('bf'))
        )
        ON CONFLICT (prn) DO NOTHING
        RETURNING id, prn, student_name, department, year INTO v_student;

        IF NOT FOUND THEN
            SELECT id, prn, student_name, department, year, password
            INTO v_student
            FROM public.students
            WHERE prn = v_clean_prn;

            IF NOT public._verify_password(p_password, v_student.password) THEN
                RETURN jsonb_build_object('success', false, 'error', 'Invalid password for this PRN.');
            END IF;
        END IF;
    END IF;

    INSERT INTO public.user_sessions (role, identifier)
    VALUES ('student', v_clean_prn)
    RETURNING token INTO v_token;

    RETURN jsonb_build_object(
        'success', true,
        'session_token', v_token,
        'student', jsonb_build_object(
            'id', v_student.id,
            'prn', v_student.prn,
            'student_name', v_student.student_name,
            'department', v_student.department,
            'year', v_student.year
        )
    );
END;
$$;

-- Student Registration (prevents duplicate PRN)
CREATE OR REPLACE FUNCTION public.student_register(
    p_prn TEXT,
    p_student_name TEXT,
    p_department TEXT,
    p_year TEXT,
    p_password TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_clean_prn TEXT := trim(COALESCE(p_prn, ''));
    v_student RECORD;
BEGIN
    IF v_clean_prn !~ '^[0-9]{9}$' THEN
        RETURN jsonb_build_object('success', false, 'error', 'PRN must be a 9-digit number.');
    END IF;

    IF length(trim(COALESCE(p_student_name, ''))) = 0 OR length(trim(COALESCE(p_password, ''))) = 0 THEN
        RETURN jsonb_build_object('success', false, 'error', 'All fields are required.');
    END IF;

    IF EXISTS (SELECT 1 FROM public.students WHERE prn = v_clean_prn) THEN
        RETURN jsonb_build_object('success', false, 'error', 'A student with this PRN is already registered. Please login instead.');
    END IF;

    INSERT INTO public.students (prn, student_name, department, year, password)
    VALUES (
        v_clean_prn,
        trim(p_student_name),
        COALESCE(NULLIF(trim(p_department), ''), 'Computer Engineering'),
        COALESCE(NULLIF(trim(p_year), ''), 'Third Year'),
        extensions.crypt(p_password, extensions.gen_salt('bf'))
    )
    RETURNING id, prn, student_name, department, year INTO v_student;

    RETURN jsonb_build_object(
        'success', true,
        'student', jsonb_build_object(
            'id', v_student.id,
            'prn', v_student.prn,
            'student_name', v_student.student_name,
            'department', v_student.department,
            'year', v_student.year
        )
    );
END;
$$;

-- Submit Leave Application (always forces status = 'Pending')
CREATE OR REPLACE FUNCTION public.submit_leave_application(
    p_session_token UUID,
    p_student_name TEXT,
    p_prn TEXT,
    p_department TEXT,
    p_year TEXT,
    p_leave_type TEXT,
    p_from_date DATE,
    p_to_date DATE,
    p_reason TEXT,
    p_document_url TEXT DEFAULT NULL
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_clean_prn TEXT := trim(COALESCE(p_prn, ''));
    v_session RECORD;
    v_new_id BIGINT;
BEGIN
    IF v_clean_prn !~ '^[0-9]{9}$' THEN
        RETURN jsonb_build_object('success', false, 'error', 'PRN must be a 9-digit number.');
    END IF;

    IF p_to_date < p_from_date THEN
        RETURN jsonb_build_object('success', false, 'error', 'To Date cannot be earlier than From Date.');
    END IF;

    -- If logged in with a session token, verify it belongs to this PRN
    IF p_session_token IS NOT NULL THEN
        SELECT * INTO v_session
        FROM public.user_sessions
        WHERE token = p_session_token
          AND role = 'student'
          AND expires_at > timezone('utc'::text, now());

        IF NOT FOUND OR v_session.identifier <> v_clean_prn THEN
            RETURN jsonb_build_object('success', false, 'error', 'Invalid or expired student session. Please login again.');
        END IF;
    END IF;

    INSERT INTO public.leave_applications (
        student_name, prn, department, year, leave_type, from_date, to_date, reason, document_url, status
    )
    VALUES (
        trim(p_student_name),
        v_clean_prn,
        trim(p_department),
        trim(p_year),
        trim(p_leave_type),
        p_from_date,
        p_to_date,
        trim(p_reason),
        NULLIF(trim(COALESCE(p_document_url, '')), ''),
        'Pending'
    )
    RETURNING id INTO v_new_id;

    RETURN jsonb_build_object('success', true, 'id', v_new_id);
END;
$$;

-- Fetch ONLY the logged-in student's own leave applications
CREATE OR REPLACE FUNCTION public.get_student_leaves(p_session_token UUID)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_session RECORD;
    v_apps JSONB;
BEGIN
    IF p_session_token IS NULL THEN
        RETURN jsonb_build_object('success', false, 'error', 'Please login to view your leave applications.');
    END IF;

    SELECT * INTO v_session
    FROM public.user_sessions
    WHERE token = p_session_token
      AND role = 'student'
      AND expires_at > timezone('utc'::text, now());

    IF NOT FOUND THEN
        RETURN jsonb_build_object('success', false, 'error', 'Session expired. Please login again.');
    END IF;

    SELECT COALESCE(jsonb_agg(row_to_json(t)::jsonb ORDER BY t.created_at DESC), '[]'::jsonb)
    INTO v_apps
    FROM (
        SELECT id, student_name, prn, department, year, leave_type, from_date, to_date, reason, document_url, status, created_at
        FROM public.leave_applications
        WHERE prn = v_session.identifier
        ORDER BY created_at DESC
    ) t;

    RETURN jsonb_build_object('success', true, 'prn', v_session.identifier, 'applications', v_apps);
END;
$$;

-- Admin Login (verifies admin credentials and returns session token)
CREATE OR REPLACE FUNCTION public.admin_login(p_username TEXT, p_password TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_admin RECORD;
    v_token UUID;
BEGIN
    SELECT id, username, password, full_name
    INTO v_admin
    FROM public.admins
    WHERE username = trim(COALESCE(p_username, ''));

    IF NOT FOUND OR NOT public._verify_password(p_password, v_admin.password) THEN
        RETURN jsonb_build_object('success', false, 'error', 'Wrong Admin ID or Password.');
    END IF;

    -- Upgrade legacy plain-text admin password to bcrypt hash transparently
    IF NOT (v_admin.password LIKE '$2a$%' OR v_admin.password LIKE '$2b$%' OR v_admin.password LIKE '$2y$%') THEN
        UPDATE public.admins
        SET password = extensions.crypt(p_password, extensions.gen_salt('bf'))
        WHERE id = v_admin.id;
    END IF;

    INSERT INTO public.user_sessions (role, identifier)
    VALUES ('admin', v_admin.username)
    RETURNING token INTO v_token;

    RETURN jsonb_build_object(
        'success', true,
        'session_token', v_token,
        'admin', jsonb_build_object(
            'username', v_admin.username,
            'full_name', v_admin.full_name
        )
    );
END;
$$;

-- Admin Dashboard Data (requires valid admin session token)
CREATE OR REPLACE FUNCTION public.admin_get_dashboard_data(p_session_token UUID)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_session RECORD;
    v_apps JSONB;
    v_student_count BIGINT;
BEGIN
    IF p_session_token IS NULL THEN
        RETURN jsonb_build_object('success', false, 'error', 'Unauthorized: Admin login required.');
    END IF;

    SELECT * INTO v_session
    FROM public.user_sessions
    WHERE token = p_session_token
      AND role = 'admin'
      AND expires_at > timezone('utc'::text, now());

    IF NOT FOUND THEN
        RETURN jsonb_build_object('success', false, 'error', 'Unauthorized or expired admin session.');
    END IF;

    SELECT COALESCE(jsonb_agg(row_to_json(t)::jsonb ORDER BY t.created_at DESC), '[]'::jsonb)
    INTO v_apps
    FROM (
        SELECT id, student_name, prn, department, year, leave_type, from_date, to_date, reason, document_url, status, created_at
        FROM public.leave_applications
        ORDER BY created_at DESC
    ) t;

    SELECT COUNT(*) INTO v_student_count FROM public.students;

    RETURN jsonb_build_object(
        'success', true,
        'applications', v_apps,
        'total_registered_students', v_student_count
    );
END;
$$;

-- Admin Approve / Reject Leave Application (requires valid admin session token)
CREATE OR REPLACE FUNCTION public.admin_update_leave_status(
    p_session_token UUID,
    p_leave_id BIGINT,
    p_new_status TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_session RECORD;
BEGIN
    IF p_session_token IS NULL THEN
        RETURN jsonb_build_object('success', false, 'error', 'Unauthorized: Admin login required.');
    END IF;

    SELECT * INTO v_session
    FROM public.user_sessions
    WHERE token = p_session_token
      AND role = 'admin'
      AND expires_at > timezone('utc'::text, now());

    IF NOT FOUND THEN
        RETURN jsonb_build_object('success', false, 'error', 'Unauthorized or expired admin session.');
    END IF;

    IF p_new_status NOT IN ('Approved', 'Rejected', 'Pending') THEN
        RETURN jsonb_build_object('success', false, 'error', 'Invalid status value.');
    END IF;

    UPDATE public.leave_applications
    SET status = p_new_status
    WHERE id = p_leave_id;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('success', false, 'error', 'Leave application not found.');
    END IF;

    RETURN jsonb_build_object('success', true);
END;
$$;

-- Logout session
CREATE OR REPLACE FUNCTION public.logout_session(p_session_token UUID)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
BEGIN
    DELETE FROM public.user_sessions WHERE token = p_session_token;
END;
$$;

-- Restrict helper function and grant execute on public RPCs to anon/authenticated
REVOKE ALL ON FUNCTION public._verify_password(TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.student_login_or_register(TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.student_register(TEXT, TEXT, TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.submit_leave_application(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, DATE, DATE, TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.get_student_leaves(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.admin_login(TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.admin_get_dashboard_data(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.admin_update_leave_status(UUID, BIGINT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.logout_session(UUID) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.student_login_or_register(TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.student_register(TEXT, TEXT, TEXT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.submit_leave_application(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, DATE, DATE, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.get_student_leaves(UUID) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.admin_login(TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.admin_get_dashboard_data(UUID) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.admin_update_leave_status(UUID, BIGINT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.logout_session(UUID) TO anon, authenticated;

-- ==========================================================
-- SUPABASE STORAGE BUCKET & POLICIES (leave-documents)
-- ==========================================================
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
    'leave-documents',
    'leave-documents',
    true,
    5242880,
    ARRAY[
        'image/jpeg',
        'image/png',
        'image/gif',
        'image/webp',
        'application/pdf',
        'application/msword',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
    ]
)
ON CONFLICT (id) DO UPDATE SET
    public = EXCLUDED.public,
    file_size_limit = EXCLUDED.file_size_limit,
    allowed_mime_types = EXCLUDED.allowed_mime_types;

DROP POLICY IF EXISTS "Allow upload to leave-documents" ON storage.objects;
DROP POLICY IF EXISTS "Allow read from leave-documents" ON storage.objects;

CREATE POLICY "Allow upload to leave-documents"
ON storage.objects FOR INSERT TO anon, authenticated
WITH CHECK (bucket_id = 'leave-documents');

CREATE POLICY "Allow read from leave-documents"
ON storage.objects FOR SELECT TO anon, authenticated
USING (bucket_id = 'leave-documents');
