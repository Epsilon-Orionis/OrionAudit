ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_rows ON profiles FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
