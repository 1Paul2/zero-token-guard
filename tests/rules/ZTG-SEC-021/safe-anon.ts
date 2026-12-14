import { createClient } from '@supabase/supabase-js';

// The anon key is made to be public: row level security protects the tables.
export const supabase = createClient('https://abcdefghijklmnop.supabase.co', '@@SUPABASE_ANON@@');
