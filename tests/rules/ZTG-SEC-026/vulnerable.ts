import { createClient } from '@supabase/supabase-js';

export const supabase = createClient('https://abcdefghijklmnop.supabase.co', '@@SUPABASE_SERVICE_ROLE@@');
