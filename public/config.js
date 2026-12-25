// ============================================================
// Resultora — accounts configuration (Supabase)
// ------------------------------------------------------------
// Owner: after creating your free Supabase project, paste its
// Project URL and anon public key below, then deploy again.
//
//   Supabase dashboard -> Project Settings -> API
//     * Project URL     -> SUPABASE_URL
//     * anon public key -> SUPABASE_ANON_KEY
//
// The anon key is PUBLIC by design — it is safe in this file.
// Row Level Security (see ../supabase-setup.sql) is what
// protects each team member's data.
//
// NEVER paste the service_role key here or anywhere in this
// repo. It bypasses all security rules. Secrets stay on the
// server only.
//
// While the PASTE_ placeholders below are unchanged, the app
// shows a "setup needed" screen and nobody can log in.
// ============================================================
window.RESULTORA_CONFIG = {
  SUPABASE_URL: "PASTE_SUPABASE_PROJECT_URL_HERE",
  SUPABASE_ANON_KEY: "PASTE_SUPABASE_ANON_PUBLIC_KEY_HERE",
};
