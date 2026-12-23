# DiCO Supabase setup

1. Create a Supabase project in your account and wait for its database to finish provisioning.
2. In **SQL Editor**, run `migrations/001_initial_schema.sql`.
3. Create the first user through the DiCO sign-up page after the frontend is configured. Then use the commented bootstrap SQL at the bottom of the migration to approve that email as the first Project Administrator.
4. Copy the project URL and publishable/anon key from **Project Settings → API**. Put these into the website's public configuration. Never use the `service_role` key in browser code.
5. Configure Auth email confirmation and password reset redirect URLs to the deployed website URL.

This schema makes new accounts pending by default and denies them access to internal records. Admin member changes go through a database function and are checked by RLS. Member removal changes status to `removed`, preserving audit history while blocking access.

The schema does not create a Supabase project or deploy the frontend. Those steps require the project owner's account and project URL/key.
