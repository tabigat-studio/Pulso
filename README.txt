PULSO Cloudflare frontend patch

This index.html switches the existing frontend bootstrap from the empty Supabase configuration to the Cloudflare Worker API:
https://pulso.mrmalyuskinyt.workers.dev

What is connected in this patch:
- sign-in and registration via /api/login and /api/register
- persistent session token in browser localStorage
- profile/document read/write via /api/docs and /api/collections
- owner role is read from the authenticated Worker response, not inferred from a hard-coded email
- polling replaces Supabase realtime subscriptions for document updates

Important limitations:
- Email verification and password reset are not implemented yet.
- OAuth and SMS login are not implemented.
- Legacy direct-message UI/realtime is not connected by this patch.
- Admin panel buttons still need their own frontend handlers connected to /api/roles/search and /api/roles/set.
- This patch has JavaScript syntax validation only; it has not been deployed against the live Worker or tested end-to-end.

Publish by replacing the repository's existing index.html with this file. Keep legal.html, sw.js, manifest.webmanifest, and icon files unchanged for now. Keep a backup of the current index.html before replacement.
