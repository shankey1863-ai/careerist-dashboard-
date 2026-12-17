# Careerist Company Dashboard: handover

Live site: https://careerist-dashboard-jwt.vercel.app

## What's in this zip
- `index.html`: the whole dashboard page (all tabs, all logic). Runs in the browser.
- `api/index.py`: the small Python server, run as a Vercel serverless function. It handles sign-in (JWT cookie), admin approval of accounts, saving/loading the shared data, the JSS Tracker entries, and the private CV/screenshot files.
- `vercel.json`: sends every request to `api/index.py`.
- `.vercelignore`, `.gitignore`: keep `.env*` and local files out of deploys and git.

## Where things live
- **Hosting:** Vercel project `careerist-dashboard-jwt`.
- **Database + files:** Supabase project "Careerist Dashboard JWT" (Mumbai).
  - Table `state`, row `id=main`: one JSON object with all dashboard data, saved with a version number. A save with an old version gets a 409 conflict, and the page re-applies its changes.
  - Table `entries`: JSS Tracker daily entries.
  - Table `users`: accounts (password hashes, role, approved/pending).
  - Private storage buckets: `resumes` (CV PDFs), `snapshots` (interview screenshots).

## Settings (Vercel → Project → Settings → Environment Variables)
The secret values are NOT in this zip. They're set in Vercel and move with the project when it is transferred. Never paste them in chat or email.
- `SUPABASE_URL`, `SUPABASE_SECRET_KEY`: database access (server only)
- `JWT_SECRET`: signs the login cookie (changing it signs everyone out)
- `ADMIN_EMAIL`: the account that is admin automatically

## Deploy a change
1. Install Node.js, then run `npm i -g vercel` and `vercel login`.
2. In this folder, run `vercel link` and choose the `careerist-dashboard-jwt` project.
3. Run `vercel deploy --prod`.

## Working safely
- The data is live and the team uses it all day. Test changes on a copy first, not on the live data.
- Before running anything that writes to the database, save a copy of the `state` row.
- Test records: name them with `ZZQA-TEMP`, use `zzqa-temp-…@example.com` for test accounts, and delete them by exact id only.
- Don't remove or rename existing tabs or buttons unless the team asks.

## Key rules built into the page
- Packages: Executive 4+2 months, Premium 6+3, Elite 8+4. Weekly application targets 10–12 / 15–20 / 20–25 per client; outreach 50–70 per JSS.
- Interviews: one card per interview process. Every round counts in the CSM Tracker, Overview and profile. On the Leaderboard, all rounds for one client at one company count as 1, in the month of the first round.
- Applications team incentive: ₹2 per application on days with 70 or more (each day on its own).
