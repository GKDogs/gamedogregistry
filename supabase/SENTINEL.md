# Sentinel: live intrusion alerts

Sentinel watches the registry's Supabase project and this GitHub repository, and pushes alerts to your phone through [ntfy](https://ntfy.sh).

| Part | What it does | How fast |
| --- | --- | --- |
| Database triggers (`migrations/…_sentinel_alerts.sql`) | Staff role changes, dog owner changes, claim decisions, staff password, email or MFA changes, schema and RLS policy changes | Instant |
| `functions/sentinel-poll` | Failed sign-ins, staff sign-ins from new IPs, API probing and scraping, RLS violations, sign-up surges, GoatCounter traffic spikes | Every 2 min (GoatCounter every 15 min) |
| `functions/github-hook` | Pushes, force pushes, new collaborators and deploy keys, branch protection, repo settings, secret scanning, Dependabot | Instant |
| Daily digest (pg_cron) | Low alerts and a 24-hour count | 14:00 UTC |

Severity maps to ntfy priority: **critical and high** = 5 (breaks through Do Not Disturb if you allow it), **medium** = 3, **low** = digest only.

Everything runs inside Supabase, so it works on the Free plan. The poll uses about 22,000 Edge Function calls a month, well under the Free limit.

## Setup (about 30 minutes)

Never paste any of these secrets into a chat, an issue or a commit.

### 1. ntfy on your phone

1. Install the ntfy app (iOS or Android).
2. Make a long random topic name, for example run `openssl rand -hex 16` and use `gkdogs-<that value>`.
3. In the app, subscribe to that topic on `ntfy.sh`.

On the free ntfy.sh server, anyone who knows the topic name can read it, so treat the name like a password. Alerts never include keys or passwords. For a locked topic, use ntfy Pro or your own ntfy server and add the token in step 2.

### 2. Vault secrets (Supabase SQL editor)

Make a second random value for the cron secret with `openssl rand -hex 32`. Then run:

```sql
select vault.create_secret('<your ntfy topic>',            'sentinel_ntfy_topic');
select vault.create_secret('https://<project-ref>.supabase.co', 'sentinel_project_url');
select vault.create_secret('<cron secret>',                'sentinel_cron_secret');
-- Optional, only for a locked topic or your own server:
-- select vault.create_secret('<ntfy access token>', 'sentinel_ntfy_token');
-- select vault.create_secret('https://ntfy.example.com', 'sentinel_ntfy_server');
```

### 3. Apply the migration

With the Supabase CLI: `supabase link --project-ref <project-ref>` then `supabase db push`.
Or paste `migrations/20261213060000_sentinel_alerts.sql` into the SQL editor and run it.

Check the output for `sentinel:` warnings. Each one names an alert that could not be installed; the rest still work.

### 4. Tokens for the log checker

- **Supabase logs token**: Dashboard → Account → Access Tokens. If fine-grained tokens are offered, give it only `analytics_logs_read` on this project.
- **GoatCounter token**: GoatCounter → Settings → API → New token, with only "Read statistics".

### 5. Deploy the functions

```sh
supabase secrets set \
  SENTINEL_CRON_SECRET='<cron secret from step 2>' \
  SENTINEL_MGMT_TOKEN='<Supabase logs token>' \
  GITHUB_WEBHOOK_SECRET="$(openssl rand -hex 32)" \
  GOATCOUNTER_URL='https://<your-code>.goatcounter.com' \
  GOATCOUNTER_TOKEN='<GoatCounter token>' \
  SENTINEL_GITHUB_ALLOWED_PUSHERS='GKDogs'

supabase functions deploy sentinel-poll --no-verify-jwt
supabase functions deploy github-hook  --no-verify-jwt
```

`--no-verify-jwt` is needed because pg_cron and GitHub cannot send a Supabase login. Each function checks its own secret instead. Note the `GITHUB_WEBHOOK_SECRET` value (`supabase secrets list` shows only a hash), or set it to a value you saved.

### 6. Optional: service key detection

The "service key used" alert needs the name of the log field that holds the caller's role. Run this in Logs → Explorer and look for a key ending in `role`:

```sql
select arrayJoin(mapKeys(log_attributes)) as k, count() as n
from logs where source = 'edge_logs' group by k order by k
```

Then `supabase secrets set SENTINEL_EDGE_ROLE_KEY='<that key>'`. Until it is set, this one check is skipped.

### 7. GitHub webhook

Repository → Settings → Webhooks → Add webhook:

- Payload URL: `https://<project-ref>.supabase.co/functions/v1/github-hook`
- Content type: `application/json`
- Secret: the `GITHUB_WEBHOOK_SECRET` from step 5
- Events: choose individual events and tick Pushes, Collaborator add/remove/change (Member), Deploy keys, Branch protection rules, Repository rulesets, Repositories, Secret scanning alerts, Dependabot alerts and Meta.

Also turn on Settings → Code security → Secret scanning and Dependabot alerts.

GitHub sends a ping on save; it lands in the next daily digest.

### 8. Test it

In the SQL editor:

```sql
select public.sentinel_raise('sentinel', 'high', 'Test alert',
  'If this reached your phone, alerts work.', 'test-' || now(), 1);
```

Then check `select * from sentinel.state where key = 'poll_ok';` updates every 2 minutes.

## Day to day

- History: `select created_at, severity, title, repeat_count from sentinel.alerts order by id desc limit 50;` (kept 90 days).
- A repeat of the same alert inside its cooldown only bumps `repeat_count`; it does not buzz again.
- Thresholds live at the top of `functions/sentinel-poll/index.ts` (`const T`). Tune after a week.
- Staff sign-in IPs are learned silently for the first 24 hours, then a new IP alerts once.
- Running a migration fires "Schema change" alerts. That is expected.
- Pause: `select cron.unschedule('sentinel-poll');`. Remove triggers with `drop trigger … ` and `drop event trigger sentinel_ddl, sentinel_drop;`.

## Limits

- Supabase Free keeps logs for 1 day; sentinel keeps its own 90-day alert history.
- GoatCounter only counts pages that load its script, so it never sees bots probing hidden paths. Supabase API logs carry the real request trail.
- If the Supabase project is down or paused, nothing alerts. The heartbeat alert only covers the log checker stopping.
- GitHub cannot report a change to the Pages settings or a new webhook on the repo; check Settings now and then.
