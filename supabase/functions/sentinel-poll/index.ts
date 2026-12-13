// sentinel-poll: runs every 2 minutes from pg_cron.
// Reads Supabase logs through the Management API and GoatCounter stats, and raises alerts.
import { db, getState, json, raise, safeEqual, setState } from "../_shared/sentinel.ts";

const CRON_SECRET = Deno.env.get("SENTINEL_CRON_SECRET") ?? "";
const MGMT_TOKEN = Deno.env.get("SENTINEL_MGMT_TOKEN") ?? "";
const PROJECT_REF = Deno.env.get("SENTINEL_PROJECT_REF") ??
  new URL(Deno.env.get("SUPABASE_URL")!).hostname.split(".")[0];
// Optional: the edge_logs attribute that holds the caller's JWT role (see SENTINEL.md, step 6).
const EDGE_ROLE_KEY = Deno.env.get("SENTINEL_EDGE_ROLE_KEY") ?? "";
const GOAT_URL = (Deno.env.get("GOATCOUNTER_URL") ?? "").replace(/\/$/, "");
const GOAT_TOKEN = Deno.env.get("GOATCOUNTER_TOKEN") ?? "";
const LOGIN_PATH = Deno.env.get("SENTINEL_LOGIN_PATH") ?? "/members";

// Starting thresholds; tune after a week of real traffic.
const T = {
  failedLoginsPerIp10m: 10,
  deniedPerIp5m: 20,
  requestsPerIp5m: 300,
  rlsErrors10m: 5,
  signupMin: 5,
  signupFactor: 3,
  trafficMin: 50,
  trafficFactor: 5,
  loginPageMin: 20,
  loginPageFactor: 3,
};

type Row = Record<string, string | number | null>;

// One query against the Management API logs endpoint (ClickHouse SQL, max 24h window).
async function logs(sql: string, minutes: number): Promise<Row[]> {
  const end = new Date();
  const start = new Date(end.getTime() - minutes * 60_000);
  const u = new URL(`https://api.supabase.com/v1/projects/${PROJECT_REF}/analytics/endpoints/logs`);
  u.searchParams.set("sql", sql);
  u.searchParams.set("iso_timestamp_start", start.toISOString());
  u.searchParams.set("iso_timestamp_end", end.toISOString());
  const res = await fetch(u, { headers: { Authorization: `Bearer ${MGMT_TOKEN}` } });
  if (!res.ok) throw new Error(`logs API ${res.status}: ${(await res.text()).slice(0, 300)}`);
  const body = await res.json();
  if (body?.error) throw new Error(`logs API error: ${JSON.stringify(body.error).slice(0, 300)}`);
  return (body?.result ?? body?.data ?? []) as Row[];
}

const IP = "coalesce(nullIf(log_attributes['request.headers.cf_connecting_ip'], ''), " +
  "log_attributes['request.headers.x_real_ip'])";

async function checkFailedLogins() {
  const rows = await logs(
    `select log_attributes['remote_addr'] as ip, count() as n from logs
     where source = 'auth_logs' and log_attributes['path'] = '/token'
       and toInt32OrZero(log_attributes['status']) >= 400
     group by ip having n >= ${T.failedLoginsPerIp10m} order by n desc limit 20`,
    10,
  );
  for (const r of rows) {
    await raise("auth", "high", `Password guessing from ${r.ip}`,
      `${r.n} failed sign-ins from IP ${r.ip} in the last 10 minutes.`, `auth-bf:${r.ip}`, 60);
  }
}

async function checkStaffLogins() {
  const { data: staff, error } = await db.rpc("sentinel_staff");
  if (error) throw new Error(`sentinel_staff: ${error.message}`);
  const staffRoles = new Map<string, string>((staff ?? []).map((s: { id: string; role: string }) => [s.id, s.role]));
  if (staffRoles.size === 0) return;

  const rows = await logs(
    `select log_attributes['user_id'] as user_id, log_attributes['remote_addr'] as ip, count() as n from logs
     where source = 'auth_logs' and log_attributes['auth_event.action'] = 'login'
     group by user_id, ip limit 200`,
    10,
  );
  // For the first day after install, learn staff IPs without alerting.
  const installed = await getState<string>("installed_at");
  const learning = installed !== null && Date.now() - Date.parse(installed) < 24 * 3600_000;

  for (const r of rows) {
    const uid = String(r.user_id ?? "");
    if (!staffRoles.has(uid) || !r.ip) continue;
    const { data: isNew } = await db.rpc("sentinel_staff_ip_is_new", { p_user: uid, p_ip: String(r.ip) });
    if (isNew && !learning) {
      await raise("auth", "high", `Staff sign-in from a new IP`,
        `${staffRoles.get(uid)} account ${uid} signed in from ${r.ip}, an IP not seen before.`,
        `staff-ip:${uid}:${r.ip}`, 24 * 60);
    }
  }
}

async function checkApiAbuse() {
  const rows = await logs(
    `select ${IP} as ip, count() as total,
       countIf(toInt32OrZero(log_attributes['response.status_code']) in (401, 403)) as denied
     from logs where source = 'edge_logs'
       and log_attributes['request.path'] not like '/rest/v1/rpc/sentinel_%'
       and log_attributes['request.path'] not like '/functions/v1/%'
     group by ip
     having total >= ${T.requestsPerIp5m} or denied >= ${T.deniedPerIp5m}
     order by total desc limit 20`,
    5,
  );
  for (const r of rows) {
    if (Number(r.denied) >= T.deniedPerIp5m) {
      await raise("api", "medium", `Access-denied probing from ${r.ip}`,
        `${r.denied} requests from ${r.ip} were refused (401 or 403) in 5 minutes. Someone may be testing your RLS rules.`,
        `api-denied:${r.ip}`, 60);
    }
    if (Number(r.total) >= T.requestsPerIp5m) {
      await raise("api", "medium", `Heavy API use from ${r.ip}`,
        `${r.total} API requests from ${r.ip} in 5 minutes. Possible scraping of the registry.`,
        `api-volume:${r.ip}`, 60);
    }
  }
}

async function checkServiceRole() {
  if (!EDGE_ROLE_KEY) return; // Not configured yet; see SENTINEL.md.
  const rows = await logs(
    `select ${IP} as ip, log_attributes['request.path'] as path, count() as n from logs
     where source = 'edge_logs' and log_attributes['${EDGE_ROLE_KEY.replace(/'/g, "")}'] = 'service_role'
       and log_attributes['request.path'] not like '/rest/v1/rpc/sentinel_%'
     group by ip, path order by n desc limit 20`,
    5,
  );
  for (const r of rows) {
    await raise("api", "critical", `Service key used from ${r.ip}`,
      `${r.n} requests to ${r.path} used the service_role key from ${r.ip}. If this was not you, rotate the key now.`,
      `service-role:${r.ip}`, 60);
  }
}

async function checkRlsErrors() {
  const rows = await logs(
    `select count() as n, any(event_message) as sample from logs
     where source = 'postgres_logs' and log_attributes['parsed.sql_state_code'] = '42501'`,
    10,
  );
  const n = Number(rows[0]?.n ?? 0);
  if (n >= T.rlsErrors10m) {
    await raise("postgres", "medium", `${n} permission or RLS violations`,
      `${n} queries were blocked by row-level security or permissions in 10 minutes. Example: ${String(rows[0]?.sample ?? "").slice(0, 400)}`,
      "rls-errors", 60);
  }
}

async function checkSignups() {
  const { data, error } = await db.rpc("sentinel_signup_stats");
  if (error) throw new Error(`signup stats: ${error.message}`);
  const s = (data ?? [])[0];
  if (!s) return;
  const last = Number(s.last_hour), avg = Number(s.hourly_avg_7d);
  if (last >= Math.max(T.signupMin, T.signupFactor * avg)) {
    await raise("auth", "medium", `Sign-up surge: ${last} new accounts in an hour`,
      `${last} accounts were created in the last hour, against a 7-day average of ${avg.toFixed(1)} an hour.`,
      "signup-surge", 3 * 60);
  }
}

async function goat(path: string, params: Record<string, string>) {
  const u = new URL(`${GOAT_URL}/api/v0${path}`);
  for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
  const res = await fetch(u, { headers: { Authorization: `Bearer ${GOAT_TOKEN}`, "Content-Type": "application/json" } });
  if (!res.ok) throw new Error(`GoatCounter ${path} ${res.status}`);
  return await res.json();
}

async function checkTraffic() {
  if (!GOAT_URL || !GOAT_TOKEN) return;
  const last = await getState<string>("goat_last");
  if (last && Date.now() - Date.parse(last) < 15 * 60_000) return; // every 15 minutes
  await setState("goat_last", new Date().toISOString());

  const now = new Date();
  const hourAgo = new Date(now.getTime() - 3600_000);
  const weekAgo = new Date(now.getTime() - 7 * 24 * 3600_000);
  const fmt = (d: Date) => d.toISOString().slice(0, 19) + "Z";

  const [hour, week] = await Promise.all([
    goat("/stats/hits", { start: fmt(hourAgo), end: fmt(now), limit: "100" }),
    goat("/stats/hits", { start: fmt(weekAgo), end: fmt(hourAgo), limit: "100" }),
  ]);
  const sum = (h: { hits?: { count?: number }[] }) => (h.hits ?? []).reduce((a, x) => a + Number(x.count ?? 0), 0);
  const pathCount = (h: { hits?: { path?: string; count?: number }[] }) =>
    (h.hits ?? []).filter((x) => (x.path ?? "").startsWith(LOGIN_PATH)).reduce((a, x) => a + Number(x.count ?? 0), 0);

  const hourTotal = sum(hour), weekAvg = sum(week) / 167;
  if (hourTotal >= Math.max(T.trafficMin, T.trafficFactor * weekAvg)) {
    await raise("goatcounter", "medium", `Traffic spike: ${hourTotal} visitors in an hour`,
      `${hourTotal} visitors in the last hour against a 7-day average of ${weekAvg.toFixed(1)} an hour. Check the API alerts for scraping.`,
      "traffic-spike", 3 * 60);
  }
  const loginHour = pathCount(hour), loginAvg = pathCount(week) / 167;
  if (loginHour >= Math.max(T.loginPageMin, T.loginPageFactor * loginAvg)) {
    await raise("goatcounter", "medium", `Login page spike: ${loginHour} visits in an hour`,
      `${LOGIN_PATH} had ${loginHour} visitors in the last hour against an average of ${loginAvg.toFixed(1)}.`,
      "login-spike", 3 * 60);
  }
}

Deno.serve(async (req) => {
  if (!CRON_SECRET || !safeEqual(req.headers.get("x-sentinel-secret") ?? "", CRON_SECRET)) {
    return json(401, { error: "unauthorized" });
  }
  if (!MGMT_TOKEN) return json(500, { error: "SENTINEL_MGMT_TOKEN is not set" });

  const checks: [string, () => Promise<void>][] = [
    ["failed-logins", checkFailedLogins],
    ["staff-logins", checkStaffLogins],
    ["api-abuse", checkApiAbuse],
    ["service-role", checkServiceRole],
    ["rls-errors", checkRlsErrors],
    ["signups", checkSignups],
    ["traffic", checkTraffic],
  ];
  const failed: string[] = [];
  for (const [name, fn] of checks) {
    try {
      await fn();
    } catch (e) {
      console.error(`check ${name} failed:`, e instanceof Error ? e.message : e);
      failed.push(name);
    }
  }

  // Three runs in a row with a failing check means part of the sentinel is blind.
  const streak = failed.length ? ((await getState<number>("poll_fail_streak")) ?? 0) + 1 : 0;
  await setState("poll_fail_streak", streak);
  if (streak >= 3) {
    await raise("sentinel", "high", "Sentinel checks are failing",
      `These checks failed 3 runs in a row: ${failed.join(", ")}. See the sentinel-poll function logs.`,
      `poll-failing:${failed.join(",")}`, 6 * 60);
  }
  await setState("poll_ok", { at: new Date().toISOString(), failed });
  return json(200, { ok: true, failed });
});
