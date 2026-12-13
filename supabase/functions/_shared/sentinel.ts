// Shared helpers for the sentinel Edge Functions.
import { createClient } from "npm:@supabase/supabase-js@2";

export type Severity = "critical" | "high" | "medium" | "low";

const url = Deno.env.get("SUPABASE_URL")!;
const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;

export const db = createClient(url, serviceKey, {
  auth: { persistSession: false, autoRefreshToken: false },
});

// Records an alert; the database dedupes it and pushes it to ntfy.
export async function raise(
  source: string,
  severity: Severity,
  title: string,
  body: string,
  key: string,
  cooldownMinutes = 60,
): Promise<void> {
  const { error } = await db.rpc("sentinel_raise", {
    p_source: source,
    p_severity: severity,
    p_title: title,
    p_body: body,
    p_key: key,
    p_cooldown_minutes: cooldownMinutes,
  });
  if (error) console.error("sentinel_raise failed", key, error.message);
}

export async function getState<T>(key: string): Promise<T | null> {
  const { data, error } = await db.rpc("sentinel_state_get", { p_key: key });
  if (error) throw new Error(`state get ${key}: ${error.message}`);
  return (data as T) ?? null;
}

export async function setState(key: string, value: unknown): Promise<void> {
  const { error } = await db.rpc("sentinel_state_set", { p_key: key, p_value: value });
  if (error) throw new Error(`state set ${key}: ${error.message}`);
}

// Compares two strings in constant time.
export function safeEqual(a: string, b: string): boolean {
  const ea = new TextEncoder().encode(a);
  const eb = new TextEncoder().encode(b);
  let diff = ea.length ^ eb.length;
  for (let i = 0; i < Math.max(ea.length, eb.length); i++) {
    diff |= (ea[i] ?? 0) ^ (eb[i] ?? 0);
  }
  return diff === 0;
}

export function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}
