// github-hook: receives GitHub repository webhooks and raises alerts the moment something changes.
import { db, json, raise, safeEqual, type Severity } from "../_shared/sentinel.ts";

const SECRET = Deno.env.get("GITHUB_WEBHOOK_SECRET") ?? "";
// GitHub logins allowed to push to the site branch without a High alert.
const ALLOWED_PUSHERS = (Deno.env.get("SENTINEL_GITHUB_ALLOWED_PUSHERS") ?? "GKDogs")
  .split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);

async function validSignature(body: string, header: string | null): Promise<boolean> {
  if (!SECRET || !header?.startsWith("sha256=")) return false;
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body)));
  const hex = Array.from(mac, (b) => b.toString(16).padStart(2, "0")).join("");
  return safeEqual(`sha256=${hex}`, header);
}

type Alert = { severity: Severity; title: string; body: string; key: string; cooldown?: number };

// deno-lint-ignore no-explicit-any
function classify(event: string, p: any): Alert | null {
  const repo = p.repository?.full_name ?? "repository";
  const who = p.sender?.login ?? "unknown";

  switch (event) {
    case "ping":
      return { severity: "low", title: "GitHub alerts connected", body: `Webhook is live for ${repo}.`, key: `gh-ping:${p.hook_id}` };

    case "push": {
      const branch = String(p.ref ?? "").replace("refs/heads/", "");
      const isDefault = branch === p.repository?.default_branch;
      const pusher = String(p.pusher?.name ?? who);
      const files: string[] = (p.commits ?? []).flatMap((c: { added?: string[]; modified?: string[]; removed?: string[] }) =>
        [...(c.added ?? []), ...(c.modified ?? []), ...(c.removed ?? [])]);
      const workflows = files.filter((f) => f.startsWith(".github/workflows/"));
      const summary = `${pusher} pushed ${p.commits?.length ?? 0} commit(s) to ${branch} in ${repo}: ${p.compare ?? ""}`;

      if (p.forced) {
        return { severity: "high", title: `Force push to ${branch}`, body: summary, key: `gh-force:${p.after}` };
      }
      if (isDefault && !ALLOWED_PUSHERS.includes(pusher.toLowerCase())) {
        return { severity: "high", title: `Unexpected push to ${branch} by ${pusher}`, body: summary, key: `gh-push:${p.after}` };
      }
      if (workflows.length) {
        return { severity: "medium", title: "GitHub workflow files changed", body: `${summary}\nFiles: ${workflows.join(", ")}`, key: `gh-wf:${p.after}` };
      }
      if (isDefault) {
        return { severity: "low", title: `Site updated by ${pusher}`, body: summary, key: `gh-push:${p.after}` };
      }
      return null;
    }

    case "member":
      if (p.action === "added") {
        return { severity: "critical", title: `New collaborator: ${p.member?.login}`, body: `${who} gave ${p.member?.login} access to ${repo}.`, key: `gh-member:${p.member?.login}` };
      }
      return { severity: "medium", title: `Collaborator ${p.action}: ${p.member?.login}`, body: `By ${who} on ${repo}.`, key: `gh-member:${p.action}:${p.member?.login}` };

    case "deploy_key":
      if (p.action === "created") {
        return { severity: "critical", title: "Deploy key added", body: `${who} added deploy key "${p.key?.title}" (${p.key?.read_only ? "read-only" : "WRITE access"}) to ${repo}.`, key: `gh-deploykey:${p.key?.id}` };
      }
      return null;

    case "meta":
      if (p.action === "deleted") {
        return { severity: "critical", title: "GitHub alert webhook deleted", body: `${who} deleted the sentinel webhook on ${repo}. GitHub alerts are now off.`, key: `gh-meta:${p.hook_id}` };
      }
      return null;

    case "branch_protection_rule":
    case "repository_ruleset":
      if (p.action === "deleted") {
        return { severity: "high", title: "Branch protection removed", body: `${who} deleted a ${event.replace(/_/g, " ")} on ${repo}.`, key: `gh-bp:${p.rule?.id ?? p.repository_ruleset?.id}:del` };
      }
      return { severity: "medium", title: `Branch protection ${p.action}`, body: `${who} ${p.action} a ${event.replace(/_/g, " ")} on ${repo}.`, key: `gh-bp:${p.rule?.id ?? p.repository_ruleset?.id}:${p.action}` };

    case "repository": {
      const crit = ["deleted", "transferred", "privatized", "publicized"];
      const high = ["renamed", "archived", "unarchived", "edited"];
      if (crit.includes(p.action) || high.includes(p.action)) {
        return { severity: crit.includes(p.action) ? "critical" : "high", title: `Repository ${p.action}`, body: `${who} ${p.action} ${repo}.`, key: `gh-repo:${p.action}:${Date.now()}`, cooldown: 1 };
      }
      return null;
    }

    case "secret_scanning_alert":
      if (p.action === "created" || p.action === "reopened") {
        return { severity: "critical", title: `Secret exposed: ${p.alert?.secret_type_display_name ?? p.alert?.secret_type}`, body: `GitHub found a secret in ${repo}. Rotate it, then close the alert: ${p.alert?.html_url}`, key: `gh-secret:${p.alert?.number}` };
      }
      return null;

    case "dependabot_alert":
      if (p.action === "created" || p.action === "reopened") {
        const sev = String(p.alert?.security_advisory?.severity ?? "");
        return { severity: sev === "critical" ? "medium" : "low", title: `Dependabot: ${sev} issue in ${p.alert?.dependency?.package?.name}`, body: `${p.alert?.security_advisory?.summary ?? ""} ${p.alert?.html_url ?? ""}`, key: `gh-dep:${p.alert?.number}` };
      }
      return null;
  }
  return null;
}

Deno.serve(async (req) => {
  if (req.method !== "POST") return json(405, { error: "method not allowed" });
  const body = await req.text();
  if (!(await validSignature(body, req.headers.get("x-hub-signature-256")))) {
    return json(401, { error: "bad signature" });
  }
  const delivery = req.headers.get("x-github-delivery") ?? "";
  const event = req.headers.get("x-github-event") ?? "";
  if (delivery) {
    const { data: isNew, error } = await db.rpc("sentinel_github_delivery_is_new", { p_id: delivery });
    if (!error && isNew === false) return json(200, { ok: true, duplicate: true });
  }

  let payload;
  try {
    payload = JSON.parse(body);
  } catch {
    return json(400, { error: "invalid JSON" });
  }
  const alert = classify(event, payload);
  if (alert) {
    await raise("github", alert.severity, alert.title, alert.body, alert.key, alert.cooldown ?? 60);
  }
  return json(200, { ok: true, event, alerted: !!alert });
});
