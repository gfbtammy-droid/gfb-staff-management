// GFB Staff Management - email the staff member when Finance / HR returns (or rejects) a claim.
// Called by the app right after the claim is saved. Only an active Admin or Finance user may call it.
// Sends through Microsoft 365 (Microsoft Graph, app-only Mail.Send). Needs these secrets
// (Supabase > Edge Functions > Secrets): MS_TENANT_ID, MS_CLIENT_ID, MS_CLIENT_SECRET, MAIL_FROM.
// Optional: APP_URL. If they are missing, nothing is sent and the app offers to open the email in Outlook instead.
import { createClient } from "npm:@supabase/supabase-js@2";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (o: unknown, status = 200) =>
  new Response(JSON.stringify(o), { status, headers: { ...CORS, "Content-Type": "application/json" } });
const fail = (msg: string, status = 400) => json({ error: msg }, status);
const esc = (v: unknown) => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));
const dmy = (s?: string) => { const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(s || ""); return m ? `${m[3]}/${m[2]}/${m[1]}` : ""; };
const rm = (v: unknown) => "RM " + (+(v as number) || 0).toLocaleString("en-MY", { minimumFractionDigits: 2, maximumFractionDigits: 2 });

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return fail("POST only", 405);
  const url = Deno.env.get("SUPABASE_URL")!;
  const anon = Deno.env.get("SUPABASE_ANON_KEY")!;
  const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  const appUrl = Deno.env.get("APP_URL") || "https://gfbtammy-droid.github.io/gfb-staff-management/";

  const asCaller = createClient(url, anon, { global: { headers: { Authorization: req.headers.get("Authorization") || "" } } });
  const { data: who, error: whoErr } = await asCaller.auth.getUser();
  if (whoErr || !who?.user) return fail("Sila log masuk semula / Please sign in again", 401);
  const { data: role } = await asCaller.rpc("app_role");
  if (role !== "Admin" && role !== "Finance") return fail("Tiada kebenaran / Not allowed", 403);

  let body: Record<string, unknown>;
  try { body = await req.json(); } catch { return fail("Bad request"); }
  const id = String(body.id || "");
  const admin = createClient(url, service, { auth: { persistSession: false } });
  const { data: doc } = await admin.from("docs").select("data").eq("coll", "claim").eq("id", id).maybeSingle();
  if (!doc) return fail("Claim not found", 404);
  const c = doc.data as Record<string, any>;
  if (c.status !== "Returned" && c.status !== "Rejected") return fail("This claim is not returned or rejected");
  const last = [...(c.log || [])].reverse().find((x: any) => x.s === c.status) || {};
  const key = `${c.status}:${last.at || ""}`;

  // one email per return: skip if already sent for this step
  const { data: sent } = await admin.from("audit_log").select("id").eq("action", "claim_email").eq("doc_id", id).eq("after->>key", key).limit(1);
  if (sent && sent.length) return json({ ok: true, already: true });

  const { data: users } = await admin.from("app_users").select("email, display_name").eq("staff_code", c.staffCode).eq("role", "Staff").eq("active", true);
  const to = [...new Set((users || []).map((u: any) => String(u.email || "").trim()).filter((e: string) => e.includes("@")))];
  if (!to.length) return json({ ok: false, noRecipient: true });

  const returned = c.status === "Returned";
  const subject = returned
    ? `Tuntutan dikembalikan / Claim returned: ${c.no} (${rm(c.amount)})`
    : `Tuntutan ditolak / Claim rejected: ${c.no} (${rm(c.amount)})`;
  const rows = [["Claim no / No. tuntutan", c.no], ["Claim type / Jenis", c.category], ["Date / Tarikh", dmy(c.expenseDate)],
    ["Amount / Amaun", rm(c.amount)], ["Paid to / Dibayar kepada", c.merchant || ""], ["Purpose / Tujuan", c.purpose || ""]];
  const reason = c.returnReason || "";
  const html = `<div style="font:14px/1.5 Arial,sans-serif;color:#222;max-width:600px">
<p>Hi ${esc(c.staffName)},</p>
<p>${returned
    ? `Your claim was <b>returned</b> by ${esc(last.by || "Finance")} and needs a correction before it can be paid.<br><i>Tuntutan anda telah <b>dikembalikan</b> dan perlu dibetulkan sebelum boleh dibayar.</i>`
    : `Your claim was <b>rejected</b> by ${esc(last.by || "Finance")}.<br><i>Tuntutan anda telah <b>ditolak</b>.</i>`}</p>
<div style="background:#fdf2de;border:1px solid #f1d9a6;border-radius:8px;padding:10px 12px;margin:12px 0"><b>Reason / Sebab:</b><br>${esc(reason).replace(/\n/g, "<br>")}</div>
<table style="border-collapse:collapse;font-size:13px">${rows.map(([k, v]) => `<tr><td style="padding:4px 12px 4px 0;color:#666">${esc(k)}</td><td style="padding:4px 0"><b>${esc(v)}</b></td></tr>`).join("")}</table>
${returned ? `<p><b>What to do / Apa perlu dibuat:</b> open the app → <b>My claims</b> → tap this claim → fix it → <b>Submit claim</b>.<br><i>Buka aplikasi → <b>Tuntutan saya</b> → tekan tuntutan ini → betulkan → <b>Hantar tuntutan</b>.</i></p>` : ""}
<p><a href="${esc(appUrl)}" style="display:inline-block;background:#6b4fa0;color:#fff;text-decoration:none;padding:9px 16px;border-radius:999px">Open GFB Staff Management</a></p>
<p style="color:#888;font-size:12px">This is an automatic message from GFB Staff Management. Please do not reply. Questions: ask Finance or HR.<br>Ini mesej automatik. Jangan balas e-mel ini.</p></div>`;
  const text = `Hi ${c.staffName},\n\n${returned ? "Your claim was returned and needs a correction before it can be paid. / Tuntutan anda dikembalikan dan perlu dibetulkan." : "Your claim was rejected. / Tuntutan anda ditolak."}\n\nReason / Sebab: ${reason}\n\n${rows.map(([k, v]) => `${k}: ${v}`).join("\n")}\n\n${returned ? "Open the app > My claims > this claim > fix it > Submit claim.\n" : ""}${appUrl}`;

  const tenant = Deno.env.get("MS_TENANT_ID"), client = Deno.env.get("MS_CLIENT_ID"), secret = Deno.env.get("MS_CLIENT_SECRET"), from = Deno.env.get("MAIL_FROM");
  if (!tenant || !client || !secret || !from) return json({ ok: false, notSetUp: true, to, subject, text });

  const tok = await fetch(`https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`, {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: client, client_secret: secret, scope: "https://graph.microsoft.com/.default", grant_type: "client_credentials" }),
  }).then(r => r.json()).catch(() => ({}));
  if (!tok.access_token) return json({ ok: false, error: "Microsoft 365 sign-in failed: " + (tok.error_description || tok.error || "no token").slice(0, 200), to, subject, text });
  const r = await fetch(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(from)}/sendMail`, {
    method: "POST", headers: { authorization: `Bearer ${tok.access_token}`, "content-type": "application/json" },
    body: JSON.stringify({ message: { subject, body: { contentType: "HTML", content: html }, toRecipients: to.map(a => ({ emailAddress: { address: a } })) }, saveToSentItems: true }),
  });
  if (!r.ok) { const e = await r.json().catch(() => ({})); return json({ ok: false, error: "Email not sent: " + (e?.error?.message || r.statusText).slice(0, 200), to, subject, text }); }

  await admin.from("audit_log").insert({ uid: who.user.id, email: who.user.email, coll: "claim", doc_id: id, action: "claim_email", after: { key, to, status: c.status } });
  return json({ ok: true, to });
});
