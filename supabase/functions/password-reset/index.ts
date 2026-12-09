// GFB Staff Management - "Forgot password": email a one-time code so the user can set a new password.
// Public (no sign-in needed). Deploy with verify_jwt = false.
// The code comes from Supabase Auth (generateLink type 'recovery'); the app checks it with verifyOtp.
// Sends through Microsoft 365 (Graph, app-only Mail.Send) with the same secrets as claim-notify:
// MS_TENANT_ID, MS_CLIENT_ID, MS_CLIENT_SECRET, MAIL_FROM. Without them it answers {notSetUp: true}.
// Always answers the same way whether or not the account exists, so nobody can test which emails have accounts.
import { createClient } from "npm:@supabase/supabase-js@2";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (o: unknown, status = 200) =>
  new Response(JSON.stringify(o), { status, headers: { ...CORS, "Content-Type": "application/json" } });
const esc = (v: unknown) => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return json({ error: "POST only" }, 405);
  let body: Record<string, unknown>;
  try { body = await req.json(); } catch { return json({ error: "Bad request" }, 400); }
  let email = String(body.email || "").trim().toLowerCase();
  if (email && !email.includes("@")) email += "@gfbfood.com";
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 200) return json({ error: "Enter your email or username / Masukkan e-mel atau nama pengguna" }, 400);

  const tenant = Deno.env.get("MS_TENANT_ID"), client = Deno.env.get("MS_CLIENT_ID"), secret = Deno.env.get("MS_CLIENT_SECRET"), from = Deno.env.get("MAIL_FROM");
  if (!tenant || !client || !secret || !from) return json({ ok: false, notSetUp: true });

  const url = Deno.env.get("SUPABASE_URL")!;
  const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
  const done = () => json({ ok: true });   // same answer for every case below

  const { data: u } = await admin.from("app_users").select("uid, email, display_name, active").ilike("email", email).maybeSingle();
  if (!u || !u.active) return done();

  // limits: 3 codes per account per hour, 40 for the whole app per hour
  const hourAgo = new Date(Date.now() - 3600e3).toISOString();
  const { count: mine } = await admin.from("audit_log").select("id", { count: "exact", head: true }).eq("action", "pw_reset_email").eq("uid", u.uid).gte("at", hourAgo);
  const { count: all } = await admin.from("audit_log").select("id", { count: "exact", head: true }).eq("action", "pw_reset_email").gte("at", hourAgo);
  if ((mine || 0) >= 3 || (all || 0) >= 40) return done();

  const { data: link, error } = await admin.auth.admin.generateLink({ type: "recovery", email: u.email });
  const code = link?.properties?.email_otp;
  if (error || !code) { console.error("generateLink", error?.message); return done(); }

  const html = `<div style="font:14px/1.5 Arial,sans-serif;color:#222;max-width:560px">
<p>Hi ${esc(u.display_name || "")},</p>
<p>Someone asked to reset the password of your <b>GFB Staff Management</b> account. Your code is:<br><i>Seseorang meminta untuk menetapkan semula kata laluan akaun <b>GFB Staff Management</b> anda. Kod anda ialah:</i></p>
<p style="font:700 28px/1.2 Arial,sans-serif;letter-spacing:6px;background:#f1ecf8;border:1px solid #d9cdee;border-radius:8px;padding:10px 16px;display:inline-block">${esc(code)}</p>
<p>Enter this code in the app with your new password. Use it soon: it expires and works once only.<br><i>Masukkan kod ini dalam aplikasi bersama kata laluan baharu anda. Gunakan segera: kod tamat tempoh dan hanya boleh digunakan sekali.</i></p>
<p style="color:#888;font-size:12px">If you did not ask for this, ignore this email; your password stays the same. Never share this code.<br>Jika anda tidak meminta, abaikan e-mel ini; kata laluan anda tidak berubah. Jangan kongsi kod ini.</p></div>`;
  const text = `Hi ${u.display_name || ""},\n\nYour GFB Staff Management password reset code / Kod set semula kata laluan: ${code}\n\nEnter it in the app with your new password. It expires and works once only.\nIf you did not ask for this, ignore this email.`;

  const tok = await fetch(`https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`, {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: client, client_secret: secret, scope: "https://graph.microsoft.com/.default", grant_type: "client_credentials" }),
  }).then(r => r.json()).catch(() => ({}));
  if (!tok.access_token) { console.error("graph token", tok.error); return json({ ok: false, mailFailed: true }); }
  const r = await fetch(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(from)}/sendMail`, {
    method: "POST", headers: { Authorization: `Bearer ${tok.access_token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ message: { subject: "GFB Staff Management: password reset code / kod set semula kata laluan", body: { contentType: "HTML", content: html },
      toRecipients: [{ emailAddress: { address: u.email } }] }, saveToSentItems: false }),
  });
  if (!r.ok) { console.error("sendMail", r.status, (await r.text()).slice(0, 300)); return json({ ok: false, mailFailed: true }); }
  await admin.from("audit_log").insert({ uid: u.uid, email: u.email, coll: "user", action: "pw_reset_email", after: { sent: true } });
  return done();
});
