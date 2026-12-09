// GFB Staff Performance - Admin user management (create sign-in accounts, reset passwords).
// Runs on Supabase with the service role key, which never reaches the browser.
// Only a signed-in, active Admin (public.app_role() = 'Admin') may call it.
import { createClient } from "npm:@supabase/supabase-js@2";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (o: unknown, status = 200) =>
  new Response(JSON.stringify(o), { status, headers: { ...CORS, "Content-Type": "application/json" } });
const fail = (msg: string, status = 400) => json({ error: msg }, status);

const ROLES = ["Admin", "HOD", "Viewer", "Finance", "Staff", "Pending"];

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return fail("POST only", 405);

  const url = Deno.env.get("SUPABASE_URL")!;
  const anon = Deno.env.get("SUPABASE_ANON_KEY")!;
  const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  const authHeader = req.headers.get("Authorization") || "";

  // 1. who is calling? must be an active Admin
  const asCaller = createClient(url, anon, { global: { headers: { Authorization: authHeader } } });
  const { data: who, error: whoErr } = await asCaller.auth.getUser();
  if (whoErr || !who?.user) return fail("Sila log masuk semula / Please sign in again", 401);
  const { data: role, error: roleErr } = await asCaller.rpc("app_role");
  if (roleErr || role !== "Admin") return fail("Hanya Admin / Admin only", 403);

  const admin = createClient(url, service, { auth: { persistSession: false } });
  let body: Record<string, unknown>;
  try { body = await req.json(); } catch { return fail("Bad request"); }
  const action = String(body.action || "");

  const audit = (what: string, after: unknown) =>
    admin.from("audit_log").insert({ uid: who.user.id, email: who.user.email, coll: "user", action: what, after });

  if (action === "create") {
    let email = String(body.email || "").trim().toLowerCase();
    if (email && !email.includes("@")) email += "@gfbfood.com";
    const password = String(body.password || "");
    const name = String(body.display_name || "").trim();
    const r = ROLES.includes(String(body.role)) ? String(body.role) : "Pending";
    const depts = Array.isArray(body.depts) ? (body.depts as unknown[]).map(String).slice(0, 20) : [];
    const staffCode = r === "Staff" ? String(body.staff_code || "").trim() : "";
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return fail("E-mel tidak sah / Invalid email");
    if (r === "Staff") {
      const { data: st } = await admin.from("docs").select("id").eq("coll", "staff").eq("id", staffCode).maybeSingle();
      if (!st) return fail("Pilih rekod staf untuk akaun Staf / Choose the staff record this Staff login belongs to");
    }
    if (password.length < 8) return fail("Kata laluan sekurang-kurangnya 8 aksara / Password must be at least 8 characters");

    const { data: created, error } = await admin.auth.admin.createUser({ email, password, email_confirm: true });
    if (error) {
      const msg = /already|registered|exists/i.test(error.message)
        ? "E-mel ini sudah ada akaun / This email already has an account" : error.message;
      return fail(msg);
    }
    const uid = created.user.id;
    // the database trigger has created the app_users row; now set role / departments / name
    const { error: upErr } = await admin.from("app_users")
      .update({ role: r, depts: ["HOD", "Viewer"].includes(r) ? depts : [], staff_code: staffCode || null, display_name: name || email.split("@")[0], active: true }).eq("uid", uid);
    if (upErr) return fail("Account created but role not set: " + upErr.message, 500);
    await audit("create_user", { email, role: r, depts, name, staff: staffCode || null });
    return json({ ok: true, uid, email });
  }

  if (action === "reset_password") {
    const uid = String(body.uid || "");
    const password = String(body.password || "");
    if (!uid) return fail("Missing user");
    if (password.length < 8) return fail("Kata laluan sekurang-kurangnya 8 aksara / Password must be at least 8 characters");
    const { error } = await admin.auth.admin.updateUserById(uid, { password });
    if (error) return fail(error.message);
    await audit("reset_password", { uid });
    return json({ ok: true });
  }

  return fail("Unknown action");
});
