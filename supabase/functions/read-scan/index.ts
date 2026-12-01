// GFB Staff Performance - read a scanned, hand-filled show cause form (Rev2607) with the Claude API.
// Only a signed-in, active Admin may call it. The scan stays in the private "scans" bucket; this
// function downloads it, sends it to Anthropic once, and returns what was read as a DRAFT.
// Nothing read here is saved: HR checks every field against the scan in the app before saving.
// Needs the secret ANTHROPIC_API_KEY (Supabase > Edge Functions > Secrets). Optional: ANTHROPIC_MODEL.
import { createClient } from "npm:@supabase/supabase-js@2";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (o: unknown, status = 200) =>
  new Response(JSON.stringify(o), { status, headers: { ...CORS, "Content-Type": "application/json" } });
const fail = (msg: string, status = 400) => json({ error: msg }, status);

const DECISIONS = ["Warning", "No Action Required", "Verbal Warning 1", "Verbal Warning 2",
  "Written Warning 1", "Written Warning 2", "Written Warning 3"];
const MEDIA: Record<string, string> = { pdf: "application/pdf", jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", webp: "image/webp" };
const MAX_BYTES = 20 * 1024 * 1024;

const str = { type: ["string", "null"] };
const date = { type: ["string", "null"], description: "YYYY-MM-DD. The form is written DD/MM/YYYY (Malaysia). null if blank." };
const bool = { type: "boolean" };
const TOOL = {
  name: "record_form",
  description: "Record what is written on the scanned show cause form, exactly as written.",
  input_schema: {
    type: "object",
    properties: {
      questions: { type: "array", items: { type: "string" }, description: "Each item under 'Explanation Required / Penjelasan Diperlukan' (a), (b), ... Empty array if not on the form (Attendance form)." },
      response: { ...str, description: "Employee response / explanation box, transcribed word for word in the language written, keeping the employee's spelling and grammar. Line breaks as \\n. Mark each unreadable word as [?]. null if blank." },
      refused: { ...bool, description: "true only if the form states the employee refused to complete the response." },
      witness: { ...str, description: "Witness name written for the refusal to complete, if any." },
      decision: { type: ["string", "null"], enum: [...DECISIONS, null], description: "Ticked company decision. For Verbal/Written Warning add the number written in brackets, e.g. 'Written Warning 2'. If the box is ticked but no number is written, use level 1 and say so in unclear." },
      suspend_on: bool, suspend_days: { type: ["integer", "null"] }, suspend_from: date,
      meal_on: bool, meal_days: { type: ["integer", "null"] }, meal_from: date,
      manager_notes: { ...str, description: "Manager's / Assistant Manager's notes or Notes, word for word." },
      decision_date: date,
      approved_by: { ...str, description: "Name written at 'Diluluskan oleh / Approved by'." },
      approver_signed: { ...bool, description: "A signature is present beside Approved by." },
      ack_signed: { ...bool, description: "The employee signed the Employee Acknowledgement section." },
      ack_date: date,
      ack_refused: { ...bool, description: "The form states the employee refused to sign the acknowledgement." },
      ack_witness: str,
      hr_signed: { ...bool, description: "A signature is present in the HR Record section." },
      hr_name: { ...str, description: "HR Personnel name written in the HR Record section." },
      hr_date: date,
      unclear: { type: "array", items: { type: "string" }, description: "Short notes on anything hard to read or ambiguous, e.g. 'response line 3: one word unreadable', 'decision date could be 07 or 01'." },
    },
    required: ["questions", "response", "refused", "decision", "suspend_on", "meal_on", "decision_date", "approved_by", "ack_signed", "ack_refused", "hr_signed", "unclear"],
  },
};

const PROMPT = `This is a scan of GFB Food Sdn Bhd's bilingual (Bahasa Malaysia / English) "Employee Disciplinary Management Form" (Borang Pengurusan Tatatertib), Rev2607. Parts were printed by the system and parts were filled in by hand.

Read only these sections: Explanation Required (if present), the employee's response / explanation, Company Decision (ticked boxes, suspension, free meal, notes, decision date, approved by), Employee Acknowledgement and HR Record. Ignore the employee details and case details at the top.

Rules:
- Transcribe handwriting exactly as written. Do not correct spelling or grammar, translate, summarise or add words. This is a disciplinary record and must be word for word.
- If a word cannot be read, write [?] in its place and add a note to "unclear". Never guess a name or a date: use null and add a note.
- Dates on the form are Malaysian DD/MM/YYYY; return them as YYYY-MM-DD.
- For signatures, only report whether a signature is present. Do not describe it.
- A ☒, ✓ or ✗ mark in a box means ticked. An empty box means not ticked.
Call record_form once with what you read.`;

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return fail("POST only", 405);

  const url = Deno.env.get("SUPABASE_URL")!;
  const anon = Deno.env.get("SUPABASE_ANON_KEY")!;
  const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  const apiKey = Deno.env.get("ANTHROPIC_API_KEY") || "";
  const model = Deno.env.get("ANTHROPIC_MODEL") || "claude-sonnet-5-5";
  const authHeader = req.headers.get("Authorization") || "";

  const asCaller = createClient(url, anon, { global: { headers: { Authorization: authHeader } } });
  const { data: who, error: whoErr } = await asCaller.auth.getUser();
  if (whoErr || !who?.user) return fail("Sila log masuk semula / Please sign in again", 401);
  const { data: role, error: roleErr } = await asCaller.rpc("app_role");
  if (roleErr || role !== "Admin") return fail("Hanya Admin / Admin only", 403);
  if (!apiKey) return fail("AI reading is not set up yet: add the ANTHROPIC_API_KEY secret in Supabase (Edge Functions > Secrets).", 503);

  let body: Record<string, unknown>;
  try { body = await req.json(); } catch { return fail("Bad request"); }
  const path = String(body.path || "");
  if (!/^showcause\/[A-Za-z0-9_-]+\/[A-Za-z0-9_.-]+$/.test(path)) return fail("Bad file path");
  const ext = (path.split(".").pop() || "").toLowerCase();
  const media = MEDIA[ext];
  if (!media) return fail("Only PDF, JPG, PNG or WEBP scans can be read");

  const admin = createClient(url, service, { auth: { persistSession: false } });
  const { data: file, error: dlErr } = await admin.storage.from("scans").download(path);
  if (dlErr || !file) return fail("Scan not found: " + (dlErr?.message || path), 404);
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes.length > MAX_BYTES) return fail("Scan is larger than 20 MB. Scan at 200-300 dpi and try again.");
  let bin = ""; for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  const b64 = btoa(bin);

  const source = { type: "base64", media_type: media, data: b64 };
  const block = media === "application/pdf" ? { type: "document", source } : { type: "image", source };
  const ai = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: { "x-api-key": apiKey, "anthropic-version": "2023-06-01", "content-type": "application/json" },
    body: JSON.stringify({
      model, max_tokens: 4000,
      tools: [TOOL], tool_choice: { type: "tool", name: "record_form" },
      messages: [{ role: "user", content: [block, { type: "text", text: PROMPT }] }],
    }),
  });
  const out = await ai.json().catch(() => ({}));
  if (!ai.ok) {
    const msg = out?.error?.message || ai.statusText;
    return fail(ai.status === 401 ? "The Anthropic API key is wrong or was revoked. Check the ANTHROPIC_API_KEY secret." : "AI reading failed: " + msg, 502);
  }
  const use = (out.content || []).find((c: { type: string }) => c.type === "tool_use");
  if (!use) return fail("AI could not read this scan. Try a clearer scan.", 502);

  // audit: record that a scan was read, not the content (the content is personal data)
  await admin.from("audit_log").insert({ uid: who.user.id, email: who.user.email, coll: "capa", doc_id: String(body.caseId || ""), action: "read_scan", after: { path, model } });
  return json({ ok: true, fields: use.input, model, usage: out.usage || null });
});
