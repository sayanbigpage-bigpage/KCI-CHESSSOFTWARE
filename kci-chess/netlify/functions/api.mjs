import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";
const SECRET = process.env.JWT_SECRET || "change-me-in-netlify-env";
const ADMIN = "admin@kolkatachessinstitute.in", DEFAULT_PW = "KCI1234";
const db = () => getStore("kci");
const hash = (p, s = crypto.randomBytes(8).toString("hex")) => s + ":" + crypto.scryptSync(p, s, 32).toString("hex");
const check = (p, h) => hash(p, h.split(":")[0]) === h;
const sign = o => { const b = Buffer.from(JSON.stringify({ ...o, exp: Date.now() + 7 * 864e5 })).toString("base64url"); return b + "." + crypto.createHmac("sha256", SECRET).update(b).digest("base64url"); };
const verify = t => { try { const [b, s] = t.split("."); if (s !== crypto.createHmac("sha256", SECRET).update(b).digest("base64url")) return null; const o = JSON.parse(Buffer.from(b, "base64url")); return o.exp > Date.now() ? o : null; } catch { return null; } };
const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json" } });
const get = (k) => db().get(k, { type: "json" });
const put = (k, v) => db().setJSON(k, v);
async function all(prefix) { const { blobs } = await db().list({ prefix }); return (await Promise.all(blobs.map(b => get(b.key)))).filter(Boolean); }
const pub = u => { const { pass, ...r } = u; return r; };
const uid = () => crypto.randomBytes(6).toString("hex");

export default async (req) => {
  const path = new URL(req.url).pathname.replace(/^\/(\.netlify\/functions\/)?api\/?/, "").split("/");
  const m = req.method, body = ["POST", "PUT"].includes(m) ? await req.json().catch(() => ({})) : {};
  if (!(await get("u:" + ADMIN))) await put("u:" + ADMIN, { id: ADMIN, role: "admin", name: "Admin", email: ADMIN, pass: hash("12345678") });
  if (path[0] === "login") {
    const u = await get("u:" + String(body.email || "").toLowerCase().trim());
    if (!u || !check(body.password || "", u.pass)) return J({ error: "Wrong email or password" }, 401);
    return J({ token: sign({ id: u.id }), user: pub(u) });
  }
  const tok = verify((req.headers.get("authorization") || "").replace("Bearer ", ""));
  const me = tok && await get("u:" + tok.id);
  if (!me) return J({ error: "Login required" }, 401);
  const isAdmin = me.role === "admin";
  const need = () => isAdmin ? null : J({ error: "Admin only" }, 403);

  if (path[0] === "me") {
    if (m === "GET") return J(pub(me));
    if (body.photo !== undefined) me.photo = body.photo;
    if (body.name && isAdmin) me.name = body.name;
    if (body.fideRating !== undefined && !isAdmin) me.fideRating = body.fideRating;
    if (body.newPassword) { if (!check(body.oldPassword || "", me.pass)) return J({ error: "Old password is wrong" }, 400); if (body.newPassword.length < 6) return J({ error: "Min 6 characters" }, 400); me.pass = hash(body.newPassword); }
    await put("u:" + me.id, me); return J(pub(me));
  }
  if (path[0] === "students") {
    const e = need(); if (e) return e;
    if (m === "GET") return J((await all("u:")).filter(u => u.role === "student").map(pub));
    if (m === "POST") {
      const email = String(body.email || "").toLowerCase().trim();
      if (!email || !body.name) return J({ error: "Name and email required" }, 400);
      if (await get("u:" + email)) return J({ error: "Email already registered" }, 400);
      const s = { id: email, role: "student", email, name: body.name, address: body.address, phone: body.phone, dob: body.dob, level: body.level, teacher: body.teacher, mode: body.mode, fideId: body.fideId, fideRating: body.fideRating, photo: body.photo, created: Date.now(), pass: hash(DEFAULT_PW) };
      await put("u:" + email, s); return J(pub(s));
    }
    const id = decodeURIComponent(path[1] || ""), s = await get("u:" + id);
    if (!s || s.role !== "student") return J({ error: "Not found" }, 404);
    if (m === "PUT") {
      if (body.resetPassword) { s.pass = hash(DEFAULT_PW); } else for (const k of ["name", "address", "phone", "dob", "level", "teacher", "mode", "fideId", "fideRating", "photo"]) if (body[k] !== undefined) s[k] = body[k];
      await put("u:" + id, s); return J(pub(s));
    }
    if (m === "DELETE") { await db().delete("u:" + id); return J({ ok: 1 }); }
  }
  if (path[0] === "puzzles") {
    if (m === "GET") {
      const ps = await all("p:");
      return J(isAdmin ? ps : ps.filter(p => (p.levels || []).includes(me.level) || (p.students || []).includes(me.id)));
    }
    const e = need(); if (e) return e;
    if (m === "POST") {
      if (!body.title || !body.pgn) return J({ error: "Title and PGN required" }, 400);
      const p = { id: uid(), title: body.title, pgn: body.pgn, levels: body.levels || [], students: body.students || [], created: Date.now() };
      await put("p:" + p.id, p); return J(p);
    }
    const p = await get("p:" + path[1]); if (!p) return J({ error: "Not found" }, 404);
    if (m === "PUT") { if (body.levels) p.levels = body.levels; if (body.students) p.students = body.students; await put("p:" + p.id, p); return J(p); }
    if (m === "DELETE") { await db().delete("p:" + p.id); return J({ ok: 1 }); }
  }
  if (path[0] === "uploads") {
    if (m === "POST") { const f = { id: uid(), studentId: me.id, studentName: me.name, name: body.name, pgn: body.pgn, created: Date.now() }; await put("f:" + f.id, f); return J({ ok: 1 }); }
    if (m === "GET") { const fs = await all("f:"); return J(isAdmin ? fs : fs.filter(f => f.studentId === me.id)); }
    if (m === "DELETE" && isAdmin) { await db().delete("f:" + path[1]); return J({ ok: 1 }); }
  }
  return J({ error: "Not found" }, 404);
};
