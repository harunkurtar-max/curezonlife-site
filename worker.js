
const COOKIE_NAME = "curezon_admin_session";
const SESSION_DAYS = 7;

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" }
  });

const html = (body, status = 200) =>
  new Response(body, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store"
    }
  });

function page(title, content) {
  return html(`<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title} | Curezon Life</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#f3f6f3;color:#102b4e;font-family:Arial,sans-serif}
.wrap{max-width:900px;margin:55px auto;padding:20px}
.card{background:white;border-radius:16px;padding:28px;margin-bottom:20px;box-shadow:0 5px 25px #102b4e12}
h1,h2{margin-top:0}
input,button{width:100%;padding:13px;margin:7px 0;border-radius:8px;font-size:15px}
input{border:1px solid #ccd5d0}
button{border:0;background:#83bd45;color:#102b20;font-weight:bold;cursor:pointer}
button.secondary{background:#173d68;color:white}
button.danger{background:#a83232;color:white}
small{color:#667}
.row{display:flex;gap:12px;align-items:center}
.row button{width:auto}
#message{padding:10px;color:#a83232}
.item{padding:12px;border-bottom:1px solid #eee}
</style>
</head>
<body><main class="wrap">${content}</main></body>
</html>`);
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";
  const item = cookies.split(";").map(x => x.trim())
    .find(x => x.startsWith(name + "="));
  return item ? item.slice(name.length + 1) : null;
}

function cookieHeader(value, maxAge) {
  return `${COOKIE_NAME}=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

async function hashPassword(password, saltHex) {
  const salt = saltHex
    ? Uint8Array.from(saltHex.match(/.{2}/g).map(x => parseInt(x, 16)))
    : crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations: 310000,
    hash: "SHA-256"
  }, key, 256);

  const hashHex = [...new Uint8Array(bits)]
    .map(x => x.toString(16).padStart(2, "0")).join("");

  const saltOut = [...salt]
    .map(x => x.toString(16).padStart(2, "0")).join("");

  return { salt: saltOut, hash: hashHex };
}

// Tablolar ayrı ayrı oluşturulur.
async function createTables(db) {
  await db.prepare(`
    CREATE TABLE IF NOT EXISTS admins (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'admin',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `).run();

  await db.prepare(`
    CREATE TABLE IF NOT EXISTS admin_sessions (
      token_hash TEXT PRIMARY KEY,
      admin_id INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      FOREIGN KEY(admin_id) REFERENCES admins(id)
    )
  `).run();
}

async function sha256(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );
  return [...new Uint8Array(digest)]
    .map(x => x.toString(16).padStart(2, "0")).join("");
}

async function currentAdmin(request, env) {
  const token = getCookie(request, COOKIE_NAME);
  if (!token) return null;

  const tokenHash = await sha256(token);
  const session = await env.DB.prepare(`
    SELECT admins.id, admins.username, admins.role
    FROM admin_sessions
    JOIN admins ON admins.id = admin_sessions.admin_id
    WHERE admin_sessions.token_hash = ?
      AND admin_sessions.expires_at > ?
  `).bind(tokenHash, Date.now()).first();

  return session || null;
}

async function login(request, env) {
  const data = await request.json();
  const username = String(data.username || "").trim().toLowerCase();
  const password = String(data.password || "");

  if (!username || !password) {
    return json({ error: "Bilgileri doldurun." }, 400);
  }

  const admin = await env.DB.prepare(
    "SELECT * FROM admins WHERE username = ?"
  ).bind(username).first();

  if (!admin) {
    return json({ error: "Kullanıcı adı veya şifre hatalı." }, 401);
  }

  const result = await hashPassword(password, admin.password_salt);
  if (result.hash !== admin.password_hash) {
    return json({ error: "Kullanıcı adı veya şifre hatalı." }, 401);
  }

  const token = [...crypto.getRandomValues(new Uint8Array(32))]
    .map(x => x.toString(16).padStart(2, "0")).join("");

  const expires = Date.now() + SESSION_DAYS * 86400000;

  await env.DB.prepare(`
    INSERT INTO admin_sessions (token_hash, admin_id, expires_at)
    VALUES (?, ?, ?)
  `).bind(await sha256(token), admin.id, expires).run();

  return new Response(JSON.stringify({
    success: true,
    username: admin.username,
    role: admin.role
  }), {
    headers: {
      "Content-Type": "application/json",
      "Set-Cookie": cookieHeader(token, SESSION_DAYS * 86400)
    }
  });
}

async function setupPage(env) {
  const count = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM admins"
  ).first();

  if (count.total > 0) {
    return page("Kurulum", `
      <div class="card">
        <h1>Kurulum tamamlandı</h1>
        <p>Ana yönetici hesabı zaten oluşturulmuş.</p>
        <a href="/admin">Yönetici girişine git</a>
      </div>`);
  }

  return page("Ana Yönetici Kurulumu", `
    <div class="card">
      <h1>Curezon Life</h1>
      <h2>Ana yönetici kurulumu</h2>
      <p>İlk yönetici hesabını burada oluşturun.</p>
      <form id="setupForm">
        <input name="token" type="password" placeholder="Kurulum anahtarı" required>
        <input name="username" placeholder="Yönetici kullanıcı adı" required>
        <input name="password" type="password" placeholder="Güçlü şifre (en az 12 karakter)" required>
        <button>İlk yöneticiyi oluştur</button>
      </form>
      <div id="message"></div>
    </div>
    <script>
    document.getElementById("setupForm").onsubmit=async e=>{
      e.preventDefault();
      const f=new FormData(e.target);
      const r=await fetch("/api/setup",{method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify(Object.fromEntries(f))});
      const d=await r.json();
      document.getElementById("message").textContent=
        d.success?"Hesap oluşturuldu. Yönetici girişine yönlendiriliyorsunuz.":(d.error||"Hata oluştu.");
      if(d.success)setTimeout(()=>location.href="/admin",1200);
    };
    </script>`);
}

async function createFirstAdmin(request, env) {
  const data = await request.json();

  if (!env.BOOTSTRAP_TOKEN ||
      data.token !== env.BOOTSTRAP_TOKEN) {
    return json({ error: "Kurulum anahtarı hatalı." }, 403);
  }

  const count = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM admins"
  ).first();

  if (count.total > 0) {
    return json({ error: "İlk hesap zaten oluşturulmuş." }, 409);
  }

  const username = String(data.username || "").trim().toLowerCase();
  const password = String(data.password || "");

  if (!/^[a-z0-9._-]{3,30}$/.test(username)) {
    return json({ error: "Kullanıcı adı 3-30 karakter olmalı." }, 400);
  }

  if (password.length < 12) {
    return json({ error: "Şifre en az 12 karakter olmalı." }, 400);
  }

  const hashed = await hashPassword(password);

  await env.DB.prepare(`
    INSERT INTO admins (username, password_hash, password_salt, role)
    VALUES (?, ?, ?, 'owner')
  `).bind(username, hashed.hash, hashed.salt).run();

  return json({ success: true });
}

function loginPage() {
  return page("Yönetici Girişi", `
    <div class="card">
      <h1>Curezon Life</h1>
      <h2>Yönetici Paneli</h2>
      <form id="loginForm">
        <input name="username" placeholder="Kullanıcı adı" required>
        <input name="password" type="password" placeholder="Şifre" required>
        <button>Giriş yap</button>
      </form>
      <div id="message"></div>
    </div>
    <script>
    document.getElementById("loginForm").onsubmit=async e=>{
      e.preventDefault();
      const f=new FormData(e.target);
      const r=await fetch("/api/login",{method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify(Object.fromEntries(f))});
      const d=await r.json();
      if(d.success)location.href="/admin";
      else document.getElementById("message").textContent=d.error||"Giriş başarısız.";
    };
    </script>`);
}

async function dashboard(admin) {
  const owner = admin.role === "owner";

  return page("Yönetim Paneli", `
    <div class="card">
      <div class="row">
        <div style="flex:1">
          <h1>Curezon Life Yönetim</h1>
          <small>Giriş yapan: ${admin.username} (${admin.role})</small>
        </div>
        <button class="secondary" onclick="logout()">Çıkış</button>
      </div>
    </div>

    ${owner ? `
    <div class="card">
      <h2>Yeni yönetici ekle</h2>
      <form id="adminForm">
        <input name="username" placeholder="Yeni kullanıcı adı" required>
        <input name="password" type="password" placeholder="Geçici şifre (en az 12 karakter)" required>
        <button>Yönetici oluştur</button>
      </form>
      <div id="adminMessage"></div>
    </div>
    <div class="card">
      <h2>Yöneticiler</h2>
      <div id="admins">Yükleniyor...</div>
    </div>` : `
    <div class="card">
      <h2>Yönetici hesabı</h2>
      <p>Yönetici ekleme yetkisi yalnızca ana yöneticidedir.</p>
    </div>`}

    <div class="card">
      <h2>Yönetim sistemi</h2>
      <p>Güvenli yönetici girişi aktif.</p>
      <p>Ürün ve başvuru yönetimi sonraki aşamada eklenecek.</p>
    </div>

    <script>
    async function logout(){
      await fetch("/api/logout",{method:"POST"});
      location.href="/admin";
    }

    ${owner ? `
    async function loadAdmins(){
      const r=await fetch("/api/admins");
      const d=await r.json();
      document.getElementById("admins").innerHTML=(d.admins||[])
        .map(a=>'<div class="item">'+a.username+' — '+a.role+'</div>').join("");
    }
    loadAdmins();

    document.getElementById("adminForm").onsubmit=async e=>{
      e.preventDefault();
      const f=new FormData(e.target);
      const r=await fetch("/api/admins",{method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify(Object.fromEntries(f))});
      const d=await r.json();
      document.getElementById("adminMessage").textContent=
        d.success?"Yönetici oluşturuldu.":(d.error||"İşlem başarısız.");
      if(d.success){e.target.reset();loadAdmins();}
    };
    ` : ""}
    </script>`);
}

async function handle(request, env) {
  await createTables(env.DB);

  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/admin/setup" && request.method === "GET") {
    return setupPage(env);
  }

  if (path === "/api/setup" && request.method === "POST") {
    return createFirstAdmin(request, env);
  }

  if (path === "/admin" && request.method === "GET") {
    const admin = await currentAdmin(request, env);
    return admin ? dashboard(admin) : loginPage();
  }

  if (path === "/api/login" && request.method === "POST") {
    return login(request, env);
  }

  if (path === "/api/logout" && request.method === "POST") {
    const token = getCookie(request, COOKIE_NAME);
    if (token) {
      await env.DB.prepare(
        "DELETE FROM admin_sessions WHERE token_hash = ?"
      ).bind(await sha256(token)).run();
    }

    return new Response(JSON.stringify({ success: true }), {
      headers: {
        "Content-Type": "application/json",
        "Set-Cookie": cookieHeader("", 0)
      }
    });
  }

  if (path.startsWith("/api/")) {
    const admin = await currentAdmin(request, env);
    if (!admin) {
      return json({ error: "Oturum açmanız gerekiyor." }, 401);
    }

    if (path === "/api/admins" && request.method === "GET") {
      if (admin.role !== "owner") {
        return json({ error: "Yetkiniz yok." }, 403);
      }

      const result = await env.DB.prepare(
        "SELECT id, username, role, created_at FROM admins ORDER BY id"
      ).all();

      return json({ admins: result.results });
    }

    if (path === "/api/admins" && request.method === "POST") {
      if (admin.role !== "owner") {
        return json({ error: "Yalnızca ana yönetici yönetici ekleyebilir." }, 403);
      }

      const data = await request.json();
      const username = String(data.username || "").trim().toLowerCase();
      const password = String(data.password || "");

      if (!/^[a-z0-9._-]{3,30}$/.test(username)) {
        return json({ error: "Kullanıcı adı 3-30 karakter olmalı." }, 400);
      }

      if (password.length < 12) {
        return json({ error: "Şifre en az 12 karakter olmalı." }, 400);
      }

      const hashed = await hashPassword(password);

      try {
        await env.DB.prepare(`
          INSERT INTO admins (username, password_hash, password_salt, role)
          VALUES (?, ?, ?, 'admin')
        `).bind(username, hashed.hash, hashed.salt).run();
      } catch (error) {
        return json({ error: "Bu kullanıcı adı kullanılıyor olabilir." }, 409);
      }

      return json({ success: true });
    }

    return json({ error: "Bulunamadı." }, 404);
  }

  // Gizli yapılandırma ve kaynak dosyalarının statik sunulmasını engelle.
  if (/\/(worker\.js|wrangler\.toml|README\.md)$/i.test(path)) {
    return new Response("Not found", { status: 404 });
  }

  return env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (error) {
      console.error("CUREZON HATA:", error);
      return json({ error: String(error.message || error) }, 500);
    }
  }
};
