import { test } from "node:test";
import assert from "node:assert/strict";
import { onRequest } from "../src/middleware.ts";

const ADMIN_TOKEN = "token-de-prueba-123";

function contexto(pathname: string, cookieValor?: string, method = "GET") {
  return {
    url: new URL(`http://localhost${pathname}`),
    request: new Request(`http://localhost${pathname}`, { method }),
    cookies: {
      get(nombre: string) {
        if (nombre !== "mute_admin_session" || cookieValor === undefined) return undefined;
        return { value: cookieValor };
      },
      set() {},
    },
    redirect(path: string, status = 302) {
      return new Response(null, { status, headers: { Location: path } });
    },
  } as any;
}

function nextFalso() {
  let llamado = false;
  const next = async () => {
    llamado = true;
    return new Response("ok");
  };
  return { next, fueLlamado: () => llamado };
}

function comoResponse(valor: Response | void): Response {
  assert.ok(valor instanceof Response, "se esperaba una Response");
  return valor as Response;
}

const envOriginal = process.env.ADMIN_TOKEN;

async function conAdminToken(valor: string | undefined, fn: () => Promise<void>) {
  process.env.ADMIN_TOKEN = valor;
  try {
    await fn();
  } finally {
    process.env.ADMIN_TOKEN = envOriginal;
  }
}

// --- /api/products: sin credenciales ---

test("POST /api/products sin cookie responde 401 y no sigue a la ruta", async () => {
  await conAdminToken(ADMIN_TOKEN, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(await onRequest(contexto("/api/products", undefined, "POST"), next));
    assert.equal(res.status, 401);
    assert.equal(fueLlamado(), false);
  });
});

test("DELETE /api/products sin cookie responde 401 y no sigue a la ruta", async () => {
  await conAdminToken(ADMIN_TOKEN, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(await onRequest(contexto("/api/products", undefined, "DELETE"), next));
    assert.equal(res.status, 401);
    assert.equal(fueLlamado(), false);
  });
});

test("PATCH /api/products/[id] sin cookie responde 401 y no sigue a la ruta", async () => {
  await conAdminToken(ADMIN_TOKEN, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(await onRequest(contexto("/api/products/MUT123456", undefined, "PATCH"), next));
    assert.equal(res.status, 401);
    assert.equal(fueLlamado(), false);
  });
});

test("PATCH /api/products/[id] con cookie inválida responde 401 y no sigue a la ruta", async () => {
  await conAdminToken(ADMIN_TOKEN, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(
      await onRequest(contexto("/api/products/MUT123456", "token-incorrecto", "PATCH"), next)
    );
    assert.equal(res.status, 401);
    assert.equal(fueLlamado(), false);
  });
});

test("POST /api/products con cookie válida sigue a la ruta (no la bloquea)", async () => {
  await conAdminToken(ADMIN_TOKEN, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(await onRequest(contexto("/api/products", ADMIN_TOKEN, "POST"), next));
    assert.equal(fueLlamado(), true);
    assert.equal(await res.text(), "ok");
  });
});

// --- /admin: sin credenciales ---

test("GET /admin sin cookie redirige a /admin/login y no sigue a la ruta", async () => {
  await conAdminToken(ADMIN_TOKEN, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(await onRequest(contexto("/admin"), next));
    assert.equal(res.status, 302);
    assert.equal(res.headers.get("Location"), "/admin/login");
    assert.equal(fueLlamado(), false);
  });
});

test("GET /admin con cookie válida sigue a la ruta", async () => {
  await conAdminToken(ADMIN_TOKEN, async () => {
    const { next, fueLlamado } = nextFalso();
    await onRequest(contexto("/admin", ADMIN_TOKEN), next);
    assert.equal(fueLlamado(), true);
  });
});

// --- /admin/login: siempre accesible, para no bloquear el propio login ---

test("GET /admin/login sin cookie no redirige (sigue a la ruta)", async () => {
  await conAdminToken(ADMIN_TOKEN, async () => {
    const { next, fueLlamado } = nextFalso();
    await onRequest(contexto("/admin/login"), next);
    assert.equal(fueLlamado(), true);
  });
});

// --- Sin ADMIN_TOKEN configurado: denegar todo lo protegido (fail-closed) ---

test("sin ADMIN_TOKEN configurado, /api/products responde 401 aunque haya cookie", async () => {
  await conAdminToken(undefined, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(await onRequest(contexto("/api/products", "cualquier-valor", "POST"), next));
    assert.equal(res.status, 401);
    assert.equal(fueLlamado(), false);
  });
});

// --- Rutas no relacionadas: no se tocan ---

test("rutas públicas (catálogo, /api/pedido) no se ven afectadas", async () => {
  await conAdminToken(ADMIN_TOKEN, async () => {
    const { next: next1, fueLlamado: llamado1 } = nextFalso();
    await onRequest(contexto("/"), next1);
    assert.equal(llamado1(), true);

    const { next: next2, fueLlamado: llamado2 } = nextFalso();
    await onRequest(contexto("/api/pedido", undefined, "POST"), next2);
    assert.equal(llamado2(), true);
  });
});
