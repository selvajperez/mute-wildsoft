import { test } from "node:test";
import assert from "node:assert/strict";
import { onRequest } from "../src/middleware.ts";
import { createSessionToken } from "../src/lib/session.ts";

const ADMIN_TOKEN = "token-de-prueba-123";
const SESSION_SECRET = "secreto-de-sesion-de-prueba";
const ORIGEN = "http://localhost";

function contexto(
  pathname: string,
  opciones: {
    cookie?: string;
    method?: string;
    origin?: string | null;
    host?: string;
    forwardedProto?: string;
  } = {}
) {
  const { cookie, method = "GET", origin = ORIGEN, host = "localhost", forwardedProto } = opciones;
  const headers: Record<string, string> = { host };
  if (origin !== null) headers["origin"] = origin;
  if (forwardedProto !== undefined) headers["x-forwarded-proto"] = forwardedProto;

  return {
    url: new URL(`${ORIGEN}${pathname}`),
    request: new Request(`${ORIGEN}${pathname}`, { method, headers }),
    cookies: {
      get(nombre: string) {
        if (nombre !== "mute_admin_session" || cookie === undefined) return undefined;
        return { value: cookie };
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

const envOriginal = { ADMIN_TOKEN: process.env.ADMIN_TOKEN, SESSION_SECRET: process.env.SESSION_SECRET };

function setEnv(nombre: "ADMIN_TOKEN" | "SESSION_SECRET", valor: string | undefined) {
  // OJO: asignar `undefined` a process.env lo convierte en el string
  // "undefined" (Node castea todo a string) — hay que borrar la clave para
  // simular de verdad una variable de entorno no configurada.
  if (valor === undefined) delete process.env[nombre];
  else process.env[nombre] = valor;
}

async function conEnv(
  vars: { ADMIN_TOKEN?: string; SESSION_SECRET?: string },
  fn: () => Promise<void>
) {
  setEnv("ADMIN_TOKEN", vars.ADMIN_TOKEN);
  setEnv("SESSION_SECRET", vars.SESSION_SECRET);
  try {
    await fn();
  } finally {
    setEnv("ADMIN_TOKEN", envOriginal.ADMIN_TOKEN);
    setEnv("SESSION_SECRET", envOriginal.SESSION_SECRET);
  }
}

function sesionValida() {
  return createSessionToken(SESSION_SECRET);
}

// --- /api/products: sin credenciales ---

test("POST /api/products sin cookie responde 401 y no sigue a la ruta", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(await onRequest(contexto("/api/products", { method: "POST" }), next));
    assert.equal(res.status, 401);
    assert.equal(fueLlamado(), false);
  });
});

test("DELETE /api/products sin cookie responde 401 y no sigue a la ruta", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(await onRequest(contexto("/api/products", { method: "DELETE" }), next));
    assert.equal(res.status, 401);
    assert.equal(fueLlamado(), false);
  });
});

test("PATCH /api/products/[id] sin cookie responde 401 y no sigue a la ruta", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(
      await onRequest(contexto("/api/products/MUT123456", { method: "PATCH" }), next)
    );
    assert.equal(res.status, 401);
    assert.equal(fueLlamado(), false);
  });
});

test("PATCH /api/products/[id] con cookie inválida responde 401 y no sigue a la ruta", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(
      await onRequest(
        contexto("/api/products/MUT123456", { method: "PATCH", cookie: "token-trucho" }),
        next
      )
    );
    assert.equal(res.status, 401);
    assert.equal(fueLlamado(), false);
  });
});

test("POST /api/products con sesión válida y Origin correcto sigue a la ruta", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(
      await onRequest(contexto("/api/products", { method: "POST", cookie: sesionValida() }), next)
    );
    assert.equal(fueLlamado(), true);
    assert.equal(await res.text(), "ok");
  });
});

test("una cookie con el valor de ADMIN_TOKEN (contraseña) ya no sirve como sesión", async () => {
  // La cookie ahora tiene que ser un token de sesión firmado, no la
  // contraseña en texto plano (eso es justamente lo que se corrigió).
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(
      await onRequest(contexto("/api/products", { method: "POST", cookie: ADMIN_TOKEN }), next)
    );
    assert.equal(res.status, 401);
    assert.equal(fueLlamado(), false);
  });
});

// --- /admin: sin credenciales ---

test("GET /admin sin cookie redirige a /admin/login y no sigue a la ruta", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(await onRequest(contexto("/admin"), next));
    assert.equal(res.status, 302);
    assert.equal(res.headers.get("Location"), "/admin/login");
    assert.equal(fueLlamado(), false);
  });
});

test("GET /admin con sesión válida sigue a la ruta", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    await onRequest(contexto("/admin", { cookie: sesionValida() }), next);
    assert.equal(fueLlamado(), true);
  });
});

test("GET /admin con sesión vencida redirige a /admin/login", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const haceDosDias = Date.now() - 2 * 24 * 60 * 60 * 1000;
    const tokenVencido = createSessionToken(SESSION_SECRET, haceDosDias);
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(await onRequest(contexto("/admin", { cookie: tokenVencido }), next));
    assert.equal(res.status, 302);
    assert.equal(fueLlamado(), false);
  });
});

// --- /admin/login: siempre accesible, para no bloquear el propio login ---

test("GET /admin/login sin cookie no redirige (sigue a la ruta)", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    await onRequest(contexto("/admin/login"), next);
    assert.equal(fueLlamado(), true);
  });
});

// --- Sin ADMIN_TOKEN/SESSION_SECRET configurados: fail-closed ---

test("sin SESSION_SECRET configurado, /api/products responde 401 aunque haya cookie", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET: undefined }, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(
      await onRequest(contexto("/api/products", { method: "POST", cookie: "cualquier-valor" }), next)
    );
    assert.equal(res.status, 401);
    assert.equal(fueLlamado(), false);
  });
});

// --- CSRF: el Origin tiene que matchear en métodos no seguros de rutas sensibles ---

test("POST /api/products con sesión válida pero sin header Origin responde 403", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(
      await onRequest(
        contexto("/api/products", { method: "POST", cookie: sesionValida(), origin: null }),
        next
      )
    );
    assert.equal(res.status, 403);
    assert.equal(fueLlamado(), false);
  });
});

test("POST /api/products con sesión válida pero Origin de otro sitio responde 403", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(
      await onRequest(
        contexto("/api/products", {
          method: "POST",
          cookie: sesionValida(),
          origin: "https://sitio-atacante.com",
        }),
        next
      )
    );
    assert.equal(res.status, 403);
    assert.equal(fueLlamado(), false);
  });
});

test("GET /api/products no requiere chequeo de Origin (método seguro)", async () => {
  // No hay GET en /api/products hoy, pero el middleware no debe exigir
  // Origin en métodos seguros de todas formas (GET/HEAD/OPTIONS).
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    await onRequest(contexto("/api/products", { cookie: sesionValida(), origin: null }), next);
    assert.equal(fueLlamado(), true);
  });
});

// --- CSRF: el protocolo también tiene que coincidir, no solo el host ---

test("POST en producción (x-forwarded-proto: https) con Origin https correcto sigue a la ruta", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    await onRequest(
      contexto("/api/products", {
        method: "POST",
        cookie: sesionValida(),
        origin: "https://localhost",
        forwardedProto: "https",
      }),
      next
    );
    assert.equal(fueLlamado(), true);
  });
});

test("POST en producción (x-forwarded-proto: https) con Origin http (sin cifrar) responde 403", async () => {
  // Mismo host, pero el Origin dice http mientras el request real llegó
  // por https: no debe alcanzar con que coincida el host.
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(
      await onRequest(
        contexto("/api/products", {
          method: "POST",
          cookie: sesionValida(),
          origin: "http://localhost",
          forwardedProto: "https",
        }),
        next
      )
    );
    assert.equal(res.status, 403);
    assert.equal(fueLlamado(), false);
  });
});

test("POST /api/admin/login sin Origin responde 403 antes de validar la contraseña", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(
      await onRequest(contexto("/api/admin/login", { method: "POST", origin: null }), next)
    );
    assert.equal(res.status, 403);
    assert.equal(fueLlamado(), false);
  });
});

test("POST /api/admin/login con Origin correcto sigue a la ruta (la valida el endpoint)", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    await onRequest(contexto("/api/admin/login", { method: "POST" }), next);
    assert.equal(fueLlamado(), true);
  });
});

test("POST /api/admin/logout con Origin de otro sitio responde 403", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    const res = comoResponse(
      await onRequest(
        contexto("/api/admin/logout", { method: "POST", origin: "https://sitio-atacante.com" }),
        next
      )
    );
    assert.equal(res.status, 403);
    assert.equal(fueLlamado(), false);
  });
});

test("POST /api/admin/logout con Origin correcto sigue a la ruta", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next, fueLlamado } = nextFalso();
    await onRequest(contexto("/api/admin/logout", { method: "POST" }), next);
    assert.equal(fueLlamado(), true);
  });
});

// --- Rutas no relacionadas: no se tocan ---

test("rutas públicas (catálogo, /api/pedido) no se ven afectadas", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const { next: next1, fueLlamado: llamado1 } = nextFalso();
    await onRequest(contexto("/"), next1);
    assert.equal(llamado1(), true);

    const { next: next2, fueLlamado: llamado2 } = nextFalso();
    await onRequest(contexto("/api/pedido", { method: "POST", origin: null }), next2);
    assert.equal(llamado2(), true);
  });
});
