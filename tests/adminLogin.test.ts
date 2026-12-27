import { test } from "node:test";
import assert from "node:assert/strict";
import { POST as login } from "../src/pages/api/admin/login.ts";
import { POST as logout } from "../src/pages/api/admin/logout.ts";
import { verifySessionToken } from "../src/lib/session.ts";

const ADMIN_TOKEN = "token-de-prueba-123";
const SESSION_SECRET = "secreto-de-sesion-de-prueba";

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

function cookieJarFalso() {
  const cookiesSeteadas: Record<string, { value: string; options: unknown }> = {};
  const cookiesBorradas: Record<string, unknown> = {};
  return {
    cookies: {
      set(nombre: string, valor: string, opciones: unknown) {
        cookiesSeteadas[nombre] = { value: valor, options: opciones };
      },
      delete(nombre: string, opciones: unknown) {
        cookiesBorradas[nombre] = opciones;
      },
      get() {
        return undefined;
      },
    },
    cookiesSeteadas,
    cookiesBorradas,
  };
}

function contextoLogin(password: unknown, cookies: ReturnType<typeof cookieJarFalso>["cookies"]) {
  return {
    request: new Request("http://localhost/api/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password }),
    }),
    cookies,
  } as any;
}

test("login con contraseña correcta devuelve 200 y setea una cookie con un token de sesión válido", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const jar = cookieJarFalso();
    const res = await login(contextoLogin(ADMIN_TOKEN, jar.cookies));
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { ok: true });

    const cookie = jar.cookiesSeteadas["mute_admin_session"];
    assert.ok(cookie, "se esperaba que se seteara la cookie de sesión");
    assert.equal(verifySessionToken(cookie.value, SESSION_SECRET), true);
    // La cookie no debe contener la contraseña en ningún lado.
    assert.notEqual(cookie.value, ADMIN_TOKEN);
    assert.ok(!cookie.value.includes(ADMIN_TOKEN));
  });
});

test("login con contraseña incorrecta devuelve 401 y no setea cookie", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET }, async () => {
    const jar = cookieJarFalso();
    const res = await login(contextoLogin("contraseña-mala", jar.cookies));
    assert.equal(res.status, 401);
    assert.equal(jar.cookiesSeteadas["mute_admin_session"], undefined);
  });
});

test("login sin SESSION_SECRET configurado devuelve 401 aunque la contraseña sea correcta (fail-closed)", async () => {
  await conEnv({ ADMIN_TOKEN, SESSION_SECRET: undefined }, async () => {
    const jar = cookieJarFalso();
    const res = await login(contextoLogin(ADMIN_TOKEN, jar.cookies));
    assert.equal(res.status, 401);
    assert.equal(jar.cookiesSeteadas["mute_admin_session"], undefined);
  });
});

test("logout devuelve 200 y borra la cookie de sesión", async () => {
  const jar = cookieJarFalso();
  const res = await logout({ cookies: jar.cookies } as any);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });
  assert.ok("mute_admin_session" in jar.cookiesBorradas);
});
