import type { APIRoute } from "astro";
import { timingSafeEqual } from "node:crypto";
import { createSessionToken } from "../../../lib/session";

export const prerender = false;

const COOKIE_SESION = "mute_admin_session";
const DURACION_COOKIE_SEGUNDOS = 60 * 60 * 24; // 24 horas, igual que el token de sesión

function contrasenaValida(recibida: string, esperada: string): boolean {
  const a = Buffer.from(recibida);
  const b = Buffer.from(esperada);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

// JSON en vez de application/x-www-form-urlencoded a propósito: Astro
// rechaza con 403 ("Cross-site POST form submissions are forbidden") los
// POST con content-type de formulario cuando el Origin no matchea
// exactamente la URL (pasa en los preview deployments de Vercel). JSON
// no entra en esa verificación (la protección CSRF explícita contra este
// endpoint vive en src/middleware.ts).
export const POST: APIRoute = async ({ request, cookies }) => {
  const adminToken = process.env.ADMIN_TOKEN;
  const sessionSecret = process.env.SESSION_SECRET;

  let password: unknown;
  try {
    const body = await request.json();
    password = (body as Record<string, unknown>)?.password;
  } catch {
    password = undefined;
  }

  const credencialesOk =
    typeof password === "string" &&
    Boolean(adminToken) &&
    Boolean(sessionSecret) &&
    contrasenaValida(password, adminToken!);

  if (!credencialesOk) {
    return new Response(JSON.stringify({ error: "Contraseña incorrecta" }), {
      status: 401,
      headers: { "Content-Type": "application/json" },
    });
  }

  cookies.set(COOKIE_SESION, createSessionToken(sessionSecret!), {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: DURACION_COOKIE_SEGUNDOS,
  });

  return new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
};
