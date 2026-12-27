import type { APIRoute } from "astro";

export const prerender = false;

const COOKIE_SESION = "mute_admin_session";

// JSON en vez de application/x-www-form-urlencoded a propósito: Astro
// rechaza con 403 ("Cross-site POST form submissions are forbidden") los
// POST con content-type de formulario cuando el Origin no matchea
// exactamente la URL (pasa en los preview deployments de Vercel). JSON
// no entra en esa verificación.
export const POST: APIRoute = async ({ request, cookies }) => {
  const adminToken = process.env.ADMIN_TOKEN;

  let password: unknown;
  try {
    const body = await request.json();
    password = (body as Record<string, unknown>)?.password;
  } catch {
    password = undefined;
  }

  if (!adminToken || typeof password !== "string" || password !== adminToken) {
    return new Response(JSON.stringify({ error: "Contraseña incorrecta" }), {
      status: 401,
      headers: { "Content-Type": "application/json" },
    });
  }

  cookies.set(COOKIE_SESION, adminToken, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: 60 * 60 * 24 * 7, // 7 días
  });

  return new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
};
