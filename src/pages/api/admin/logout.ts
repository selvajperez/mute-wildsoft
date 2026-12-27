import type { APIRoute } from "astro";

export const prerender = false;

const COOKIE_SESION = "mute_admin_session";

// Logout "blando": borra la cookie de este navegador. No invalida el token
// en sí (es autoverificable, sin estado en el servidor) — si alguien ya
// tiene una copia, sigue siendo válido hasta que venza (ver src/lib/session.ts).
export const POST: APIRoute = async ({ cookies }) => {
  cookies.delete(COOKIE_SESION, { path: "/" });

  return new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
};
