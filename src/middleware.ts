import type { MiddlewareHandler } from "astro";
import { timingSafeEqual } from "node:crypto";

// Protege /admin y /api/products* (ver mute_mapa_capas_y_seguridad.pdf):
// sin esto, cualquiera que conozca la URL puede crear, editar o borrar
// productos de la planilla sin autenticarse.

const COOKIE_SESION = "mute_admin_session";
const RUTA_LOGIN = "/admin/login";

function esRutaLogin(pathname: string): boolean {
  return pathname === RUTA_LOGIN;
}

function esRutaAdmin(pathname: string): boolean {
  return pathname === "/admin" || pathname.startsWith("/admin/");
}

function esRutaApiProducts(pathname: string): boolean {
  return pathname === "/api/products" || pathname.startsWith("/api/products/");
}

function tokenValido(valor: string | undefined, esperado: string): boolean {
  if (!valor) return false;
  const a = Buffer.from(valor);
  const b = Buffer.from(esperado);
  // timingSafeEqual exige buffers del mismo largo; si difieren, ya sabemos
  // que no matchea (comparar igual contra sí mismo no filtra nada real).
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export const onRequest: MiddlewareHandler = async (context, next) => {
  const { pathname } = context.url;

  if (esRutaLogin(pathname)) {
    return next();
  }

  const protegeApi = esRutaApiProducts(pathname);
  const protegeAdmin = esRutaAdmin(pathname);

  if (!protegeApi && !protegeAdmin) {
    return next();
  }

  const adminToken = process.env.ADMIN_TOKEN;
  const sesion = context.cookies.get(COOKIE_SESION)?.value;

  if (adminToken && tokenValido(sesion, adminToken)) {
    return next();
  }

  if (protegeApi) {
    return new Response(JSON.stringify({ error: "No autorizado" }), {
      status: 401,
      headers: { "Content-Type": "application/json" },
    });
  }

  return context.redirect(RUTA_LOGIN);
};
