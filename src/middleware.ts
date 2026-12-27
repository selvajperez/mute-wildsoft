import type { MiddlewareHandler } from "astro";
import { verifySessionToken } from "./lib/session";

// Protege /admin y /api/products* (ver mute_mapa_capas_y_seguridad.pdf):
// sin esto, cualquiera que conozca la URL puede crear, editar o borrar
// productos de la planilla sin autenticarse.

const COOKIE_SESION = "mute_admin_session";
const RUTA_LOGIN = "/admin/login";
const METODOS_SEGUROS = new Set(["GET", "HEAD", "OPTIONS"]);

function esRutaLogin(pathname: string): boolean {
  return pathname === RUTA_LOGIN;
}

function esRutaAdmin(pathname: string): boolean {
  return pathname === "/admin" || pathname.startsWith("/admin/");
}

function esRutaApiProducts(pathname: string): boolean {
  return pathname === "/api/products" || pathname.startsWith("/api/products/");
}

function esRutaAuthApi(pathname: string): boolean {
  return pathname === "/api/admin/login" || pathname === "/api/admin/logout";
}

// CSRF explícito: para cualquier método no seguro contra una ruta sensible,
// el Origin del request tiene que corresponder exactamente al origen de
// confianza (protocolo + host) por el que llegó el request. No alcanza con
// la protección automática de Astro (security.checkOrigin): esa solo cubre
// application/x-www-form-urlencoded, multipart/form-data y text/plain —
// todos nuestros endpoints usan JSON, así que quedan afuera de esa
// verificación y necesitan esta explícita.
//
// Importante: comparamos contra el header Host del propio request (y el
// protocolo real vía x-forwarded-proto), NO contra `context.url.origin`.
// Astro arma `context.url` ignorando el Host real (cae a "localhost" sin
// puerto) salvo que se declare explícitamente `security.allowedDomains` en
// astro.config.mjs — como no lo configuramos, comparar contra `url.origin`
// rechazaría absolutamente todo el tráfico real en Vercel (donde el
// dominio nunca es "localhost"). Comparar Origin vs. Host es además el
// enfoque estándar para este chequeo.
//
// El chequeo de protocolo evita que un Origin con http (inseguro) pase
// como válido contra un sitio que se sirve en https — en producción, Vercel
// siempre manda x-forwarded-proto: https; en desarrollo local, al no venir
// ese header, se asume http (que es justamente lo que se usa en local).
function protocoloEsperado(request: Request): string {
  return request.headers.get("x-forwarded-proto") ?? "http";
}

function origenValido(request: Request): boolean {
  const origin = request.headers.get("origin");
  const host = request.headers.get("host");
  if (!origin || !host) return false;
  try {
    const origenUrl = new URL(origin);
    return origenUrl.host === host && origenUrl.protocol === `${protocoloEsperado(request)}:`;
  } catch {
    return false;
  }
}

function jsonResponse(body: Record<string, unknown>, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

export const onRequest: MiddlewareHandler = async (context, next) => {
  const { pathname } = context.url;
  const { request } = context;

  if (esRutaLogin(pathname)) {
    return next();
  }

  const esRutaSensible = esRutaApiProducts(pathname) || esRutaAuthApi(pathname);
  if (esRutaSensible && !METODOS_SEGUROS.has(request.method)) {
    if (!origenValido(request)) {
      return jsonResponse({ error: "Origen no permitido" }, 403);
    }
  }

  const protegeApi = esRutaApiProducts(pathname);
  const protegeAdmin = esRutaAdmin(pathname);

  if (!protegeApi && !protegeAdmin) {
    return next();
  }

  const sessionSecret = process.env.SESSION_SECRET;
  const sesion = context.cookies.get(COOKIE_SESION)?.value;

  if (sessionSecret && verifySessionToken(sesion, sessionSecret)) {
    return next();
  }

  if (protegeApi) {
    return jsonResponse({ error: "No autorizado" }, 401);
  }

  return context.redirect(RUTA_LOGIN);
};
