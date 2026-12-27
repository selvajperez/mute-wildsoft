import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

// Tokens de sesión firmados (HMAC-SHA256), sin estado en el servidor: todo
// lo necesario para validar (vencimiento + firma) viaja en el propio token.
// No dependen de ADMIN_TOKEN (la contraseña) ni de ningún almacenamiento
// externo — funcionan igual sin importar qué instancia de Vercel atienda
// el request. A cambio, el "logout" es blando: borra la cookie de este
// navegador, pero un token ya emitido sigue siendo válido hasta vencer si
// alguien tiene una copia (no hay forma de revocarlo al instante sin un
// almacén compartido). Aceptable para un panel de admin de un solo usuario.

const DURACION_SESION_MS = 24 * 60 * 60 * 1000; // 24 horas

interface SessionPayload {
  exp: number; // epoch ms de vencimiento
  nonce: string;
}

function base64UrlEncode(texto: string): string {
  return Buffer.from(texto, "utf8").toString("base64url");
}

function base64UrlDecode(texto: string): string {
  return Buffer.from(texto, "base64url").toString("utf8");
}

function firmar(payloadB64: string, secreto: string): string {
  return createHmac("sha256", secreto).update(payloadB64).digest("base64url");
}

export function createSessionToken(secreto: string, ahora: number = Date.now()): string {
  const payload: SessionPayload = {
    exp: ahora + DURACION_SESION_MS,
    nonce: randomBytes(16).toString("hex"),
  };
  const payloadB64 = base64UrlEncode(JSON.stringify(payload));
  return `${payloadB64}.${firmar(payloadB64, secreto)}`;
}

export function verifySessionToken(
  token: string | undefined,
  secreto: string,
  ahora: number = Date.now()
): boolean {
  if (!token) return false;

  const partes = token.split(".");
  if (partes.length !== 2) return false;
  const [payloadB64, firmaRecibida] = partes;

  const firmaEsperada = firmar(payloadB64, secreto);
  const a = Buffer.from(firmaRecibida);
  const b = Buffer.from(firmaEsperada);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return false;

  let payload: SessionPayload;
  try {
    payload = JSON.parse(base64UrlDecode(payloadB64));
  } catch {
    return false;
  }

  return typeof payload.exp === "number" && payload.exp > ahora;
}
