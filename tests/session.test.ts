import { test } from "node:test";
import assert from "node:assert/strict";
import { createSessionToken, verifySessionToken } from "../src/lib/session.ts";

const SECRETO = "secreto-de-prueba-123";
const OTRO_SECRETO = "otro-secreto-distinto";

test("un token recién creado es válido", () => {
  const token = createSessionToken(SECRETO);
  assert.equal(verifySessionToken(token, SECRETO), true);
});

test("el token no vence si se verifica antes de las 24hs", () => {
  const ahora = Date.now();
  const token = createSessionToken(SECRETO, ahora);
  const justoAntesDeVencer = ahora + 24 * 60 * 60 * 1000 - 1000;
  assert.equal(verifySessionToken(token, SECRETO, justoAntesDeVencer), true);
});

test("el token vence pasadas las 24hs", () => {
  const ahora = Date.now();
  const token = createSessionToken(SECRETO, ahora);
  const despuesDeVencer = ahora + 24 * 60 * 60 * 1000 + 1000;
  assert.equal(verifySessionToken(token, SECRETO, despuesDeVencer), false);
});

test("un token firmado con otro secreto no es válido", () => {
  const token = createSessionToken(SECRETO);
  assert.equal(verifySessionToken(token, OTRO_SECRETO), false);
});

test("un token con la firma alterada no es válido", () => {
  const token = createSessionToken(SECRETO);
  const [payload] = token.split(".");
  const tokenAlterado = `${payload}.firmaInventada`;
  assert.equal(verifySessionToken(tokenAlterado, SECRETO), false);
});

test("un token con el payload alterado no es válido", () => {
  const token = createSessionToken(SECRETO);
  const [, firma] = token.split(".");
  const payloadFalso = Buffer.from(JSON.stringify({ exp: Date.now() + 999999, nonce: "x" })).toString(
    "base64url"
  );
  assert.equal(verifySessionToken(`${payloadFalso}.${firma}`, SECRETO), false);
});

test("una cadena que no tiene el formato de token no es válida", () => {
  assert.equal(verifySessionToken("cualquier-cosa", SECRETO), false);
  assert.equal(verifySessionToken("a.b.c", SECRETO), false);
  assert.equal(verifySessionToken("", SECRETO), false);
});

test("undefined (sin cookie) no es válido", () => {
  assert.equal(verifySessionToken(undefined, SECRETO), false);
});

test("dos tokens generados con el mismo secreto en el mismo instante no son idénticos (nonce)", () => {
  const ahora = Date.now();
  const token1 = createSessionToken(SECRETO, ahora);
  const token2 = createSessionToken(SECRETO, ahora);
  assert.notEqual(token1, token2);
});
