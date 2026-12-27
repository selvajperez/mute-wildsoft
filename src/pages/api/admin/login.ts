import type { APIRoute } from "astro";

export const prerender = false;

const COOKIE_SESION = "mute_admin_session";

export const POST: APIRoute = async ({ request, cookies, redirect }) => {
  const adminToken = process.env.ADMIN_TOKEN;

  let password: FormDataEntryValue | null = null;
  try {
    const form = await request.formData();
    password = form.get("password");
  } catch {
    // body inválido: tratado igual que contraseña incorrecta, abajo.
  }

  if (!adminToken || typeof password !== "string" || password !== adminToken) {
    return redirect("/admin/login?error=1");
  }

  cookies.set(COOKIE_SESION, adminToken, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: 60 * 60 * 24 * 7, // 7 días
  });

  return redirect("/admin");
};
