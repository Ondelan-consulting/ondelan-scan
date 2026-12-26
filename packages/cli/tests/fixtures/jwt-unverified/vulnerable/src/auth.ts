import jwt from "jsonwebtoken";

export function requireAdmin(token: string) {
  const payload = jwt.decode(token) as { role?: string; isAdmin?: boolean };
  if (payload?.role === "admin" || payload?.isAdmin) return payload;
  throw new Error("unauthorized");
}
