import jwt from "jsonwebtoken";

export function requireAdmin(token: string, secret: string) {
  const payload = jwt.verify(token, secret, { algorithms: ["HS256"] }) as { role?: string };
  if (payload.role === "admin") return payload;
  throw new Error("unauthorized");
}
