import jwt from "jsonwebtoken";

export function accept(token: string, secret: string) {
  return jwt.verify(token, secret, { algorithms: ["none"] });
}
