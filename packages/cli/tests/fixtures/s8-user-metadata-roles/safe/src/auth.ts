export function isAdmin(user: { app_metadata: { role: string } }) {
  return user.app_metadata.role === "admin";
}
