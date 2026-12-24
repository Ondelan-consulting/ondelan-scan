export function isAdmin(user: { user_metadata: { role: string } }) {
  return user.user_metadata.role === "admin";
}
