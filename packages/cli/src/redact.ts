const SECRETISH =
  /\b(sk_(?:live|test)_|rk_(?:live|test)_|whsec_|sk-ant-|sk-proj-|sk-[A-Za-z0-9]|gsk_|AIza|sb_secret_|postgres(?:ql)?:\/\/|eyJ[A-Za-z0-9_-]{10,})[^\s"'`]+/g;

/** Keep the first 6 characters, replace the rest. */
export function redactSecret(value: string): string {
  if (!value) return "";
  if (value.length <= 6) return "****";
  return `${value.slice(0, 6)}…`;
}

export function redactConnectionString(value: string): string {
  try {
    const withProto = value.includes("://") ? value : `postgres://${value}`;
    const u = new URL(withProto);
    const host = u.hostname ? redactSecret(u.hostname) : "";
    const user = u.username ? redactSecret(u.username) : "";
    return `${u.protocol}//${user}@${host}/…`;
  } catch {
    return redactSecret(value);
  }
}

export function redactText(text: string): string {
  return text.replace(SECRETISH, (m) => redactSecret(m));
}

export function looksLikeSecret(value: string): boolean {
  SECRETISH.lastIndex = 0;
  return SECRETISH.test(value);
}
