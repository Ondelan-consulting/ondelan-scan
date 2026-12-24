export async function load(getUser: () => Promise<{ id: string }>) {
  const user = await getUser();
  return { id: user.id };
}
