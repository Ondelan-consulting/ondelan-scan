Deno.serve(async (_req) => {
  const users = [{ id: "1", email: "a@example.com" }];
  return new Response(JSON.stringify(users));
});
