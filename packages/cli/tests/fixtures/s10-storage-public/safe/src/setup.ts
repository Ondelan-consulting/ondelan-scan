export async function ensureUploads(storage: {
  createBucket: (name: string, opts: { public: boolean }) => Promise<void>;
}) {
  await storage.createBucket("uploads", { public: false });
}
