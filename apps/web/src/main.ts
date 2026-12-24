const btn = document.querySelector<HTMLButtonElement>("[data-copy]");
const cmd = document.querySelector<HTMLElement>("[data-cmd]")?.textContent?.trim() ?? "npx ondelan-scan";

btn?.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(cmd);
    btn.textContent = "Copied";
    window.setTimeout(() => {
      btn.textContent = "Copy";
    }, 1600);
  } catch {
    btn.textContent = "Select and copy";
  }
});
