import { readFileSync } from "node:fs";
import { join } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";

const boot = readFileSync(join(process.cwd(), "public/appearance-boot.js"), "utf8");

function installStorage() {
  const store = new Map<string, string>();
  Object.defineProperty(window, "localStorage", {
    configurable: true,
    value: {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => void store.set(key, String(value)),
      removeItem: (key: string) => void store.delete(key),
      clear: () => store.clear(),
    },
  });
}

describe("appearance-boot", () => {
  beforeEach(() => {
    installStorage();
    document.documentElement.className = "dark";
    document.documentElement.lang = "en";
    delete document.documentElement.dataset.theme;
  });

  it("applies the saved theme and locale before the app bundle", () => {
    localStorage.setItem("apex.theme", "light");
    localStorage.setItem("shapoclyack.locale", "ru");
    window.eval(boot);
    expect(document.documentElement.classList.contains("light")).toBe(true);
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(document.documentElement.lang).toBe("ru");
    expect(document.documentElement.style.colorScheme).toBe("light");
  });
});
