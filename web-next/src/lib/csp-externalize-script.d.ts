declare module "../../scripts/externalize-inline-scripts.mjs" {
  export function executableInlineScripts(html: string): { kind: string }[];
  export function transformHtml(html: string): {
    html: string;
    files: Map<string, string>;
  };
  export function externalizeDirectory(
    outDir: string,
    options?: { requireBoot?: boolean },
  ): { pages: number; rewritten: number; files: number };
}
