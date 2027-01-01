/* All drawings of data/drawings.svg in one picture, to look at: node drawings.mjs PICTURE.png [folder of the global node modules]
   Left as the page shows them, right small and in the dark look. */
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
const [out, modules] = process.argv.slice(2);
const { chromium } = createRequire(modules ? `${modules}/` : import.meta.url)("playwright");
const svg = readFileSync(new URL("../../data/drawings.svg", import.meta.url), "utf8");
const names = [...svg.matchAll(/id="do-([a-z_]+)"/g)].map((m) => m[1]);
const cells = (w) => names.map((n) => `<figure><svg width="${w}" height="${w * 0.75}"><use href="#do-${n}"/></svg><figcaption>${n}</figcaption></figure>`).join("");
const browser = await chromium.launch(), page = await browser.newPage({ viewport: { width: 1260, height: 800 } });
await page.setContent(`<style>body{margin:0;font:14px sans-serif}section{display:grid;grid-template-columns:repeat(6,1fr);gap:22px 10px;padding:20px;color:#17264a;background:#eef6f7}
  figure{margin:0;text-align:center}figcaption{opacity:.7;margin-top:4px}.dark{color:#eaf2ff;background:#101a33;grid-template-columns:repeat(9,1fr)}</style>
  <svg width="0" height="0" style="position:absolute">${svg}</svg><section>${cells(180)}</section><section class="dark">${cells(100)}</section>`);
await page.screenshot({ path: out, fullPage: true });
await browser.close();
console.log(`${names.length} drawings`);
