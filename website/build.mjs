import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { messages } from "./messages.mjs";

const destination = process.argv[2];
if (process.argv.length !== 3 || !destination) {
  throw new Error("Usage: node website/build.mjs OUTPUT_DIRECTORY");
}

const source = dirname(fileURLToPath(import.meta.url));
const output = resolve(destination);
if (output === source) {
  throw new Error("Choose an output directory separate from the website source");
}
const site = "https://monario.org";
const template = await readFile(resolve(source, "index.html"), "utf8");
const localePath = (language) => language === "en" ? "/" : `/${language.toLowerCase()}/`;
const escapeHtml = (text) => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;")
  .replaceAll(">", "&gt;").replaceAll('"', "&quot;");
const options = [...template.matchAll(/<option value="([^"]+)">([^<]+)<\/option>/g)];
const languages = options.map(([, language]) => language);
if (new Set(languages).size !== languages.length ||
    languages.length !== Object.keys(messages).length ||
    languages.some((language) => !Object.hasOwn(messages, language))) {
  throw new Error("The language selector and translations must match");
}

const alternateLinks = languages.map((language) =>
  `<link rel="alternate" hreflang="${language}" href="${site}${localePath(language)}">`);
alternateLinks.push(`<link rel="alternate" hreflang="x-default" href="${site}/">`);

async function write(relative, contents) {
  const file = resolve(output, relative);
  await mkdir(dirname(file), { recursive: true });
  await writeFile(file, contents, "utf8");
}

for (const language of languages) {
  const copy = messages[language];
  const path = localePath(language);
  const canonical = site + path;
  const date = new Intl.DateTimeFormat(language === "en" ? "en-GB" : language, {
    day: "numeric", month: "long", year: "numeric", timeZone: "UTC"
  }).format(new Date("2027-01-03T00:00:00Z"));
  function translate(key) {
    if (typeof copy[key] !== "string" || copy[key].length === 0) {
      throw new Error(`Missing ${key} in ${language}`);
    }
    return escapeHtml(copy[key]);
  }
  const title = translate("pageTitle");
  const description = translate("metaDescription");
  const socialImage = site + "/assets/monario-mark.png";
  const metadata = [
    `<link rel="canonical" href="${canonical}">`,
    ...alternateLinks,
    '<meta property="og:type" content="website">',
    '<meta property="og:site_name" content="Monario">',
    `<meta property="og:url" content="${canonical}">`,
    `<meta property="og:title" content="${title}">`,
    `<meta property="og:description" content="${description}">`,
    `<meta property="og:image" content="${socialImage}">`,
    `<meta property="og:image:alt" content="${translate("logoAlt")}">`,
    '<meta name="twitter:card" content="summary">'
  ].join("\n  ");
  const links = options.map(([, code, label]) =>
    `<a lang="${code}" hreflang="${code}" href="${localePath(code)}"${code === language ? ' aria-current="page"' : ""}>${label}</a>`
  ).join(" · ");
  const page = template
    .replace(/<html[^>]*>/, `<html lang="${language}" dir="${language === "ar" ? "rtl" : "ltr"}">`)
    .replace(/<title>[^<]*<\/title>/, () => `<title>${title}</title>`)
    .replace(/(<meta name="description" content=")[^"]*/, (_, prefix) => prefix + description)
    .replace("<!-- LOCALIZED_METADATA -->", () => metadata)
    .replace(/( aria-label=")[^"]*(" data-i18n-aria="([^"]+)")/g, (_, prefix, suffix, key) => prefix + translate(key) + suffix)
    .replace(/( alt=")[^"]*(" data-i18n-alt="([^"]+)")/g, (_, prefix, suffix, key) => prefix + translate(key) + suffix)
    .replace(/(data-i18n="([^"]+)">)[^<]*/g, (_, prefix, key) => prefix + translate(key))
    .replace(/(data-launch-date>)[^<]*/g, (_, prefix) => prefix + escapeHtml(date))
    .replace(/<option value="([^"]+)">/g, (_, code) =>
      `<option value="${localePath(code)}"${code === language ? " selected" : ""}>`)
    .replace("<!-- LANGUAGE_LINKS -->", () =>
      `<noscript><nav class="wrap nav" aria-label="${translate("languageLabel")}">${links}</nav></noscript>`);
  await write(path.slice(1) + "index.html", page);
}

await write("robots.txt", `User-agent: *\nAllow: /\nSitemap: ${site}/sitemap.xml\n`);
const sitemapEntries = languages.map((language) => `  <url><loc>${site}${localePath(language)}</loc></url>`);
await write("sitemap.xml", [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
  ...sitemapEntries,
  "</urlset>",
  ""
].join("\n"));
await mkdir(resolve(output, "assets"), { recursive: true });
await mkdir(resolve(output, "testnet"), { recursive: true });
await Promise.all(["assets/monario-mark.png", "assets/testnet-v1.js", "default.conf", "language.js"].map((file) =>
  copyFile(resolve(source, file), resolve(output, file))));
await copyFile(resolve(source, "../launch/testnet/peers.json"), resolve(output, "testnet/peers.json"));
