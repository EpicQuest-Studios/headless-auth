/**
 * The one email layout headless-auth uses: brand, heading, text, an optional one-time code, an
 * optional button and a closing line. Pure string building with no dependency, so it also runs in older Node
 * projects. Every caller-supplied value is escaped, and options that could break out of an HTML
 * attribute or a style declaration are refused rather than cleaned up.
 */

export interface ButtonStyle {
  /** `#rrggbb` */
  color: string;
  /** `#rrggbb` */
  textColor: string;
  /** Corner radius in pixels, 0 to 32. */
  radius: number;
}

export interface BrandOptions {
  name: string;
  /** `#rrggbb`; accents. */
  color: string;
  /** Public image URL (https; plain http only for local development). */
  logoUrl?: string | undefined;
  /** Pixels, 16 to 400. */
  logoWidth: number;
  /** A CSS font stack: letters, digits, spaces, commas, hyphens and quotes only. */
  font: string;
  /** Plain text under the message; line breaks are kept. */
  footer?: string | undefined;
  button: ButtonStyle;
}

export interface ButtonInfo {
  url: string;
  label: string;
  style: ButtonStyle;
  font: string;
}

export interface EmailContent {
  brand: BrandOptions;
  /** Plain text, one line. */
  heading: string;
  /** Plain text; a blank line starts a new paragraph. */
  body: string;
  /** Plain text under the code, for example "ignore this if you did not ask". */
  notice: string;
  /** The one-time code. Rendered whenever it is set, whatever the copy says. Notices have none. */
  code?: string | undefined;
  link?: { url: string; label: string } | undefined;
  /**
   * Replaces the built-in button. Its return value is inserted as is, so it is trusted code, not
   * configuration. The code itself is placed outside it and cannot be removed.
   */
  renderButton?: ((info: ButtonInfo) => string) | undefined;
}

const COLOR = /^#[0-9a-fA-F]{6}$/;
const FONT = /^[A-Za-z0-9 ,'"-]{1,200}$/;
const LINE_BREAK = /[\r\n]/;

const escapeHtml = (value: string): string =>
  value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");

const withBreaks = (value: string): string => escapeHtml(value).replace(/\r?\n/g, "<br>");

function parseUrl(value: string, what: string, protocols: string[]): string {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`${what} is not a valid URL`);
  }
  if (!protocols.includes(parsed.protocol)) {
    throw new Error(`${what} must use ${protocols.map((p) => p.replace(":", "")).join(" or ")}`);
  }
  return value;
}

function validate(input: EmailContent): void {
  const { brand } = input;
  if (!brand.name || LINE_BREAK.test(brand.name)) throw new Error("brand name must be one non-empty line");
  if (!COLOR.test(brand.color)) throw new Error("brand colour must be #rrggbb");
  if (!COLOR.test(brand.button.color)) throw new Error("button colour must be #rrggbb");
  if (!COLOR.test(brand.button.textColor)) throw new Error("button text colour must be #rrggbb");
  if (!Number.isInteger(brand.button.radius) || brand.button.radius < 0 || brand.button.radius > 32) {
    throw new Error("button radius must be a whole number from 0 to 32");
  }
  if (!FONT.test(brand.font)) {
    throw new Error("font may only contain letters, digits, spaces, commas, hyphens and quotes");
  }
  if (brand.logoUrl !== undefined) {
    parseUrl(brand.logoUrl, "logo URL", ["https:", "http:"]);
    if (!Number.isInteger(brand.logoWidth) || brand.logoWidth < 16 || brand.logoWidth > 400) {
      throw new Error("logo width must be a whole number from 16 to 400");
    }
  }
  if (LINE_BREAK.test(input.heading)) throw new Error("heading must be one line");
  if (input.link) {
    parseUrl(input.link.url, "link URL", ["https:", "http:"]);
    if (LINE_BREAK.test(input.link.label)) throw new Error("button label must be one line");
  }
}

const paragraphs = (value: string): string[] =>
  value
    .split(/\r?\n[ \t]*\r?\n/)
    .map((part) => part.trim())
    .filter((part) => part.length > 0);

export function renderEmail(input: EmailContent): { text: string; html: string } {
  validate(input);
  const { brand, link } = input;
  const font = escapeHtml(brand.font);
  const style = brand.button;

  const buttonHtml = link
    ? input.renderButton
      ? input.renderButton({ url: link.url, label: link.label, style, font: brand.font })
      : `<a href="${escapeHtml(link.url)}" style="display:inline-block;background:${style.color};color:${style.textColor};` +
        `border-radius:${style.radius}px;padding:12px 24px;font-family:${font};font-size:16px;` +
        `font-weight:600;text-decoration:none">${escapeHtml(link.label)}</a>`
    : "";

  const brandHtml = brand.logoUrl
    ? `<img src="${escapeHtml(brand.logoUrl)}" alt="${escapeHtml(brand.name)}" width="${brand.logoWidth}" ` +
      `style="display:block;border:0;height:auto;max-width:100%">`
    : `<div style="font-size:20px;font-weight:700;color:${brand.color}">${escapeHtml(brand.name)}</div>`;

  const bodyHtml = paragraphs(input.body)
    .map((p) => `<p style="margin:0 0 16px;font-size:16px;line-height:24px;color:#27272a">${withBreaks(p)}</p>`)
    .join("");

  const html =
    `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">` +
    `<title>${escapeHtml(brand.name)}</title></head>` +
    `<body style="margin:0;padding:24px;background:#f4f4f5;font-family:${font}">` +
    `<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center">` +
    `<table role="presentation" width="480" cellpadding="0" cellspacing="0" ` +
    `style="max-width:480px;width:100%;background:#ffffff;border-radius:8px;border-top:4px solid ${brand.color}">` +
    `<tr><td style="padding:32px">` +
    `<div style="margin:0 0 24px">${brandHtml}</div>` +
    (input.heading
      ? `<h1 style="margin:0 0 16px;font-size:22px;line-height:28px;color:#18181b">${escapeHtml(input.heading)}</h1>`
      : "") +
    bodyHtml +
    (input.code
      ? `<div style="margin:8px 0 24px;padding:16px;background:#f4f4f5;border-radius:6px;text-align:center;` +
        `font-family:ui-monospace,Menlo,Consolas,monospace;font-size:18px;letter-spacing:1px;color:#18181b;` +
        `word-break:break-all">${escapeHtml(input.code)}</div>`
      : "") +
    (buttonHtml ? `<div style="margin:0 0 24px;text-align:center">${buttonHtml}</div>` : "") +
    (input.notice
      ? `<p style="margin:0;font-size:14px;line-height:20px;color:#52525b">${withBreaks(input.notice)}</p>`
      : "") +
    (brand.footer
      ? `<p style="margin:24px 0 0;font-size:12px;line-height:18px;color:#71717a">${withBreaks(brand.footer)}</p>`
      : "") +
    `</td></tr></table></td></tr></table></body></html>`;

  const text = [
    brand.name,
    input.heading,
    paragraphs(input.body).join("\n\n"),
    input.code ?? "",
    link ? `${link.label}: ${link.url}` : "",
    input.notice,
    brand.footer ?? "",
  ]
    .filter((part) => part.length > 0)
    .join("\n\n")
    .concat("\n");

  return { text, html };
}
