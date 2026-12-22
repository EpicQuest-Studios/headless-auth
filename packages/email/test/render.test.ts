import { describe, expect, it } from "vitest";
import { renderEmail, type EmailContent } from "../src/index.js";

const CODE = "prt_SECRETCODE0123456789abcdefghijk";

function input(overrides: Partial<EmailContent> = {}): EmailContent {
  return {
    brand: {
      name: "Acme",
      color: "#2563eb",
      logoWidth: 120,
      font: "Inter, Helvetica, Arial, sans-serif",
      button: { color: "#2563eb", textColor: "#ffffff", radius: 6 },
    },
    heading: "Reset your password",
    body: "Use the code below to choose a new password.",
    notice: "If you did not ask for this, you can ignore this email.",
    code: CODE,
    ...overrides,
  };
}

describe("renderEmail", () => {
  it("puts the code, heading, body and notice in both the text and the html", () => {
    const { text, html } = renderEmail(input());
    for (const part of [CODE, "Reset your password", "Use the code below", "ignore this email"]) {
      expect(text).toContain(part);
      expect(html).toContain(part);
    }
    expect(html.startsWith("<!doctype html>")).toBe(true);
    expect(html).toContain("Acme");
  });

  it("renders a notice without a code, a code box or a gap", () => {
    const { text, html } = renderEmail(input({ code: undefined }));
    expect(text).toContain("choose a new password.\n\nIf you did not ask");
    expect(html).not.toContain("monospace");
    expect(text + html).not.toContain("undefined");
  });

  it("escapes every value in the html and leaves the text plain", () => {
    const hostile = `<script>alert("x")</script> & 'q'`;
    const { text, html } = renderEmail(
      input({
        brand: { ...input().brand, name: hostile, footer: hostile, logoUrl: "https://cdn.example.com/logo.png" },
        heading: hostile,
        body: hostile,
        notice: hostile,
        link: { url: "https://app.example.com/auth#a=1&b=2", label: hostile },
      }),
    );
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&amp;");
    expect(html).toContain("href=\"https://app.example.com/auth#a=1&amp;b=2\"");
    expect(text).toContain(hostile);
  });

  it("starts a new paragraph at each blank line of the body", () => {
    const { html, text } = renderEmail(input({ body: "First line.\nSame paragraph.\n\nSecond paragraph." }));
    expect(html).toContain("First line.<br>Same paragraph.");
    expect(html.match(/Second paragraph\./g)).toHaveLength(1);
    expect(html.indexOf("Second paragraph.")).toBeGreaterThan(html.indexOf("Same paragraph."));
    expect(text).toContain("First line.\nSame paragraph.\n\nSecond paragraph.");
  });

  it("applies the brand colour, font, logo and footer", () => {
    const { html, text } = renderEmail(
      input({
        brand: {
          ...input().brand,
          color: "#ff8800",
          font: "'Open Sans', Arial, sans-serif",
          logoUrl: "https://cdn.example.com/logo.png",
          logoWidth: 200,
          footer: "Acme Inc.\n1 Main Street",
        },
      }),
    );
    expect(html).toContain("#ff8800");
    expect(html).toContain("&#39;Open Sans&#39;, Arial, sans-serif");
    expect(html).toContain('<img src="https://cdn.example.com/logo.png" alt="Acme" width="200"');
    expect(html).toContain("Acme Inc.<br>1 Main Street");
    expect(text).toContain("Acme Inc.\n1 Main Street");
  });

  it("shows a button only when there is a link, using the button style", () => {
    const without = renderEmail(input());
    expect(without.html).not.toContain("<a ");
    expect(without.text).not.toContain("http");

    const link = { url: "https://app.example.com/auth#type=password_reset&code=abc", label: "Reset password" };
    const { html, text } = renderEmail(
      input({
        link,
        brand: { ...input().brand, button: { color: "#111111", textColor: "#fafafa", radius: 20 } },
      }),
    );
    expect(html).toContain("background:#111111");
    expect(html).toContain("color:#fafafa");
    expect(html).toContain("border-radius:20px");
    expect(html).toContain(">Reset password</a>");
    expect(text).toContain("Reset password: https://app.example.com/auth#type=password_reset&code=abc");
  });

  it("lets code replace the button and still keeps the code in the mail", () => {
    const { html } = renderEmail(
      input({
        link: { url: "https://app.example.com/auth", label: "Go" },
        renderButton: (info) => `<a class="mine" href="${info.url}">${info.label}</a>`,
      }),
    );
    expect(html).toContain('<a class="mine" href="https://app.example.com/auth">Go</a>');
    expect(html).not.toContain("padding:12px 24px");
    expect(html).toContain(CODE);
  });

  it("refuses unsafe options instead of emitting them", () => {
    const bad: [string, Partial<EmailContent>][] = [
      ["colour", { brand: { ...input().brand, color: "red" } }],
      ["colour injection", { brand: { ...input().brand, color: "#fff;background:url(x)" } }],
      ["button colour", { brand: { ...input().brand, button: { ...input().brand.button, color: "#12" } } }],
      ["button text colour", { brand: { ...input().brand, button: { ...input().brand.button, textColor: "blue" } } }],
      ["radius high", { brand: { ...input().brand, button: { ...input().brand.button, radius: 33 } } }],
      ["radius low", { brand: { ...input().brand, button: { ...input().brand.button, radius: -1 } } }],
      ["font semicolon", { brand: { ...input().brand, font: "Arial; color:red" } }],
      ["font brace", { brand: { ...input().brand, font: "Arial}" } }],
      ["font angle", { brand: { ...input().brand, font: "Arial<" } }],
      ["font newline", { brand: { ...input().brand, font: "Arial\nx" } }],
      ["logo data", { brand: { ...input().brand, logoUrl: "data:image/png;base64,AAAA" } }],
      ["logo javascript", { brand: { ...input().brand, logoUrl: "javascript:alert(1)" } }],
      ["logo narrow", { brand: { ...input().brand, logoUrl: "https://c.example.com/l.png", logoWidth: 15 } }],
      ["logo wide", { brand: { ...input().brand, logoUrl: "https://c.example.com/l.png", logoWidth: 401 } }],
      ["name newline", { brand: { ...input().brand, name: "Acme\nBcc: x" } }],
      ["heading newline", { heading: "a\nb" }],
      ["link javascript", { link: { url: "javascript:alert(1)", label: "x" } }],
      ["link data", { link: { url: "data:text/html,x", label: "x" } }],
      ["label newline", { link: { url: "https://a.example.com", label: "a\nb" } }],
    ];
    for (const [name, override] of bad) {
      expect(() => renderEmail(input(override)), name).toThrow();
    }
  });

  it("allows plain http links and logos, which the settings layer restricts to development", () => {
    expect(() =>
      renderEmail(input({ link: { url: "http://localhost:4000/auth#code=1", label: "Go" } })),
    ).not.toThrow();
    expect(() =>
      renderEmail(input({ brand: { ...input().brand, logoUrl: "http://localhost:4000/logo.png" } })),
    ).not.toThrow();
  });

  it("always includes the code, whatever the copy says", () => {
    for (const copy of [{ body: "" }, { heading: "", body: "" }, { notice: "" }]) {
      const { text, html } = renderEmail(input(copy));
      expect(text).toContain(CODE);
      expect(html).toContain(CODE);
    }
  });
});
