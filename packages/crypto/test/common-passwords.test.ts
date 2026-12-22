import { describe, expect, it } from "vitest";
import { isCommonPassword } from "../src/index.js";

describe("isCommonPassword", () => {
  it.each([
    "password1234",
    "Password123!",
    "P@ssw0rd1234",
    "passwordpassword",
    "1234password!",
    "123456789012",
    "098765432109",
    "111111111111",
    "123123123123",
    "abcabcabcabc",
    "qwertyuiop12",
    "qwertyuiopasdf",
    "1q2w3e4r5t6y",
    "1qaz2wsx3edc",
    "abcdefghijkl",
    "iloveyou2024",
    "Welcome2024!",
    "letmein12345",
    "adminadmin12",
    "changeme1234",
    "football1234",
    "Summer2025!!",
    "sunshinedragon",
    "contraseña2024",
    "contrasen\u0303a1234",
    "pässword12345",
    "Pass word 1234",
    "PASSWORD\u00a01234",
    "!!!!!!!!!!!!",
  ])("rejects %s", (password) => {
    expect(isCommonPassword(password)).toBe(true);
  });

  it.each([
    "correct horse battery staple",
    "an entirely different passphrase",
    "my dog ate 12 sausages",
    "xK9#mQ2$vL7p",
    "tricycle-harbour-98",
    "password manager says hi",
    "dragon tamer of lisbon",
    "482917365028",
    "zażółć gęślą jaźń",
    "пароль длинный и свой",
    "密码很长而且独特的句子一二",
  ])("accepts %s", (password) => {
    expect(isCommonPassword(password)).toBe(false);
  });

  it("rejects the user's own details and the service name with decoration", () => {
    const context = ["marianne.kovac", "marianne.kovac@example.com", "Acme Bank"];
    for (const password of [
      "mariannekovac1",
      "Marianne.Kovac!1",
      "kovac1234567",
      "acmebank2025",
      "AcmeBank!!!!",
      "marianne.kovac@example.com",
      "acmepassword1",
    ]) {
      expect(isCommonPassword(password, { context }), password).toBe(true);
      expect(isCommonPassword("tricycle-harbour-98", { context })).toBe(false);
    }
    // A short name must not block everything that contains it.
    expect(isCommonPassword("al fresco dinner", { context: ["al"] })).toBe(false);
  });

  it("compares the user's details without accents, in either direction", () => {
    expect(isCommonPassword("munoz1234567", { context: ["José Muñoz"] })).toBe(true);
    expect(isCommonPassword("muñoz1234567", { context: ["jose.munoz"] })).toBe(true);
  });

  it("rejects entries of an extra list, whatever their case", () => {
    const extra = new Set(["tricycle-harbour-98"]);
    expect(isCommonPassword("Tricycle-Harbour-98", { extra })).toBe(true);
    expect(isCommonPassword("tricycle-harbour-99", { extra })).toBe(false);
  });

  it("stays fast on the longest password", () => {
    const start = performance.now();
    isCommonPassword("password".repeat(16));
    isCommonPassword("passwor".repeat(18));
    // A few milliseconds when idle. The limit only has to catch runaway growth, also on a busy machine.
    expect(performance.now() - start).toBeLessThan(1_000);
  });
});
