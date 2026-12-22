import { isIPv6 } from "node:net";

/**
 * The address a rate limit counts. One IPv6 customer gets at least a /64, so
 * limiting single IPv6 addresses would limit nobody; IPv4 stays as it is.
 * Audit rows keep the full address.
 */
export function rateLimitIp(ip: string | null | undefined): string {
  if (!ip) return "unknown";
  const address = ip.replace(/%.*$/, "");
  if (!isIPv6(address)) return ip;
  // The URL parser gives one spelling: lower case, no leading zeros, IPv4 tails as hex.
  const [head = "", tail] = new URL(`http://[${address}]`).hostname.slice(1, -1).split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const groups = [...left, ...Array<string>(8 - left.length - right.length).fill("0"), ...right];
  if (groups.slice(0, 5).every((group) => group === "0") && groups[5] === "ffff") {
    const [high, low] = [Number.parseInt(groups[6]!, 16), Number.parseInt(groups[7]!, 16)];
    return [high >> 8, high & 255, low >> 8, low & 255].join(".");
  }
  return `${groups.slice(0, 4).join(":")}::/64`;
}
