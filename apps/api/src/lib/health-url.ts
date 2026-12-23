/** Where a process on the same machine reaches the server's health endpoint. */
export function healthUrl({ PORT, BIND_HOST }: { PORT: number; BIND_HOST?: string | undefined }): string {
  const listening = BIND_HOST ?? "0.0.0.0";
  const host = listening === "0.0.0.0" ? "127.0.0.1" : listening === "::" ? "::1" : listening;
  return `http://${host.includes(":") ? `[${host}]` : host}:${PORT}/healthz`;
}
