/** Variables that are read without being part of `envSchema`, here or by the CLI and the demo. */
const OTHER_NAMES = [
  "BUILD_VERSION",
  "HEADLESS_AUTH_ELEMENTS_PATH",
  "HEADLESS_AUTH_OPENAPI_PATH",
  "HEADLESS_AUTH_API_URL",
  "HEADLESS_AUTH_URL",
  "HEADLESS_AUTH_CLIENT_ID",
  "HEADLESS_AUTH_CLIENT_SECRET",
  "HEADLESS_AUTH_OPERATOR_TOKEN",
];
/** Beginnings that few other programs use. `DB_`, `OTEL_` and `CLIENT_` are not among them. */
const OUR_PREFIX = /^(RP|EMAIL|POW|PASSWORD|TOTP|JWKS|EVENT_WEBHOOK|REGISTRATION|API_KEYS?)_/;

/** Kubernetes adds such variables for every service in the namespace. */
function isServiceLink(name: string, value: string | undefined): boolean {
  return (
    /_SERVICE_(HOST|PORT)(_|$)/.test(name) ||
    /_PORT_\d+_(TCP|UDP|SCTP)(_|$)/.test(name) ||
    /^(tcp|udp|sctp):\/\//.test(value ?? "")
  );
}

/** How many letters to add, drop, replace or swap to get from `a` to `b`. */
function distance(a: string, b: string): number {
  const rows = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array<number>(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) rows[0]![j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const change = a[i - 1] === b[j - 1] ? 0 : 1;
      let best = Math.min(rows[i - 1]![j]! + 1, rows[i]![j - 1]! + 1, rows[i - 1]![j - 1]! + change);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        best = Math.min(best, rows[i - 2]![j - 2]! + 1);
      }
      rows[i]![j] = best;
    }
  }
  return rows[a.length]![b.length]!;
}

const plain = (name: string) => name.toUpperCase().replaceAll("_", "");

/** Short names differ by a letter too easily (CLIENT_IP and CLIENT_ID), so only by case or `_`. */
function closestSetting(name: string, settings: string[]): string | undefined {
  const written = settings.find((known) => known.includes("_") && plain(known) === plain(name));
  if (written || name.length < 10) return written;
  const upper = name.toUpperCase();
  const allowed = upper.length < 12 ? 1 : 2;
  return settings
    .filter((known) => known.length >= 10 && Math.abs(known.length - upper.length) <= allowed)
    .map((known) => ({ known, steps: distance(upper, known) }))
    .filter(({ steps }) => steps <= allowed)
    .sort((x, y) => x.steps - y.steps)[0]?.known;
}

export interface EnvNameProblems {
  /** Almost the name of a setting that is not set itself: the setting has no effect. */
  misspelled: Array<{ name: string; meant: string }>;
  /** Looks like one of ours, but is not a setting. */
  unknown: string[];
}

/** Compare the variables that are set with the settings that exist. */
export function findEnvNameProblems(
  env: Record<string, string | undefined>,
  schemaKeys: string[],
): EnvNameProblems {
  const settings = [...schemaKeys, "CONFIG_FILE"];
  const known = new Set([...settings, ...OTHER_NAMES]);
  const problems: EnvNameProblems = { misspelled: [], unknown: [] };
  for (const [name, value] of Object.entries(env)) {
    if (value === undefined || known.has(name) || isServiceLink(name, value)) continue;
    const meant = closestSetting(name, settings);
    if (meant && env[meant] === undefined) problems.misspelled.push({ name, meant });
    else if (meant || OUR_PREFIX.test(name)) problems.unknown.push(name);
  }
  return problems;
}
