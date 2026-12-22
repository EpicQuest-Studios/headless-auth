/**
 * Passwords attackers try first. Lists of leaked passwords are mostly short, so
 * an entry-by-entry check misses "password1234" once the minimum length is 12.
 * This looks at what a password is made of instead: common words, keyboard runs
 * and repeats, with digits and symbols around them.
 */
const WORDS = new Set(
  `password passwort passwd pass pwd passcode passphrase motdepasse contrasena senha heslo haslo parola wachtwoord salasana losenord
  secret geheim private secure security login logon signin welcome willkommen bienvenue hello hallo bonjour hola
  admin administrator root user username guest test testing tester demo sample example default changeme change temp temporary
  letmein letme open opensesame access account master superuser system server computer laptop internet windows microsoft google
  facebook linkedin twitter instagram youtube amazon apple android iphone samsung nokia sony nintendo playstation xbox
  iloveyou ilove loveyou loveme love lover lovely mylove babygirl baby angel princess prince queen king queenie sweetheart sweety
  honey sugar cookie chocolate cheese banana orange cherry strawberry peaches ginger pepper coffee whiskey
  monkey dragon tiger lion eagle falcon phoenix wolf bear panda horse pony kitty kitten puppy doggy fish dolphin shark turtle butterfly
  sunshine sunflower flower rainbow summer winter spring autumn fall snow snowman rain storm thunder lightning
  january february march april june july august september october november december
  monday tuesday wednesday thursday friday saturday sunday today
  football soccer baseball basketball hockey tennis golf cricket rugby sports liverpool arsenal chelsea barcelona manchester juventus
  yankees cowboys steelers lakers eagles redsox packers
  superman batman spiderman ironman starwars pokemon pikachu naruto matrix hunter ranger ninja samurai warrior wizard magic merlin
  shadow ghost killer death devil demon hell heaven jesus christ jesuschrist god godisgood blessed faith grace hope
  freedom liberty peace happy smile lucky trustno trustme whatever nothing something forever always never
  money dollar cash rich gold golden silver diamond crystal platinum purple yellow green blue black white
  michael jennifer jessica ashley daniel andrew joshua matthew anthony william thomas robert james john david charlie george
  jordan taylor hannah nicole amanda samantha elizabeth michelle melissa sophie olivia emma lucas oliver maria anna alexander
  martin peter patrick richard steven kevin brandon justin austin dallas buster maggie bailey rocky harley mustang corvette ferrari
  porsche mercedes yamaha london paris berlin newyork america england france germany canada india brazil
  asdf asdfgh zxcvbn qwerty qwert qwertz azerty qazwsx wasd abc abcd aaa xxx blah asshole fuck fuckyou fuckoff bitch sexy pussy shit
  company office business work school student teacher family mother father mommy daddy sister brother friend friends
  mein meine mon the my our your is and for you me new old one two three first last big super mega best cool`
    .split(/\s+/)
    .filter(Boolean),
);

/** Neighbouring keys and characters; each is also read backwards. */
const RUNS = [
  "abcdefghijklmnopqrstuvwxyz",
  "01234567890123456789",
  "qwertyuiop",
  "qwertzuiop",
  "azertyuiop",
  "asdfghjkl",
  "zxcvbnm",
  "yxcvbnm",
  "1q2w3e4r5t6y7u8i9o0p",
  "1qaz2wsx3edc4rfv5tgb6yhn7ujm",
  "qazwsxedcrfvtgbyhnujm",
].flatMap((run) => [run, [...run].reverse().join("")]);

const LEET: Record<string, string> = {
  "0": "o",
  "1": "i",
  "3": "e",
  "4": "a",
  "5": "s",
  "7": "t",
  "8": "b",
  "@": "a",
  "$": "s",
  "!": "i",
};

/** "Contraseña" and "contrasena" are the same guess. */
const withoutAccents = (text: string) =>
  text.normalize("NFKD").replace(/\p{M}+/gu, "").normalize("NFC");

/** Removes keyboard and counting runs of four or more characters. */
function withoutRuns(text: string): string {
  let out = "";
  for (let i = 0; i < text.length; ) {
    let length = 0;
    for (const run of RUNS) {
      let n = 4;
      while (i + n <= text.length && run.includes(text.slice(i, i + n))) length = Math.max(length, n++);
    }
    if (length === 0) out += text[i++];
    else i += length;
  }
  return out;
}

/** "abcabcabc" is no better than "abc". */
function repeatsShortUnit(text: string): boolean {
  for (let unit = 1; unit <= 4 && unit * 3 <= text.length; unit++) {
    if ([...text].every((char, i) => char === text[i % unit])) return true;
  }
  return false;
}

/** The fewest different words `text` splits into completely, or Infinity. */
function wordsIn(text: string, words: ReadonlySet<string>): number {
  const longest = Math.max(...[...words].map((word) => word.length));
  const best: (Set<string> | null)[] = [new Set()];
  for (let end = 1; end <= text.length; end++) {
    best[end] = null;
    for (let start = Math.max(0, end - longest); start < end; start++) {
      const before = best[start];
      const word = text.slice(start, end);
      if (!before || !words.has(word)) continue;
      const used = new Set(before).add(word);
      if (!best[end] || used.size < best[end]!.size) best[end] = used;
    }
  }
  return best[text.length]?.size ?? Number.POSITIVE_INFINITY;
}

export interface CommonPasswordOptions {
  /** What an attacker would try for this account: username, email, service name. */
  context?: readonly (string | null | undefined)[];
  /** More passwords to refuse, in lower case. */
  extra?: ReadonlySet<string>;
}

/**
 * True for a password that is on `extra`, or that is nothing but up to two common
 * words, the account's own details, runs or repeats, padded with digits or symbols.
 */
export function isCommonPassword(password: string, options: CommonPasswordOptions = {}): boolean {
  const lower = password.normalize("NFKC").toLowerCase();
  if (options.extra?.has(password.toLowerCase()) || options.extra?.has(lower)) return true;

  const compact = withoutAccents(lower).replace(/\s+/g, "");
  if (repeatsShortUnit(compact)) return true;

  const words = new Set(WORDS);
  for (const detail of options.context ?? []) {
    const parts = withoutAccents(detail?.toLowerCase() ?? "").split(/[^\p{L}\p{N}]+/u);
    for (const word of [...parts, parts.join("")]) if (word.length >= 4) words.add(word);
  }

  const bare = compact.replace(/[^\p{L}\p{N}@$!]+/gu, "");
  // As typed; and with a number at either end taken as padding, not as letters.
  for (const text of [bare, withoutRuns(bare)]) {
    const core = text.replace(/^[\d@$!]+|[\d!]+$/g, "");
    const spellings = [
      text.replace(/[\d@$!]+/g, ""),
      core.replace(/[@$!\d]/g, (char) => LEET[char] ?? ""),
      core.replace(/[@$!\d]/g, (char) => (char === "1" ? "l" : (LEET[char] ?? ""))),
    ];
    for (const letters of spellings) {
      // Nothing but runs, digits and symbols. Digits that follow no pattern are fine.
      if (letters === "") {
        if (text === "" || !/\d/.test(text) || text.length < 6) return true;
        continue;
      }
      if (wordsIn(letters, words) <= 2) return true;
    }
  }
  return false;
}
