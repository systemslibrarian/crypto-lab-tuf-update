import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const SPEC = 'https://theupdateframework.github.io/specification/latest/';
const CAPPOS = '10.1145/1455770.1455841';
const SAMUEL = '10.1145/1866307.1866315';
const MERCURY = 'https://www.usenix.org/conference/atc17/technical-sessions/presentation/kuppusamy';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [SPEC]: 'The TUF specification',
  [CAPPOS]: 'Cappos et al. (ACM CCS 2008)',
  [SAMUEL]: 'Samuel et al. (ACM CCS 2010)',
  [MERCURY]: 'Kuppusamy, Diaz and Cappos (USENIX ATC 2017)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-roles': [
    { paper: SPEC, why: 'Section 2.1, Roles and PKI, defines the four top-level roles, and Section 5 the client workflow this exhibit runs: update root (5.3), then timestamp (5.4), snapshot (5.5) and targets (5.6), then fetch the target, downloading no more than its listed length, and check its hashes (5.7).' },
    { paper: SAMUEL, why: 'Introduces TUF: responsibility split across roles with separate keys and thresholds, so that the key that must stay online signs the least.' },
  ],
  'panel-signed': [
    { paper: CAPPOS, why: 'Studied ten package managers and found every one open to a malicious mirror or man in the middle, signed metadata notwithstanding: replaying old signed files holds clients on outdated, vulnerable packages. The authors obtained official mirror status at all five distributions they tried.' },
    { paper: SPEC, why: 'Section 1.5.2 lists the attacks TUF is built to stop, among them arbitrary installation, rollback, indefinite freeze and mix-and-match — the rows of this table.' },
    { paper: MERCURY, why: 'Snapshot metadata is what stops rollback and mix-and-match across many packages; Mercury shows it can list version numbers alone and still prevent rollbacks, at a fraction of the bandwidth.' },
  ],
  'panel-compromise': [
    { paper: SAMUEL, why: 'Asks what each stolen key lets an attacker do, and designs the roles so that a compromise of the online keys alone cannot install arbitrary software: it can at most hold clients back until signatures it cannot renew expire.' },
    { paper: SPEC, why: 'Section 6.1 recommends storing every key offline except the timestamp key, which must sign continually. Many deployments, PyPI’s PEP 458 among them, keep the snapshot key online as well, as this repository does; the exhibit attacks that split key by key.' },
  ],
  'panel-rotation': [
    { paper: SPEC, why: 'Section 6.1: a new root is signed by a threshold of the old root keys and of its own, and Section 5.3 has the client accept root versions one at a time on exactly that rule; a new root can replace any compromised top-level key.' },
    { paper: SAMUEL, why: 'Survivable key compromise: revocation goes through the root role, whose threshold of offline keys an attacker holding fewer keys cannot meet.' },
  ],
  'panel-freeze': [
    { paper: SPEC, why: 'Section 5.4: a timestamp with the trusted version means nothing changed, and the client stops without error; the expiry checks bound how long that can be replayed. The window is the timestamp’s lifetime, a choice the repository makes.' },
    { paper: CAPPOS, why: 'The replay attack this window bounds: a mirror that keeps serving old signed metadata hides every later update from the client.' },
  ],
  challenge: [
    { paper: SPEC, why: 'The client rules the game applies: version checks against what is trusted, the hashes and versions each file must have as listed by the file above it, and expiry against the current time.' },
    { paper: CAPPOS, why: 'The attacker the game plays: a mirror with no keys, choosing which signed files to serve.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-roles': 'Roles and an ordinary update',
  'panel-signed': 'Signed is not enough',
  'panel-compromise': 'Key compromise',
  'panel-rotation': 'Rotating keys',
  'panel-freeze': 'The freeze window',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
