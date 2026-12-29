// eudi-pcaf's adapter for OID4VCgo: configures interop/pcaf/scripts/rp
// (verifier.Transactions) with the suite's test environment, starts its
// presentations and reads what they came to. run.sh copies it to
// adapters/oid4vcgo/src in the suite's checkout.
//
// OID4VCgo takes trust anchors and reads no trust lists, so the lists are
// read here, by the suite's own reader (TrustStore), which checks their
// signatures, profiles and freshness, and picks each category's services
// (TRUST_RULES).
import { readFileSync } from 'node:fs';
import type {
  CredentialCategory,
  FrontEndResult,
  RelyingPartyAdapter,
  RelyingPartyResult,
  StartedPresentation,
  TestEnvironment,
} from '../../../packages/core/src/index';
import { categoryOfQuery, TRANSACTION_DATA_QUERY } from '../../../packages/core/src/index';
import { ENTITIES, SUT_ENTITIES } from '../../../packages/forge/src/index';
import { TRUST_RULES, TrustStore } from '../../../packages/validator/src/index';

const RP = `https://${process.env.RP_LISTEN}`;
const PID = { vct: 'urn:eudi:pid:1', doctype: 'eu.europa.ec.eudi.pid.1' };
const ATTESTATION = { vct: 'urn:rp-conformance:credential_a:1', doctype: 'test.rp-conformance.credential_a.1' };
const ATTESTATION_CATEGORIES: CredentialCategory[] = ['qeaa', 'pub-eaa', 'eaa'];

interface Outcome {
  status: 'pending' | 'verified' | 'rejected';
  result?: { Credentials?: { Claims: Record<string, unknown> }[] };
}

/** An ICS duration (ISO 8601, days to seconds) in milliseconds. */
function milliseconds(duration: unknown): number {
  const m = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/.exec(String(duration));
  if (!m) throw new Error(`not a duration: ${String(duration)}`);
  const [days, hours, minutes, seconds] = m.slice(1).map((n) => Number(n ?? 0));
  return (((days * 24 + hours) * 60 + minutes) * 60 + seconds) * 1000;
}

async function control<T>(method: string, path: string, body?: unknown): Promise<T> {
  const response = await fetch(RP + path, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  const text = await response.text();
  if (!response.ok) throw new Error(`${method} ${path}: HTTP ${response.status}: ${text}`);
  return JSON.parse(text) as T;
}

/** The anchors of a category: those that issue its credentials, and those of each issuer's status lists. */
function anchors(store: TrustStore, category: CredentialCategory) {
  const rule = TRUST_RULES[category];
  const issuance: string[] = [];
  const revocation: Record<string, string[]> = {};
  const base64 = (certs: { der: Uint8Array }[]) => certs.map((c) => Buffer.from(c.der).toString('base64'));
  for (const list of [...store.lists.values()].filter((l) => rule.lists(l))) {
    for (const entity of list.entities) {
      for (const service of entity.services.filter((s) => rule.issuance(s))) {
        issuance.push(...base64(service.anchors));
        // No list names its entities' issuer identifiers: the suite's own tables of test entities do.
        const known = [...ENTITIES, ...SUT_ENTITIES].find((e) => (list.kind === 'rulebook' ? e.rulebook === list.id : entity.name.split(/\s+/).includes(e.id)));
        if (!known) throw new Error(`${list.id}: ${entity.name} is no entity of the suite`);
        revocation[`https://${known.host}`] = base64(rule.statusAnchors(entity, service));
      }
    }
  }
  if (issuance.length === 0) throw new Error(`no issuer of category ${category} in the trust lists`);
  return { issuance, revocation };
}

/** Go's CBOR tags (an mdoc's full-date) are {Number, Content}: a relying service takes the content. */
function untagged(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(untagged);
  if (value === null || typeof value !== 'object') return value;
  if ('Number' in value && 'Content' in value) return untagged(value.Content);
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, untagged(v)]));
}

const attributesOf = (result: Outcome['result']): Record<string, unknown> =>
  Object.assign({}, ...(result?.Credentials ?? []).map((c) => untagged(c.Claims)));

class Oid4vcgoAdapter implements RelyingPartyAdapter {
  readonly name = 'oid4vcgo';
  readonly harnessHost = '127.0.0.1';
  private env?: TestEnvironment;
  private store?: TrustStore;
  private readonly sessions = new Map<string, string>();

  async setUp(env: TestEnvironment): Promise<void> {
    this.env = env;
    this.store = new TrustStore({ lotes: env.trustLists, listOfTrustedLists: env.listOfTrustedLists, rulebooks: env.rulebooks });
    await this.refreshTrust();
  }

  /** Reads the trust lists again, and configures the Relying Party with what they now say. */
  async refreshTrust(): Promise<void> {
    if (!this.env || !this.store) throw new Error('not set up');
    const { env, store } = this;
    await store.refresh();
    const ics = env.ics.items;
    const queries = Object.entries(env.queries)
      .filter(([id]) => id !== TRANSACTION_DATA_QUERY)
      .map(([id, dcql]) => {
        const category = categoryOfQuery(id as Parameters<typeof categoryOfQuery>[0]);
        return [id, { category: category === 'pid' ? 'eaa' : category, dcql }];
      });
    await control('POST', '/control/setup', {
      access_certificate: env.accessCertificate.chainPem,
      access_key: env.accessCertificate.privateKeyPem,
      registration_certificate: env.registrationCertificate,
      ca: readFileSync(process.env.NODE_EXTRA_CA_CERTS as string, 'utf8'),
      pid: { ...PID, ...anchors(store, 'pid') },
      attestations: Object.fromEntries(ATTESTATION_CATEGORIES.map((c) => [c, { ...ATTESTATION, ...anchors(store, c) }])),
      queries: Object.fromEntries(queries),
      clock_skew_ms: Number(ics['RP.P.4']) * 1000,
      key_binding_age_ms: Number(ics['RP.P.6']) * 1000,
      lifetime_ms: milliseconds(ics['RP.P.7']),
      status_timeout_ms: milliseconds(ics['RP.R.6']),
      status_list_age_ms: milliseconds(ics['RP.R.7']),
      require_issuer_name: ics['RP.P.13'] === 'Yes',
    });
  }

  async startPresentation({ query, flow }: { query: string; flow: string }): Promise<StartedPresentation> {
    const begun = await control<{ id: string; uri: string; page?: string; session: string }>('POST', '/control/begin', { query, flow });
    if (begun.page) return { transactionId: begun.id, invocation: { dcApiPage: begun.page } };
    this.sessions.set(begun.id, begun.session);
    return { transactionId: begun.id, invocation: { uri: begun.uri } };
  }

  async readResult(transactionId: string, timeoutMs: number): Promise<RelyingPartyResult> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const raw = await control<Outcome>('GET', `/control/result/${encodeURIComponent(transactionId)}`);
      if (raw.status === 'verified') return { outcome: 'success', releasedAttributes: attributesOf(raw.result), raw };
      if (raw.status === 'rejected') return { outcome: 'failure', raw };
      if (Date.now() >= deadline) return { outcome: 'pending', raw };
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }

  /** The front end, in the browser that started the presentation (it has the session cookie) or in a fresh one. */
  async frontEnd({ transactionId, url, userAgent }: { transactionId: string; url?: string; userAgent: 'same' | 'fresh' }): Promise<FrontEndResult> {
    const session = userAgent === 'same' ? this.sessions.get(transactionId) : undefined;
    const response = await fetch(url ?? `${RP}/show/${encodeURIComponent(transactionId)}`, { headers: session ? { cookie: session } : {} });
    const raw = (await response.json()) as { result?: Outcome['result'] };
    const released = response.ok && Boolean(raw.result);
    return { released, ...(released ? { attributes: attributesOf(raw.result) } : {}), status: response.status, raw };
  }

  async describe(): Promise<Record<string, string>> {
    return { url: RP, commit: process.env.OID4VCGO_COMMIT ?? 'unknown' };
  }
}

export const createAdapter = (): RelyingPartyAdapter => new Oid4vcgoAdapter();
