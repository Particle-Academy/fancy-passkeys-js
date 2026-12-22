import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
  WebAuthnCredential,
} from "@simplewebauthn/server";

import { Decoys } from "./decoys.js";
import { assertBase64Url, copyBytes, fromBase64Url, toBase64Url } from "./encoding.js";
import { PasskeyError, mapVerificationError } from "./errors.js";
import {
  issueLoginCertificate,
  type IssuedLoginCertificate,
  type LoginCertificateSubject,
} from "./login-certificate.js";
import { resolvePasskeyPolicy, type PasskeyPolicy } from "./policy.js";
import type { RelyingParty } from "./relying-party.js";
import { readResponse, type ClientData } from "./response.js";
import type { ChallengeStore, CredentialStore } from "./stores.js";
import type { CeremonyType, PasskeySummary, PasskeyUser, StoredCredential } from "./types.js";

/**
 * The transport hint type, derived from the library rather than imported by
 * name: v13 exported it as `AuthenticatorTransportFuture`, v14 removed that
 * export. `WebAuthnCredential` exists in both, so this compiles against both
 * majors of the peer range.
 */
type Transports = NonNullable<WebAuthnCredential["transports"]>;

/**
 * Optional login certificates. Absent or `false` (the default): none are
 * issued, nothing is called, nothing is stored.
 */
export interface LoginCertificateOptions {
  /** Which ceremonies issue one. Default: both. */
  ceremonies?: readonly CeremonyType[];
  /**
   * Host-wide default claims (app name, build, region). Called with the
   * ceremony facts; per-call `certificateClaims` win over these at the top
   * level.
   */
  claims?: (subject: LoginCertificateSubject) => Record<string, unknown> | Promise<Record<string, unknown>>;
  /**
   * Deliver the certificate and token to the app's storage or logs. The
   * package keeps nothing; without this hook the certificate is only returned.
   * Awaited, and a throw fails the call: an app that asked for an audit record
   * gets no silent gaps. Catch inside the hook to choose otherwise.
   */
  deliver?: (issued: IssuedLoginCertificate) => void | Promise<void>;
}

/**
 * The four functions this package borrows from `@simplewebauthn/server`,
 * behind a port.
 *
 * It exists so tests can drive **every wrapper failure path deterministically**.
 * The interesting behaviour of this package — challenge single-use, ceremony
 * binding, credential-id uniqueness, counter policy, error normalisation — all
 * lives *around* the verification, and none of it can be exercised at all if
 * reaching it requires a real authenticator, a real biometric, and a real
 * signature. Auth code whose only tested path is the happy one is untested
 * code: the happy path is the one an attacker never uses.
 *
 * The port is typed as `typeof` the real functions so it cannot drift from
 * them, `defaultVerifier` holds the real functions by identity, and
 * `real-verifier.test.ts` asserts that identity so a fake can never ship.
 */
export interface Verifier {
  generateRegistrationOptions: typeof generateRegistrationOptions;
  verifyRegistrationResponse: typeof verifyRegistrationResponse;
  generateAuthenticationOptions: typeof generateAuthenticationOptions;
  verifyAuthenticationResponse: typeof verifyAuthenticationResponse;
}

/** The real `@simplewebauthn/server`. What every `PasskeyServer` uses unless told otherwise. */
export const defaultVerifier: Verifier = {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
};

/** Constructor input for {@link PasskeyServer}. */
export interface PasskeyServerOptions {
  /** Who we are and which origins may complete a ceremony. */
  relyingParty: RelyingParty;
  /** Overrides on top of `defaultPasskeyPolicy`. */
  policy?: Partial<PasskeyPolicy>;
  /** Where in-flight challenges live. */
  challenges: ChallengeStore;
  /** Where enrolled passkeys live. */
  credentials: CredentialStore;
  /** Epoch-millisecond clock. Injectable so expiry is testable without waiting. */
  now?: () => number;
  /** CSPRNG. Injectable so the wire-parity fixtures are reproducible. */
  randomBytes?: (size: number) => Uint8Array;
  /** The WebAuthn implementation. Defaults to {@link defaultVerifier}. */
  verifier?: Verifier;
  /**
   * Optional login certificates — see `login-certificate.ts`. Off unless set;
   * `{}` turns them on for both ceremonies with no hook.
   */
  loginCertificates?: LoginCertificateOptions | false;
  /**
   * At least 32 bytes of secret random text, the same in every process. Needed
   * for sign-in by email: it keeps the answer for an email without passkeys
   * stable, so it looks like any other. Without it a new key is made per process
   * and a warning is emitted the first time an email is used.
   */
  decoyKey?: string | Uint8Array;
}

/** What every ceremony call may add: opt-in binding to the browser session. */
export interface SessionBinding {
  /**
   * Text that identifies the caller's browser session (a session id). Give it
   * when starting AND finishing, or neither: a ceremony then finishes only in
   * the session it started in. Only a digest of it is stored. Your
   * `ChallengeStore` must return the record's `session` field.
   */
  session?: string | null;
}

/** `startRegistration` result: hand `publicKey` to the browser, keep `state`. */
export interface StartRegistrationResult {
  /**
   * The opaque handle the client must send back with the finish request.
   *
   * 32 random bytes. The store is keyed by this, never by the challenge, so
   * observing a challenge tells an attacker nothing about how to look it up.
   */
  state: string;
  /** Pass straight to `@simplewebauthn/browser`'s `startRegistration`. */
  publicKey: PublicKeyCredentialCreationOptionsJSON;
}

/** `finishRegistration` input. */
export interface FinishRegistrationInput extends SessionBinding {
  /** The `state` from {@link StartRegistrationResult}. */
  state: string;
  /** Whatever the browser returned, unmodified. */
  response: RegistrationResponseJSON;
  /** Optional user-chosen label ("MacBook Touch ID"). */
  name?: string | null;
  /**
   * The handle of the account signed in NOW. Always give it: a registration
   * started by another account is then refused (`user_handle_mismatch`) and
   * nothing is stored. `./http` does.
   */
  userHandle?: string;
  /**
   * Claims for the login certificate, when certificates are on (device, IP,
   * request id…). Ignored when they are off. Never put credentials here.
   */
  certificateClaims?: Record<string, unknown>;
}

/** `finishRegistration` result. */
export interface FinishRegistrationResult {
  /** The record as persisted. */
  credential: StoredCredential;
  /** The client-safe projection of the same record. */
  summary: PasskeySummary;
  /** The login certificate, or `null` when certificates are off for this ceremony. */
  certificate: IssuedLoginCertificate | null;
}

/** `startAuthentication` input. Omit everything for the discoverable flow. */
export interface StartAuthenticationOptions extends SessionBinding {
  /**
   * The user handle for a username-first flow, or absent for the discoverable
   * (usernameless) flow, which is the one this package optimises for.
   */
  userHandle?: string | null;
  /**
   * The email or username an anonymous caller typed. Give it whether or not you
   * know the name, with `userHandle` only when you do: every name then gets the
   * same kind of answer, and nobody but that account can finish the sign-in.
   */
  username?: string | null;
}

/** `startAuthentication` result. */
export interface StartAuthenticationResult {
  /** The opaque handle the client must send back with the finish request. */
  state: string;
  /** Pass straight to `@simplewebauthn/browser`'s `startAuthentication`. */
  publicKey: PublicKeyCredentialRequestOptionsJSON;
}

/** `finishAuthentication` input. */
export interface FinishAuthenticationInput extends SessionBinding {
  /** The `state` from {@link StartAuthenticationResult}. */
  state: string;
  /** Whatever the browser returned, unmodified. */
  response: AuthenticationResponseJSON;
  /**
   * Claims for the login certificate, when certificates are on (device, IP,
   * request id…). Ignored when they are off. Never put credentials here.
   */
  certificateClaims?: Record<string, unknown>;
}

/** `finishAuthentication` result. Establish the session from `userHandle`. */
export interface FinishAuthenticationResult {
  /** The credential record, with the new counter and `lastUsedAt` applied. */
  credential: StoredCredential;
  /** The client-safe projection of the same record. */
  summary: PasskeySummary;
  /** The account that just authenticated. */
  userHandle: string;
  /** The login certificate, or `null` when certificates are off for this ceremony. */
  certificate: IssuedLoginCertificate | null;
}

/** The client-safe projection of a credential. Never includes the public key. */
export function toPasskeySummary(credential: StoredCredential): PasskeySummary {
  return {
    id: credential.id,
    name: credential.name,
    createdAt: credential.createdAt,
    lastUsedAt: credential.lastUsedAt,
    transports: [...credential.transports],
    backedUp: credential.backedUp,
    aaguid: credential.aaguid,
    clonedAt: credential.clonedAt,
  };
}

/** 32 bytes, per the plan. Not configurable — there is no good reason to shorten it. */
const CHALLENGE_BYTES = 32;
/** 32 bytes of opaque handle. Same reasoning. */
const STATE_BYTES = 32;
/**
 * 16 bytes of login-certificate nonce: enough that a token cannot be reversed
 * by enumerating plausible claims, and that two identical sign-ins differ.
 */
const CERTIFICATE_NONCE_BYTES = 16;

const defaultRandomBytes = (size: number): Uint8Array => {
  const bytes = new Uint8Array(size);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
};

/**
 * The same rule `@simplewebauthn/server` applies internally.
 *
 * **Both counters zero is accepted.** Most synced passkey providers — iCloud
 * Keychain, Google Password Manager — do not implement counters at all and
 * always report 0. A strict `next > stored` rule would reject the majority of
 * real passkeys in the world.
 */
function counterRegressed(stored: number, next: number): boolean {
  return (next > 0 || stored > 0) && next <= stored;
}

/**
 * Refuse a response whose client data names an origin outside the allow-list, or
 * a cross-origin frame the host did not allow, as `origin_not_allowed`, before
 * anything credential-specific happens.
 *
 * The origin rule is the library's own for an array `expectedOrigin`: exact
 * string membership. This reads JSON fields and verifies nothing; the library
 * still runs every check. The frame rule is ours: the library does not apply it
 * to registrations, nor to a frame that does not name its top origin.
 */
function refuseForeignOrigin(client: ClientData, allowed: readonly string[], topOrigins: readonly string[]): void {
  if (!allowed.includes(client.origin)) {
    throw PasskeyError.originNotAllowed();
  }
  const { crossOrigin = false, topOrigin } = client;
  if (crossOrigin === false && topOrigin === undefined) {
    return;
  }
  const named = topOrigin === undefined || topOrigins.includes(topOrigin as string);
  if (crossOrigin !== true || topOrigins.length === 0 || !named) {
    throw PasskeyError.originNotAllowed();
  }
}

/** What a challenge record keeps of the session: enough to compare, nothing to steal. */
async function sessionDigest(session: string): Promise<string> {
  if (typeof session !== "string" || session.length === 0) {
    throw new TypeError("`session` must be non-empty text that identifies the caller's browser session.");
  }
  const bytes = new TextEncoder().encode(`fancy-passkeys session\0${session}`);
  return toBase64Url(new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes)));
}

/**
 * Both WebAuthn ceremonies, framework-free.
 *
 * Wraps `@simplewebauthn/server` and implements **no cryptography**. What it
 * owns is precisely what that library deliberately leaves to the caller, and
 * what almost every hand-rolled integration gets wrong: issuing, expiring and
 * single-using the challenge; persisting the credential and enforcing id
 * uniqueness; persisting the counter; and normalising every failure into a
 * closed, wire-safe set of codes.
 *
 * @example
 * ```ts
 * const server = new PasskeyServer({
 *   relyingParty: new RelyingParty({ id: "example.com", name: "Example", origins: ["https://example.com"] }),
 *   challenges: new InMemoryChallengeStore(),
 *   credentials: new InMemoryCredentialStore(),
 * });
 * ```
 */
export class PasskeyServer {
  readonly #relyingParty: RelyingParty;
  readonly #policy: PasskeyPolicy;
  readonly #challenges: ChallengeStore;
  readonly #credentials: CredentialStore;
  readonly #now: () => number;
  readonly #randomBytes: (size: number) => Uint8Array;
  readonly #verifier: Verifier;
  readonly #certificates: LoginCertificateOptions | null;
  readonly #decoys: Decoys;

  constructor(options: PasskeyServerOptions) {
    this.#relyingParty = options.relyingParty;
    this.#policy = resolvePasskeyPolicy(options.policy);
    this.#challenges = options.challenges;
    this.#credentials = options.credentials;
    this.#now = options.now ?? Date.now;
    this.#randomBytes = options.randomBytes ?? defaultRandomBytes;
    this.#verifier = options.verifier ?? defaultVerifier;
    this.#certificates = options.loginCertificates ? options.loginCertificates : null;
    this.#decoys = new Decoys(options.decoyKey);
  }

  /** The resolved policy this server runs under. */
  get policy(): PasskeyPolicy {
    return this.#policy;
  }

  /** The configured relying party. */
  get relyingParty(): RelyingParty {
    return this.#relyingParty;
  }

  /**
   * Begin enrollment for an already-authenticated user.
   *
   * `excludeCredentials` is populated with every passkey the user already has,
   * so the authenticator itself refuses a duplicate before the second network
   * round-trip ever happens.
   */
  async startRegistration(user: PasskeyUser, binding: SessionBinding = {}): Promise<StartRegistrationResult> {
    assertBase64Url(user.handle, "PasskeyUser.handle");

    const existing = await this.#credentials.findByUserHandle(user.handle);

    const publicKey = await this.#verifier.generateRegistrationOptions({
      rpName: this.#relyingParty.name,
      rpID: this.#relyingParty.id,
      userName: user.name,
      userDisplayName: user.displayName,
      // MUST be bytes. v13 throws on a string `userID`, because the base64url
      // encoder it runs the value through would otherwise return "" and the
      // account would silently enroll against an empty handle.
      userID: fromBase64Url(user.handle),
      // Likewise bytes, not a string: a string challenge is UTF-8 encoded by
      // the library, so passing our base64url text would put the base64url of
      // the base64url on the wire and nothing would ever verify.
      challenge: this.#challenge(),
      timeout: this.#policy.timeoutMs,
      attestationType: this.#policy.attestation,
      excludeCredentials: existing.map((credential) => ({
        id: credential.id,
        transports: credential.transports as Transports,
      })),
      authenticatorSelection: {
        residentKey: this.#policy.residentKey,
        userVerification: this.#policy.userVerification,
      },
      supportedAlgorithmIDs: this.#policy.algorithms,
    });

    const state = this.#newState();
    await this.#challenges.put(state, {
      // Store what the library actually emitted rather than our own encoding of
      // the same bytes, so the stored value and the wire value cannot disagree.
      challenge: publicKey.challenge,
      type: "registration",
      userHandle: user.handle,
      expiresAt: this.#expiry(),
      ...(await this.#binding(binding)),
    });

    return { state, publicKey };
  }

  /**
   * Verify an enrollment and persist the credential.
   *
   * The challenge is consumed **before** anything is verified — see the pull in
   * `#pullChallenge`. Inverted, a replayed response with a valid signature would
   * succeed on every retry and nothing anywhere would report it.
   */
  async finishRegistration(input: FinishRegistrationInput): Promise<FinishRegistrationResult> {
    const record = await this.#pullChallenge(input.state, "registration", input);

    if (!record.userHandle) {
      // A registration record always carries the enrolling user. Reaching here
      // means the store returned something we did not write.
      throw PasskeyError.invalidResponse();
    }

    // The account signed in now must be the one that started, or its passkey
    // would be stored on somebody else's account.
    if (input.userHandle !== undefined && input.userHandle !== record.userHandle) {
      throw PasskeyError.userHandleMismatch();
    }

    const client = readResponse(input.response, ["clientDataJSON", "attestationObject"]);

    // Across ALL users, not just this one. A credential id already registered
    // to another account is an attack or a bug; silently re-pointing it at the
    // current session is account takeover.
    const clash = await this.#credentials.findById(input.response.id);
    if (clash) {
      throw PasskeyError.credentialAlreadyRegistered();
    }

    // Resolved per verification, and validated every time. Outside the
    // try/catch on purpose: a refused origin list is a configuration error (a
    // TypeError, the app's 500), not a failed login to report to the client.
    const expectedOrigin = await this.#relyingParty.resolveOrigins();
    refuseForeignOrigin(client, expectedOrigin, this.#relyingParty.topOrigins);

    let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
    try {
      verification = await this.#verifier.verifyRegistrationResponse({
        response: input.response,
        expectedChallenge: record.challenge,
        expectedOrigin,
        expectedRPID: this.#relyingParty.id,
        requireUserVerification: this.#policy.userVerification === "required",
        // The list we offered is the list we accept. Without this the library
        // applies its own default, which v14 widened (ML-DSA where the runtime
        // supports it) — a credential type we never offered would be enrolled.
        // The PHP twin gets the same rule from web-auth's CheckAlgorithm step.
        supportedAlgorithmIDs: [...this.#policy.algorithms],
      });
    } catch (err) {
      // v13 throws a bare `Error` for challenge / origin / RP ID / UP / UV
      // mismatches. Unwrapped, every one of those is a 500.
      throw mapVerificationError(err);
    }

    if (!verification.verified) {
      // The one failure the library reports rather than throws: the attestation
      // or signature check itself.
      throw PasskeyError.verificationFailed();
    }

    const info = verification.registrationInfo;
    // The id the clash check above looked up must be the id that was attested.
    if (info.credential.id !== input.response.id) {
      throw PasskeyError.verificationFailed();
    }
    const credential: StoredCredential = {
      id: info.credential.id,
      publicKey: toBase64Url(info.credential.publicKey),
      userHandle: record.userHandle,
      signCount: info.credential.counter,
      transports: [...(info.credential.transports ?? input.response.response.transports ?? [])],
      aaguid: info.aaguid,
      backedUp: info.credentialBackedUp,
      // BE (backup *eligible*) is what makes a credential multi-device; BS
      // (backed up) is whether it currently is. Storing only the second loses
      // the ability to tell a synced passkey from a hardware one.
      backupEligible: info.credentialDeviceType === "multiDevice",
      uvInitialized: info.userVerified,
      // Stored, never trusted. Attestation trust needs the FIDO MDS, chain
      // validation, and a revocation story — see "Not in scope" in the README.
      attestationFormat: info.fmt,
      name: input.name ?? null,
      createdAt: this.#nowIso(),
      lastUsedAt: null,
      clonedAt: null,
    };

    await this.#credentials.save(credential);

    const certificate = await this.#issueCertificate(
      { ceremony: "registration", rpId: this.#relyingParty.id, credentialId: credential.id, userHandle: credential.userHandle },
      input.certificateClaims,
    );

    return { credential, summary: toPasskeySummary(credential), certificate };
  }

  /**
   * Begin a login.
   *
   * With no `userHandle` this is the discoverable flow: `allowCredentials` is
   * empty, the browser shows an account picker, and the assertion comes back
   * carrying the user handle.
   *
   * With a `username` the answer must not say whether that account exists. An
   * unknown name, and an account without passkeys, get made-up entries that stay
   * the same for that name, and the ceremony is bound to a handle nobody has, so
   * it fails as it would for somebody else's account. The same lookup and the
   * same hashing are done for every name.
   */
  async startAuthentication(
    options: StartAuthenticationOptions = {},
  ): Promise<StartAuthenticationResult> {
    const userHandle = options.userHandle ?? null;
    if (userHandle !== null) {
      assertBase64Url(userHandle, "userHandle");
    }

    const decoys = options.username ? await this.#decoys.for(options.username) : null;
    let known: StoredCredential[] = [];
    if (userHandle !== null) {
      known = await this.#credentials.findByUserHandle(userHandle);
    } else if (decoys) {
      // Only for the time it takes: nobody has this handle, and a store that
      // refuses its format must not turn an unknown name into a 500.
      await this.#credentials.findByUserHandle(decoys.handle).catch(() => []);
    }
    const allowed = known.length > 0 || !decoys ? known : decoys.descriptors;

    const publicKey = await this.#verifier.generateAuthenticationOptions({
      rpID: this.#relyingParty.id,
      allowCredentials: allowed.map((credential) => ({
        id: credential.id,
        transports: credential.transports as Transports,
      })),
      challenge: this.#challenge(),
      timeout: this.#policy.timeoutMs,
      userVerification: this.#policy.userVerification,
    });

    const state = this.#newState();
    await this.#challenges.put(state, {
      challenge: publicKey.challenge,
      type: "authentication",
      userHandle: userHandle ?? decoys?.handle ?? null,
      expiresAt: this.#expiry(),
      ...(await this.#binding(options)),
    });

    return { state, publicKey };
  }

  /**
   * Verify an assertion, run the counter policy, and persist the outcome.
   *
   * On success the caller establishes the session from the returned
   * `userHandle`; this package deliberately knows nothing about sessions.
   */
  async finishAuthentication(
    input: FinishAuthenticationInput,
  ): Promise<FinishAuthenticationResult> {
    const record = await this.#pullChallenge(input.state, "authentication", input);
    const client = readResponse(input.response, ["clientDataJSON", "authenticatorData", "signature"]);

    // Resolved and validated per verification; see finishRegistration.
    const expectedOrigin = await this.#relyingParty.resolveOrigins();

    // The origin is decided BEFORE the credential is looked up. The library
    // checks it too, but only for a credential we hold; an unknown one stops
    // first, as `unknown_credential`. Left that way, a wrong-origin assertion
    // answers `origin_not_allowed` for a stored credential and
    // `verification_failed` for any other, which is a credential-existence
    // oracle. Here the answer depends on the origin alone.
    refuseForeignOrigin(client, expectedOrigin, this.#relyingParty.topOrigins);

    const credential = await this.#credentials.findById(input.response.id);
    if (!credential) {
      // Deliberately indistinguishable from a bad signature: same code family,
      // same HTTP status, byte-identical message. A distinct "we've never seen
      // that credential" answer is a credential-existence oracle.
      throw PasskeyError.unknownCredential();
    }

    // Username-first flow: the account we issued the challenge for must be the
    // account that owns the credential that answered it.
    if (record.userHandle !== null && record.userHandle !== credential.userHandle) {
      throw PasskeyError.userHandleMismatch();
    }

    // Discoverable flow: the authenticator reports the handle it stored, and it
    // must be the one we stored. A mismatch is an attack, not a curiosity.
    const assertedHandle = input.response.response.userHandle;
    if (assertedHandle && assertedHandle !== credential.userHandle) {
      throw PasskeyError.userHandleMismatch();
    }

    const nowIso = this.#nowIso();
    const { topOrigins } = this.#relyingParty;

    /*
     * The counter is ours to check, AFTER the signature.
     *
     * The library checks it too, but before it verifies the signature, and a
     * count nobody signed must not flag a credential. So the library is handed a
     * stored counter of `0`, which makes its check
     * `(next > 0 || 0 > 0) && next <= 0` — unsatisfiable — and the identical
     * rule runs below against the real stored value, once `verified` is true.
     *
     * The zeroing is confined to the argument; nothing persisted is touched.
     */
    let verification: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
    try {
      verification = await this.#verifier.verifyAuthenticationResponse({
        response: input.response,
        expectedChallenge: record.challenge,
        expectedOrigin,
        expectedRPID: this.#relyingParty.id,
        requireUserVerification: this.#policy.userVerification === "required",
        credential: {
          id: credential.id,
          publicKey: fromBase64Url(credential.publicKey),
          counter: 0,
          transports: credential.transports as Transports,
        },
        // v14 refuses a named top origin unless told which are expected; v13
        // has no such option and ignores it.
        ...(topOrigins.length > 0 ? { expectedTopOrigin: [...topOrigins] } : {}),
      });
    } catch (err) {
      // Redacted, because only a credential we hold gets this far.
      const { code, cause } = mapVerificationError(err);
      throw new PasskeyError(code, { cause, redact: true });
    }

    if (!verification.verified) {
      throw PasskeyError.verificationFailed();
    }

    const { newCounter } = verification.authenticationInfo;

    let clonedAt = credential.clonedAt;
    // `ignore` records nothing. That is what "this disables clone detection"
    // means, and why the option says so in those words.
    if (this.#policy.counterPolicy !== "ignore" && counterRegressed(credential.signCount, newCounter)) {
      // Flag BEFORE refusing. The counter is a one-shot detector: fail the login
      // without recording it and the real device's next attempt succeeds,
      // leaving no trace that anything was ever wrong.
      clonedAt = nowIso;
      await this.#credentials.flagCloned(credential.id, clonedAt);
      if (this.#policy.counterPolicy === "reject") {
        throw PasskeyError.counterRegressed();
      }
    }

    // ALWAYS, including when `newCounter` is 0. Skipping the zero case is the
    // most common silent defeat of the whole mechanism: the stored value never
    // advances, so every future comparison is against 0 and the check that is
    // supposed to catch a clone can never fire.
    await this.#credentials.updateAfterAuthentication(credential.id, newCounter, nowIso);

    const updated: StoredCredential = {
      ...credential,
      signCount: newCounter,
      lastUsedAt: nowIso,
      clonedAt,
    };

    // Only now, after the ceremony verified and its outcome is persisted.
    const certificate = await this.#issueCertificate(
      { ceremony: "authentication", rpId: this.#relyingParty.id, credentialId: credential.id, userHandle: credential.userHandle },
      input.certificateClaims,
    );

    return {
      credential: updated,
      summary: toPasskeySummary(updated),
      userHandle: credential.userHandle,
      certificate,
    };
  }

  /**
   * Issue and deliver a login certificate, when the host turned them on for
   * this ceremony. Returns `null` otherwise, having called nothing.
   */
  async #issueCertificate(
    subject: LoginCertificateSubject,
    claims: Record<string, unknown> | undefined,
  ): Promise<IssuedLoginCertificate | null> {
    const options = this.#certificates;
    if (!options) {
      return null;
    }
    const ceremonies = options.ceremonies ?? ["registration", "authentication"];
    if (!ceremonies.includes(subject.ceremony)) {
      return null;
    }

    const defaults = options.claims ? await options.claims({ ...subject }) : {};
    const issued = await issueLoginCertificate({
      ...subject,
      issuedAt: this.#nowIso(),
      nonce: toBase64Url(this.#randomBytes(CERTIFICATE_NONCE_BYTES)),
      claims: { ...defaults, ...(claims ?? {}) },
    });

    if (options.deliver) {
      await options.deliver(issued);
    }
    return issued;
  }

  /** Every passkey an account has enrolled, as client-safe summaries. */
  async listPasskeys(userHandle: string): Promise<PasskeySummary[]> {
    assertBase64Url(userHandle, "userHandle");
    const credentials = await this.#credentials.findByUserHandle(userHandle);
    return credentials.map(toPasskeySummary);
  }

  /**
   * Consume the challenge, then validate it.
   *
   * The `pull` is the first thing either finish handler does, before a single
   * byte of the response is looked at. That ordering IS the anti-replay
   * mechanism — see CONTRIBUTING.md, "The three things a reviewer should check
   * first".
   */
  async #pullChallenge(
    state: string,
    expected: "registration" | "authentication",
    binding: SessionBinding,
  ): Promise<{ challenge: string; userHandle: string | null }> {
    if (typeof state !== "string" || state.length === 0) {
      throw PasskeyError.invalidResponse();
    }

    const record = await this.#challenges.pull(state);
    if (!record) {
      throw PasskeyError.challengeNotFound();
    }
    // To another session this ceremony does not exist. A record that lost its
    // binding, or a caller that stopped sending one, is refused too.
    if ((record.session ?? undefined) !== (await this.#binding(binding)).session) {
      throw PasskeyError.challengeNotFound();
    }
    // Re-checked here even though a good store prunes expired records itself:
    // the store's clock is not ours, and a DB-backed store with no cleanup job
    // is a completely ordinary implementation of the interface.
    if (record.expiresAt <= this.#now()) {
      throw PasskeyError.challengeExpired();
    }
    if (record.type !== expected) {
      // A registration challenge may not be redeemed at the authentication
      // endpoint, nor the reverse.
      throw PasskeyError.challengeTypeMismatch();
    }

    return { challenge: record.challenge, userHandle: record.userHandle };
  }

  /** The record's `session` field, or nothing when the host does not bind. */
  async #binding({ session }: SessionBinding): Promise<{ session?: string }> {
    return session === undefined ? {} : { session: await sessionDigest(session as string) };
  }

  #challenge(): Uint8Array<ArrayBuffer> {
    return copyBytes(this.#randomBytes(CHALLENGE_BYTES));
  }

  #newState(): string {
    return toBase64Url(this.#randomBytes(STATE_BYTES));
  }

  #expiry(): number {
    return this.#now() + this.#policy.challengeTtlSeconds * 1000;
  }

  #nowIso(): string {
    return new Date(this.#now()).toISOString();
  }
}
