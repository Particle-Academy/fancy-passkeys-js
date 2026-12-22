import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import { afterEach, describe, expect, it, vi } from "vitest";

import { toBase64Url } from "../src/encoding.js";
import { createPasskeyHandlers, type PasskeyHooks, type PasskeyResponse } from "../src/http.js";
import type { PasskeyPolicy } from "../src/policy.js";
import { RelyingParty } from "../src/relying-party.js";
import { PasskeyServer, type PasskeyServerOptions } from "../src/server.js";
import { InMemoryChallengeStore, InMemoryCredentialStore } from "../src/stores.js";
import type { ChallengeRecord, PasskeyUser } from "../src/types.js";

import { ADA_HANDLE, GRACE_HANDLE, ORIGIN, RP_ID, ada, grace, makeRelyingParty, makeStoredCredential } from "./helpers.js";
import { SoftwareAuthenticator, type ResponseOptions } from "./software-authenticator.js";

/*
 * Whole ceremonies, through `./http` and the REAL `@simplewebauthn/server`.
 * No fake verifier: each of these is about what a caller can observe.
 */

interface Ctx {
  user: PasskeyUser | null;
  session?: string;
}

/** Ada has a passkey. Grace has an account without one. Nobody else exists. */
function setup(
  options: Partial<PasskeyServerOptions> = {},
  hooks: Partial<PasskeyHooks<Ctx>> = {},
  policy: Partial<PasskeyPolicy> = {},
) {
  const device = new SoftwareAuthenticator("ada-device-credential", 20);
  const credentials = new InMemoryCredentialStore([
    makeStoredCredential({ id: device.id, publicKey: device.publicKey, signCount: 20 }),
  ]);
  const server = new PasskeyServer({
    relyingParty: makeRelyingParty(),
    challenges: new InMemoryChallengeStore(),
    credentials,
    policy,
    ...options,
  });
  const people: Record<string, PasskeyUser> = { "ada@example.com": ada(), "grace@example.com": grace() };
  const onAuthenticated = vi.fn(async (userHandle: string) => ({ userHandle }));
  const handlers = createPasskeyHandlers<Ctx>(server, {
    currentUser: async (ctx) => ctx.user,
    resolveUserByEmail: async (email) => people[email.trim().toLowerCase()] ?? null,
    onAuthenticated,
    ...hooks,
  });
  return { device, credentials, server, handlers, onAuthenticated };
}

type Setup = ReturnType<typeof setup>;

const GUEST: Ctx = { user: null };

async function loginOptions(s: Setup, email?: string, ctx: Ctx = GUEST) {
  const { status, body } = await s.handlers.loginOptions({ ctx, body: email === undefined ? {} : { email } });
  expect(status).toBe(200);
  return body as { state: string; publicKey: { challenge: string; allowCredentials: Array<{ id: string }> } };
}

function login(s: Setup, state: string, response: unknown, ctx: Ctx = GUEST): Promise<PasskeyResponse> {
  return s.handlers.login({ ctx, body: { state, response } });
}

const REFUSED = {
  status: 401,
  body: { error: { code: "verification_failed", message: "The passkey could not be verified." } },
};
const MALFORMED = { status: 400, body: { error: { code: "invalid_response" } } };

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the signature is verified before the sign count is acted on", () => {
  it("a forged assertion with a low count changes no stored state", async () => {
    const s = setup();
    const before = await s.credentials.findById(s.device.id);
    const { state, publicKey } = await loginOptions(s);

    const answer = await login(s, state, s.device.assert(publicKey.challenge, { count: 1, forged: true }));

    expect(answer).toEqual(REFUSED);
    expect(await s.credentials.findById(s.device.id)).toEqual(before);
  });

  it("a genuine assertion with a low count still fails and still flags the credential", async () => {
    const s = setup();
    const { state, publicKey } = await loginOptions(s);

    const answer = await login(s, state, s.device.assert(publicKey.challenge, { count: 1 }));

    expect(answer).toEqual(REFUSED);
    expect(await s.credentials.findById(s.device.id)).toMatchObject({ signCount: 20, clonedAt: expect.any(String) });
  });
});

describe("a failed sign-in answers the same for a known and an unknown credential", () => {
  type Mutate = (response: AuthenticationResponseJSON) => unknown;
  const cases: Array<[string, ResponseOptions & { count?: number; forged?: boolean; userHandle?: string }, Mutate?]> = [
    ["a forged signature", { forged: true }],
    ["a low sign count", { count: 1 }],
    ["another RP ID", { rpId: "other.example" }],
    ["no user verification when it is required", { userVerified: false }],
    ["another origin", { origin: "https://other.example" }],
    ["another ceremony type", { clientData: { type: "webauthn.create" } }],
    ["another challenge", { clientData: { challenge: "AAAA" } }],
    ["another user handle", { userHandle: GRACE_HANDLE }],
    ["a cross-origin frame", { clientData: { crossOrigin: true } }],
    ["a cross-origin frame that names its top origin", { clientData: { crossOrigin: true, topOrigin: "https://other.example" } }],
    ["a different rawId", {}, (r) => ({ ...r, rawId: "AAAA" })],
    ["another credential type", {}, (r) => ({ ...r, type: "password" })],
    ["short authenticator data", {}, (r) => ({ ...r, response: { ...r.response, authenticatorData: "AAAA" } })],
    ["client data that is not JSON", {}, (r) => ({ ...r, response: { ...r.response, clientDataJSON: "AAAA" } })],
  ];

  it.each(cases)("%s", async (_name, options, mutate = (r) => r) => {
    const s = setup({}, {}, { userVerification: "required" });
    const stranger = new SoftwareAuthenticator("never-enrolled-device", 20);

    const answers = [];
    for (const device of [s.device, stranger]) {
      const { state, publicKey } = await loginOptions(s);
      answers.push(await login(s, state, mutate(device.assert(publicKey.challenge, options))));
    }

    expect(answers[0]).toEqual(answers[1]);
    expect(answers[0]!.status).toBeGreaterThanOrEqual(400);
    expect(answers[0]!.status).toBeLessThan(500);
    expect(s.onAuthenticated).not.toHaveBeenCalled();
  });

  it("keeps the precise code for the server's own logs", async () => {
    const s = setup();
    const started = await s.server.startAuthentication();

    await expect(
      s.server.finishAuthentication({
        state: started.state,
        response: s.device.assert(started.publicKey.challenge, { rpId: "other.example" }),
      }),
    ).rejects.toMatchObject({ code: "rp_id_mismatch", wireCode: "verification_failed", httpStatus: 401 });
  });
});

describe("sign-in by email does not tell who has an account", () => {
  /** Every account kind a stranger might try to tell apart, by email. */
  const ACCOUNTS: Record<string, Array<{ bytes: number; transports: string[] }>> = {
    "none@example.com": [],
    "one-small@example.com": [{ bytes: 16, transports: ["internal"] }],
    "one-key@example.com": [{ bytes: 64, transports: ["usb"] }],
    "many@example.com": [
      { bytes: 20, transports: ["hybrid", "internal"] },
      { bytes: 32, transports: [] },
      { bytes: 64, transports: ["usb", "nfc"] },
      { bytes: 255, transports: ["ble"] },
    ],
  };
  const EMAILS = [...Object.keys(ACCOUNTS), "nobody@example.com"];
  const handleOf = (email: string) => toBase64Url(new TextEncoder().encode(`handle of ${email}`));

  async function crowd(options: Partial<PasskeyServerOptions> = {}) {
    const s = setup(options, {
      resolveUserByEmail: async (email) =>
        email in ACCOUNTS ? { handle: handleOf(email), name: email, displayName: email } : null,
    });
    const devices: Record<string, SoftwareAuthenticator[]> = {};
    for (const [email, keys] of Object.entries(ACCOUNTS)) {
      devices[email] = keys.map(({ bytes }, index) => new SoftwareAuthenticator(`${index}${email}`.padEnd(bytes, "x").slice(0, bytes), 1));
      for (const [index, device] of devices[email].entries()) {
        const { transports } = keys[index]!;
        await s.credentials.save(
          makeStoredCredential({ id: device.id, publicKey: device.publicKey, userHandle: handleOf(email), signCount: 1, transports }),
        );
      }
    }
    return { ...s, devices };
  }

  /** The whole answer as text, with only the two random values taken out. */
  async function answerTo(s: Setup, body: unknown): Promise<string> {
    const answer = await s.handlers.loginOptions({ ctx: GUEST, body });
    const { state, publicKey } = answer.body as { state: string; publicKey: { challenge: string } };
    for (const random of [state, publicKey.challenge]) {
      expect(random).toMatch(/^[A-Za-z0-9_-]{43}$/);
    }
    return JSON.stringify(answer).replace(state, "<state>").replace(publicKey.challenge, "<challenge>");
  }

  it("answers every email with the same bytes, in every process", async () => {
    const [one, two] = [await crowd(), await crowd()];
    const expected =
      '{"status":200,"body":{"state":"<state>","publicKey":{"rpId":"example.com","challenge":"<challenge>",' +
      '"allowCredentials":[],"timeout":60000,"userVerification":"preferred"}}}';

    for (const email of EMAILS) {
      expect(await answerTo(one, { email }), email).toBe(expected);
      expect(await answerTo(two, { email }), email).toBe(expected);
    }
    expect(await answerTo(one, {})).toBe(expected);
  });

  it("does not look at anybody's passkeys to answer", async () => {
    const s = await crowd();
    const lookups = [vi.spyOn(s.credentials, "findByUserHandle"), vi.spyOn(s.credentials, "findById")];

    for (const email of EMAILS) await loginOptions(s, email);

    for (const lookup of lookups) expect(lookup).not.toHaveBeenCalled();
  });

  it.each([false, true])("refuses another person's valid passkey the same way for every email (listing: %s)", async (listing) => {
    const s = await crowd({ listCredentialsForUsername: listing });
    const mallory = new SoftwareAuthenticator("mallory-device-credential", 1);
    await s.credentials.save(
      makeStoredCredential({ id: mallory.id, publicKey: mallory.publicKey, userHandle: "bWFsbG9yeQ", signCount: 1 }),
    );

    for (const email of EMAILS) {
      const { state, publicKey } = await loginOptions(s, email);
      expect(await login(s, state, mallory.assert(publicKey.challenge)), email).toEqual(REFUSED);
    }
    expect(s.onAuthenticated).not.toHaveBeenCalled();
  });

  it("signs the owner in with any of the account's passkeys, and still needs no email", async () => {
    const s = await crowd();

    for (const [owner, devices] of Object.entries(s.devices)) {
      for (const device of devices) {
        for (const email of [owner, undefined]) {
          const { state, publicKey } = await loginOptions(s, email);
          const answer = await login(s, state, device.assert(publicKey.challenge, { userHandle: handleOf(owner) }));
          expect(answer, owner).toMatchObject({ status: 200, body: { user: { userHandle: handleOf(owner) } } });
        }
      }
    }
  });

  it("lists the account's passkeys only when the host asks for that", async () => {
    const s = await crowd({ listCredentialsForUsername: true });

    for (const email of EMAILS) {
      const { publicKey } = await loginOptions(s, email);
      expect(publicKey.allowCredentials, email).toEqual(
        (ACCOUNTS[email] ?? []).map(({ transports }, index) => ({ id: s.devices[email]![index]!.id, transports, type: "public-key" })),
      );
    }
    // A key that needs the list does not report whose it is.
    const [device] = s.devices["one-key@example.com"]!;
    const { state, publicKey } = await loginOptions(s, "one-key@example.com");
    expect(await login(s, state, device!.assert(publicKey.challenge))).toMatchObject({ status: 200 });
  });

  it("still lists them for a user handle the host itself vouches for", async () => {
    const s = await crowd();
    const { publicKey } = await s.server.startAuthentication({ userHandle: handleOf("many@example.com") });

    expect(publicKey.allowCredentials).toHaveLength(4);
  });
});

describe("a registration is finished by the account that started it", () => {
  it("refuses another signed-in account and stores nothing", async () => {
    const s = setup();
    const device = new SoftwareAuthenticator("new-device-credential");
    const started = await s.handlers.registerOptions({ ctx: { user: ada() } });
    const { state, publicKey } = started.body as { state: string; publicKey: { challenge: string } };

    const answer = await s.handlers.register({
      ctx: { user: grace() },
      body: { state, response: device.register(publicKey.challenge) },
    });

    expect(answer).toEqual(REFUSED);
    expect(await s.credentials.findById(device.id)).toBeNull();
  });

  it("accepts the account that started it", async () => {
    const s = setup();
    const device = new SoftwareAuthenticator("new-device-credential");
    const ctx = { user: grace() };
    const started = await s.handlers.registerOptions({ ctx });
    const { state, publicKey } = started.body as { state: string; publicKey: { challenge: string } };

    const answer = await s.handlers.register({ ctx, body: { state, response: device.register(publicKey.challenge) } });

    expect(answer.status).toBe(201);
    expect(await s.credentials.findById(device.id)).toMatchObject({ userHandle: GRACE_HANDLE });
  });
});

describe("a malformed body is a 400, never a throw", () => {
  const JUNK = [undefined, null, 7, "", "!!", "text with spaces", [], {}, true];

  it.each(["clientDataJSON", "authenticatorData", "signature"])("login, %s", async (field) => {
    const s = setup();
    for (const value of JUNK) {
      const { state, publicKey } = await loginOptions(s);
      const good = s.device.assert(publicKey.challenge);
      const answer = await login(s, state, { ...good, response: { ...good.response, [field]: value } });
      expect(answer, JSON.stringify(value)).toMatchObject(MALFORMED);
    }
  });

  it("login, the outer shape and the user handle", async () => {
    const s = setup();
    const bad: Array<(good: AuthenticationResponseJSON) => unknown> = [
      (r) => ({ id: r.id }),
      (r) => ({ ...r, response: null }),
      (r) => ({ ...r, response: [] }),
      (r) => ({ ...r, response: "x" }),
      (r) => ({ ...r, id: "" }),
      (r) => ({ ...r, rawId: 5 }),
      (r) => ({ ...r, response: { ...r.response, userHandle: 5 } }),
      (r) => ({ ...r, response: { ...r.response, userHandle: {} } }),
      (r) => ({ ...r, response: { ...r.response, clientDataJSON: toBase64Url(Buffer.from("null")) } }),
      (r) => ({ ...r, response: { ...r.response, clientDataJSON: toBase64Url(Buffer.from('{"origin":1}')) } }),
    ];
    for (const mutate of bad) {
      const { state, publicKey } = await loginOptions(s);
      const answer = await login(s, state, mutate(s.device.assert(publicKey.challenge)));
      expect(answer, String(mutate)).toMatchObject(MALFORMED);
    }
  });

  it("registration", async () => {
    const s = setup();
    const ctx = { user: ada() };
    const bad: Array<(good: RegistrationResponseJSON) => unknown> = [
      (r) => ({ id: r.id }),
      (r) => ({ ...r, response: null }),
      ...JUNK.map((value) => (r: RegistrationResponseJSON) => ({ ...r, response: { ...r.response, attestationObject: value } })),
      ...JUNK.map((value) => (r: RegistrationResponseJSON) => ({ ...r, response: { ...r.response, clientDataJSON: value } })),
      ...[7, "usb", {}, [1], [null]].map((value) => (r: RegistrationResponseJSON) => ({
        ...r,
        response: { ...r.response, transports: value },
      })),
    ];
    for (const [index, mutate] of bad.entries()) {
      const started = await s.handlers.registerOptions({ ctx });
      const { state, publicKey } = started.body as { state: string; publicKey: { challenge: string } };
      const device = new SoftwareAuthenticator(`junk-device-credential-${index}`);
      const answer = await s.handlers.register({
        ctx,
        body: { state, response: mutate(device.register(publicKey.challenge)) },
      });
      expect(answer, `case ${index}`).toMatchObject(MALFORMED);
    }
  });

  it("accepts null for the optional fields, as some clients send it", async () => {
    const s = setup();
    const { state, publicKey } = await loginOptions(s);
    const good = s.device.assert(publicKey.challenge);
    expect((await login(s, state, { ...good, response: { ...good.response, userHandle: null } })).status).toBe(200);

    const ctx = { user: ada() };
    const started = await s.handlers.registerOptions({ ctx });
    const options = started.body as { state: string; publicKey: { challenge: string } };
    const made = new SoftwareAuthenticator("second-device-credential").register(options.publicKey.challenge);
    const answer = await s.handlers.register({
      ctx,
      body: { state: options.state, response: { ...made, response: { ...made.response, transports: null } } },
    });
    expect(answer.status).toBe(201);
  });
});

describe("a cross-origin frame", () => {
  const TOP = "https://partner.example";
  const FRAMED = { crossOrigin: true, topOrigin: TOP };
  const framing = () => ({
    relyingParty: new RelyingParty({ id: RP_ID, name: "Example App", origins: [ORIGIN], topOrigins: [TOP] }),
  });

  async function signIn(s: Setup, clientData: Record<string, unknown>) {
    const { state, publicKey } = await loginOptions(s);
    return login(s, state, s.device.assert(publicKey.challenge, { clientData }));
  }

  async function enrol(s: Setup, clientData: Record<string, unknown>) {
    const started = await s.server.startRegistration(ada());
    return s.server.finishRegistration({
      state: started.state,
      response: new SoftwareAuthenticator("framed-device-credential").register(started.publicKey.challenge, { clientData }),
    });
  }

  it.each([[{ crossOrigin: true }], [FRAMED], [{ topOrigin: TOP }], [{ crossOrigin: "yes" }]])(
    "%j is refused by default, for sign-in and enrollment",
    async (clientData) => {
      const s = setup();
      expect(await signIn(s, clientData)).toMatchObject({ status: 400, body: { error: { code: "origin_not_allowed" } } });
      await expect(enrol(s, clientData)).rejects.toMatchObject({ code: "origin_not_allowed" });
    },
  );

  it("is accepted from a listed top origin, and from a browser that does not report one", async () => {
    for (const clientData of [FRAMED, { crossOrigin: true }]) {
      expect((await signIn(setup(framing()), clientData)).status).toBe(200);
      await expect(enrol(setup(framing()), clientData)).resolves.toBeTruthy();
    }
  });

  it("is refused from a top origin that is not listed", async () => {
    const clientData = { crossOrigin: true, topOrigin: "https://other.example" };
    expect((await signIn(setup(framing()), clientData)).status).toBe(400);
    await expect(enrol(setup(framing()), clientData)).rejects.toMatchObject({ code: "origin_not_allowed" });
  });

  it("client data without crossOrigin is an ordinary page", async () => {
    expect((await signIn(setup(), { crossOrigin: undefined })).status).toBe(200);
  });

  it("refuses a top origin that is not an exact https origin at construction", () => {
    for (const topOrigin of ["partner.example", "http://partner.example", `${TOP}/page`, ""]) {
      expect(
        () => new RelyingParty({ id: RP_ID, name: "Example App", origins: [ORIGIN], topOrigins: [topOrigin] }),
      ).toThrow(TypeError);
    }
  });
});

describe("the attested credential id", () => {
  it("must be the one the response names", async () => {
    const s = setup();
    const device = new SoftwareAuthenticator("attested-device-credential");
    const started = await s.server.startRegistration(ada());

    await expect(
      s.server.finishRegistration({
        state: started.state,
        response: device.register(started.publicKey.challenge, { reportedId: toBase64Url(Buffer.from("another-id")) }),
      }),
    ).rejects.toMatchObject({ code: "verification_failed" });
    expect(await s.credentials.findById(device.id)).toBeNull();
  });
});

describe("binding a ceremony to the browser session (opt-in)", () => {
  const session = { session: (ctx: Ctx) => ctx.session ?? null };
  const HERE: Ctx = { user: ada(), session: "session-one" };
  const ELSEWHERE: Ctx = { user: ada(), session: "session-two" };

  it("refuses a ceremony finished in another session, and accepts it in the same one", async () => {
    for (const [finish, status] of [[ELSEWHERE, 400], [HERE, 200]] as const) {
      const s = setup({}, session);
      const { state, publicKey } = await loginOptions(s, undefined, HERE);
      const answer = await login(s, state, s.device.assert(publicKey.challenge), finish);
      expect(answer.status).toBe(status);
      if (status === 400) {
        expect(answer.body).toMatchObject({ error: { code: "challenge_not_found" } });
      }
    }
    for (const [finish, status] of [[ELSEWHERE, 400], [HERE, 201]] as const) {
      const s = setup({}, session);
      const started = await s.handlers.registerOptions({ ctx: HERE });
      const { state, publicKey } = started.body as { state: string; publicKey: { challenge: string } };
      const response = new SoftwareAuthenticator("bound-device-credential").register(publicKey.challenge);
      expect((await s.handlers.register({ ctx: finish, body: { state, response } })).status).toBe(status);
    }
  });

  it("fails closed when the store drops the binding, and when the hook has no session", async () => {
    class ForgetfulStore extends InMemoryChallengeStore {
      override async pull(handle: string): Promise<ChallengeRecord | null> {
        const record = await super.pull(handle);
        return record && { challenge: record.challenge, type: record.type, userHandle: record.userHandle, expiresAt: record.expiresAt };
      }
    }
    const s = setup({ challenges: new ForgetfulStore() }, session);
    const { state, publicKey } = await loginOptions(s, undefined, HERE);
    expect((await login(s, state, s.device.assert(publicKey.challenge), HERE)).status).toBe(400);

    await expect(s.handlers.loginOptions({ ctx: GUEST, body: {} })).rejects.toThrow(TypeError);
  });

  it("never stores the session itself", async () => {
    const challenges = new InMemoryChallengeStore();
    const put = vi.spyOn(challenges, "put");
    await loginOptions(setup({ challenges }, session), undefined, HERE);

    expect(put.mock.calls[0]![1].session).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(JSON.stringify(put.mock.calls)).not.toContain("session-one");
  });

  it("leaves the record as it was when the hook is absent", async () => {
    const challenges = new InMemoryChallengeStore();
    const put = vi.spyOn(challenges, "put");
    await loginOptions(setup({ challenges }));

    expect(Object.keys(put.mock.calls[0]![1]).sort()).toEqual(["challenge", "expiresAt", "type", "userHandle"]);
  });
});
