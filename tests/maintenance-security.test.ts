import { describe, expect, it } from "vitest";
import { createPasskeyHandlers } from "../src/http.js";
import { toBase64Url } from "../src/encoding.js";
import { PasskeyServer } from "../src/server.js";
import { InMemoryChallengeStore, InMemoryCredentialStore } from "../src/stores.js";
import { ADA_HANDLE, GRACE_HANDLE, ORIGIN, FakeVerifier, ada, grace, authenticationResponse,
  makeRelyingParty, makeStoredCredential, registrationResponse, sequentialBytes } from "./helpers.js";

function setup() {
  const verifier = new FakeVerifier();
  const credentials = new InMemoryCredentialStore();
  const server = new PasskeyServer({ relyingParty: makeRelyingParty(), credentials,
    challenges: new InMemoryChallengeStore(), verifier, randomBytes: sequentialBytes() });
  return { server, verifier, credentials };
}

function clientData(type: string, challenge: string, extra: Record<string, unknown> = {}) {
  return toBase64Url(new TextEncoder().encode(JSON.stringify({ type, challenge, origin: ORIGIN, crossOrigin: false, ...extra })));
}

describe("maintenance security", () => {
  it("refuses a different current account before saving a registration", async () => {
    const { server, credentials } = setup();
    const start = await server.startRegistration(ada());
    const response = registrationResponse("ZXhhbXBsZQ");
    response.response.clientDataJSON = clientData("webauthn.create", start.publicKey.challenge);
    const input = { state: start.state, response, userHandle: GRACE_HANDLE };
    await expect(server.finishRegistration(input)).rejects.toMatchObject({ code: "user_handle_mismatch" });
    expect(await credentials.findById(response.id)).toBeNull();
  });

  it("keeps registration behavior when an app supplies no current account", async () => {
    const { server, credentials } = setup();
    const start = await server.startRegistration(ada());
    const response = registrationResponse("ZXhhbXBsZQ");
    response.response.clientDataJSON = clientData("webauthn.create", start.publicKey.challenge);
    await server.finishRegistration({ state: start.state, response });
    expect((await credentials.findById(response.id))?.userHandle).toBe(ADA_HANDLE);
  });

  it("the HTTP handler passes the account signed in at registration finish", async () => {
    const { server, credentials } = setup();
    let current = ada();
    const handlers = createPasskeyHandlers(server, { currentUser: async () => current, onAuthenticated: async () => null });
    const start = await handlers.registerOptions({ ctx: null });
    const body = start.body as { state: string; publicKey: { challenge: string } };
    current = grace();
    const response = registrationResponse("ZXhhbXBsZQ");
    response.response.clientDataJSON = clientData("webauthn.create", body.publicKey.challenge);
    const result = await handlers.register({ ctx: null, body: { state: body.state, response } });
    expect(result.status).toBe(401);
    expect(await credentials.findById(response.id)).toBeNull();
  });

  it("does not change clone state for an unverified counter exception", async () => {
    const { server, verifier, credentials } = setup();
    const stored = makeStoredCredential({ signCount: 10 });
    await credentials.save(stored);
    const start = await server.startAuthentication({ userHandle: ADA_HANDLE });
    const response = authenticationResponse(stored.id, ADA_HANDLE);
    response.response.clientDataJSON = clientData("webauthn.get", start.publicKey.challenge);
    verifier.authenticationError = new Error("Response counter value 1 was lower than expected 10");
    await expect(server.finishAuthentication({ state: start.state, response })).rejects.toBeDefined();
    expect(await credentials.findById(stored.id)).toEqual(stored);
  });

  it("still flags a verified regressed counter", async () => {
    const { server, verifier, credentials } = setup();
    const stored = makeStoredCredential({ signCount: 10 });
    await credentials.save(stored);
    const start = await server.startAuthentication({ userHandle: ADA_HANDLE });
    const response = authenticationResponse(stored.id, ADA_HANDLE);
    response.response.clientDataJSON = clientData("webauthn.get", start.publicKey.challenge);
    verifier.newCounter = 5;
    await expect(server.finishAuthentication({ state: start.state, response })).rejects.toMatchObject({ code: "counter_regressed" });
    expect((await credentials.findById(stored.id))?.clonedAt).not.toBeNull();
    expect((await credentials.findById(stored.id))?.signCount).toBe(10);
  });

  for (const extra of [{ crossOrigin: true }, { crossOrigin: true, topOrigin: "https://embed.example.com" },
    { crossOrigin: false, topOrigin: "https://embed.example.com" }]) {
    it(`refuses a registration iframe ${JSON.stringify(extra)}`, async () => {
      const { server, verifier, credentials } = setup();
      const start = await server.startRegistration(ada());
      const response = registrationResponse("ZXhhbXBsZQ");
      response.response.clientDataJSON = clientData("webauthn.create", start.publicKey.challenge, extra);
      await expect(server.finishRegistration({ state: start.state, response })).rejects.toMatchObject({ code: "origin_not_allowed" });
      expect(verifier.lastRegistrationOpts).toBeNull();
      expect(await credentials.findById(response.id)).toBeNull();
    });
  }

  it("refuses an authentication iframe before invoking verification", async () => {
    const { server, verifier, credentials } = setup();
    const stored = makeStoredCredential();
    await credentials.save(stored);
    const start = await server.startAuthentication({ userHandle: ADA_HANDLE });
    const response = authenticationResponse(stored.id, ADA_HANDLE);
    response.response.clientDataJSON = clientData("webauthn.get", start.publicKey.challenge, { crossOrigin: true });
    await expect(server.finishAuthentication({ state: start.state, response })).rejects.toMatchObject({ code: "origin_not_allowed" });
    expect(verifier.lastAuthenticationOpts).toBeNull();
    expect(await credentials.findById(stored.id)).toEqual(stored);
  });

  it("preserves the old discovery setting and listed sign-in flow", async () => {
    const { server, credentials } = setup();
    await credentials.save(makeStoredCredential());
    const registration = await server.startRegistration(ada());
    expect(registration.publicKey.authenticatorSelection?.residentKey).toBe("preferred");
    expect((await server.startAuthentication({ userHandle: ADA_HANDLE })).publicKey.allowCredentials).toHaveLength(1);
  });

  it("answers an iframe the same before an unknown credential lookup", async () => {
    const { server, verifier } = setup();
    const start = await server.startAuthentication();
    const response = authenticationResponse("bm90LXN0b3JlZA");
    response.response.clientDataJSON = clientData("webauthn.get", start.publicKey.challenge, { crossOrigin: true });
    await expect(server.finishAuthentication({ state: start.state, response })).rejects.toMatchObject({ code: "origin_not_allowed" });
    expect(verifier.lastAuthenticationOpts).toBeNull();
  });
});
