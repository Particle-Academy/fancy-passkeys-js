import { expect, it } from "vitest";
import { PasskeyServer } from "../src/server.js";
import { InMemoryChallengeStore, InMemoryCredentialStore } from "../src/stores.js";
import type { StoredCredential } from "../src/types.js";
import { ADA_HANDLE, GRACE_HANDLE, FakeVerifier, ada, makeRelyingParty,
  makeStoredCredential, registrationResponse, sequentialBytes } from "./helpers.js";

class OverwritingCredentialStore extends InMemoryCredentialStore {
  writes = 0;

  override async save(credential: StoredCredential): Promise<void> {
    this.writes++;
    await this.delete(credential.id);
    await super.save(credential);
  }
}

it("keeps another account unchanged when the verified registration ID differs from the response ID", async () => {
  const existing = makeStoredCredential({ id: "ZXhpc3RpbmctY3JlZGVudGlhbA", userHandle: GRACE_HANDLE, signCount: 12 });
  const credentials = new OverwritingCredentialStore([existing]);
  const verifier = new FakeVerifier();
  const verify = verifier.verifyRegistrationResponse.bind(verifier);
  verifier.verifyRegistrationResponse = async (options) => {
    const result = await verify(options);
    if (result.verified) result.registrationInfo.credential.id = existing.id;
    return result;
  };
  const server = new PasskeyServer({ relyingParty: makeRelyingParty(), credentials,
    challenges: new InMemoryChallengeStore(), verifier, randomBytes: sequentialBytes() });
  const start = await server.startRegistration(ada());
  const response = registrationResponse("dW51c2VkLWNyZWRlbnRpYWw");
  const error: unknown = await server.finishRegistration({ state: start.state, response }).catch((reason: unknown) => reason);

  expect(await credentials.findById(existing.id)).toEqual(existing);
  expect(credentials.writes).toBe(0);
  expect(await credentials.findByUserHandle(ADA_HANDLE)).toEqual([]);
  expect(error).toMatchObject({ code: "verification_failed" });
});

it("still saves a verified matching registration ID without changing another account", async () => {
  const existing = makeStoredCredential({ userHandle: GRACE_HANDLE, signCount: 12 });
  const credentials = new OverwritingCredentialStore([existing]);
  const server = new PasskeyServer({ relyingParty: makeRelyingParty(), credentials,
    challenges: new InMemoryChallengeStore(), verifier: new FakeVerifier(), randomBytes: sequentialBytes() });
  const start = await server.startRegistration(ada());
  const response = registrationResponse("bmV3LWNyZWRlbnRpYWw");
  const result = await server.finishRegistration({ state: start.state, response });

  expect(result.credential.id).toBe(response.id);
  expect(result.credential.userHandle).toBe(ADA_HANDLE);
  expect(await credentials.findById(existing.id)).toEqual(existing);
  expect(credentials.writes).toBe(1);
});
