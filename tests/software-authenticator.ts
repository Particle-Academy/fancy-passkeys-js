import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";

import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";

import { toBase64Url } from "../src/encoding.js";

import { ORIGIN, RP_ID } from "./helpers.js";

/** What a test may change about one response. Everything else is a normal browser's answer. */
export interface ResponseOptions {
  origin?: string;
  rpId?: string;
  userVerified?: boolean;
  /** Merged into the client data, for example `{ crossOrigin: true }`. */
  clientData?: Record<string, unknown>;
}

/**
 * A software authenticator, for TESTS ONLY, that completes real ceremonies
 * through the real `@simplewebauthn/server`.
 *
 * The key is ES256 from Node's own crypto. `src/` still contains no WebAuthn
 * cryptography, and nothing here is reachable from the package.
 */
export class SoftwareAuthenticator {
  readonly #privateKey: KeyObject;
  readonly #coseKey: Buffer;
  readonly rawId: Buffer;
  counter: number;

  constructor(rawId = "software-credential-01", counter = 0) {
    const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = pair.publicKey.export({ format: "jwk" });
    this.#privateKey = pair.privateKey;
    this.rawId = Buffer.from(rawId);
    this.counter = counter;
    // {1: 2, 3: -7, -1: 1, -2: x, -3: y}
    this.#coseKey = Buffer.concat([
      Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]),
      cborBytes(Buffer.from(jwk.x!, "base64url")),
      Buffer.from([0x22]),
      cborBytes(Buffer.from(jwk.y!, "base64url")),
    ]);
  }

  get id(): string {
    return toBase64Url(this.rawId);
  }

  get publicKey(): string {
    return toBase64Url(this.#coseKey);
  }

  register(challenge: string, options: ResponseOptions & { reportedId?: string } = {}): RegistrationResponseJSON {
    const length = Buffer.alloc(2);
    length.writeUInt16BE(this.rawId.length);
    const authData = Buffer.concat([
      this.#authData(options, 0x40),
      Buffer.alloc(16),
      length,
      this.rawId,
      this.#coseKey,
    ]);
    // {"fmt": "none", "attStmt": {}, "authData": bytes}
    const attestation = Buffer.concat([
      Buffer.from([0xa3]),
      cborText("fmt"),
      cborText("none"),
      cborText("attStmt"),
      Buffer.from([0xa0]),
      cborText("authData"),
      cborBytes(authData),
    ]);
    const id = options.reportedId ?? this.id;

    return {
      id,
      rawId: id,
      type: "public-key",
      clientExtensionResults: {},
      response: {
        clientDataJSON: toBase64Url(clientData("webauthn.create", challenge, options)),
        attestationObject: toBase64Url(attestation),
        transports: ["internal"],
      },
    };
  }

  /** Signs with the next count, or with `count` when a test needs another one. */
  assert(
    challenge: string,
    options: ResponseOptions & { userHandle?: string; count?: number; forged?: boolean } = {},
  ): AuthenticationResponseJSON {
    this.counter = options.count ?? this.counter + 1;
    const authData = this.#authData(options, 0);
    const data = clientData("webauthn.get", challenge, options);
    const signed = Buffer.concat([authData, createHash("sha256").update(data).digest()]);
    const signature = sign("sha256", options.forged ? Buffer.from("something else") : signed, this.#privateKey);

    return {
      id: this.id,
      rawId: this.id,
      type: "public-key",
      clientExtensionResults: {},
      response: {
        clientDataJSON: toBase64Url(data),
        authenticatorData: toBase64Url(authData),
        signature: toBase64Url(signature),
        ...(options.userHandle === undefined ? {} : { userHandle: options.userHandle }),
      },
    };
  }

  #authData(options: ResponseOptions, extraFlags: number): Buffer {
    const tail = Buffer.alloc(5);
    // UP, UV unless told otherwise, BE and BS (a synced passkey).
    tail[0] = 0x01 | (options.userVerified === false ? 0 : 0x04) | 0x08 | 0x10 | extraFlags;
    tail.writeUInt32BE(this.counter, 1);
    return Buffer.concat([createHash("sha256").update(options.rpId ?? RP_ID).digest(), tail]);
  }
}

function clientData(type: string, challenge: string, options: ResponseOptions): Buffer {
  return Buffer.from(
    JSON.stringify({
      type,
      challenge,
      origin: options.origin ?? ORIGIN,
      crossOrigin: false,
      ...options.clientData,
    }),
  );
}

function cborText(value: string): Buffer {
  return Buffer.concat([Buffer.from([0x60 | value.length]), Buffer.from(value)]);
}

function cborBytes(value: Buffer): Buffer {
  const head =
    value.length < 24
      ? Buffer.from([0x40 | value.length])
      : value.length < 256
        ? Buffer.from([0x58, value.length])
        : Buffer.from([0x59, value.length >> 8, value.length & 0xff]);
  return Buffer.concat([head, value]);
}
