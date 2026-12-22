import { toBase64Url } from "./encoding.js";

/** The shortest key accepted, in bytes. */
const MIN_KEY_BYTES = 32;

/** One made-up entry for `allowCredentials`. */
export interface DecoyDescriptor {
  id: string;
  transports: string[];
}

/**
 * Made-up passkeys for sign-in by username.
 *
 * An unknown name, and an account without passkeys, are answered with entries
 * shaped like real ones that stay the same for that name, because real ones stay
 * the same too. They come from a keyed hash of the name: without the key nobody
 * can tell them from real ones, and with the same key every process gives the
 * same answer.
 */
export class Decoys {
  readonly #raw: Uint8Array<ArrayBuffer>;
  readonly #temporary: boolean;
  #key: ReturnType<typeof globalThis.crypto.subtle.importKey> | null = null;
  #warned = false;

  constructor(key: string | Uint8Array | undefined) {
    this.#temporary = key === undefined;
    const bytes = key === undefined ? globalThis.crypto.getRandomValues(new Uint8Array(MIN_KEY_BYTES)) : key;
    this.#raw = new Uint8Array(typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes);
    if (this.#raw.length < MIN_KEY_BYTES) {
      throw new TypeError(`PasskeyServer \`decoyKey\` must be at least ${MIN_KEY_BYTES} bytes of secret random text.`);
    }
  }

  /** The handle an unknown name is bound to (no account has it), and its entries. */
  async for(username: string): Promise<{ handle: string; descriptors: DecoyDescriptor[] }> {
    this.#warnOnce();
    const name = username.normalize("NFKC").trim().toLowerCase();
    const shape = await this.#hash("shape", name);
    // One passkey for most names, two for some.
    const count = shape[0]! < 64 ? 2 : 1;
    const descriptors: DecoyDescriptor[] = [];
    for (let index = 0; index < count; index += 1) {
      const size = [16, 20, 32][shape[1 + index]! % 3]!;
      const id = await this.#hash(`credential ${index}`, name);
      descriptors.push({ id: toBase64Url(id.subarray(0, size)), transports: ["hybrid", "internal"] });
    }
    return { handle: toBase64Url((await this.#hash("handle", name)).subarray(0, 32)), descriptors };
  }

  async #hash(purpose: string, name: string): Promise<Uint8Array> {
    const { subtle } = globalThis.crypto;
    this.#key ??= subtle.importKey("raw", this.#raw, { name: "HMAC", hash: "SHA-512" }, false, ["sign"]);
    return new Uint8Array(await subtle.sign("HMAC", await this.#key, new TextEncoder().encode(`${purpose}\0${name}`)));
  }

  #warnOnce(): void {
    if (!this.#temporary || this.#warned) {
      return;
    }
    this.#warned = true;
    globalThis.process?.emitWarning?.(
      "Sign-in by email is in use without a `decoyKey`, so the answer for an unknown email changes on every restart and differs between processes. Set PasskeyServer's `decoyKey` to at least 32 secret random bytes, the same in every process.",
      { type: "FancyPasskeysWarning" },
    );
  }
}
