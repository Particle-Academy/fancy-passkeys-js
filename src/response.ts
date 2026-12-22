import { fromBase64Url } from "./encoding.js";
import { PasskeyError } from "./errors.js";

/** base64url, with the optional padding some clients add. */
const BASE64URL_FIELD = /^[A-Za-z0-9_-]+={0,2}$/;

/** The fields of the client data this package reads itself. */
export interface ClientData {
  origin: string;
  crossOrigin: unknown;
  topOrigin: unknown;
}

/**
 * Check the shape of what the browser sent, before anything uses it.
 *
 * TypeScript's types say nothing about a request body. A field that is missing
 * or not base64url text is `invalid_response` (400), decided from the response
 * alone. What the bytes MEAN is the library's job, and stays there.
 */
export function readResponse(response: unknown, fields: readonly string[]): ClientData {
  const outer = asObject(response);
  const inner = asObject(outer["response"]);

  for (const value of [outer["id"], outer["rawId"], ...fields.map((field) => inner[field])]) {
    if (typeof value !== "string" || !BASE64URL_FIELD.test(value)) {
      throw PasskeyError.invalidResponse();
    }
  }

  const { userHandle, transports } = inner;
  if (userHandle !== undefined && userHandle !== null && typeof userHandle !== "string") {
    throw PasskeyError.invalidResponse();
  }
  if (
    transports !== undefined &&
    transports !== null &&
    !(Array.isArray(transports) && transports.every((transport) => typeof transport === "string"))
  ) {
    throw PasskeyError.invalidResponse();
  }

  let decoded: unknown;
  try {
    decoded = JSON.parse(new TextDecoder().decode(fromBase64Url(inner["clientDataJSON"] as string)));
  } catch (err) {
    throw PasskeyError.invalidResponse({ cause: err });
  }
  const { origin, crossOrigin, topOrigin } = asObject(decoded);
  if (typeof origin !== "string") {
    throw PasskeyError.invalidResponse();
  }
  return { origin, crossOrigin, topOrigin };
}

function asObject(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw PasskeyError.invalidResponse();
  }
  return value as Record<string, unknown>;
}
