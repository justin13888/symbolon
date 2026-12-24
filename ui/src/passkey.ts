import type { Schemas } from "./api";

/** A passkey's answer to a prompt. */
export type Answered = { id: string; answer: ReturnType<typeof answer> };

// The browser's own JSON helpers are missing in older versions, and broken by some password managers.

/** Decodes base64url. */
const toBytes = (text: string) =>
  Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));

/** Encodes as base64url. */
const toText = (buffer: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(buffer))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");

/** Turns the server's list of passkeys into the browser's. */
const descriptors = (list: Schemas["CredentialDescriptor"][] = []) =>
  list.map(({ id, transports }) => ({
    id: toBytes(id),
    type: "public-key" as const,
    ...(transports && { transports: transports as AuthenticatorTransport[] }),
  }));

/** Wraps the part of an answer that signing in and registering share. */
const answer = (credential: PublicKeyCredential, response: Record<string, unknown>) => ({
  id: credential.id,
  rawId: toText(credential.rawId),
  type: credential.type,
  clientExtensionResults: credential.getClientExtensionResults(),
  response,
});

/**
 * Keeps a prompt fetched ahead of the click that answers it, and fetches the next as soon as one is taken. A click that
 * finds one fresh calls the browser before awaiting anything, as Safari needs to offer its own passkeys. The server
 * keeps a prompt for 5 minutes.
 */
export function ahead(fetch: () => Promise<Schemas["Question"]>) {
  let next: { at: number; pending: Promise<Schemas["Question"]>; value?: Schemas["Question"] };
  const refill = () => {
    const kept = { at: Date.now(), pending: fetch() };
    kept.pending.then((value) => Object.assign(kept, { value }), () => {});
    next = kept;
  };
  refill();
  return () => {
    const taken = next;
    refill();
    return taken.value && Date.now() - taken.at < 4 * 60_000 ? taken.value : next.pending;
  };
}

/** Asks for a passkey the person has. Given a prompt, not a promise of one, it calls the browser at once. */
export async function usePasskey(question: Schemas["Question"] | Promise<Schemas["Question"]>): Promise<Answered> {
  const { id, options } = question instanceof Promise ? await question : question;
  const credential = (await navigator.credentials.get({
    publicKey: {
      challenge: toBytes(options.challenge),
      userVerification: "required",
      allowCredentials: descriptors(options.allowCredentials),
      ...(options.rpId && { rpId: options.rpId }),
      ...(options.timeout && { timeout: options.timeout }),
    },
  })) as PublicKeyCredential;
  const { authenticatorData, clientDataJSON, signature, userHandle } = credential.response as AuthenticatorAssertionResponse;
  return {
    id,
    answer: answer(credential, {
      authenticatorData: toText(authenticatorData),
      clientDataJSON: toText(clientDataJSON),
      signature: toText(signature),
      ...(userHandle && { userHandle: toText(userHandle) }),
    }),
  };
}

/** Makes a new passkey on a device the person chooses. */
export async function createPasskey({ id, options }: Schemas["Creation"]): Promise<Answered> {
  const credential = (await navigator.credentials.create({
    publicKey: {
      rp: options.rp,
      challenge: toBytes(options.challenge),
      user: { ...options.user, id: toBytes(options.user.id as string) },
      pubKeyCredParams: (options.pubKeyCredParams ?? []).map(({ alg }) => ({ type: "public-key", alg })),
      authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
      attestation: "none",
      ...(options.timeout && { timeout: options.timeout }),
    },
  })) as PublicKeyCredential;
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id,
    answer: answer(credential, {
      attestationObject: toText(response.attestationObject),
      clientDataJSON: toText(response.clientDataJSON),
      transports: response.getTransports?.() ?? [],
    }),
  };
}
