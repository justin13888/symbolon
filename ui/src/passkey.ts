import { Refused, type Schemas } from "./api";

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
 * Fetches a prompt ahead of the click that answers it, and returns what that click runs: it asks for a passkey, then
 * calls use. A page shows its button only after that, since Safari offers its own passkeys only to a click that calls
 * the browser before awaiting anything. The next prompt is fetched only once use has failed: a sign-in changes the
 * browser's cookie, and the server refuses what was sent with the old one. It keeps a prompt for 5 minutes.
 */
export async function ahead(fetch: () => Promise<Schemas["Question"]>) {
  let next: { at: number; question: Schemas["Question"] } | undefined;
  const refill = async () => {
    const at = Date.now();
    next = { at, question: await fetch() };
  };
  await refill().catch(() => {}); // the click tries again, and says what's wrong
  return async (use: (answered: Answered) => Promise<unknown>) => {
    const taken = next;
    next = undefined;
    if (!taken || Date.now() - taken.at > 4 * 60_000) {
      await refill();
      throw new Refused("The page had to catch up. Press the button again.");
    }
    try {
      await use(await usePasskey(taken.question));
    } catch (error) {
      await refill().catch(() => {});
      throw error;
    }
  };
}

/** Asks for a passkey the person has. It calls the browser before awaiting anything. */
export async function usePasskey({ id, options }: Schemas["Question"]): Promise<Answered> {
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
