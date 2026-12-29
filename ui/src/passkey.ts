import type { Schemas } from "./api";
import { explain, h, run, say } from "./page";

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
 * Makes a button that asks for a passkey, then calls use. Safari offers its own passkeys only to a click that calls the
 * browser before awaiting anything, so ask fetches each prompt ahead. Nothing else waits for one: until it's there, the
 * button says that it's loading. If none came, it works all the same, and a click tries again. The next prompt is
 * fetched only once use has failed: a sign-in changes the browser's cookie, and the server refuses what was sent with
 * the old one. first is a prompt that the page already has.
 */
export function passkeyButton(label: string, className: string, ask: () => Promise<Schemas["Question"]>,
  use: (answered: Answered) => Promise<unknown>, first?: Schemas["Question"]) {
  let next = first && { at: Date.now(), question: first };
  const old = () => next && Date.now() - next.at > 4 * 60_000; // the server keeps it for 5
  /** Fetches a prompt. If a click wants it, that person hears what came of it. */
  const refill = async (clicked = false) => {
    next = undefined;
    made.ariaDisabled = "true"; // it can still have the focus, and run, which disables every button for a while, leaves this alone
    const at = Date.now();
    const failed = await ask().then((question) => void (next = { at, question }), explain);
    made.ariaDisabled = "false";
    if (clicked && made.isConnected) say(failed ?? "The page had to catch up. Press the button again.", failed !== undefined);
  };
  const made = h("button", { type: "button", className: `${className} ahead`, onclick: () => {
    if (made.ariaDisabled === "true") return;
    if (!next || old()) {
      say("");
      return void refill(true);
    }
    const { question } = next;
    next = undefined;
    void run(async () => {
      try {
        await use(await usePasskey(question));
      } catch (error) {
        void refill();
        throw error;
      }
    });
  } }, h("span", {}, label), h("span", {}, "loading…"));
  // Whoever comes back to a page that was left open finds it ready.
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && made.isConnected && old()) void refill();
  });
  if (!next) void refill();
  return made;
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
