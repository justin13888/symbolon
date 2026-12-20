import createClient from "openapi-fetch";
import type { components, paths } from "./schema";

export type Schemas = components["schemas"];

/** The server's API, typed from its own description. */
export const api = createClient<paths>();

/** A refusal, with a text meant for the person at the page. */
export class Refused extends Error {}

/** Returns a call's answer, or throws what went wrong. */
export async function ok<T>(call: Promise<{ data?: T; error?: Schemas["ErrorModel"] }>): Promise<T> {
  const { data, error } = await call;
  if (data !== undefined) return data;
  throw new Refused(error?.detail ?? "The server didn't answer. Try again.");
}
