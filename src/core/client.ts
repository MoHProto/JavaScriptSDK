import "./nobleSha512";
import { getPublicKeyAsync, signAsync } from "@noble/ed25519";
import { parseMoHExtraHeaders } from "./extraHeaders";
import type { MoHProtoResponse } from "./response";
import { response } from "./response";

const HDR_SUB = "x-moh-sub";
const HDR_SIG = "x-moh-sig";
const HDR_TS = "x-moh-timestamp";
const HDR_NOTIFY = "x-moh-notify-url";

export type MoHProtoClientHandler = (
  res: MoHProtoResponse,
  retry: () => Promise<MoHProtoResponse>,
) => Promise<MoHProtoResponse>;

export type MoHProtoClientOptions = {
  notifyGatewayUrl: string;
  handler?: MoHProtoClientHandler;
  /**
   * Base URL for relative `path` arguments (e.g. `https://api.example.com`).
   * If omitted, `path` must be an absolute URL.
   */
  baseUrl?: string;
  fetch?: typeof fetch;
};

export type MoHProtoFetchOptions = {
  method?: string;
  /**
   * Raw markdown body for non-GET methods. For GET/HEAD, the signature body is taken from the URL query string.
   */
  body?: string;
};

/**
 * MoH client: signed requests, optional notify URL registration via `notifyGatewayUrl`, and response handling with `retry()`.
 */
export class MoHProtoClient {
  readonly #opts: Required<Pick<MoHProtoClientOptions, "notifyGatewayUrl">> &
    Omit<MoHProtoClientOptions, "notifyGatewayUrl">;
  readonly #fetchImpl: typeof fetch;

  #privateKey: Uint8Array | undefined;
  #subHex: string | undefined;

  /** URL string returned by POST `notifyGatewayUrl` (cached for the session). */
  #resolvedNotifyUrl: string | undefined;
  #notifyUrlFetch: Promise<string> | undefined;

  /**
   * After a successful authorized request that carried `x-moh-notify-url`, the server has stored it — omit the header until restart.
   */
  #notifyUrlAcknowledgedByServer = false;

  constructor(opts: MoHProtoClientOptions) {
    if (!opts.notifyGatewayUrl) {
      throw new Error("MoHProtoClient: notifyGatewayUrl is required");
    }
    this.#opts = opts;
    this.#fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
  }

  /**
   * Set the Ed25519 secret key (32 bytes as 64 hex characters). Derives `X-MoH-Sub` (public key hex).
   */
  async setIdentity(secretKeyHex: string): Promise<void> {
    const sk = this.#hexToBytes(secretKeyHex);
    if (!sk || sk.length !== 32) {
      throw new Error("MoHProtoClient: setIdentity expects a 64-character hex string (32-byte secret key)");
    }
    this.#privateKey = sk;
    const pub = await getPublicKeyAsync(sk);
    this.#subHex = this.#bytesToHex(pub);
  }

  /**
   * Perform a MoH request. Parses the HTTP `Response` into {@link MoHProtoResponse} and runs `handler` when set.
   */
  async fetch(
    path: string,
    query?: string | Record<string, string>,
    options?: MoHProtoFetchOptions,
  ): Promise<MoHProtoResponse> {
    const run = async (): Promise<MoHProtoResponse> => {
      const httpRes = await this.#performHttpFetch(path, query, options);
      return this.#moHProtoResponseFromHttpResponse(httpRes);
    };

    const handler = this.#opts.handler;
    if (!handler) {
      return run();
    }

    const retry = async (): Promise<MoHProtoResponse> => run();
    let res = await run();
    res = await handler(res, retry);
    return res;
  }

  async #performHttpFetch(
    path: string,
    query?: string | Record<string, string>,
    options?: MoHProtoFetchOptions,
  ): Promise<Response> {
    const method = (options?.method ?? "GET").toUpperCase();
    const url = this.#buildUrl(path, query);
    const pathname = url.pathname;
    const bodyForSig =
      method === "GET" || method === "HEAD"
        ? url.search.startsWith("?")
          ? url.search.slice(1)
          : url.search
        : (options?.body ?? "");

    const headers = new Headers();
    headers.set("Accept", "text/markdown, text/plain;q=0.9, */*;q=0.1");
    if (method !== "GET" && method !== "HEAD") {
      headers.set("Content-Type", "text/markdown; charset=utf-8");
    }

    await this.#applyMohAuthHeaders(headers, method, pathname, bodyForSig);

    const init: RequestInit = { method, headers };
    if (method !== "GET" && method !== "HEAD" && options?.body !== undefined) {
      init.body = options.body;
    }

    const res = await this.#fetchImpl(url, init);

    if (!this.#notifyUrlAcknowledgedByServer && this.#subHex && res.ok) {
      this.#notifyUrlAcknowledgedByServer = true;
    }

    return res;
  }

  async #applyMohAuthHeaders(
    headers: Headers,
    method: string,
    pathname: string,
    bodyForSig: string,
  ): Promise<void> {
    if (!this.#privateKey || !this.#subHex) {
      return;
    }

    headers.set(HDR_SUB, this.#subHex);
    const ts = Math.floor(Date.now() / 1000).toString();
    headers.set(HDR_TS, ts);

    const payload = method + pathname + ts + bodyForSig;
    const sig = await signAsync(new TextEncoder().encode(payload), this.#privateKey);
    headers.set(HDR_SIG, this.#bytesToHex(sig));

    if (!this.#notifyUrlAcknowledgedByServer) {
      const notifyUrl = await this.#getNotifyUrlFromGateway();
      headers.set(HDR_NOTIFY, notifyUrl);
    }
  }

  async #getNotifyUrlFromGateway(): Promise<string> {
    if (this.#resolvedNotifyUrl) {
      return this.#resolvedNotifyUrl;
    }
    if (!this.#notifyUrlFetch) {
      this.#notifyUrlFetch = (async () => {
        try {
          const res = await this.#fetchImpl(this.#opts.notifyGatewayUrl, {
            method: "POST",
            headers: { Accept: "text/plain, */*" },
          });
          if (!res.ok) {
            throw new Error(`MoHProtoClient: notify gateway POST failed: HTTP ${res.status}`);
          }
          const text = (await res.text()).trim();
          if (!text) {
            throw new Error("MoHProtoClient: notify gateway returned an empty body");
          }
          this.#resolvedNotifyUrl = text;
          return text;
        } catch (e) {
          this.#notifyUrlFetch = undefined;
          throw e;
        }
      })();
    }
    return this.#notifyUrlFetch;
  }

  #buildUrl(path: string, query?: string | Record<string, string>): URL {
    const base = this.#opts.baseUrl;
    const pathLooksAbsolute = /^[a-zA-Z][a-zA-Z\d+\-.]*:/.test(path);
    if (!pathLooksAbsolute && !base) {
      throw new Error("MoHProtoClient: pass baseUrl in options or use an absolute URL for path");
    }
    const url = pathLooksAbsolute ? new URL(path) : new URL(path, base);

    if (query === undefined) {
      return url;
    }
    if (typeof query === "string") {
      url.search = query.startsWith("?") ? query : query === "" ? "" : `?${query}`;
    } else {
      url.search = new URLSearchParams(query).toString();
    }
    return url;
  }

  async #moHProtoResponseFromHttpResponse(res: Response): Promise<MoHProtoResponse> {
    const body = await res.text();
    const extra = parseMoHExtraHeaders(res.headers);
    if (res.status === 401) {
      return response(body, "unauthorized", extra).unauthorized();
    }
    if (res.status === 449) {
      return response(body, "input", extra).input(body);
    }
    if (res.status === 302 || res.status === 301 || res.status === 303 || res.status === 307 || res.status === 308) {
      const loc = res.headers.get("Location") ?? "";
      return response(body, "redirect", extra).redirect(loc);
    }
    if (res.ok) {
      return response(body, "success", extra);
    }
    return response(body, "error", extra);
  }

  #bytesToHex(bytes: Uint8Array): string {
    let s = "";
    for (let i = 0; i < bytes.length; i++) {
      s += bytes[i]!.toString(16).padStart(2, "0");
    }
    return s;
  }

  #hexToBytes(hex: string): Uint8Array | null {
    const t = hex.trim();
    if (t.length % 2 !== 0) return null;
    const out = new Uint8Array(t.length / 2);
    for (let i = 0; i < t.length; i += 2) {
      const byte = parseInt(t.slice(i, i + 2), 16);
      if (Number.isNaN(byte)) return null;
      out[i / 2] = byte;
    }
    return out;
  }
}
