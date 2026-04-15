import "./nobleSha512";
import { verify } from "@noble/ed25519";
import { extraKeyToHeaderName } from "./extraHeaders";
import type { MoHProtoRequest } from "./request";
import { response, type MoHProtoResponse } from "./response";

const HDR_SUB = "x-moh-sub";
const HDR_SIG = "x-moh-sig";
const HDR_TS = "x-moh-timestamp";
const HDR_NOTIFY = "x-moh-notify-url";

/** Ed25519 public key as hex (spec: 64 chars). */
const SUB_HEX_RE = /^[0-9a-fA-F]{64}$/;
/** Ed25519 signature as hex (spec: 128 chars). */
const SIG_HEX_RE = /^[0-9a-fA-F]{128}$/;

export type MoHProtoHandlerOptions = {
  title: string;
  icon?: string;
  root?: string;
  
  fetch?: typeof fetch;
  handler: (req: MoHProtoRequest) => Promise<MoHProtoResponse | string>;
  publicKeyGetter: (sub: string) => Promise<string | null>;
  notifyUrlSetter: (sub: string, url: string) => Promise<void>;
  notifyUrlGetter: (sub: string) => Promise<string | null>;
};

type ParsedHeaders = {
  sub: string | undefined;
  sig: string | undefined;
  timestamp: string | undefined;
  notifyUrl: string | undefined;
};

type AuthResult =
  | { kind: "anonymous" }
  | { kind: "authorized"; sub: string }
  | { kind: "unauthorized"; response: MoHProtoResponse };

export class MoHProtoHandler {
  readonly #opts: MoHProtoHandlerOptions;
  readonly #fetchImpl: typeof fetch;

  constructor(opts: MoHProtoHandlerOptions) {
    this.#opts = opts;
    this.#fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
  }

  /**
   * POSTs `body` to the stored notify URL for `sub` (e.g. scheduled work notifying a client by subscription id).
   * No-op if no URL is registered for `sub`.
   */
  async notify(sub: string, body: string): Promise<void> {
    if (!SUB_HEX_RE.test(sub)) {
      throw new Error("MoHProtoHandler.notify: invalid sub (expected 64 hex characters)");
    }
    const notifyUrl = await this.#opts.notifyUrlGetter(sub);
    if (!notifyUrl) {
      return;
    }
    const res = await this.#fetchImpl(notifyUrl, {
      method: "POST",
      headers: { "Content-Type": "text/plain; charset=utf-8" },
      body,
    });
    if (!res.ok) {
      throw new Error(`MoHProtoHandler.notify: POST failed (${notifyUrl}): HTTP ${res.status}`);
    }
  }

  /**
   * Minimalistic HTTP entrypoint.
   * Accepts a standard Fetch API `Request` (Cloudflare Workers / browser / Node / Deno).
   */
  async handle(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    const rawPath = url.pathname;
    const path = this.#normalizePath(rawPath);
    const body = await this.#readRequestBody(request, url);

    const h = this.#parseMohHeaders(request.headers);
    // Spec 4.2: payload uses the request path as received; routing may use a normalized path.
    const auth = await this.#evaluateAuthorization(h, method, rawPath, body);
    if (auth.kind === "unauthorized") {
      return this.#mergeMetadataHeaders(auth.response.toResponse());
    }

    const req: MoHProtoRequest = {
      path,
      body,
      sub: auth.kind === "authorized" ? auth.sub : undefined,
    };

    if (auth.kind === "authorized" && h.notifyUrl) {
      await this.#persistNotifyUrl(auth.sub, h.notifyUrl);
    }

    const raw = await this.#opts.handler(req);
    const moh = typeof raw === "string" ? response(raw) : raw;
    return this.#mergeMetadataHeaders(moh.toResponse());
  }

  #normalizePath(pathname: string): string {
    const root = this.#opts.root ?? "/";
    if (root === "/" || root === "") return pathname;
    const base = root.endsWith("/") ? root.slice(0, -1) : root;
    if (pathname === base || pathname === `${base}/`) return "/";
    if (pathname.startsWith(`${base}/`)) {
      const rest = pathname.slice(base.length);
      return rest.startsWith("/") ? rest : `/${rest}`;
    }
    return pathname;
  }

  async #readRequestBody(request: Request, url: URL): Promise<string> {
    const method = request.method.toUpperCase();
    if (method === "GET" || method === "HEAD") {
      return url.search.startsWith("?") ? url.search.slice(1) : url.search;
    }
    return request.text();
  }

  #parseMohHeaders(headers: Headers): ParsedHeaders {
    const sub = headers.get(HDR_SUB)?.trim() || undefined;
    const sig = headers.get(HDR_SIG)?.trim() || undefined;
    const timestamp = headers.get(HDR_TS)?.trim() || undefined;
    const notifyUrl = headers.get(HDR_NOTIFY)?.trim() || undefined;
    return { sub, sig, timestamp, notifyUrl };
  }

  async #evaluateAuthorization(
    h: ParsedHeaders,
    method: string,
    path: string,
    body: string,
  ): Promise<AuthResult> {
    if (!h.sub) {
      return { kind: "anonymous" };
    }

    if (!SUB_HEX_RE.test(h.sub)) {
      return {
        kind: "unauthorized",
        response: response().unauthorized("Invalid X-MoH-Sub (expected 64 hex characters)"),
      };
    }

    if (!h.sig || !h.timestamp) {
      return {
        kind: "unauthorized",
        response: response().unauthorized(),
      };
    }

    if (!SIG_HEX_RE.test(h.sig)) {
      return {
        kind: "unauthorized",
        response: response().unauthorized("Invalid X-MoH-Sig (expected 128 hex characters)"),
      };
    }

    const keyHex = await this.#resolvePublicKeyHex(h.sub);
    if (!SUB_HEX_RE.test(keyHex)) {
      return {
        kind: "unauthorized",
        response: response().unauthorized("Invalid registered public key"),
      };
    }

    const payload = this.#buildSignaturePayload(method, path, h.timestamp, body);
    if (!this.#verifyEd25519(keyHex, h.sig, payload)) {
      return {
        kind: "unauthorized",
        response: response().unauthorized("Invalid signature"),
      };
    }

    return { kind: "authorized", sub: h.sub };
  }

  async #resolvePublicKeyHex(sub: string): Promise<string> {
    const fromStore = await this.#opts.publicKeyGetter(sub);
    return fromStore ?? sub;
  }

  #buildSignaturePayload(method: string, path: string, timestamp: string, body: string): string {
    return method + path + timestamp + body;
  }

  #verifyEd25519(publicKeyHex: string, sigHex: string, payload: string): boolean {
    const pub = this.#hexToBytes(publicKeyHex);
    const sig = this.#hexToBytes(sigHex);
    const msg = new TextEncoder().encode(payload);
    if (!pub || pub.length !== 32 || !sig || sig.length !== 64) {
      return false;
    }
    return verify(sig, msg, pub);
  }

  #hexToBytes(hex: string): Uint8Array | null {
    if (hex.length % 2 !== 0) return null;
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
      const byte = parseInt(hex.slice(i, i + 2), 16);
      if (Number.isNaN(byte)) return null;
      out[i / 2] = byte;
    }
    return out;
  }

  async #persistNotifyUrl(sub: string, url: string): Promise<void> {
    await this.#opts.notifyUrlSetter(sub, url);
  }

  #mergeMetadataHeaders(res: Response): Response {
    const headers = new Headers(res.headers);
    if (this.#opts.icon) {
      const name = extraKeyToHeaderName("icon");
      if (!headers.has(name)) {
        headers.set(name, this.#opts.icon);
      }
    }
    if (this.#opts.title) {
      const name = extraKeyToHeaderName("title");
      if (!headers.has(name)) {
        headers.set(name, this.#opts.title);
      }
    }
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
  }
}
