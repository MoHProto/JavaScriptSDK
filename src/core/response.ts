import { extraKeyToHeaderName } from "./extraHeaders";

export type MoHProtoStatus =
  | "success"
  | "unauthorized"
  | "error"
  | "redirect"
  | "input";

export type MoHProtoResponse = {
  /**
   * Raw response body.
   */
  body: string;

  /**
   * Status of the response.
   */
  status: MoHProtoStatus;

  /**
   * When `status` is `"redirect"`, the `Location` header value (absolute URL or path).
   */
  redirectPath: string | undefined;

  /**
   * Optional metadata as camelCase keys; serialized to `X-MoH-Extra-*` response headers.
   */
  readonly extra: Readonly<Record<string, string>>;

  /**
   * Set optional metadata (e.g. `title`, `icon`). Serialized as `X-MoH-Extra-Title`, `X-MoH-Extra-Icon`, etc.
   */
  setExtra(key: string, value: string): MoHProtoResponse;

  /**
   * Set the response body.
   */
  setBody(body: string): MoHProtoResponse;

  /**
   * Set the response status.
   */
  setStatus(status: MoHProtoStatus): MoHProtoResponse;

  /**
   * Convert the response into a platform Response.
   */
  toResponse(): Response;

  /**
   * Create an unauthorized response.
   */
  unauthorized(message?: string): MoHProtoResponse;

  /**
   * Create a redirect response (`302 Found`, `Location` header).
   */
  redirect(path: string): MoHProtoResponse;

  /**
   * Reply-with-input response (`449 Reply With`, body is the prompt or form spec).
   */
  input(body: string): MoHProtoResponse;
};

class MoHProtoResponseBuilder {
  body: string = "";
  status: MoHProtoStatus = "success";
  redirectPath: string | undefined = undefined;
  #extra: Record<string, string> = {};

  constructor(body: string, status: MoHProtoStatus, extra?: Record<string, string>) {
    this.body = body;
    this.status = status;
    if (extra) {
      for (const [k, v] of Object.entries(extra)) {
        this.#extra[k] = v;
      }
    }
  }

  get extra(): Readonly<Record<string, string>> {
    return { ...this.#extra };
  }

  setExtra(key: string, value: string): this {
    const k = key.trim();
    if (!k) {
      throw new Error("MoHProto: setExtra key must be non-empty");
    }
    this.#extra[k] = value;
    return this;
  }

  setBody(body: string): this {
    this.body = body;
    return this;
  }

  setStatus(status: MoHProtoStatus): this {
    this.status = status;
    if (status !== "redirect") {
      this.redirectPath = undefined;
    }
    return this;
  }

  #applyExtraHeaders(headers: Headers): void {
    for (const [k, v] of Object.entries(this.#extra)) {
      headers.set(extraKeyToHeaderName(k), v);
    }
  }

  toResponse(): Response {
    if (this.status === "redirect") {
      if (this.redirectPath === undefined || this.redirectPath === "") {
        throw new Error('MoHProto: "redirect" status requires a non-empty redirectPath');
      }
      const headers = new Headers();
      headers.set("Location", this.redirectPath);
      this.#applyExtraHeaders(headers);
      return new Response(this.body, { status: 302, headers });
    }

    if (this.status === "input") {
      const headers = new Headers();
      headers.set("Content-Type", "text/markdown; charset=utf-8");
      this.#applyExtraHeaders(headers);
      return new Response(this.body, { status: 449, statusText: "Reply With", headers });
    }

    const status =
      this.status === "success" ? 200 : this.status === "unauthorized" ? 401 : 500;
    const headers = new Headers();
    headers.set("Content-Type", "text/markdown; charset=utf-8");
    this.#applyExtraHeaders(headers);
    return new Response(this.body, { status, headers });
  }

  unauthorized(message?: string): this {
    this.status = "unauthorized";
    this.redirectPath = undefined;
    if (message !== undefined) {
      this.body = message;
    }
    return this;
  }

  redirect(path: string): this {
    this.status = "redirect";
    this.redirectPath = path;
    return this;
  }

  input(body: string): this {
    this.status = "input";
    this.redirectPath = undefined;
    this.body = body;
    return this;
  }
}

export function response(
  body: string = "",
  status: MoHProtoStatus = "success",
  extra?: Record<string, string>,
): MoHProtoResponse {
  return new MoHProtoResponseBuilder(body, status, extra);
}
