import { describe, it, expect, vi, afterEach } from "vitest";
import type { MoHProtoHandlerOptions } from "./handler";
import { MoHProtoHandler } from "./handler";
import { randomIdentity, signMohPayload } from "../test-utils/crypto";

const HDR_SUB = "x-moh-sub";
const HDR_SIG = "x-moh-sig";
const HDR_TS = "x-moh-timestamp";
const HDR_NOTIFY = "x-moh-notify-url";

function createHandler(overrides: Partial<MoHProtoHandlerOptions> = {}) {
  return new MoHProtoHandler({
    title: "Test",
    handler: async (req) => JSON.stringify({ path: req.path, sub: req.sub }),
    publicKeyGetter: async () => null,
    notifyUrlSetter: async () => {},
    notifyUrlGetter: async () => null,
    ...overrides,
  });
}

describe("MoHProtoHandler", () => {
  describe("handle", () => {
    it("handles anonymous requests (no X-MoH-Sub)", async () => {
      const h = createHandler({
        handler: async (req) => {
          expect(req.sub).toBeUndefined();
          return "ok";
        },
      });
      const res = await h.handle(new Request("https://example.com/hello"));
      expect(res.status).toBe(200);
      expect(await res.text()).toBe("ok");
    });

    it("returns 401 for invalid X-MoH-Sub format", async () => {
      const h = createHandler();
      const res = await h.handle(
        new Request("https://example.com/", {
          headers: { [HDR_SUB]: "not-valid-hex" },
        }),
      );
      expect(res.status).toBe(401);
    });

    it("returns 401 when X-MoH-Sub is set but signature headers are missing", async () => {
      const { subHex } = await randomIdentity();
      const h = createHandler();
      const res = await h.handle(
        new Request("https://example.com/", {
          headers: { [HDR_SUB]: subHex },
        }),
      );
      expect(res.status).toBe(401);
    });

    it("authorizes a valid signed request (public key = sub)", async () => {
      const { sk, subHex } = await randomIdentity();
      const method = "GET";
      const rawPath = "/resource";
      const ts = "1700000000";
      const body = "";
      const sig = await signMohPayload(sk, method, rawPath, ts, body);

      const h = createHandler({
        handler: async (req) => {
          expect(req.sub).toBe(subHex);
          expect(req.path).toBe("/resource");
          return "signed-ok";
        },
      });

      const res = await h.handle(
        new Request(`https://example.com${rawPath}`, {
          method,
          headers: {
            [HDR_SUB]: subHex,
            [HDR_SIG]: sig,
            [HDR_TS]: ts,
          },
        }),
      );
      expect(res.status).toBe(200);
      expect(await res.text()).toBe("signed-ok");
    });

    it("uses publicKeyGetter when it returns a key", async () => {
      const { sk, subHex } = await randomIdentity();
      const wrongSub = "a".repeat(64);
      const method = "POST";
      const rawPath = "/api";
      const ts = "1700000001";
      const requestBody = "hello";
      const sig = await signMohPayload(sk, method, rawPath, ts, requestBody);

      const h = createHandler({
        publicKeyGetter: async (sub) => (sub === wrongSub ? subHex : null),
        handler: async (req) => {
          expect(req.sub).toBe(wrongSub);
          return "ok";
        },
      });

      const res = await h.handle(
        new Request(`https://example.com${rawPath}`, {
          method,
          headers: {
            [HDR_SUB]: wrongSub,
            [HDR_SIG]: sig,
            [HDR_TS]: ts,
          },
          body: requestBody,
        }),
      );
      expect(res.status).toBe(200);
    });

    it("strips root prefix for handler path when root is set", async () => {
      const h = createHandler({
        root: "/api",
        handler: async (req) => {
          expect(req.path).toBe("/v1");
          return "ok";
        },
      });
      const res = await h.handle(new Request("https://example.com/api/v1"));
      expect(res.status).toBe(200);
    });

    it("calls notifyUrlSetter when authorized and X-MoH-Notify-Url is present", async () => {
      const { sk, subHex } = await randomIdentity();
      const setter = vi.fn(async () => {});
      const method = "GET";
      const rawPath = "/";
      const ts = "1700000002";
      const sig = await signMohPayload(sk, method, rawPath, ts, "");
      const notifyUrl = "https://notify.example/cb";

      const h = createHandler({
        notifyUrlSetter: setter,
        handler: async () => "ok",
      });

      await h.handle(
        new Request(`https://example.com${rawPath}`, {
          headers: {
            [HDR_SUB]: subHex,
            [HDR_SIG]: sig,
            [HDR_TS]: ts,
            [HDR_NOTIFY]: notifyUrl,
          },
        }),
      );
      expect(setter).toHaveBeenCalledWith(subHex, notifyUrl);
    });

    it("merges title into response headers when not already set", async () => {
      const h = createHandler({
        title: "My App",
        handler: async () => "body",
      });
      const res = await h.handle(new Request("https://example.com/"));
      expect(res.headers.get("X-MoH-Extra-Title")).toBe("My App");
    });
  });

  describe("notify", () => {
    const originalFetch = globalThis.fetch;

    afterEach(() => {
      globalThis.fetch = originalFetch;
    });

    it("throws when sub is not 64 hex characters", async () => {
      const h = createHandler();
      await expect(h.notify("bad", "x")).rejects.toThrow(/invalid sub/);
    });

    it("POSTs to stored notify URL when registered", async () => {
      const { subHex } = await randomIdentity();
      const target = "https://notify.example/hook";
      const fetchMock = vi.fn().mockResolvedValue(new Response("", { status: 200 }));
      const h = createHandler({
        notifyUrlGetter: async (sub) => (sub === subHex ? target : null),
        fetch: fetchMock as typeof fetch,
      });

      await h.notify(subHex, "ping");
      expect(fetchMock).toHaveBeenCalledWith(
        target,
        expect.objectContaining({
          method: "POST",
          headers: { "Content-Type": "text/plain; charset=utf-8" },
          body: "ping",
        }),
      );
    });

    it("throws when POST is not ok", async () => {
      const { subHex } = await randomIdentity();
      const fetchMock = vi.fn().mockResolvedValue(new Response("", { status: 500 }));
      const h = createHandler({
        notifyUrlGetter: async () => "https://notify.example/hook",
        fetch: fetchMock as typeof fetch,
      });
      await expect(h.notify(subHex, "x")).rejects.toThrow(/POST failed/);
    });
  });
});
