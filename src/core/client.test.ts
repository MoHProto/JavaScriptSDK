import { describe, it, expect, vi } from "vitest";
import { MoHProtoClient } from "./client";
import { bytesToHex, randomIdentity } from "../test-utils/crypto";

const HDR_SUB = "x-moh-sub";
const HDR_SIG = "x-moh-sig";
const HDR_TS = "x-moh-timestamp";
const HDR_NOTIFY = "x-moh-notify-url";

describe("MoHProtoClient", () => {
  it("throws when notifyGatewayUrl is missing", () => {
    expect(
      () =>
        new MoHProtoClient({
          notifyGatewayUrl: "",
        }),
    ).toThrow(/notifyGatewayUrl is required/);
  });

  it("throws from setIdentity when secret key hex is invalid", async () => {
    const c = new MoHProtoClient({
      notifyGatewayUrl: "https://gw.example/",
      fetch: vi.fn(),
    });
    await expect(c.setIdentity("not-hex")).rejects.toThrow(/setIdentity/);
  });

  it("throws when path is relative and baseUrl is omitted", async () => {
    const c = new MoHProtoClient({
      notifyGatewayUrl: "https://gw.example/",
      fetch: vi.fn(),
    });
    await expect(c.fetch("/rel")).rejects.toThrow(/baseUrl/);
  });

  it("resolves notify gateway once and signs requests when identity is set", async () => {
    const gatewayUrl = "https://gw.example/register";
    const notifyUrl = "https://notify.example/callback";
    const apiBase = "https://api.example";

    const { sk } = await randomIdentity();
    const secretHex = bytesToHex(sk);

    const fetchMock = vi.fn(
      async (url: string | URL, init?: RequestInit): Promise<Response> => {
        const u = typeof url === "string" ? url : url.toString();
        if (u === gatewayUrl && init?.method === "POST") {
          return new Response(notifyUrl, { status: 200 });
        }
        if (u.startsWith(`${apiBase}/hello`)) {
          return new Response("# ok", {
            status: 200,
            headers: { "Content-Type": "text/markdown; charset=utf-8" },
          });
        }
        throw new Error(`unexpected fetch: ${u}`);
      },
    );

    const client = new MoHProtoClient({
      notifyGatewayUrl: gatewayUrl,
      baseUrl: apiBase,
      fetch: fetchMock as typeof fetch,
    });
    await client.setIdentity(secretHex);
    expect(fetchMock).not.toHaveBeenCalled();

    const res = await client.fetch("/hello");
    expect(res.status).toBe("success");
    expect(res.body).toBe("# ok");

    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(
      fetchMock.mock.calls.map((c) => [
        typeof c[0] === "string" ? c[0] : (c[0] as URL).toString(),
        (c[1] as RequestInit | undefined)?.method,
      ]),
    ).toEqual([
      [gatewayUrl, "POST"],
      [`${apiBase}/hello`, "GET"],
    ]);

    const h1 = new Headers(fetchMock.mock.calls[1]![1]!.headers as HeadersInit);
    expect(h1.get(HDR_SUB)).toMatch(/^[0-9a-f]{64}$/i);
    expect(h1.get(HDR_SIG)).toMatch(/^[0-9a-f]{128}$/i);
    expect(h1.get(HDR_TS)).toBeTruthy();
    expect(h1.get(HDR_NOTIFY)).toBe(notifyUrl);

    const gatewayPosts = fetchMock.mock.calls.filter(
      ([u]) => (typeof u === "string" ? u : u.toString()) === gatewayUrl,
    );
    expect(gatewayPosts.length).toBe(1);

    await client.fetch("/hello");
    const gatewayPostsAfterSecond = fetchMock.mock.calls.filter(
      ([u]) => (typeof u === "string" ? u : u.toString()) === gatewayUrl,
    );
    expect(gatewayPostsAfterSecond.length).toBe(1);

    const apiCalls = fetchMock.mock.calls.filter(
      ([u]) => (typeof u === "string" ? u : u.toString()).startsWith(`${apiBase}/hello`),
    );
    expect(apiCalls.length).toBe(2);
    const h2 = new Headers(apiCalls[1]![1]!.headers as HeadersInit);
    expect(h2.get(HDR_NOTIFY)).toBeNull();
  });

  it("maps HTTP 401 to unauthorized MoHProtoResponse", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response("nope", { status: 401, headers: { "Content-Type": "text/plain" } }),
    );
    const client = new MoHProtoClient({
      notifyGatewayUrl: "https://gw.example/",
      baseUrl: "https://api.example",
      fetch: fetchMock as typeof fetch,
    });
    const res = await client.fetch("/x");
    expect(res.status).toBe("unauthorized");
    expect(res.body).toBe("nope");
  });

  it("maps redirect status to redirect MoHProtoResponse", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response("", {
        status: 302,
        headers: { Location: "/next" },
      }),
    );
    const client = new MoHProtoClient({
      notifyGatewayUrl: "https://gw.example/",
      baseUrl: "https://api.example",
      fetch: fetchMock as typeof fetch,
    });
    const res = await client.fetch("/r");
    expect(res.status).toBe("redirect");
    expect(res.redirectPath).toBe("/next");
  });

  it("maps HTTP 449 to input MoHProtoResponse", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response("What is your name?", {
        status: 449,
        statusText: "Reply With",
        headers: { "Content-Type": "text/markdown; charset=utf-8" },
      }),
    );
    const client = new MoHProtoClient({
      notifyGatewayUrl: "https://gw.example/",
      baseUrl: "https://api.example",
      fetch: fetchMock as typeof fetch,
    });
    const res = await client.fetch("/ask");
    expect(res.status).toBe("input");
    expect(res.body).toBe("What is your name?");
  });

  it("invokes handler with retry", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response("first", { status: 200, headers: { "Content-Type": "text/markdown" } }),
    );
    const handler = vi.fn(
      async (
        res: import("./response").MoHProtoResponse,
        retry: () => Promise<import("./response").MoHProtoResponse>,
      ) => {
        if (res.body === "first") {
          fetchMock.mockResolvedValueOnce(
            new Response("second", { status: 200, headers: { "Content-Type": "text/markdown" } }),
          );
          return retry();
        }
        return res;
      },
    );

    const client = new MoHProtoClient({
      notifyGatewayUrl: "https://gw.example/",
      baseUrl: "https://api.example",
      fetch: fetchMock as typeof fetch,
      handler,
    });

    const res = await client.fetch("/z");
    expect(handler).toHaveBeenCalled();
    expect(res.body).toBe("second");
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });
});
