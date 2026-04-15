import { getPublicKeyAsync, signAsync } from "@noble/ed25519";

export function bytesToHex(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i]!.toString(16).padStart(2, "0");
  }
  return s;
}

export async function randomIdentity(): Promise<{ sk: Uint8Array; subHex: string }> {
  const sk = new Uint8Array(32);
  crypto.getRandomValues(sk);
  const pub = await getPublicKeyAsync(sk);
  return { sk, subHex: bytesToHex(pub) };
}

export async function signMohPayload(
  sk: Uint8Array,
  method: string,
  rawPath: string,
  timestamp: string,
  body: string,
): Promise<string> {
  const payload = method + rawPath + timestamp + body;
  return bytesToHex(await signAsync(new TextEncoder().encode(payload), sk));
}
