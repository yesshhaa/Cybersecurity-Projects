import { createHash, generateKeyPairSync } from "node:crypto";
import jwt from "jsonwebtoken";

const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });

export function issueSession(userId: string): string {
  return jwt.sign({ sub: userId }, privateKey, { algorithm: "ES256", expiresIn: "1h" });
}

export function etag(body: string): string {
  return createHash("sha1").update(body).digest("hex");
}
