/**
 * Genera un par Ed25519 e imprime las claves en base64.
 * No escribe archivos. La privada (PKCS#8) va a `wrangler secret`; la pública (raw) se guarda aparte.
 */
const { publicKey, privateKey } = await crypto.subtle.generateKey(
  { name: "Ed25519" },
  true,
  ["sign", "verify"],
);

const pkcs8 = await crypto.subtle.exportKey("pkcs8", privateKey);
const rawPublic = await crypto.subtle.exportKey("raw", publicKey);

const toBase64 = (buffer) => Buffer.from(buffer).toString("base64");

console.log("SIGNING_KEY_K1 (PKCS#8, base64) — secreto, no commitear:");
console.log(toBase64(pkcs8));
console.log("");
console.log("PUBLIC_KEY_K1 (raw, base64):");
console.log(toBase64(rawPublic));
