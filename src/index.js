const KID = "k1";

const EDGE_HEADERS = ["X-Edge-Kid", "X-Edge-IP", "X-Edge-Ts", "X-Edge-Sig"];

/** @type {{ secret: string, key: CryptoKey } | null} */
let cachedKey = null;

function bytesToBase64(buffer) {
	const bytes = new Uint8Array(buffer);
	let binary = "";
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary);
}

function base64ToBytes(value) {
	const binary = atob(value.trim());
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	return bytes;
}

async function sha256Hex(buffer) {
	const digest = await crypto.subtle.digest("SHA-256", buffer);
	return [...new Uint8Array(digest)]
		.map((byte) => byte.toString(16).padStart(2, "0"))
		.join("");
}

async function importSigningKey(secret) {
	if (cachedKey?.secret === secret) return cachedKey.key;
	const key = await crypto.subtle.importKey(
		"pkcs8",
		base64ToBytes(secret),
		{ name: "Ed25519" },
		false,
		["sign"],
	);
	cachedKey = { secret, key };
	return key;
}

function stripEdgeHeaders(headers) {
	for (const name of EDGE_HEADERS) headers.delete(name);
}

async function readBody(request) {
	if (request.method === "GET" || request.method === "HEAD") return new ArrayBuffer(0);
	return request.arrayBuffer();
}

function canonicalString({ method, url, ip, ts, bodyHash }) {
	return ["v1", KID, method, url.pathname, url.search, ip, ts, bodyHash].join("\n");
}

// Host y Content-Length vienen en el request de entrada. Pasarlos en un fetch nuevo
// lanza TypeError en el runtime (Error 1101). El runtime los recalcula.
const OUTBOUND_DROP = ["host", "content-length"];

async function forward(request, body, headers) {
	for (const name of OUTBOUND_DROP) headers.delete(name);
	return fetch(request.url, {
		method: request.method,
		headers,
		body: body.byteLength ? body : null,
		redirect: "manual",
	});
}

export default {
	async fetch(request, env) {
		const body = await readBody(request);
		const headers = new Headers(request.headers);
		stripEdgeHeaders(headers);

		try {
			const secret = env?.SIGNING_KEY_K1;
			if (!secret) throw new Error("missing signing key");

			const key = await importSigningKey(secret);
			const url = new URL(request.url);
			const ip = request.headers.get("CF-Connecting-IP") ?? "";
			const ts = String(Math.floor(Date.now() / 1000));
			const bodyHash = await sha256Hex(body);
			const canonical = canonicalString({
				method: request.method.toUpperCase(),
				url,
				ip,
				ts,
				bodyHash,
			});
			const signature = await crypto.subtle.sign(
				{ name: "Ed25519" },
				key,
				new TextEncoder().encode(canonical),
			);

			headers.set("X-Edge-Kid", KID);
			headers.set("X-Edge-IP", ip);
			headers.set("X-Edge-Ts", ts);
			headers.set("X-Edge-Sig", bytesToBase64(signature));
		} catch (error) {
			const name = error instanceof Error ? error.name : "Error";
			const message = error instanceof Error ? error.message : "signature failed";
			console.error(`edge signature failed: ${name}: ${message}`);
			stripEdgeHeaders(headers);
		}

		return forward(request, body, headers);
	},
};
