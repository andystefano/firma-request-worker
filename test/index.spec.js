import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index.js";

const EMPTY_BODY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

function bytesToBase64(buffer) {
	const bytes = new Uint8Array(buffer);
	let binary = "";
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary);
}

function base64ToBytes(value) {
	const binary = atob(value);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	return bytes;
}

async function sha256Hex(buffer) {
	const digest = await crypto.subtle.digest("SHA-256", buffer);
	return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

let privateKeyB64;
let publicKey;

beforeAll(async () => {
	const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
	const pkcs8 = await crypto.subtle.exportKey("pkcs8", pair.privateKey);
	const rawPublic = await crypto.subtle.exportKey("raw", pair.publicKey);
	privateKeyB64 = bytesToBase64(pkcs8);
	publicKey = await crypto.subtle.importKey("raw", rawPublic, { name: "Ed25519" }, true, ["verify"]);
});

let captured;

beforeEach(() => {
	captured = null;
	vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
		captured = { url: String(url), init };
		return new Response("origen", { status: 200 });
	});
});

afterEach(() => {
	vi.restoreAllMocks();
});

async function run(request, env = { SIGNING_KEY_K1: privateKeyB64 }) {
	const ctx = createExecutionContext();
	const response = await worker.fetch(request, env, ctx);
	await waitOnExecutionContext(ctx);
	return response;
}

function edgeHeaders(init) {
	const headers = new Headers(init.headers);
	return {
		kid: headers.get("X-Edge-Kid"),
		ip: headers.get("X-Edge-IP"),
		ts: headers.get("X-Edge-Ts"),
		sig: headers.get("X-Edge-Sig"),
		hasAny: ["X-Edge-Kid", "X-Edge-IP", "X-Edge-Ts", "X-Edge-Sig"].some((name) => headers.has(name)),
	};
}

async function verifyCaptured(requestUrl, body) {
	const url = new URL(requestUrl);
	const { kid, ip, ts, sig } = edgeHeaders(captured.init);
	const canonical = ["v1", kid, captured.init.method.toUpperCase(), url.pathname, url.search, ip, ts, await sha256Hex(body)].join("\n");
	const ok = await crypto.subtle.verify(
		{ name: "Ed25519" },
		publicKey,
		base64ToBytes(sig),
		new TextEncoder().encode(canonical),
	);
	expect(ok).toBe(true);
}

describe("firma Ed25519 en el edge", () => {
	it("agrega los cuatro headers y la firma verifica", async () => {
		const body = new TextEncoder().encode("hola");
		const request = new Request("https://api-staging.midominio.cl/v1/pagos", {
			method: "POST",
			headers: { "CF-Connecting-IP": "203.0.113.10", "Content-Type": "text/plain" },
			body,
		});

		const response = await run(request);

		expect(response.status).toBe(200);
		expect(captured.url).toBe(request.url);
		expect(captured.init.redirect).toBe("manual");
		expect(new Headers(captured.init.headers).has("host")).toBe(false);
		expect(new Headers(captured.init.headers).has("content-length")).toBe(false);
		const signed = edgeHeaders(captured.init);
		expect(signed.kid).toBe("k1");
		expect(signed.ip).toBe("203.0.113.10");
		expect(signed.ts).toMatch(/^\d+$/);
		expect(signed.sig).toBeTruthy();
		await verifyCaptured(request.url, body.buffer);
		expect(new Uint8Array(captured.init.body)).toEqual(body);
	});

	it("pisa X-Edge-Sig y X-Edge-IP enviados por el cliente", async () => {
		const request = new Request("https://api-staging.midominio.cl/v1/pagos", {
			method: "POST",
			headers: {
				"CF-Connecting-IP": "203.0.113.10",
				"X-Edge-Sig": "firma-falsa",
				"X-Edge-IP": "1.2.3.4",
				"X-Edge-Kid": "otro",
				"X-Edge-Ts": "0",
			},
			body: "dato",
		});

		await run(request);

		const signed = edgeHeaders(captured.init);
		expect(signed.sig).not.toBe("firma-falsa");
		expect(signed.ip).toBe("203.0.113.10");
		expect(signed.kid).toBe("k1");
		expect(signed.ts).not.toBe("0");
		const raw = await new Request(request.url, { method: "POST", body: "dato" }).arrayBuffer();
		await verifyCaptured(request.url, raw);
	});

	it("un GET sin body firma el hash de 0 bytes", async () => {
		const request = new Request("https://api-staging.midominio.cl/salud", {
			method: "GET",
			headers: { "CF-Connecting-IP": "203.0.113.20" },
		});

		await run(request);

		expect(captured.init.body).toBeNull();
		const signed = edgeHeaders(captured.init);
		expect(signed.kid).toBe("k1");
		expect(signed.ip).toBe("203.0.113.20");
		expect(signed.ts).toMatch(/^\d+$/);
		expect(signed.sig).toBeTruthy();
		await verifyCaptured(request.url, new ArrayBuffer(0));
		const url = new URL(request.url);
		const canonical = ["v1", "k1", "GET", url.pathname, "", signed.ip, signed.ts, EMPTY_BODY_SHA256].join("\n");
		expect(
			await crypto.subtle.verify(
				{ name: "Ed25519" },
				publicKey,
				base64ToBytes(signed.sig),
				new TextEncoder().encode(canonical),
			),
		).toBe(true);
	});

	it("firma una query percent-encoded", async () => {
		const request = new Request("https://api-staging.midominio.cl/buscar?a=%C3%B1", {
			method: "GET",
			headers: { "CF-Connecting-IP": "203.0.113.30" },
		});

		await run(request);

		expect(new URL(captured.url).search).toBe("?a=%C3%B1");
		await verifyCaptured(request.url, new ArrayBuffer(0));
		const signed = edgeHeaders(captured.init);
		const canonical = ["v1", "k1", "GET", "/buscar", "?a=%C3%B1", "203.0.113.30", signed.ts, EMPTY_BODY_SHA256].join("\n");
		expect(
			await crypto.subtle.verify(
				{ name: "Ed25519" },
				publicKey,
				base64ToBytes(signed.sig),
				new TextEncoder().encode(canonical),
			),
		).toBe(true);
	});

	it("reenvía sin X-Edge-* si la clave falta o es inválida", async () => {
		const makeRequest = () =>
			new Request("https://api-staging.midominio.cl/v1/pagos", {
				method: "POST",
				headers: {
					"CF-Connecting-IP": "203.0.113.10",
					"X-Edge-Sig": "firma-falsa",
					"X-Edge-IP": "1.2.3.4",
				},
				body: "dato",
			});

		await run(makeRequest(), {});
		expect(edgeHeaders(captured.init).hasAny).toBe(false);

		await run(makeRequest(), { SIGNING_KEY_K1: "no-es-base64-valido!!!" });
		expect(edgeHeaders(captured.init).hasAny).toBe(false);

		await run(makeRequest(), { SIGNING_KEY_K1: bytesToBase64(new TextEncoder().encode("clave-invalida")) });
		expect(edgeHeaders(captured.init).hasAny).toBe(false);
	});
});
