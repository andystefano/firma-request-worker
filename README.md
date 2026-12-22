# Firma de requests en el edge (Ed25519)

Worker de Cloudflare que corre en cada request de staging, arma un string canónico v1 y lo firma con Ed25519. La firma viaja al origen en headers `X-Edge-*`. Este repo no verifica la firma: eso queda en el backend.

Dominio: `api-staging.midominio.cl` (zona `midominio.cl`), con el DNS en naranja. La ruta está en `routes` (no `custom_domain`) para que `fetch` siga al origen.

## String canónico v1

Líneas unidas por `\n`, sin salto de línea al final:

1. `v1`
2. `kid` (`k1`)
3. Método HTTP en mayúsculas
4. Path crudo, percent-encoded (`url.pathname`)
5. Query con `?` adelante, o string vacío si no hay query (`url.search`)
6. IP del cliente (`CF-Connecting-IP`)
7. Timestamp unix en segundos, como string
8. SHA-256 en hex minúsculas de los bytes crudos del body (hash de 0 bytes si el body está vacío; GET y HEAD se tratan como body vacío)

La firma es Ed25519 sobre los bytes UTF-8 de ese string, en base64.

Headers que el Worker escribe con `set()`, reemplazando lo que mande el cliente:

| Header | Valor |
| --- | --- |
| `X-Edge-Kid` | `k1` |
| `X-Edge-IP` | IP usada en el canónico |
| `X-Edge-Ts` | Timestamp usado en el canónico |
| `X-Edge-Sig` | Firma en base64 |

Si la clave falta o no se puede importar, el request se reenvía igual y se eliminan esos cuatro headers. El origen debe rechazar un request sin firma. El log es `edge signature failed`, sin material de clave ni body.

## Secreto

`SIGNING_KEY_K1`: clave privada Ed25519 en PKCS#8, codificada en base64. Vive solo como secreto de Wrangler. No va en el repo, ni en `.env`, ni en `.dev.vars`.

Generar el par (imprime por consola y no escribe archivos):

```bash
node scripts/gen-keys.mjs
```

Guarda la pública (raw, base64) fuera del repo. La privada se carga en el paso de despliegue.

## Desarrollo

```bash
cd edge-firma
npm install
npm test
```

## Despliegue a staging

Desde `edge-firma/`, con la sesión de Wrangler ya autenticada (`npx wrangler login`):

```bash
npx wrangler secret put SIGNING_KEY_K1
npx wrangler deploy
```

`secret put` pide el valor por stdin. Pega la línea PKCS#8 en base64 que imprimió `scripts/gen-keys.mjs` y confirma.

Logs en vivo:

```bash
npx wrangler tail
```

Prueba contra staging (el origen debe recibir los cuatro headers; hoy todavía no los verifica):

```bash
curl -sS -D - -o NUL -X POST "https://api-staging.midominio.cl/v1/pagos?a=%C3%B1" -H "Content-Type: application/json" --data "{\"monto\":100}"
```

En PowerShell, `curl` es alias de `Invoke-WebRequest`. Usa `curl.exe` con el mismo argumento.
