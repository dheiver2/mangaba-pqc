# Integration guide

## REST from any language

Run `mpqc serve` (or the container). Then call it with a bearer API key. All binary
fields are base64.

```bash
curl -s -H "Authorization: Bearer $KEY" -d '{"kid":"bank","kind":"sig","profile":"general"}' https://pqc.example.com/v1/keys
curl -s -H "Authorization: Bearer $KEY" -d '{"kid":"bank","message":"cGF5IDEwMA=="}' https://pqc.example.com/v1/sign
```

**Java (11+)**

```java
var body = "{\"recipients\":[\"hospital\"],\"plaintext\":\"" +
    Base64.getEncoder().encodeToString(data) + "\",\"aad\":\"" +
    Base64.getEncoder().encodeToString(recordId.getBytes()) + "\"}";
var req = HttpRequest.newBuilder(URI.create(base + "/v1/encrypt"))
    .header("Authorization", "Bearer " + apiKey)
    .POST(HttpRequest.BodyPublishers.ofString(body)).build();
var resp = HttpClient.newHttpClient().send(req, HttpResponse.BodyHandlers.ofString());
```

**C# (.NET 8)**

```csharp
var http = new HttpClient { BaseAddress = new Uri(baseUrl) };
http.DefaultRequestHeaders.Authorization = new("Bearer", apiKey);
var resp = await http.PostAsJsonAsync("/v1/sign", new { kid = "bank", message = Convert.ToBase64String(payload) });
var sig = (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("signature").GetString();
```

**Node.js**

```js
const r = await fetch(`${base}/v1/verify`, { method: "POST",
  headers: { Authorization: `Bearer ${apiKey}` },
  body: JSON.stringify({ kid: "bank", message: Buffer.from(msg).toString("base64"), signature }) });
const { valid } = await r.json();
```

To generate a typed client, run any OpenAPI generator on `api/openapi.yaml`.

## Go library

```go
kp, _ := envelope.GenerateKey(suite.XWing768)
blob, _ := envelope.Seal(data, []envelope.Recipient{{KID: "a", Public: kp.Public}}, suite.XWing768, aad, suite.NewPolicy())
```

## Key custody

| Mode | Configuration |
|---|---|
| Passphrase (evaluation, small deployments) | `MPQC_PASSPHRASE` (≥ 12 characters) |
| HashiCorp Vault Transit (recommended) | `MPQC_VAULT_ADDR`, `MPQC_VAULT_TOKEN`, `MPQC_VAULT_KEY`; run Vault with an HSM seal for HSM-backed custody |
| Migrate passphrase → Vault | `MPQC_OLD_PASSPHRASE=... MPQC_VAULT_ADDR=... mpqc migrate-keys` |
| AWS KMS / Azure Key Vault / GCP KMS / PKCS#11 | implement `keystore.KeyWrapper` (3 methods) |

## TLS termination

Serve the API with `--tls-cert/--tls-key`. The server offers only TLS 1.3, with hybrid
groups first. If a load balancer terminates TLS, enable `X25519MLKEM768` on it:
- OpenSSL 3.5+: `Groups = X25519MLKEM768:X25519`;
- nginx: `ssl_ecdh_curve X25519MLKEM768:X25519;`.

Then check the result with `mpqc tls-check`.

## Kubernetes (sketch)

Run the container as a non-root Deployment:
- **Vault:** credentials come from a Secret or the Vault Agent injector.
- **API keys:** `MPQC_API_KEYS` comes from a Secret.
- **Storage:** a PersistentVolume is mounted at `/data`.
- **Probes:** readiness probe on `GET /v1/health`.

## CI gate

```yaml
- run: mpqc scan --format sarif --out mpqc.sarif --fail-on critical .
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: mpqc.sarif }
```
