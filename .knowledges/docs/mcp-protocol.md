# MCP Protocol Conformance

- **Status:** Draft
- **Dokumen terkait:** `prd.md` (FR-5, FR-7, FR-9), `architecture.md`, `../features/security-routing.md`, `../features/tunnel-domain.md`
- **Transport:** HTTP/streamable + HTTP+SSE (kompatibilitas)
- **Di luar scope:** stdio

Dokumen ini mengunci perilaku protokol yang terlihat oleh klien MCP. Fokusnya adalah **HTTP/streamable** dan **HTTP+SSE**, termasuk session, resumability, error, auth, dan batas resource. stdio tidak didukung karena sudah ditangani klien/launcher MCP lain.

## 1. Prinsip

- **Satu kontrak, banyak klien:** perilaku harus konsisten untuk klien MCP mana pun, termasuk yang memakai OAuth + PKCE.
- **Capability-gated:** server hanya mengiklankan fitur yang benar-benar diimplementasikan.
- **Session eksplisit:** setiap koneksi punya identitas, masa hidup, dan batas.
- **SSE adalah transport, bukan auth:** stream boleh terbuka, tetapi setiap request tetap melewati auth dan policy.
- **Error selalu eksplisit:** tidak ada request yang berakhir tanpa status.
- **Deny by default:** method, tool, origin, dan host yang tidak dikenal ditolak.
- **Tanpa secret di URL/log:** token tidak boleh masuk query string atau log akses.

## 2. Transport yang didukung

| Mode | Status | Endpoint indikatif | Catatan |
| --- | --- | --- | --- |
| **Streamable HTTP** | Utama | `POST/GET/DELETE /mcp` | Satu endpoint; respons bisa JSON atau SSE. |
| **HTTP+SSE (legacy)** | Kompatibilitas | `GET /sse`, `POST /messages` | Untuk klien lama; dapat dimatikan per workspace. |
| **stdio** | Tidak didukung | — | Ditangani klien/launcher MCP lain. |

- Workspace memilih mode transport yang diaktifkan: `streamable`, `sse`, atau keduanya.
- Path dapat dikonfigurasi per workspace; default `/mcp` dan `/sse`.
- Kedua mode memakai auth, policy, queue, dan session store yang sama.

## 3. Streamable HTTP

### 3.1 Request

```http
POST /mcp HTTP/1.1
Content-Type: application/json
Accept: application/json, text/event-stream
Authorization: Bearer <token>
Mcp-Session-Id: <session>        # setelah initialize
MCP-Protocol-Version: 2025-06-18
```

- Body adalah satu pesan JSON-RPC 2.0 (request, notification, atau response).
- `Accept` wajib memuat `application/json` dan/atau `text/event-stream`.
- `Mcp-Session-Id` tidak dikirim pada `initialize`; server yang menetapkannya.
- `MCP-Protocol-Version` wajib pada request setelah `initialize`.

### 3.2 Response

| Kondisi | Status | Body |
| --- | --- | --- |
| Request dengan hasil langsung | `200` | JSON-RPC response (`application/json`) |
| Request yang menghasilkan stream | `200` | `text/event-stream` |
| Notification/response tanpa body | `202` | Kosong |
| Session tidak dikenal/kedaluwarsa | `404` | JSON-RPC error |
| Method/transport tidak didukung | `405` | `Allow` header |
| `Accept` tidak cocok | `406` | JSON-RPC error |
| Body terlalu besar | `413` | JSON-RPC error |
| `Content-Type` salah | `415` | JSON-RPC error |
| Rate limit | `429` | `Retry-After` |
| Auth gagal | `401`/`403` | `WWW-Authenticate` bila relevan |

- Response stream memakai SSE dan diakhiri saat response JSON-RPC terkirim.
- Server boleh mengirim notifikasi progress di stream yang sama sebelum response final.
- `Mcp-Session-Id` dan `MCP-Protocol-Version` disertakan pada response yang relevan.

### 3.3 GET stream

- `GET /mcp` membuka SSE untuk pesan yang diprakarsai server (notifikasi, progress, list-changed).
- Wajib menyertakan `Mcp-Session-Id` yang valid.
- `Last-Event-ID` dipakai untuk melanjutkan stream setelah putus.
- Bila server tidak mendukung GET stream, kembalikan `405`.

### 3.4 DELETE session

- `DELETE /mcp` mengakhiri session secara eksplisit.
- Idempoten: session yang sudah hilang tetap menghasilkan sukses atau `404` sesuai kebijakan.
- Menghapus session tidak menghapus workspace, token, atau data proyek.

## 4. HTTP+SSE (legacy)

### 4.1 Alur

1. Klien `GET /sse` dengan auth.
2. Server mengirim `event: endpoint` berisi URL POST untuk pesan klien.
3. Klien `POST /messages?sessionId=<id>` untuk setiap pesan JSON-RPC.
4. Server mengirim respons/notifikasi lewat stream SSE yang sama.

```text
event: endpoint
data: /messages?sessionId=01J...

event: message
data: {"jsonrpc":"2.0","id":1,"result":{...}}
```

- `sessionId` di query **bukan** pengganti auth; `Authorization` tetap wajib.
- `sessionId` harus acak, tidak dapat diprediksi, dan terikat ke workspace + identitas token.
- `POST` mengembalikan `202` setelah pesan diterima; hasil dikirim lewat SSE.
- Koneksi SSE yang putus dapat disambung ulang dengan `Last-Event-ID`.
- Mode ini dapat dimatikan per workspace; default aktif hanya bila kompatibilitas dibutuhkan.

## 5. Session

- Session ID dibuat server: minimal 128 bit acak, dikodekan base64url.
- Yang disimpan adalah hash + prefix; session ID mentah tidak ditulis ke log.
- Session terikat ke `workspace_id`, `agent_id`/subject token, dan protokol versi.
- Batas:
  - idle timeout default 30 menit;
  - absolute timeout default 12 jam;
  - maksimum session aktif per workspace dapat dikonfigurasi;
  - session kedaluwarsa tidak dapat dihidupkan kembali.
- Session tidak boleh dipakai lintas workspace atau lintas token.
- `initialize` ulang pada session yang sama mengganti state protokol, bukan membuat identitas baru.

## 6. SSE

### 6.1 Format

- `Content-Type: text/event-stream; charset=utf-8`
- `Cache-Control: no-cache`
- `Connection: keep-alive`
- `X-Accel-Buffering: no` (mencegah buffering reverse proxy)
- Event memakai `id:`, `event:`, dan `data:`; data JSON-RPC boleh multi-line.
- Heartbeat berupa komentar `: keepalive` setiap 15 detik (dapat dikonfigurasi).
- `retry:` disarankan 3000 ms.
- Tidak boleh ada CR/LF mentah yang menyuntikkan field baru; encoder harus aman.

### 6.2 Resumability

- Setiap event punya ID monotonik per session.
- Server menyimpan ring buffer event terakhir (default 1.000 event / 10 menit).
- Klien mengirim `Last-Event-ID` saat reconnect.
- Bila ID masih ada di buffer, server memutar ulang event yang terlewat.
- Bila ID sudah tidak tersedia, server menutup stream dengan status eksplisit; klien harus memulai session baru.
- Event yang sudah dikirim tidak boleh diubah isinya.

### 6.3 Backpressure

- Client lambat tidak boleh memblokir worker global.
- Bila buffer per-koneksi penuh, server mengirim error/penutupan eksplisit, bukan membuang event diam-diam.
- Batas ukuran event dan jumlah koneksi SSE berlaku per workspace.

## 7. JSON-RPC 2.0

- `jsonrpc` wajib `"2.0"`.
- `id` berupa string atau number; `null` tidak dipakai untuk request.
- Notification tidak memiliki `id` dan tidak menghasilkan response.
- Error object: `code`, `message`, `data` opsional.
- Kode standar:

| Code | Arti |
| --- | --- |
| `-32700` | Parse error |
| `-32600` | Invalid request |
| `-32601` | Method not found |
| `-32602` | Invalid params |
| `-32603` | Internal error |
| `-32000`–`-32099` | Server error (implementasi) |

- Batch JSON-RPC tidak diandalkan; bila klien mengirim batch dan versi protokol tidak menyatakan dukungan, tolak dengan `-32600`.
- Pesan yang tidak valid tidak boleh masuk queue tool.

## 8. Method & capability

Minimal yang diimplementasikan pada MVP:

| Method | Jenis | Catatan |
| --- | --- | --- |
| `initialize` | request | Negosiasi versi + capability. |
| `notifications/initialized` | notification | Menandai handshake selesai. |
| `ping` | request | Health check protokol. |
| `tools/list` | request | Hanya tool yang diizinkan token. |
| `tools/call` | request | Masuk queue; mendukung progress + cancel. |
| `resources/list` | request | Bila capability resource aktif. |
| `resources/read` | request | Wajib path policy. |
| `prompts/list` | request | Bila capability prompt aktif. |
| `prompts/get` | request | Bila capability prompt aktif. |
| `logging/setLevel` | request | Bila logging didukung. |

Notifikasi yang didukung bila relevan: `notifications/cancelled`, `notifications/progress`, `notifications/resources/updated`, `notifications/tools/list_changed`.

- Capability di `initialize` harus jujur: jangan mengiklankan `resources`/`prompts` bila belum ada.
- `tools/list` tidak boleh membocorkan tool di luar scope token.
- `tools/call` yang tidak diizinkan ditolak sebelum queue.

## 9. Auth & OAuth

### 9.1 Bearer

- Header: `Authorization: Bearer <token>`.
- Token tidak boleh di query string, cookie, atau body.
- Token diverifikasi sebelum `initialize` dan sebelum setiap request.
- `401` menyertakan `WWW-Authenticate` yang sesuai; `403` untuk scope kurang.

### 9.2 OAuth untuk klien MCP

- Server adalah **resource server**, bukan identity provider.
- Alur yang didukung: **authorization code + PKCE (S256)**.
- Server menyediakan:
  - `/.well-known/oauth-protected-resource` (RFC 9728);
  - `401` challenge dengan `resource_metadata`;
  - validasi `issuer`, `audience`/resource, `exp`, dan `scope`;
  - dukungan resource indicator (RFC 8707) pada token.
- Klien publik tidak memakai client secret; token endpoint auth method `none`.
- Authorization server metadata (`/.well-known/oauth-authorization-server`) dapat berasal dari provider eksternal.
- Dynamic client registration didukung bila authorization server menyediakannya; server tidak menyimpan client secret klien.
- Kompatibilitas target: klien MCP yang mendukung OAuth 2.1 + PKCE, termasuk Gemini.
- OAuth untuk dashboard terpisah: single account, hanya untuk akun yang sudah ada, tanpa auto-provisioning.

## 10. Origin, Host & CORS

- Validasi `Origin` untuk request browser; origin yang tidak diizinkan tidak mendapat header CORS dan ditolak.
- `Origin: null` ditolak.
- Validasi `Host` untuk listener loopback guna mencegah DNS rebinding; `Host` di luar allowlist ditolak.
- CORS preflight `OPTIONS` dijawab tanpa auth; request sebenarnya tetap melalui auth.
- `Access-Control-Allow-Origin: *` tidak dipakai bila credentials aktif.
- `Vary: Origin` selalu dikirim.
- `X-Forwarded-*` hanya dipercaya dari CIDR tunnel/reverse proxy yang dikonfigurasi.

## 11. Versi protokol

- `initialize.params.protocolVersion` menentukan versi yang diminta klien.
- Server memilih versi tertinggi yang didukung dan mengembalikannya.
- Jika tidak ada versi yang cocok: error `-32602` dengan daftar versi yang didukung.
- `MCP-Protocol-Version` wajib pada request setelah `initialize`.
- Target awal: `2025-06-18`; `2025-03-26` untuk kompatibilitas HTTP+SSE. Versi stabil yang lebih baru ditambahkan setelah conformance test.
- Perubahan yang memutus kompatibilitas harus lewat versi baru, bukan mutasi diam-diam.

## 12. Batas & timeout

Nilai awal; final setelah benchmark.

| Batas | Default |
| --- | --- |
| Body request | 1 MB |
| Header total | 16 KB |
| Event SSE | 256 KB |
| Koneksi SSE per workspace | 100 |
| Session aktif per workspace | 1.000 |
| Idle session | 30 menit |
| Absolute session | 12 jam |
| Heartbeat SSE | 15 detik |
| Replay buffer | 1.000 event / 10 menit |
| Timeout tool call | `mcp_timeout` (default 60 detik) |
| Queue per workspace | dapat dikonfigurasi |

- Pelanggaran batas menghasilkan error eksplisit (`413`, `429`, atau JSON-RPC error).
- Tidak ada drop event diam-diam.

## 13. Observability

- Jumlah session aktif, SSE connection, dan reconnect.
- Replay sukses/gagal dan jumlah event yang diputar ulang.
- Latensi `initialize`, `tools/list`, `tools/call`, dan time-to-first-event.
- Error per kode JSON-RPC dan per status HTTP.
- Auth gagal, scope ditolak, dan rate limit.
- Origin/Host ditolak.
- Tidak ada token, cookie, atau isi file di metrik/log.

## 14. Matriks uji conformance

- [ ] `initialize` + `notifications/initialized` untuk setiap versi yang didukung.
- [ ] `initialize` dengan versi tidak didukung → error jelas.
- [ ] `tools/list` dan `tools/call` dengan scope berbeda.
- [ ] Notification `cancelled` dan `progress`.
- [ ] Session hilang, kedaluwarsa, lintas workspace, dan `DELETE`.
- [ ] Streamable HTTP: JSON response, SSE response, `202`, `405`, `406`, `413`, `415`, `429`.
- [ ] HTTP+SSE: endpoint event, POST message, reconnect dengan `Last-Event-ID`.
- [ ] Replay event, event ID tidak tersedia, dan slow consumer.
- [ ] Heartbeat menjaga koneksi melewati idle timeout.
- [ ] JSON invalid, `id: null`, method tak dikenal, dan batch.
- [ ] Bearer tanpa token, token kedaluwarsa, scope kurang.
- [ ] OAuth PKCE S256, token audience/resource salah, metadata discovery.
- [ ] Token di query string ditolak.
- [ ] Origin/Host spoofing dan DNS rebinding ditolak.
- [ ] CORS preflight benar tanpa membuka auth.
- [ ] Body/header/event melebihi batas.
- [ ] Dua klien paralel tidak saling menimpa session.
- [ ] Tidak ada secret di log/error.

## 15. Acceptance criteria

- [ ] Klien MCP dapat melakukan handshake, list tool, dan call tool lewat HTTP/streamable.
- [ ] Klien SSE lama dapat terhubung, reconnect, dan melanjutkan event.
- [ ] Session terisolasi per workspace dan token.
- [ ] OAuth 2.1 + PKCE bekerja dengan klien MCP target (termasuk Gemini).
- [ ] Bearer header bekerja untuk klien non-OAuth.
- [ ] Error JSON-RPC dan HTTP konsisten serta dapat ditindaklanjuti.
- [ ] Origin/Host validation aktif pada listener loopback.
- [ ] Batas resource ditegakkan dengan error eksplisit.
- [ ] Tidak ada token/secret di URL, log, atau metrik.
- [ ] stdio tidak diimplementasikan dan tidak diiklankan.
