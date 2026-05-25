# kvm-privacy

> Privacy redaction SDK + REST API. Standalone deployable service +
> reusable Rust crate. Extracted from
> [qiurui144/KVM](https://github.com/qiurui144/KVM) `privacy/info-privacy-rs/`
> for API-first reuse outside KVM.

## What this does

- **PII detection** — regex + heuristic + optional NPU (RKNN) for phone /
  ID / bank / credit-card / API key / surname matching (Chinese-aware)
- **NV12 frame redaction** — fill bbox(es) with black at pixel level
  before MPP encode (fail-closed contract — privacy svc down → video stops)
- **OCR-driven feedback** — RKNN OCR text → regex match → bbox computation
- **Audit-friendly** — every redact event emits structured log entry with
  matched-rule id, bbox coords, frame timestamp (no PII content)

## Deployment modes

| Mode | Purpose |
|------|---------|
| **gRPC sidecar** | Run alongside kvm-server / 3rd-party video apps via Unix socket |
| **REST API** | HTTP `/api/v1/redact` POST `{image_b64, rules}` → `{bboxes[], audit_id}` |
| **Library** | Import as Rust crate; in-process for sub-ms overhead |
| **Standalone CLI** | `kvm-privacy redact image.nv12 -o output.nv12` for batch use |

## API contract

```http
POST /api/v1/redact HTTP/1.1
Content-Type: application/json
Authorization: Bearer <token>

{
  "image": "<base64 NV12 frame>",
  "width": 1920,
  "height": 1080,
  "rules": ["phone", "id_card", "bank_card", "api_key"],
  "ocr_text": [{ "text": "...", "bbox": [x,y,w,h] }, ...]
}
```

Response:
```json
{
  "bboxes_to_redact": [[120, 800, 200, 40], ...],
  "rules_matched": ["phone:CN_mobile_11"],
  "audit_id": "uuid-...",
  "latency_ms": 12.5
}
```

## Fail-closed contract

KVM main treats this service as **mandatory** when privacy mode is on.
If kvm-privacy is unreachable / returns 5xx, the consumer (kvm-server)
**must stop the video stream** — never pass raw frames through. Per
KVM CLAUDE.md §Privacy 验证铁律.

## Build

```bash
docker run --rm -v "$PWD:/work" -w /work \
  qiurui144/kvm-build-env:latest \
  cargo build --release --target aarch64-unknown-linux-gnu
```

## License

Apache-2.0 — see [LICENSE](./LICENSE).

## Related

- [KVM main repo](https://github.com/qiurui144/KVM) — consumer
- [kvm-rknn-models](https://github.com/qiurui144/kvm-rknn-models) — NPU PII models
