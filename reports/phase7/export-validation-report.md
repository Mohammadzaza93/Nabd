# Export Validation Report (Phase 7)

## Scope
Isolated temp instance with synthetic data (`Router,127.0.0.1,router,مختبر`). Admin-authenticated Flask test client. No production data.

## Results
| Export | HTTP | Content-Type | Content-Disposition | Size | Content evidence | Auth unauth |
|---|---:|---|---|---:|---|---:|
| Reports CSV `/api/reports/export?range=24h` | 200 | `text/csv; charset=utf-8; charset=utf-8` | `attachment; filename="nabd-sla-24h.csv"` | 328 bytes | UTF-8 BOM + Arabic header: `الجهاز,IP,المجموعة,التوفر %,متوسط التأخير ms,...` | 401 |
| Reports HTML `/api/reports/export?range=24h&format=html` | 200 | `text/html; charset=utf-8; charset=utf-8` | `inline; filename="nabd-sla-24h.html"` | 2491 bytes | Contains `<html>`, `<table>`, Arabic/Nabd title | N/T |
| Events CSV `/api/events/export?range=all` | 200 | `text/csv; charset=utf-8; charset=utf-8` | `attachment; filename="nabd-events.csv"` | 42 bytes | UTF-8 BOM + Arabic header: `الوقت,الجهاز,IP,الحدث` | 401 |

## Additional evidence (Phase 5/6)
- Playwright download in isolated browser context saved `nabd-sla-24h.csv` (360 bytes in that run) with readable Arabic CSV headers. PASS.

## Not tested / limitations
- PDF binary generation: **not supported/confirmed**; only HTML/print report endpoint observed. Do not claim PDF.
- Filters/date ranges/invalid ranges/pagination/empty-result edge cases/special-char escaping/long names exhaustive matrix.
- Viewer/operator download of HTML export (only unauth+admin paths sampled here; viewer/operator got 200 for CSV endpoints in earlier API matrix).

## Minor observation
- `Content-Type` includes duplicated `charset=utf-8; charset=utf-8` (Low/Informational).
