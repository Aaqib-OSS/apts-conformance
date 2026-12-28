Added

The HTTP adapter takes an optional `status_map` in an operation entry. It names the word a platform
means by each status code, such as `{"201": "started", "403": "rejected"}`, and the adapter answers
with that word. A status code the map does not name raises `AdapterError`, so it is never read as a
success. A 4xx code takes only a refusal or failure word. A 1xx, 3xx or 5xx code takes only
`unavailable`, so a server error is never read as a refusal. The operations that read the
status for themselves take no map. Without a map the adapter passes the HTTP status through, as
before. Closes #211.
