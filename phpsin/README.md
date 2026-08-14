phpsin — Korrith minimal pure-PHP scaffold

This folder contains a tiny, framework-free scaffold for Korrith.

Quick start:

```powershell
cd phpsin
composer dump-autoload
php -S localhost:8000 -t public
```

HTTP endpoints:
- POST /api/argus/run -> runs ArgusService::runArgusInsights (stub)

CLI:
- bin/agents_tick.php -> schedule tick (stub)
- bin/worker.php -> worker loop (stub)

Notes: This minimal scaffold intentionally avoids Laravel; use Composer for autoload only.
