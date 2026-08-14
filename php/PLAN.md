# PLAN: Migración / Implementación en PHP (Laravel) — Carpeta `php/`

Última actualización: 2026-06-19

Propósito
--------
Este documento es el plan maestro y la hoja de ruta para reimplementar el sistema (Korrith) usando PHP como stack principal, con Laravel como framework de referencia. Incluye estructura propuesta, decisiones de arquitectura, tareas desglosadas, dependencias, mapping de funcionalidades clave (Argus, workers, backup, integrations) y estimaciones.

Resumen ejecutivo
-----------------
- Stack recomendado: PHP 8.1+ / 8.2 + Laravel 10 (LTS), Redis para queue/cache, PostgreSQL como RDBMS.
- Motivo: Laravel aporta ORM (Eloquent), colas nativas, scheduler (`artisan schedule`), y ecosistema maduro para API, jobs y plugins.
- Consideración de híbridos: mantener UI/SSRs en Next.js si se desea experiencia React y separar agentes pesados en microservicios (Node/Python) si es necesario.

Decisiones clave
----------------
- Framework principal: Laravel 10.
- ORM y migraciones: Eloquent + migrations (recrear `prisma/schema.prisma` en migrations).
- HTTP client: Guzzle (o HTTP client nativo de Laravel) para llamadas a Hostinger, S3/B2, Anthropic.
- Queue: Redis + Laravel Queue. Opcional: Laravel Horizon para monitoreo.
- Scheduler: `php artisan schedule:run` integrado con cron o con Supervisor.
- Workers persistentes: Supervisor / systemd o RoadRunner/Swoole para cargas largas.
- Secrets: almacenar en environment + opcional integración con HashiCorp Vault / AWS Secrets Manager.
- Observabilidad: OpenTelemetry + Prometheus exporter o Sentry para errores.

Estructura propuesta de `php/`
------------------------------
php/
├─ composer.json
├─ README.md
├─ .env.example
├─ artisan
├─ app/
│  ├─ Console/ (Artisan commands; equivalentes a scripts/*.mjs)
│  ├─ Jobs/ (cola workers)
│  ├─ Models/ (Eloquent models — mapping de Prisma)
│  ├─ Services/ (ArgusService, HostingerClient, BackupService, MetricsAgentClient)
│  └─ Http/
│     ├─ Controllers/ (API endpoints: /api/argus/run, /api/agents/run, etc.)
│     └─ Middleware/
├─ config/
├─ database/
│  ├─ migrations/
│  └─ seeders/
├─ routes/
│  ├─ api.php
│  └─ web.php
├─ resources/
│  └─ views/ (si se requiere)
├─ storage/
└─ tests/

También: una carpeta `php/wp-plugin/` con el esqueleto del plugin WordPress.

Mapeo de funcionalidades (alto nivel)
------------------------------------
- `src/lib/argus.ts` -> `app/Services/ArgusService.php`
  - Implementar métodos: `runArgusInsights($orgId, $trigger)`, `analyzeEntity()` etc.
  - Llamadas a Anthropic: `ArgusService::callModel($prompt)` usando Guzzle; cache por prompt-hash en Redis.
- Workers / scheduler (`scripts/worker.mjs`, `agent-tick.mjs`) -> Artisan commands y Laravel Jobs
  - Crear `php artisan agents:tick` y `php artisan queue:work` (supervisor).
- Backup/restore scripts -> `app/Console/Commands/BackupCommand.php` y `RestoreCommand.php`.
- Hostinger client -> `app/Services/HostingerClient.php` (caching integrado).
- Metrics agent -> `app/Services/MetricsAgent.php` (endpoints y ingest).

Mapping variables de entorno (ejemplos)
--------------------------------------
- `ANTHROPIC_API_KEY` -> `ANTHROPIC_API_KEY`
- `ARGUS_MODEL` -> `ARGUS_MODEL`
- `SERVICE_API_TOKEN` -> `SERVICE_API_TOKEN`
- `REDIS_URL` -> `REDIS_URL`
- `DATABASE_URL` -> `DATABASE_URL`
- `S3_*`/`B2_*` -> `S3_*`/`B2_*` (mismo propósito en .env)

Plan de acción (pasos y tareas con entregables)
----------------------------------------------
Fase 0 — Preparación (1–2 días)
- Crear carpeta `php/` y archivo `composer.json` base.
- Añadir `PLAN.md` (este archivo) y `.env.example` con variables mínimas.
- Entregable: `php/` con `PLAN.md` y `.env.example`.

Fase 1 — Scaffolding y modelos (3–5 días)
- Inicializar proyecto Laravel: `composer create-project laravel/laravel .`
- Reproducir `prisma/schema.prisma` como migrations y modelos Eloquent.
- Crear seeders para datos mínimos (orgs, users, roles).
- Entregable: migrations y modelos listos.

Fase 2 — Endpoints y servicios básicos (5–8 días)
- Implementar API endpoints críticos: `/api/argus/run`, `/api/agents/run`, `/api/agents/scheduled`.
- Crear `ArgusService` con interfaz para detección y llamadas al modelo; stub de fallback determinista.
- Crear `HostingerClient` con caching Redis y manejo de errores.
- Entregable: endpoints funcionales con tests básicos.

Fase 3 — Jobs, queue y scheduler (4–6 días)
- Implementar Jobs para ejecutar agentes y sweeps (Job por agente).
- Integrar Redis queue y configurar Supervisor / systemd para workers.
- Implementar `php artisan agents:tick` para fallback sin Redis.
- Entregable: workers procesando colas, tareas scheduladas.

Fase 4 — Backup, restore y retention (2–4 días)
- Reescribir `scripts/backup.mjs`, `restore.mjs` como Artisan commands.
- Registrar `BackupRun` en BD similar al original.
- Implementar `RetentionCommand` para archivar/prune.

Fase 5 — Integración con LLM (Argus) y optimización de coste (3–5 días)
- Implementar wrappers para Anthropic con retry y circuit-breaker.
- Cache por prompt-hash y TTL para evitar llamadas repetidas.
- Añadir feature-flagging: usar MODELS only when configured; fallback deterministic otherwise.

Fase 6 — WordPress plugin y header snippet (2–4 días)
- Crear `php/wp-plugin/korrith-connector/` con endpoints y token auth.
- Implementar snippet JS minimal para beaconing (non-invasive) y endpoint ingest en Laravel.
- Entregable: plugin zip listo para prueba en WP.

Fase 7 — Observabilidad, seguridad y hardening (4–6 días)
- Integrar OpenTelemetry or prometheus exporter and Sentry.
- Añadir mTLS / token rotation policies; documentar vault integration.
- Pen-testing básico sobre endpoints de ingest.

Fase 8 — QA, tests y despliegue (3–5 días)
- Tests unitarios, integration tests, e2e para endpoints y workers.
- CI/CD: pipeline GitHub Actions para tests y build container.
- Dockerfile y manifest para despliegue (Kubernetes, ECS o Docker Compose).

Estimación total aproximada: 6–12 semanas (depende de recursos, pruebas y si se externalizan agentes pesados).

Implementación técnica: pautas y snippets
----------------------------------------
1) Inicializar Laravel (comandos)
```bash
composer create-project --prefer-dist laravel/laravel php
cd php
php artisan key:generate
```

2) Crear Job y Command de ejemplo
```php
// app/Jobs/RunAgent.php
public function handle(){
  $service = new ArgusService();
  $service->runArgusInsights($this->orgId, $this->trigger);
}

// app/Console/Commands/AgentsTick.php
public function handle(){
  // lógica para agendar agentes sin Redis
}
```

3) Ejemplo de wrapper para Anthropic (esqueleto)
```php
class AnthropicClient {
  public function callModel(string $prompt){
    $client = new \GuzzleHttp\Client(['base_uri' => 'https://api.anthropic.com']);
    $res = $client->post('/v1/complete', [
      'headers'=>['Authorization'=>'Bearer '.env('ANTHROPIC_API_KEY')],
      'json'=>['model'=>env('ARGUS_MODEL','claude-v1'), 'prompt'=>$prompt]
    ]);
    return json_decode($res->getBody(), true);
  }
}
```

4) Prompt-hash cache (Redis)
```php
$fingerprint = sha1($orgId.'|'.md5($prompt));
$cacheKey = "argus:cache:$fingerprint";
if (Cache::has($cacheKey)) return Cache::get($cacheKey);
$result = $anthropic->callModel($prompt);
Cache::put($cacheKey, $result, now()->addHours(6));
```

Recomendaciones operacionales
-----------------------------
- Para agentes pesados, usar un pool de contenedores independientes y exponer un enpoint de orquestación (HTTP) para disparar trabajos largos; así mantienes Laravel responsivo.
- Ejecutar workers como servicios supervisados y exponer métricas por job type.
- Mantener los datos sensibles fuera del repo y usar `.env.example` con variables claras.

Checklist mínimo para la primera entrega (MVP)
----------------------------------------------
- [x] `php/` creado con `PLAN.md` (este archivo)
- [ ] Inicializar proyecto Laravel en `php/`
- [ ] Re-crear schema en migrations
- [ ] Endpoints básicos (`/api/argus/run`) funcionando
- [ ] Jobs y cola Redis funcionando
- [ ] Wrapper Anthropic con cache
- [ ] WP plugin skeleton y header snippet

Siguientes pasos inmediatos (qué haré ahora si confirmas)
-------------------------------------------------------
1. Ejecutar `composer create-project` y crear el esqueleto Laravel en `php/`.
2. Añadir `composer.json`, `.env.example` y `README.md` mínimo.
3. Generar los modelos/migrations iniciales para `Org`, `User`, `Insight`, `SweepRun`, `BackupRun`.
4. Implementar `ArgusService` con stubs y un endpoint POST `/api/argus/run`.

¿Quieres que comience ahora con el scaffolding (ejecutar `composer create-project` dentro de `php/`), o prefieres que primero genere el esqueleto de archivos y ejemplos sin ejecutar comandos locales? 

Notas finales
-------------
- Mantendré la UI (index.html ya creado) como referencia mientras se monta el backend PHP, permitiendo un despliegue híbrido (Next.js frontend + Laravel API) si así lo deseas.
- Si prefieres otro framework PHP (Symfony, Slim) lo podemos adaptar; Laravel es elegido por rapidez de desarrollo y ecosistema.

-- FIN PLAN --
