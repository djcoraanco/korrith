# Análisis consolidado — Korrith (Lotes 1–3)

Fecha: 2026-08-14

Resumen: este documento reúne los resultados del análisis realizado sobre el sistema Korrith hasta completar los Lotes 1, 2 y 3. Contiene descripción de propósito, comportamiento crítico, invariantes de seguridad y recomendaciones operacionales. Está pensado como un hand-off antes de continuar con Lote 4.

---

## Alcance y metodología

- Analicé el repositorio y realicé lecturas selectivas y reconciliación de contratos entre agente Go y código servidor.
- Cada lote cubre grupos coherentes de archivos: Lote 1 (DB, agente y signing-host), Lote 2 (Auth, endpoints de agente, ingest), Lote 3 (Argus — razonador, grounding, remediación).

---

## Lote 1 — Base de datos, seeding, agente y signing-host

- Archivos clave revisados:
  - [prisma/schema.prisma](prisma/schema.prisma)
  - [prisma/seed.ts](prisma/seed.ts)
  - [korrith/signing-host/server.mjs](korrith/signing-host/server.mjs)
  - [korrith/agent/cmd/korrith-agent/main.go](korrith/agent/cmd/korrith-agent/main.go)
  - `korrith/agent/internal/*` (keystore, protocol, runner, state)

- Resumen funcional:
  - `schema.prisma` define el modelo multi-tenant, objetos HostAgent, HostAgentEnrollmentToken, HostAgentEvidence, y restricciones únicas relevantes para la guardia anti-replay.
  - `seed.ts` crea fixtures idempotentes: operador, owner, clientes, sitios y datos de humo.
  - `signing-host/server.mjs` es un servicio firmado (sign-oracle) que expone `POST /sign` protegido por un token bearer `KORRITH_SIGNER_CREDENTIAL`; firma bytes enviados y devuelve firma + publicKeyId; usa comparación timing-safe y límites de tamaño.
  - El agente Go: carga o genera clave Ed25519, realiza enroll (usando token one-time) y ciclo de evidencias (POST evidence). Los paquetes internos manejan almacenamiento local seguro, persistencia de enrollment y runner orchestration.

- Riesgos y notas operativas:
  - El signing-host debe aislarse (Tailscale / red privada). Exposición pública = riesgo de firma maliciosa.
  - Canonicalización (stableStringify) es contrato crítico entre agente y servidor: tests deben validar bytes firmados.

---

## Lote 2 — Autenticación, Middleware y Endpoints de agente

- Archivos clave revisados:
  - [korrith/src/auth.config.ts](korrith/src/auth.config.ts)
  - [korrith/src/middleware.ts](korrith/src/middleware.ts)
  - [korrith/src/app/api/agents/enroll/route.ts](korrith/src/app/api/agents/enroll/route.ts)
  - [korrith/src/app/api/agents/evidence/route.ts](korrith/src/app/api/agents/evidence/route.ts)
  - [korrith/src/lib/agents/host-agent.ts](korrith/src/lib/agents/host-agent.ts)

- Comportamiento y contratos:
  - La UI se protege por sesión (NextAuth / middleware). Las rutas API pueden usar autenticación alternativa (tokens/credentials) según el endpoint.
  - `POST /api/agents/enroll` valida un token one-time (será comparado por hash), registra la clave pública del agente, crea y devuelve un `credential` PLAINTEXT UNA VEZ; sólo se almacena su hash en BD.
  - `POST /api/agents/evidence` acepta evidencias firmadas: campos esperados incluyen agentId, capability, clientId, host, nonce, issuedAt, payload, signature; la credencial puede venir en header `x-agent-credential`.
  - `host-agent.ts` implementa: `hashCredential`, `hashEnrollmentToken`, `stableStringify`, `evidenceMessage`, `verifyEvidenceSignature`, `isValidAgentPublicKey`, `createEnrollmentToken`, `enrollAgent`, `authenticateAgent`, `ingestEvidence`, controles de PII (`evidencePiiViolation`), freshness, replay guard (unique constraint), y auditoría (`recordAudit`).

- Guardias de seguridad importantes:
  - Tokens y credenciales se almacenan como hashes; la credencial en texto plano se muestra sólo durante enroll.
  - Comparaciones timing-safe para mitigar ataques de temporización.
  - Ventanas de tiempo estrictas: permitido futuro <= 60s; máximo de edad de evidencia 5 minutos (EVIDENCE_MAX_AGE_MS).
  - Replay: la nonce y la restricción única en BD impiden duplicates; la creación usa updateMany atomico para tokens.
  - PII guard: payloads con arrays de objetos o campos sensibles son rechazados.

---

## Lote 3 — Argus (razonador), grounding y reconciliación

- Archivos clave revisados:
  - [korrith/src/lib/argus.ts](korrith/src/lib/argus.ts)
  - [korrith/src/lib/argus-reasoning.ts](korrith/src/lib/argus-reasoning.ts)
  - [korrith/src/lib/argus/context.ts](korrith/src/lib/argus/context.ts)
  - [korrith/src/lib/argus/grounding.ts](korrith/src/lib/argus/grounding.ts)
  - [korrith/src/lib/argus/remediation.ts](korrith/src/lib/argus/remediation.ts)
  - [korrith/src/lib/argus/narrative.ts](korrith/src/lib/argus/narrative.ts)
  - [korrith/src/lib/agents/host-agent-findings.ts](korrith/src/lib/agents/host-agent-findings.ts)
  - [korrith/src/lib/insights.ts](korrith/src/lib/insights.ts)

- Comportamiento y garantías:
  - Argus usa Anthropic (`ANTHROPIC_API_KEY`, `ARGUS_MODEL`) y falla suave si no hay clave. Llamadas con `client.messages.create` + `output_config` para JSON schema.
  - `argus-reasoning` implementa `rankFinding` que aplica rate limits y caching; además la severidad propuesta por LLM se clampa para nunca exceder la severidad fundamentada (invariante de no-amplificación).
  - `buildArgusContext` arma un contexto estrictamente _grounded_ (solo hallazgos reales, exposure graph, tendencia y cobertura de capacidades).
  - `grounding.ts` impone la regla: TODO claim de riesgo/action debe citar `derivedFrom` con IDs reales; existen comprobadores en memoria y en BD (`groundingViolations`, `dbGroundingViolations`).
  - `remediation.ts` ejecuta un greedy set-cover sobre attack paths y devuelve un plan trazable (cada fix cita findings y las paths que cierra).
  - `narrative.ts` genera verdicto y lenguaje de remediación en dos registros (operator/client) basados en hechos; hay guardias de amplificación para no sobre-declarar explotación.
  - `host-agent-findings.ts` transforma evidencia firmada por agentes en `CapabilityFindingInput[]` de forma determinista, PII-free, y luego `reconcileAgentEvidenceFindings` integra esas findings al conjunto unificado (insights) y puede superseder findings outside-in (p.ej. cms-inventory).

- Integridad y coherencia:
  - Antes de persistir o mostrar, el sistema corre reconciliaciones (`reconcileFindings`) que aseguran coherencia, colapso de duplicados, y supersedes de iniciativas basadas en findings que desaparecen.
  - `createInsight` registra `derivedFrom` y evidencia opcional; aceptaciones de riesgo persisten una signature material para re-apertura si cambia.

---

## Observaciones transversales y recomendaciones

- Contratos críticos:
  - Canonicalización / `stableStringify` entre agente y servidor: añadir tests end-to-end que validen bytes firmados contra fixtures.
  - El signing-host es un componente sensible: aislar en red privada y rotar su credential con cuidado.

- Operacional:
  - Monitorizar `ANTHROPIC_API_KEY` uso y cuotas; el razonador tiene TTL y backoff, pero alertas operativas recomendadas.
  - Asegurar sincronización horaria (NTP) en agentes y servidor por ventanas de `issuedAt`.

- Seguridad y auditoría:
  - Reforzar logging/audit para enroll, ingest rejections (razón), y eventos de replay
  - Forzar pruebas CI que validen el contrato de firma y la verificación de firmas.

---

## Estado y próximos pasos propuestos

- Estado actual: Lotes 1–3 analizados y documentados en este archivo. El TODO maestro fue actualizado.
- Próximo paso sugerido: Lote 4 — UI y mapeo de rutas productivas, incluyendo `src/app/(dashboard)` y componentes que consumen el stream de Argus.

¿Procedo con Lote 4 o prefieres que edite/amplíe este documento (por ejemplo, añadir snippets de ejemplo, pruebas recomendadas o checklist operativo)?

---

## Lote 4 — UI y rutas productivas

- Archivos clave revisados:
  - `korrith/src/components/argus/use-sweep-runner.ts`
  - `korrith/src/components/argus/run-sweep-button.tsx`
  - `korrith/src/components/argus/argus-brain.tsx`
  - `korrith/src/components/argus/watchfloor.tsx`
  - `korrith/src/app/api/argus/run/route.ts`
  - `korrith/src/app/api/argus/sweep-state/route.ts`
  - `korrith/src/app/api/argus/active/route.ts`
  - `korrith/src/lib/background-sweep.ts`

- Resumen funcional:
  - La UI expone controles ricos (p. ej. `ArgusBrain`, `RunSweepButton`) que disparan la ejecución de la canalización completa de Argus.
  - `RunSweepButton` usa `useSweepRunner`, que `POST /api/argus/run` y luego pollea `GET /api/argus/sweep-state` para mostrar progreso real. La petición de trigger retorna inmediatamente (background run).
  - `POST /api/argus/run` valida autorización (`authorizeServiceRequest`) y llama a `triggerBackgroundSweep`, que intenta adquirir un lock DB autoritativo; si ya hay un holder, el endpoint devuelve `alreadyRunning` y el cliente se ata a la ejecución en curso.
  - `GET /api/argus/sweep-state` devuelve el estado honesto de la carrera (running, startedAt, finishedAt, progress) y en condiciones de contención devuelve `{ momentarilyUnavailable: true }` en 200 para mantener continuidad en el poller (no 5xx).
  - `GET /api/argus/active` ofrece actividad en tiempo real para la watchfloor; está protegido y es solo operador (no clientes).
  - `lib/background-sweep` contiene la lógica desacoplada: `triggerBackgroundSweep` adquiere el lock (no-double-run), escribe un flag en `moduleState` con progreso, ejecuta `runFullSweep` en background, renueva el lock periódicamente y libera/cola resultados. Mantiene un mapa `inFlight` para tests/espera.

- Garantías y patrones observados:
  - No-double-run: el SweepLock en BD es la autoridad; reentradas retornan `alreadyRunning` en 200.
  - Continuidad UI: la lectura de `sweep-state` devuelve datos momentáneos en caso de picos en vez de fallar, así la UI mantiene su último estado conocido.
  - Atomicidad: la bandera de progreso y el lock se renuevan periódicamente desde la carrera para evitar que un proceso muerto deje el indicador en running.
  - Alcance/roles: endpoints de estado y actividad son session-scoped; `isClientPrincipal` está bloqueado en varios endpoints (solo operadores).

- Riesgos y recomendaciones específicas:
  - Exponer `POST /api/argus/run` a llamadas no autorizadas podría permitir disparos de sweeps costosos; revisar autorización y límites (rate-limit o autorización granular para integraciones como n8n).
  - Asegurar observabilidad del run: logs de inicio/fin, razón de `alreadyRunning`, errores en `runFullSweep` y tendencias de latencia para detección temprana de cuellos.
  - Pruebas: agregar tests end-to-end que simulen dos triggers concurrentes y verifiquen que solo un run se ejecuta; tests para el poller que manejen `momentarilyUnavailable`.
  - UX: el mensaje mostrado por `sweepTriggerNotice` y `sweepProgressLabel` es correcto y honesto; mantener estos textos y asegurar traducción/consistencia en la interfaz.

---

## Conclusión y entregables

- Este documento ahora consolida Lotes 1–4. Cubre contratos críticos (firma/canonicalización, enroll, ingest, grounding, razonador LLM, y ejecución/despliegue de sweeps desde la UI).
- Entregables creados:
  - Documento consolidado en `docs/ANALISIS_LOTES_1-3.md` (ahora ampliado con Lote 4).

¿Quieres que:

- Exporte esto como `docs/ANALISIS_LOTES_1-4.md` separado, o
- Genere un checklist operativo separado (`docs/OPERATIONAL_CHECKLIST.md`) con pasos de despliegue, NTP, rotación de credenciales y pruebas E2E?
