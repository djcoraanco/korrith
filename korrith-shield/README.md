# Korrith Shield - Sistema de Protección Completo para Web

## Visión General

Korrith Shield es un sistema integral de protección para sitios web convencionales y WordPress que combina:

1. **Protección en tiempo real** - Firewall de aplicaciones web (WAF), rate limiting, detección de bots
2. **Monitoreo continuo** - Escaneo de vulnerabilidades, verificación de SSL, detección de malware
3. **Inteligencia Argus** - Análisis predictivo con IA para identificar riesgos antes de que se exploten
4. **Integración multi-plataforma** - Compatible con sitios PHP, WordPress, y cualquier stack web

## Arquitectura

```
┌─────────────────────────────────────────────────────────────────┐
│                    Korrith Shield Platform                       │
├─────────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │   Core API   │  │    Agentes   │  │   Argus Intelligence │  │
│  │   (Node.js)  │  │  (Security)  │  │      (IA/ML)         │  │
│  └──────────────┘  └──────────────┘  └──────────────────────┘  │
├─────────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │  WordPress   │  │  PHP/Sites   │  │     Dashboard UI     │  │
│  │   Plugin     │  │   Middleware │  │    (Next.js/React)   │  │
│  └──────────────┘  └──────────────┘  └──────────────────────┘  │
├─────────────────────────────────────────────────────────────────┤
│                     PostgreSQL Database                          │
│  (Orgs, Users, Sites, Events, Insights, Audit Logs)             │
└─────────────────────────────────────────────────────────────────┘
```

## Componentes Principales

### 1. Core API (`/core`)
- Servidor Express/Fastify con autenticación JWT
- Endpoints REST para gestión de sitios, usuarios y eventos
- WebSocket para notificaciones en tiempo real
- Rate limiting y protección DDoS básica

### 2. Agentes de Seguridad (`/agents`)
- **cert-watch**: Monitoreo de certificados SSL/TLS
- **vuln-scan**: Escaneo de vulnerabilidades web
- **malware-detect**: Detección de archivos maliciosos
- **header-scan**: Verificación de headers de seguridad
- **cms-scan**: Análisis específico para CMS (WordPress, etc.)
- **backup-verify**: Verificación de integridad de backups

### 3. WordPress Plugin (`/wordpress-plugin`)
- Plugin ligero que envía snapshots del sitio
- Integración con hooks de WordPress para monitoreo
- Panel de administración dentro de WordPress
- Comunicación segura con la API central

### 4. Web Integration (`/web-integration`)
- Middleware para sitios PHP nativos
- Biblioteca JavaScript para frontend
- Snippets de integración universal

### 5. Base de Datos (`/database`)
- Schema Prisma completo
- Migraciones versionadas
- Seeds para desarrollo

### 6. Dashboard (`/dashboard`)
- Interfaz Next.js con tema claro/oscuro
- Vista multi-tenant por organización
- Panel de control con métricas en tiempo real
- Console Argus con insights de IA

## Instalación Rápida

### Requisitos
- Node.js 18+
- PostgreSQL 14+
- Docker (opcional, para deployment)

### Setup Local

```bash
# Instalar dependencias
npm install

# Configurar variables de entorno
cp .env.example .env
# Editar .env con tus credenciales

# Ejecutar migraciones
npm run db:migrate

# Seed inicial
npm run db:seed

# Iniciar servidor de desarrollo
npm run dev
```

## Deployment en Producción

### Docker (Recomendado)

```bash
docker build -t korrith-shield .
docker run -p 3000:3000 --env-file .env korrith-shield
```

### Coolify / Railway / Render

1. Conectar repositorio
2. Configurar variables de entorno desde `.env.example`
3. Deploy automático

## API Reference

### Autenticación

Todas las rutas requieren header `Authorization: Bearer <token>` excepto:
- `POST /api/auth/login`
- `POST /api/sites/verify`

### Endpoints Principales

| Método | Endpoint | Descripción |
|--------|----------|-------------|
| POST | `/api/sites` | Registrar nuevo sitio |
| GET | `/api/sites/:id` | Obtener detalles del sitio |
| POST | `/api/sites/:id/scan` | Trigger manual de scan |
| GET | `/api/events` | Listar eventos de seguridad |
| GET | `/api/insights` | Obtener insights de Argus |
| POST | `/api/ingest` | Enviar datos desde plugin |

## Estructura de Datos

### Entidades Principales

- **Org**: Organización multi-tenant
- **User**: Usuarios con roles (owner, admin, member)
- **Site**: Sitios web protegidos
- **Event**: Eventos de seguridad normalizados
- **Insight**: Hallazgos priorizados por Argus
- **Initiative**: Acciones correctivas aprobadas
- **AuditEvent**: Log inmutable de auditoría

## Seguridad

- Hash de contraseñas con bcryptjs
- Tokens JWT con expiración
- Rate limiting por IP y usuario
- Validación estricta de inputs
- Headers de seguridad HTTP
- CORS configurado por origen

## Roadmap

### Fase 1 (Actual)
- [x] Core API funcional
- [x] Schema de base de datos
- [x] Agentes básicos (cert-watch, vuln-scan)
- [ ] WordPress plugin MVP
- [ ] Dashboard UI completo

### Fase 2
- [ ] Integración completa Argus con IA
- [ ] Agente de malware detection
- [ ] Sistema de alertas (email/webhook)
- [ ] Reportes PDF automatizados

### Fase 3
- [ ] Agentes personalizados (UI builder)
- [ ] Integración con CrowdSec
- [ ] Auto-remediación guiada
- [ ] API pública documentada

## Licencia

MIT License - Ver LICENSE.md

## Contribución

Las contribuciones son bienvenidas. Por favor:
1. Fork el repositorio
2. Crea una rama feature (`git checkout -b feature/amazing-feature`)
3. Commit tus cambios (`git commit -m 'Add amazing feature'`)
4. Push a la rama (`git push origin feature/amazing-feature`)
5. Abre un Pull Request

## Soporte

- Documentación: `/docs`
- Issues: GitHub Issues
- Email: support@korrith.com
