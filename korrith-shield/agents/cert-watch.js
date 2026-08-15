/**
 * Agente Cert-Watch - Monitoreo de certificados SSL/TLS
 * Verifica periódicamente el estado de los certificados SSL de los sitios
 */

const https = require('https');
const tls = require('tls');
const { URL } = require('url');
const { PrismaClient } = require('@prisma/client');

const prisma = new PrismaClient();

// Configuración
const WARNING_DAYS = parseInt(process.env.CERT_WATCH_DAYS_WARNING) || 21;
const CRITICAL_DAYS = parseInt(process.env.CERT_WATCH_DAYS_CRITICAL) || 7;

/**
 * Obtener información del certificado SSL de un sitio
 */
async function getCertificateInfo(url) {
  return new Promise((resolve, reject) => {
    try {
      const parsedUrl = new URL(url);
      if (parsedUrl.protocol !== 'https:') {
        resolve(null);
        return;
      }

      const options = {
        hostname: parsedUrl.hostname,
        port: 443,
        path: '/',
        method: 'HEAD',
        timeout: 10000,
        agent: new https.Agent({
          rejectUnauthorized: false, // No rechazar para poder leer el cert
        }),
      };

      const req = https.request(options, (res) => {
        const cert = res.socket.getPeerCertificate(true);
        
        if (!cert || Object.keys(cert).length === 0) {
          resolve(null);
          return;
        }

        const validFrom = new Date(cert.validFrom);
        const validTo = new Date(cert.validTo);
        const daysUntilExpiry = Math.floor((validTo - new Date()) / (1000 * 60 * 60 * 24));
        
        // Calcular grade basado en la configuración del cert
        let grade = 'A';
        const issues = [];

        // Verificar algoritmo de firma
        if (cert.subjectaltname && !cert.subjectaltname.includes(parsedUrl.hostname)) {
          grade = 'B';
          issues.push('SAN no incluye el hostname');
        }

        // Verificar longitud de clave
        if (cert.bits && cert.bits < 2048) {
          grade = 'C';
          issues.push('Longitud de clave débil');
        }

        // Verificar si está cerca de expirar
        if (daysUntilExpiry < 30) {
          grade = daysUntilExpiry < 7 ? 'F' : 'D';
          issues.push(`Expira en ${daysUntilExpiry} días`);
        }

        resolve({
          issuer: cert.issuer?.O || cert.issuer?.CN || 'Unknown',
          subject: cert.subject?.CN || parsedUrl.hostname,
          validFrom: validFrom.toISOString(),
          validTo: validTo.toISOString(),
          daysUntilExpiry,
          grade,
          issues,
          serialNumber: cert.serialNumber,
          fingerprint: cert.fingerprint,
        });
      });

      req.on('error', (e) => {
        if (e.code === 'CERT_HAS_EXPIRED') {
          resolve({
            expired: true,
            daysUntilExpiry: 0,
            grade: 'F',
            issues: ['Certificado expirado'],
          });
        } else {
          resolve(null);
        }
      });

      req.on('timeout', () => {
        req.destroy();
        resolve(null);
      });

      req.end();
    } catch (error) {
      reject(error);
    }
  });
}

/**
 * Ejecutar el agente para todos los sitios activos
 */
async function run() {
  console.log('[cert-watch] Iniciando verificación de certificados...');

  const sites = await prisma.site.findMany({
    where: { 
      status: 'active',
      url: { startsWith: 'https://' },
    },
  });

  console.log(`[cert-watch] Verificando ${sites.length} sitios HTTPS...`);

  for (const site of sites) {
    try {
      const certInfo = await getCertificateInfo(site.url);

      if (!certInfo) {
        console.log(`[cert-watch] ${site.url}: No se pudo obtener información del certificado`);
        continue;
      }

      // Actualizar sitio con info del certificado
      await prisma.site.update({
        where: { id: site.id },
        data: {
          sslExpiryDate: new Date(certInfo.validTo),
          sslGrade: certInfo.grade,
          lastScanAt: new Date(),
        },
      });

      console.log(`[cert-watch] ${site.url}: Grade ${certInfo.grade}, expira en ${certInfo.daysUntilExpiry} días`);

      // Crear evento
      await prisma.event.create({
        data: {
          orgId: site.orgId,
          siteId: site.id,
          type: certInfo.expired ? 'ssl_expired' : 'scan_completed',
          severity: certInfo.grade === 'F' ? 'critical' : 'info',
          title: certInfo.expired ? 'Certificado SSL expirado' : 'Verificación SSL completada',
          description: `El certificado de ${site.url} tiene grade ${certInfo.grade}`,
          metadata: certInfo,
          source: 'cert-watch',
        },
      });

      // Crear insight si hay problemas
      if (certInfo.daysUntilExpiry <= CRITICAL_DAYS) {
        await prisma.insight.create({
          data: {
            orgId: site.orgId,
            siteId: site.id,
            title: 'Certificado SSL crítico - Expiración inminente',
            description: `El certificado SSL de ${site.url} expira en ${certInfo.daysUntilExpiry} días`,
            severity: 'critical',
            sourceAgent: 'cert-watch',
            recommendation: 'Renovar inmediatamente el certificado SSL para evitar interrupciones del servicio.',
          },
        });
        console.log(`[cert-watch] ⚠️  INSIGHT CRÍTICO: ${site.url}`);
      } else if (certInfo.daysUntilExpiry <= WARNING_DAYS) {
        await prisma.insight.create({
          data: {
            orgId: site.orgId,
            siteId: site.id,
            title: 'Certificado SSL por expirar',
            description: `El certificado SSL de ${site.url} expira en ${certInfo.daysUntilExpiry} días`,
            severity: 'high',
            sourceAgent: 'cert-watch',
            recommendation: 'Planificar la renovación del certificado SSL en las próximas semanas.',
          },
        });
        console.log(`[cert-watch] ⚠️  INSIGHT HIGH: ${site.url}`);
      }

      // Registrar scan run
      await prisma.scanRun.create({
        data: {
          orgId: site.orgId,
          siteId: site.id,
          agentId: 'cert-watch',
          status: 'completed',
          findings: [certInfo],
          summary: `SSL Grade: ${certInfo.grade}, Expires in ${certInfo.daysUntilExpiry} days`,
          durationMs: 0,
          completedAt: new Date(),
        },
      });

    } catch (error) {
      console.error(`[cert-watch] Error procesando ${site.url}:`, error.message);
      
      await prisma.scanRun.create({
        data: {
          orgId: site.orgId,
          siteId: site.id,
          agentId: 'cert-watch',
          status: 'failed',
          summary: `Error: ${error.message}`,
          completedAt: new Date(),
        },
      });
    }
  }

  // Actualizar config del agente
  await prisma.agentConfig.updateMany({
    where: { agentId: 'cert-watch' },
    data: {
      lastRunAt: new Date(),
      nextRunAt: new Date(Date.now() + 24 * 60 * 60 * 1000), // Próxima ejecución en 24h
    },
  });

  console.log('[cert-watch] Verificación completada');
}

// Ejecutar si se llama directamente
if (require.main === module) {
  run()
    .catch(console.error)
    .finally(() => process.exit(0));
}

module.exports = { run, getCertificateInfo };
