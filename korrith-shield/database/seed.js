/**
 * Seed inicial para Korrith Shield
 * Crea organización operator, usuario owner y sitios de ejemplo
 */

const { PrismaClient } = require('@prisma/client');
const bcrypt = require('bcryptjs');

const prisma = new PrismaClient();

async function main() {
  console.log('🌱 Iniciando seed de Korrith Shield...');

  // Crear organización operator
  const operatorOrg = await prisma.org.upsert({
    where: { id: 'operator-org' },
    update: {},
    create: {
      id: 'operator-org',
      name: 'Korrith Operator',
      type: 'operator',
    },
  });
  console.log(`✅ Organización creada: ${operatorOrg.name}`);

  // Crear usuario owner
  const hashedPassword = await bcrypt.hash('Admin123!', 10);
  const ownerUser = await prisma.user.upsert({
    where: { email: 'admin@korrith.com' },
    update: {},
    create: {
      id: 'owner-user',
      email: 'admin@korrith.com',
      passwordHash: hashedPassword,
      name: 'Administrador',
      role: 'owner',
      orgId: operatorOrg.id,
    },
  });
  console.log(`✅ Usuario owner creado: ${ownerUser.email}`);

  // Crear sitio de ejemplo WordPress
  const wpSite = await prisma.site.upsert({
    where: { url: 'https://ejemplo-wordpress.com' },
    update: {},
    create: {
      id: 'wp-site-1',
      url: 'https://ejemplo-wordpress.com',
      name: 'Sitio WordPress Ejemplo',
      type: 'wordpress',
      status: 'active',
      orgId: operatorOrg.id,
      wordpressVersion: '6.5.0',
      themeName: 'twentytwentyfour',
      plugins: [
        { name: 'woocommerce', version: '8.9.0', active: true },
        { name: 'contact-form-7', version: '5.9.0', active: true },
        { name: 'yoast-seo', version: '22.0', active: true },
      ],
      securityScore: 75,
      sslGrade: 'A',
    },
  });
  console.log(`✅ Sitio WordPress creado: ${wpSite.name}`);

  // Crear sitio de ejemplo PHP
  const phpSite = await prisma.site.upsert({
    where: { url: 'https://ejemplo-php.com' },
    update: {},
    create: {
      id: 'php-site-1',
      url: 'https://ejemplo-php.com',
      name: 'Sitio PHP Ejemplo',
      type: 'php',
      status: 'active',
      orgId: operatorOrg.id,
      securityScore: 82,
      sslGrade: 'A+',
    },
  });
  console.log(`✅ Sitio PHP creado: ${phpSite.name}`);

  // Crear agentes configurados por defecto
  const defaultAgents = [
    { agentId: 'cert-watch', name: 'SSL Certificate Monitor', cadenceMinutes: 1440 },
    { agentId: 'vuln-scan', name: 'Vulnerability Scanner', cadenceMinutes: 10080 },
    { agentId: 'malware-detect', name: 'Malware Detector', cadenceMinutes: 2880 },
    { agentId: 'header-scan', name: 'Security Headers Check', cadenceMinutes: 1440 },
    { agentId: 'cms-scan', name: 'CMS Security Scan', cadenceMinutes: 10080 },
    { agentId: 'backup-verify', name: 'Backup Verifier', cadenceMinutes: 1440 },
  ];

  for (const agent of defaultAgents) {
    await prisma.agentConfig.upsert({
      where: { orgId_agentId: { orgId: operatorOrg.id, agentId: agent.agentId } },
      update: {},
      create: {
        orgId: operatorOrg.id,
        agentId: agent.agentId,
        name: agent.name,
        enabled: true,
        cadenceMinutes: agent.cadenceMinutes,
      },
    });
    console.log(`✅ Agente configurado: ${agent.name}`);
  }

  // Crear evento de bienvenida
  await prisma.event.create({
    data: {
      orgId: operatorOrg.id,
      type: 'scan_completed',
      severity: 'info',
      title: 'Sistema inicializado',
      description: 'Korrith Shield ha sido instalado correctamente',
      source: 'system',
    },
  });

  console.log('\n🎉 Seed completado exitosamente!');
  console.log('\n📋 Credenciales de acceso:');
  console.log('   Email: admin@korrith.com');
  console.log('   Password: Admin123!');
  console.log('\n⚠️  Cambia la contraseña en producción!\n');
}

main()
  .catch((e) => {
    console.error('❌ Error en seed:', e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
