/**
 * Korrith Shield Core Server
 * Servidor principal de la API de seguridad
 */

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { PrismaClient } = require('@prisma/client');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const WebSocket = require('ws');
const { v4: uuidv4 } = require('uuid');

const app = express();
const prisma = new PrismaClient();
const PORT = process.env.PORT || 3000;

// ==================== MIDDLEWARE ====================

// Security headers
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'"],
      imgSrc: ["'self'", 'data:', 'https:'],
    },
  },
}));

// CORS
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '').split(',');
app.use(cors({
  origin: function(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true,
}));

// Rate limiting
const limiter = rateLimit({
  windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000,
  max: parseInt(process.env.RATE_LIMIT_MAX_REQUESTS) || 100,
  message: { error: 'Too many requests, please try again later' },
});
app.use('/api/', limiter);

// Body parsing
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// ==================== WEBSOCKET ====================

const wss = new WebSocket.Server({ noServer: true });
const clients = new Map(); // userId -> Set of WebSocket connections

wss.on('connection', (ws, req) => {
  const userId = req.headers['x-user-id'];
  
  if (userId) {
    if (!clients.has(userId)) {
      clients.set(userId, new Set());
    }
    clients.get(userId).add(ws);
    
    ws.on('close', () => {
      const userClients = clients.get(userId);
      if (userClients) {
        userClients.delete(ws);
        if (userClients.size === 0) {
          clients.delete(userId);
        }
      }
    });
  }
});

function broadcastToUser(userId, data) {
  const userClients = clients.get(userId);
  if (userClients) {
    const message = JSON.stringify(data);
    userClients.forEach(client => {
      if (client.readyState === WebSocket.OPEN) {
        client.send(message);
      }
    });
  }
}

// ==================== AUTH MIDDLEWARE ====================

async function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'No token provided' });
  }
  
  const token = authHeader.split(' ')[1];
  
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded;
    
    // Verify user still exists
    const user = await prisma.user.findUnique({
      where: { id: decoded.userId },
      include: { org: true },
    });
    
    if (!user) {
      return res.status(401).json({ error: 'User not found' });
    }
    
    req.org = user.org;
    next();
  } catch (error) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// Plugin authentication (simpler, for WordPress plugin)
function pluginAuthMiddleware(req, res, next) {
  const pluginSecret = req.headers['x-plugin-secret'];
  
  if (!pluginSecret || pluginSecret !== process.env.WP_PLUGIN_SECRET) {
    return res.status(401).json({ error: 'Invalid plugin secret' });
  }
  
  next();
}

// ==================== ROUTES ====================

// Health check
app.get('/api/health', (req, res) => {
  res.json({ 
    status: 'ok', 
    timestamp: new Date().toISOString(),
    version: '1.0.0'
  });
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }
    
    const user = await prisma.user.findUnique({
      where: { email },
      include: { org: true },
    });
    
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    
    const validPassword = await bcrypt.compare(password, user.passwordHash);
    if (!validPassword) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    
    // Update last login
    await prisma.user.update({
      where: { id: user.id },
      data: { lastLoginAt: new Date() },
    });
    
    const token = jwt.sign(
      { userId: user.id, email: user.email, orgId: user.orgId },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN || '24h' }
    );
    
    // Create session
    const session = await prisma.session.create({
      data: {
        userId: user.id,
        token: uuidv4(),
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000), // 7 days
      },
    });
    
    res.json({
      token,
      sessionId: session.id,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role,
        orgId: user.orgId,
        orgName: user.org.name,
      },
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Logout
app.post('/api/auth/logout', authMiddleware, async (req, res) => {
  const authHeader = req.headers.authorization;
  const token = authHeader.split(' ')[1];
  
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    await prisma.session.deleteMany({
      where: { userId: decoded.userId },
    });
    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: 'Logout failed' });
  }
});

// Get current user
app.get('/api/auth/me', authMiddleware, async (req, res) => {
  res.json({
    user: {
      id: req.user.userId,
      email: req.user.email,
      orgId: req.user.orgId,
    },
    org: req.org,
  });
});

// ==================== SITES ====================

// List sites
app.get('/api/sites', authMiddleware, async (req, res) => {
  try {
    const sites = await prisma.site.findMany({
      where: { orgId: req.org.id },
      include: {
        scans: {
          orderBy: { startedAt: 'desc' },
          take: 1,
        },
        insights: {
          where: { status: 'open' },
          orderBy: { createdAt: 'desc' },
          take: 5,
        },
      },
      orderBy: { createdAt: 'desc' },
    });
    
    res.json({ sites });
  } catch (error) {
    console.error('Error listing sites:', error);
    res.status(500).json({ error: 'Failed to list sites' });
  }
});

// Get single site
app.get('/api/sites/:id', authMiddleware, async (req, res) => {
  try {
    const site = await prisma.site.findFirst({
      where: { 
        id: req.params.id,
        orgId: req.org.id,
      },
      include: {
        events: {
          orderBy: { createdAt: 'desc' },
          take: 20,
        },
        insights: {
          orderBy: { createdAt: 'desc' },
          take: 10,
        },
        scans: {
          orderBy: { startedAt: 'desc' },
          take: 10,
        },
      },
    });
    
    if (!site) {
      return res.status(404).json({ error: 'Site not found' });
    }
    
    res.json({ site });
  } catch (error) {
    console.error('Error getting site:', error);
    res.status(500).json({ error: 'Failed to get site' });
  }
});

// Add site
app.post('/api/sites', authMiddleware, async (req, res) => {
  try {
    const { url, name, type = 'wordpress' } = req.body;
    
    if (!url || !name) {
      return res.status(400).json({ error: 'URL and name required' });
    }
    
    // Check if site already exists
    const existing = await prisma.site.findUnique({
      where: { url },
    });
    
    if (existing) {
      return res.status(409).json({ error: 'Site with this URL already exists' });
    }
    
    const site = await prisma.site.create({
      data: {
        url,
        name,
        type,
        orgId: req.org.id,
        status: 'active',
      },
    });
    
    // Log event
    await prisma.event.create({
      data: {
        orgId: req.org.id,
        siteId: site.id,
        type: 'scan_completed',
        severity: 'info',
        title: 'Sitio registrado',
        description: `El sitio ${name} ha sido añadido al sistema`,
        source: 'api',
      },
    });
    
    res.status(201).json({ site });
  } catch (error) {
    console.error('Error adding site:', error);
    res.status(500).json({ error: 'Failed to add site' });
  }
});

// Delete site
app.delete('/api/sites/:id', authMiddleware, async (req, res) => {
  try {
    const site = await prisma.site.findFirst({
      where: { 
        id: req.params.id,
        orgId: req.org.id,
      },
    });
    
    if (!site) {
      return res.status(404).json({ error: 'Site not found' });
    }
    
    await prisma.site.delete({
      where: { id: site.id },
    });
    
    res.json({ success: true });
  } catch (error) {
    console.error('Error deleting site:', error);
    res.status(500).json({ error: 'Failed to delete site' });
  }
});

// Trigger scan
app.post('/api/sites/:id/scan', authMiddleware, async (req, res) => {
  try {
    const site = await prisma.site.findFirst({
      where: { 
        id: req.params.id,
        orgId: req.org.id,
      },
    });
    
    if (!site) {
      return res.status(404).json({ error: 'Site not found' });
    }
    
    const scan = await prisma.scanRun.create({
      data: {
        orgId: req.org.id,
        siteId: site.id,
        agentId: 'manual',
        status: 'pending',
      },
    });
    
    // Update site's nextScanAt
    await prisma.site.update({
      where: { id: site.id },
      data: { nextScanAt: new Date() },
    });
    
    res.json({ 
      success: true, 
      scanId: scan.id,
      message: 'Scan initiated' 
    });
    
    // Notify via WebSocket
    broadcastToUser(req.user.userId, {
      type: 'scan_started',
      scanId: scan.id,
      siteId: site.id,
    });
  } catch (error) {
    console.error('Error triggering scan:', error);
    res.status(500).json({ error: 'Failed to trigger scan' });
  }
});

// ==================== EVENTS ====================

// Get events
app.get('/api/events', authMiddleware, async (req, res) => {
  try {
    const { siteId, type, severity, limit = 50 } = req.query;
    
    const where = {
      orgId: req.org.id,
    };
    
    if (siteId) where.siteId = siteId;
    if (type) where.type = type;
    if (severity) where.severity = severity;
    
    const events = await prisma.event.findMany({
      where,
      include: { site: true },
      orderBy: { createdAt: 'desc' },
      take: parseInt(limit),
    });
    
    res.json({ events });
  } catch (error) {
    console.error('Error getting events:', error);
    res.status(500).json({ error: 'Failed to get events' });
  }
});

// ==================== INSIGHTS ====================

// Get insights
app.get('/api/insights', authMiddleware, async (req, res) => {
  try {
    const { status, severity, siteId, limit = 50 } = req.query;
    
    const where = {
      orgId: req.org.id,
    };
    
    if (status) where.status = status;
    if (severity) where.severity = severity;
    if (siteId) where.siteId = siteId;
    
    const insights = await prisma.insight.findMany({
      where,
      include: { 
        site: true,
        initiatives: true,
      },
      orderBy: { createdAt: 'desc' },
      take: parseInt(limit),
    });
    
    const stats = {
      total: insights.length,
      open: insights.filter(i => i.status === 'open').length,
      critical: insights.filter(i => i.severity === 'critical').length,
      high: insights.filter(i => i.severity === 'high').length,
    };
    
    res.json({ insights, stats });
  } catch (error) {
    console.error('Error getting insights:', error);
    res.status(500).json({ error: 'Failed to get insights' });
  }
});

// Update insight status
app.patch('/api/insights/:id', authMiddleware, async (req, res) => {
  try {
    const { status, resolvedBy } = req.body;
    
    const insight = await prisma.insight.findFirst({
      where: { 
        id: req.params.id,
        orgId: req.org.id,
      },
    });
    
    if (!insight) {
      return res.status(404).json({ error: 'Insight not found' });
    }
    
    const updateData = {};
    if (status) updateData.status = status;
    if (status === 'resolved') {
      updateData.resolvedAt = new Date();
      updateData.resolvedBy = resolvedBy || req.user.email;
    }
    
    const updated = await prisma.insight.update({
      where: { id: insight.id },
      data: updateData,
    });
    
    res.json({ insight: updated });
  } catch (error) {
    console.error('Error updating insight:', error);
    res.status(500).json({ error: 'Failed to update insight' });
  }
});

// ==================== PLUGIN INGEST ====================

// Ingest data from WordPress plugin
app.post('/api/ingest', pluginAuthMiddleware, async (req, res) => {
  try {
    const { siteUrl, data } = req.body;
    
    if (!siteUrl || !data) {
      return res.status(400).json({ error: 'siteUrl and data required' });
    }
    
    // Find or create site
    let site = await prisma.site.findUnique({
      where: { url: siteUrl },
    });
    
    if (!site) {
      site = await prisma.site.create({
        data: {
          url: siteUrl,
          name: data.siteName || siteUrl,
          type: 'wordpress',
          orgId: 'operator-org', // Default org for plugin
          wordpressVersion: data.wpVersion,
          themeName: data.theme,
          plugins: data.plugins || [],
        },
      });
    } else {
      // Update site info
      await prisma.site.update({
        where: { id: site.id },
        data: {
          wordpressVersion: data.wpVersion,
          themeName: data.theme,
          plugins: data.plugins || [],
          lastScanAt: new Date(),
        },
      });
    }
    
    // Process findings
    if (data.findings && Array.isArray(data.findings)) {
      for (const finding of data.findings) {
        await prisma.event.create({
          data: {
            orgId: site.orgId,
            siteId: site.id,
            type: finding.type || 'scan_completed',
            severity: finding.severity || 'info',
            title: finding.title,
            description: finding.description,
            metadata: finding.metadata || {},
            source: 'wordpress-plugin',
          },
        });
        
        // Create insight for medium+ severity
        if (['medium', 'high', 'critical'].includes(finding.severity)) {
          await prisma.insight.create({
            data: {
              orgId: site.orgId,
              siteId: site.id,
              title: finding.title,
              description: finding.description || '',
              severity: finding.severity,
              sourceAgent: 'wordpress-plugin',
              recommendation: finding.recommendation,
            },
          });
        }
      }
    }
    
    res.json({ success: true, siteId: site.id });
  } catch (error) {
    console.error('Error processing ingest:', error);
    res.status(500).json({ error: 'Failed to process ingest' });
  }
});

// ==================== AGENTS ====================

// Get agent configs
app.get('/api/agents', authMiddleware, async (req, res) => {
  try {
    const agents = await prisma.agentConfig.findMany({
      where: { orgId: req.org.id },
      orderBy: { name: 'asc' },
    });
    
    res.json({ agents });
  } catch (error) {
    console.error('Error getting agents:', error);
    res.status(500).json({ error: 'Failed to get agents' });
  }
});

// Update agent config
app.patch('/api/agents/:agentId', authMiddleware, async (req, res) => {
  try {
    const { enabled, cadenceMinutes, config } = req.body;
    
    const agent = await prisma.agentConfig.findFirst({
      where: { 
        agentId: req.params.agentId,
        orgId: req.org.id,
      },
    });
    
    if (!agent) {
      return res.status(404).json({ error: 'Agent not found' });
    }
    
    const updateData = {};
    if (enabled !== undefined) updateData.enabled = enabled;
    if (cadenceMinutes !== undefined) updateData.cadenceMinutes = cadenceMinutes;
    if (config !== undefined) updateData.config = config;
    
    const updated = await prisma.agentConfig.update({
      where: { id: agent.id },
      data: updateData,
    });
    
    res.json({ agent: updated });
  } catch (error) {
    console.error('Error updating agent:', error);
    res.status(500).json({ error: 'Failed to update agent' });
  }
});

// ==================== AUDIT LOG ====================

// Get audit logs
app.get('/api/audit', authMiddleware, async (req, res) => {
  try {
    const { limit = 100, entityType, entityId } = req.query;
    
    const where = { orgId: req.org.id };
    if (entityType) where.entityType = entityType;
    if (entityId) where.entityId = entityId;
    
    const logs = await prisma.auditLog.findMany({
      where,
      orderBy: { createdAt: 'desc' },
      take: parseInt(limit),
    });
    
    res.json({ logs });
  } catch (error) {
    console.error('Error getting audit logs:', error);
    res.status(500).json({ error: 'Failed to get audit logs' });
  }
});

// ==================== STATS ====================

// Get dashboard stats
app.get('/api/stats', authMiddleware, async (req, res) => {
  try {
    const [
      siteCount,
      activeInsights,
      recentEvents,
      scanStats,
    ] = await Promise.all([
      prisma.site.count({ where: { orgId: req.org.id } }),
      prisma.insight.count({ 
        where: { 
          orgId: req.org.id, 
          status: 'open' 
        } 
      }),
      prisma.event.count({
        where: {
          orgId: req.org.id,
          createdAt: { gte: new Date(Date.now() - 24 * 60 * 60 * 1000) },
        },
      }),
      prisma.scanRun.groupBy({
        by: ['status'],
        where: { orgId: req.org.id },
        _count: true,
      }),
    ]);
    
    const securityScore = await prisma.site.aggregate({
      where: { orgId: req.org.id },
      _avg: { securityScore: true },
    });
    
    res.json({
      stats: {
        sites: siteCount,
        openInsights: activeInsights,
        events24h: recentEvents,
        avgSecurityScore: Math.round(securityScore._avg.securityScore || 0),
        scans: scanStats.reduce((acc, s) => ({ ...acc, [s.status]: s._count }), {}),
      },
    });
  } catch (error) {
    console.error('Error getting stats:', error);
    res.status(500).json({ error: 'Failed to get stats' });
  }
});

// ==================== ERROR HANDLING ====================

app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  
  if (err.message === 'Not allowed by CORS') {
    return res.status(403).json({ error: 'CORS not allowed' });
  }
  
  res.status(500).json({ 
    error: 'Internal server error',
    message: process.env.NODE_ENV === 'development' ? err.message : undefined,
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// ==================== SERVER STARTUP ====================

const server = app.listen(PORT, () => {
  console.log(`🛡️  Korrith Shield server running on port ${PORT}`);
  console.log(`   Environment: ${process.env.NODE_ENV || 'development'}`);
  console.log(`   Database: ${process.env.DATABASE_URL ? 'connected' : 'not configured'}`);
});

// Handle WebSocket upgrades
server.on('upgrade', (request, socket, head) => {
  wss.handleUpgrade(request, socket, head, (ws) => {
    wss.emit('connection', ws, request);
  });
});

// Graceful shutdown
process.on('SIGTERM', async () => {
  console.log('SIGTERM received, shutting down gracefully...');
  server.close(async () => {
    await prisma.$disconnect();
    console.log('Server closed');
    process.exit(0);
  });
});

module.exports = app;
