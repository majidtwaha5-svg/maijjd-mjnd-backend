const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

const app = express();
const db = require('./db');
const PORT = process.env.PORT || 5001;
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_me';
const ACCESS_TOKEN_TTL_SECONDS = 60 * 60; // 1 hour
const REFRESH_TOKEN_TTL_SECONDS = 60 * 60 * 24 * 30; // 30 days

// In-memory stores (demo)
// users: email -> user; phone -> user (for phone-only accounts)
const userStore = new Map();
const phoneStore = new Map();
// sessions: sessionId -> { id, userEmail, createdAt, ip }
const sessionStore = new Map();
// feedback list
const feedbackStore = [];
// tracking events list
const eventStore = [];
// invoices list
const invoiceStore = [];

// Customer messages storage
const customerMessages = [];
const upgradeRequests = [];
const supportRequests = [];

function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

function createTokens(user) {
  const accessToken = jwt.sign(
    { sub: user.id, email: user.email, name: user.name, role: user.role || 'user', type: 'access' },
    JWT_SECRET,
    { expiresIn: ACCESS_TOKEN_TTL_SECONDS }
  );
  const refreshToken = jwt.sign(
    { sub: user.id, email: user.email, type: 'refresh' },
    JWT_SECRET,
    { expiresIn: REFRESH_TOKEN_TTL_SECONDS }
  );
  return { accessToken, refreshToken };
}

function normalizePhone(phone) {
  if (!phone) return null;
  const digits = String(phone).replace(/[^0-9]/g, '');
  return digits.length ? digits : null;
}

function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) return res.status(401).json({ message: 'Missing Authorization header' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (decoded.type !== 'access') throw new Error('Invalid token type');
    const user = [...userStore.values()].find(u => u.id === decoded.sub);
    if (!user) return res.status(401).json({ message: 'User not found' });
    req.user = user;
    next();
  } catch (err) {
    return res.status(401).json({ message: 'Invalid or expired token' });
  }
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ message: 'Admin privileges required' });
  }
  next();
}

// Basic middleware
app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false
}));
// CORS
const corsOptions = {
  origin: true,
  credentials: false,
  methods: ['GET', 'HEAD', 'PUT', 'PATCH', 'POST', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
};
app.use(cors(corsOptions));
app.options('*', cors(corsOptions));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// Seed an admin user if not present
(function seedAdmin() {
  const adminEmail = 'admin@maijjd.com';
  if (!userStore.has(adminEmail)) {
    const adminUser = {
      id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
      name: 'Maijjd Admin',
      email: adminEmail,
      role: 'admin',
      passwordHash: hashPassword('Admin123!'),
    };
    userStore.set(adminEmail, adminUser);
  }
})();

// Root endpoint for Railway health check
app.get('/', (req, res) => {
  res.status(200).json({ 
    status: 'OK', 
    message: 'Maijjd Backend is running',
    timestamp: new Date().toISOString(),
    version: '2.0.0',
    environment: process.env.NODE_ENV || 'development',
    port: PORT
  });
});

// Simple health check for Railway
app.get('/health', (req, res) => {
  res.status(200).json({ 
    status: 'OK', 
    message: 'Maijjd Backend is running',
    timestamp: new Date().toISOString(),
    version: '2.0.0'
  });
});

// API health check
app.get('/api/health', (req, res) => {
  res.status(200).json({ 
    status: 'OK', 
    message: 'Maijjd API is running',
    timestamp: new Date().toISOString(),
    version: '2.0.0'
  });
});

// Basic API endpoint
app.get('/api', (req, res) => {
  res.json({
    message: 'Maijjd Backend API',
    version: '2.0.0',
    status: 'running',
    endpoints: [
      '/',
      '/health',
      '/api/health',
      '/api'
    ]
  });
});

// API info endpoint
app.get('/api/info', (req, res) => {
  res.json({
    name: 'Maijjd Backend API',
    version: '2.0.0',
    description: 'Backend API for Maijjd Platform',
    status: 'operational',
    timestamp: new Date().toISOString(),
    environment: process.env.NODE_ENV || 'development'
  });
});

// --- Minimal data endpoints to satisfy frontend ---
// Software catalog (placeholder data)
app.get('/api/software', async (req, res) => {
  const pool = db.getPool && db.getPool();

  // Category-based default pricing fallbacks
  const defaultPricing = (category) => {
    const cat = String(category || '').toLowerCase();
    const table = {
      'business': { standard: 59, premium: 199 },
      'analytics': { standard: 79, premium: 399 },
      'security': { standard: 299, premium: 599 },
      'cloud': { standard: 119, premium: 349 },
      'development': { standard: 59, premium: 249 },
      'web': { standard: 49, premium: 179 },
      'infrastructure': { standard: 199, premium: 429 },
      'devops': { standard: 129, premium: 249 },
      'marketing & automation': { standard: 49, premium: 159 },
      'project management': { standard: 25, premium: 89 },
      'data science & ml': { standard: 199, premium: 599 },
      'customer support': { standard: 35, premium: 129 },
      'financial technology': { standard: 119, premium: 349 },
      'healthcare technology': { standard: 199, premium: 499 },
      'education technology': { standard: 25, premium: 79 },
      'mjnd development': { standard: 199, premium: 399 },
      'mjnd content': { standard: 149, premium: 299 },
      'enterprise': { standard: 299, premium: 699 },
      'human resources': { standard: 49, premium: 149 },
      'inventory': { standard: 39, premium: 129 },
      'retail': { standard: 29, premium: 99 },
      'e-commerce': { standard: 59, premium: 199 },
      'it service': { standard: 25, premium: 89 },
      'legal': { standard: 79, premium: 249 },
      'public sector': { standard: 149, premium: 399 },
      'energy': { standard: 199, premium: 499 },
      'agriculture': { standard: 59, premium: 179 },
      'media': { standard: 69, premium: 199 },
      'travel': { standard: 49, premium: 149 },
      'education': { standard: 29, premium: 99 },
      'healthcare': { standard: 199, premium: 599 },
      'finance': { standard: 79, premium: 249 },
      'iot': { standard: 99, premium: 299 },
      'computer vision': { standard: 149, premium: 399 },
    };
    return table[cat] || { standard: 49, premium: 149 };
  };

  // Name-based price overrides (take precedence over DB/category)
  const priceOverrides = (rawName) => {
    const name = String(rawName || '').toLowerCase();
    const entries = [
      ['maijjd mjnd hub', { standard: 199, premium: 499 }],
      ['maijjd crm pro', { standard: 59, premium: 199 }],
      ['maijjd analytics suite', { standard: 79, premium: 399 }],
      ['maijjd security shield', { standard: 299, premium: 599 }],
      ['maijjd cloud manager', { standard: 119, premium: 349 }],
      ['maijjd development studio', { standard: 59, premium: 249 }],
      ['maijjd web builder pro', { standard: 49, premium: 179 }],
      ['maijjd infrastructure manager', { standard: 199, premium: 429 }],
      ['maijjd marketing automation', { standard: 49, premium: 159 }],
      ['maijjd project management pro', { standard: 25, premium: 89 }],
      ['maijjd data science studio', { standard: 199, premium: 599 }],
      // Match any customer support variant
      ['maijjd customer support', { standard: 35, premium: 129 }],
      ['maijjd financial analytics', { standard: 119, premium: 349 }],
      ['maijjd healthcare analytics', { standard: 199, premium: 499 }],
      ['maijjd education platform', { standard: 25, premium: 79 }],
    ];
    for (const [key, val] of entries) {
      if (name === key || name.startsWith(key)) return val;
    }
    return null;
  };

  if (pool) {
    const rows = (await db.query('select * from software order by id asc')).rows;
    const transformed = rows.map(r => {
      const category = r.category || 'Uncategorized';
      const pricing = defaultPricing(category);
      const override = priceOverrides(r.name);
      const standard = override ? override.standard : ((r.standard_price != null) ? Number(r.standard_price) : pricing.standard);
      const premium = override ? override.premium : ((r.premium_price != null) ? Number(r.premium_price) : pricing.premium);
      return {
        ...r,
        // Replace the standalone word "AI" only
        name: typeof r.name === 'string' ? r.name.replace(/\bAI\b/gi, 'MNJD, MJ, and Team') : r.name,
        description: typeof r.description === 'string' ? r.description.replace(/\bAI\b/gi, 'MNJD, MJ, and Team') : r.description,
        standard_price: standard,
        premium_price: premium,
        price: standard ? `$${standard}/month` : null
      };
    });
    return res.status(200).json({ data: transformed });
  }
  // fallback to static list
  const items = [
    { id: 'ai-hub', name: 'Maijjd MJND Hub', category: 'MJND Development', description: 'Central MJND hub for tools and orchestration.', standard_price: 199, premium_price: 499 },
    { id: 'crm-pro', name: 'Maijjd CRM Pro', category: 'Business', description: 'Customer relationship management.', standard_price: 59, premium_price: 199 },
    { id: 'analytics-suite', name: 'Maijjd Analytics Suite', category: 'Analytics', description: 'Analytics & dashboards.', standard_price: 79, premium_price: 399 },
    { id: 'security-shield', name: 'Maijjd Security Shield', category: 'Security', description: 'Security & compliance.', standard_price: 299, premium_price: 599 },
          { id: 'cloud-manager', name: 'Maijjd Cloud Manager', category: 'Cloud', description: 'Cloud resources manager.', standard_price: 119, premium_price: 349 },
      { id: 'dev-studio', name: 'Maijjd Development Studio', category: 'Development', description: 'Dev tools & pipelines.', standard_price: 59, premium_price: 249 },
          { id: 'web-builder', name: 'Maijjd Web Builder Pro', category: 'Web', description: 'Web site builder.', standard_price: 49, premium_price: 179 },
      { id: 'infra-manager', name: 'Maijjd Infrastructure Manager', category: 'Infrastructure', description: 'Infra orchestration.', standard_price: 199, premium_price: 429 },
          { id: 'marketing-auto', name: 'Maijjd Marketing Automation', category: 'Marketing & Automation', description: 'Automation campaigns.', standard_price: 49, premium_price: 159 },
      { id: 'pm-pro', name: 'Maijjd Project Management Pro', category: 'Project Management', description: 'Project planning.', standard_price: 25, premium_price: 89 },
          { id: 'ds-studio', name: 'Maijjd Data Science Studio', category: 'Data Science & ML', description: 'ML & data platform.', standard_price: 199, premium_price: 599 },
      { id: 'cs-ai', name: 'Maijjd Customer Support AI', category: 'Customer Support', description: 'AI helpdesk.', standard_price: 35, premium_price: 129 },
          { id: 'fin-analytics', name: 'Maijjd Financial Analytics', category: 'Financial Technology', description: 'FinAnalytics.', standard_price: 119, premium_price: 349 },
      { id: 'health-analytics', name: 'Maijjd Healthcare Analytics', category: 'Healthcare Technology', description: 'Health analytics.', standard_price: 199, premium_price: 499 },
    { id: 'edu-platform', name: 'Maijjd Education Platform', category: 'Education Technology', description: 'Education platform.', standard_price: 25, premium_price: 79 },
    // Extended catalog to surface all categories even without DB
    { id: 'erp-suite', name: 'Maijjd ERP Suite', category: 'Enterprise', description: 'Enterprise resource planning suite.', standard_price: 299, premium_price: 699 },
    { id: 'hrms', name: 'Maijjd HRMS', category: 'Human Resources', description: 'Human resources and payroll management.', standard_price: 49, premium_price: 149 },
    { id: 'inventory-pro', name: 'Maijjd Inventory Pro', category: 'Inventory', description: 'Inventory and warehouse management.', standard_price: 39, premium_price: 129 },
    { id: 'retail-pos', name: 'Maijjd Retail POS', category: 'Retail', description: 'Point of sale for retail stores.', standard_price: 29, premium_price: 99 },
    { id: 'ecommerce-hub', name: 'Maijjd eCommerce Hub', category: 'E-commerce', description: 'Headless commerce and storefront.', standard_price: 59, premium_price: 199 },
    { id: 'support-desk', name: 'Maijjd Support Desk', category: 'IT Service', description: 'Ticketing and ITSM platform.', standard_price: 25, premium_price: 89 },
    { id: 'legal-docs', name: 'Maijjd Legal Docs', category: 'Legal', description: 'Contract and document automation.', standard_price: 79, premium_price: 249 },
    { id: 'gov-compliance', name: 'Maijjd Gov Compliance', category: 'Public Sector', description: 'Regulatory and compliance automation.', standard_price: 149, premium_price: 399 },
    { id: 'energy-ops', name: 'Maijjd Energy Ops', category: 'Energy', description: 'Energy operations & analytics.', standard_price: 199, premium_price: 499 },
    { id: 'agri-insights', name: 'Maijjd Agri Insights', category: 'Agriculture', description: 'Farm analytics & IoT dashboards.', standard_price: 59, premium_price: 179 },
    { id: 'media-studio', name: 'Maijjd Media Studio', category: 'Media', description: 'Digital asset & media workflows.', standard_price: 69, premium_price: 199 },
    { id: 'travel-booking', name: 'Maijjd Travel Booking', category: 'Travel', description: 'Booking engine & analytics.', standard_price: 49, premium_price: 149 },
    { id: 'education-lms', name: 'Maijjd LMS', category: 'Education', description: 'Learning management system.', standard_price: 29, premium_price: 99 },
    { id: 'health-emr', name: 'Maijjd Health EMR', category: 'Healthcare', description: 'Electronic medical records.', standard_price: 199, premium_price: 599 },
    { id: 'fin-ledger', name: 'Maijjd Financial Ledger', category: 'Finance', description: 'General ledger & accounting.', standard_price: 79, premium_price: 249 },
    { id: 'iot-platform', name: 'Maijjd IoT Platform', category: 'IoT', description: 'Device management & telemetry.', standard_price: 99, premium_price: 299 },
    { id: 'ai-vision', name: 'Maijjd Vision Suite', category: 'Computer Vision', description: 'Vision models & labeling.', standard_price: 149, premium_price: 399 }
  ];
  // replace occurrences of "AI" in description with requested phrase
  const transformed = items.map(it => ({
    ...it,
    name: typeof it.name === 'string' ? it.name.replace(/\bAI\b/gi, 'MNJD, MJ, and Team') : it.name,
    description: typeof it.name === 'string' ? it.description.replace(/\bAI\b/gi, 'MNJD, MJ, and Team') : it.description,
    price: `$${it.standard_price}/month`
  }));
  res.status(200).json({ data: transformed });
});

// --- Authentication Routes ---
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, phone, password, emailOrPhone } = req.body || {};
    // Accept a single identifier field too
    let derivedEmail = email;
    let derivedPhone = phone;
    if (!derivedEmail && !derivedPhone && emailOrPhone) {
      const v = String(emailOrPhone).trim();
      if (/@/.test(v)) derivedEmail = v; else derivedPhone = v;
    }
    const normalizedEmail = derivedEmail ? String(derivedEmail).toLowerCase().trim() : null;
    const normalizedPhone = normalizePhone(derivedPhone);
    const safeName = String(name || (normalizedEmail ? normalizedEmail.split('@')[0] : (normalizedPhone || 'User'))).trim();
    if (!password || (!normalizedEmail && !normalizedPhone)) {
      return res.status(400).json({ message: 'password and email or phone are required' });
    }
    if (normalizedEmail && userStore.has(normalizedEmail)) {
      return res.status(409).json({ message: 'Email already registered' });
    }
    if (normalizedPhone && phoneStore.has(normalizedPhone)) {
      return res.status(409).json({ message: 'Phone already registered' });
    }
    // Check DB for existing identifier if configured
    try {
      const pool = db.getPool && db.getPool();
      if (pool) {
        if (normalizedEmail) {
          const exists = (await db.query('select 1 from users where email=$1 limit 1', [normalizedEmail])).rows[0];
          if (exists) return res.status(409).json({ message: 'Email already registered' });
        }
        if (normalizedPhone) {
          const exists2 = (await db.query('select 1 from users where phone=$1 limit 1', [normalizedPhone])).rows[0];
          if (exists2) return res.status(409).json({ message: 'Phone already registered' });
        }
      }
    } catch (_) {}
    const user = {
      id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
      name: safeName,
      email: normalizedEmail,
      phone: normalizedPhone,
      role: 'user',
      passwordHash: hashPassword(password)
    };
    if (normalizedEmail) userStore.set(normalizedEmail, user);
    if (normalizedPhone) phoneStore.set(normalizedPhone, user);
    // Persist to DB when configured
    try {
      const pool = db.getPool && db.getPool();
      if (pool) {
        await db.query(
          'insert into users(id,name,email,phone,role,password_hash) values($1,$2,$3,$4,$5,$6) on conflict (email) do nothing',
          [user.id, user.name, user.email, user.phone, user.role, user.passwordHash]
        );
      }
    } catch (_) {}
    const authentication = createTokens(user);
    return res.status(201).json({
      message: 'Registered',
      data: { user: { id: user.id, name: user.name, email: user.email, role: user.role }, authentication }
    });
  } catch (err) {
    return res.status(500).json({ message: 'Registration failed' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, phone, identifier, emailOrPhone, password } = req.body || {};
    const idInput = identifier || emailOrPhone || email || phone;
    if (!idInput || !password) {
      return res.status(400).json({ message: 'email or phone and password are required' });
    }
    const normalizedEmail = /@/.test(String(idInput)) ? String(idInput).toLowerCase().trim() : null;
    const normalizedPhone = normalizedEmail ? null : normalizePhone(idInput);
    let user = null;
    if (normalizedEmail) user = userStore.get(normalizedEmail) || null;
    if (!user && normalizedPhone) user = phoneStore.get(normalizedPhone) || null;
    if (!user) {
      try {
        const pool = db.getPool && db.getPool();
        if (pool) {
          let row = null;
          if (normalizedEmail) {
            row = (await db.query('select id,name,email,phone,role,password_hash from users where email=$1 limit 1', [normalizedEmail])).rows[0];
          }
          if (!row && normalizedPhone) {
            row = (await db.query('select id,name,email,phone,role,password_hash from users where phone=$1 limit 1', [normalizedPhone])).rows[0];
          }
          if (row) {
            user = { id: row.id, name: row.name, email: row.email, phone: row.phone, role: row.role || 'user', passwordHash: row.password_hash };
            if (row.email) userStore.set(String(row.email).toLowerCase(), user);
            if (row.phone) phoneStore.set(normalizePhone(row.phone), user);
          }
        }
      } catch (_) {}
    }
    if (!user || user.passwordHash !== hashPassword(password)) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }
    const authentication = createTokens(user);
    // record session
    const sid = crypto.randomUUID ? crypto.randomUUID() : String(Date.now());
    sessionStore.set(sid, { id: sid, userEmail: user.email || user.phone || null, createdAt: new Date().toISOString(), ip: req.headers['x-forwarded-for'] || req.socket.remoteAddress });
    // persist session when DB is configured
    (async () => {
      try {
        const pool = db.getPool && db.getPool();
        if (pool) {
          await db.query('insert into sessions(id,user_email,ip) values($1,$2,$3)', [sid, user.email || user.phone || null, req.headers['x-forwarded-for'] || req.socket.remoteAddress || null]);
        }
      } catch (_) {}
    })();
    return res.status(200).json({
      message: 'Logged in',
      data: { user: { id: user.id, name: user.name, email: user.email, role: user.role }, authentication }
    });
  } catch (err) {
    return res.status(500).json({ message: 'Login failed' });
  }
});

app.get('/api/auth/profile', authMiddleware, (req, res) => {
  const user = req.user;
  return res.status(200).json({ data: { user: { id: user.id, name: user.name, email: user.email, role: user.role } } });
});

app.post('/api/auth/refresh', (req, res) => {
  try {
    const { refreshToken } = req.body || {};
    if (!refreshToken) return res.status(400).json({ message: 'refreshToken is required' });
    const decoded = jwt.verify(refreshToken, JWT_SECRET);
    if (decoded.type !== 'refresh') throw new Error('Invalid token type');
    const user = [...userStore.values()].find(u => u.id === decoded.sub);
    if (!user) return res.status(401).json({ message: 'User not found' });
    const authentication = createTokens(user);
    return res.status(200).json({ message: 'Refreshed', data: { authentication } });
  } catch (err) {
    return res.status(401).json({ message: 'Invalid refresh token' });
  }
});

// Password reset (stubs)
app.post('/api/auth/forgot', (req, res) => {
  return res.status(200).json({ message: 'If this email exists, a reset link was sent.' });
});
app.post('/api/auth/reset', (req, res) => {
  return res.status(200).json({ message: 'Password reset successful.' });
});

// Logout endpoint: removes current session from memory and DB when possible
app.post('/api/auth/logout', authMiddleware, async (req, res) => {
  const { sessionId } = req.body || {};
  try {
    if (sessionId) {
      sessionStore.delete(sessionId);
      try { const pool = db.getPool && db.getPool(); if (pool) await db.query('delete from sessions where id=$1', [sessionId]); } catch (_) {}
    }
    return res.json({ success: true });
  } catch (e) {
    return res.status(500).json({ message: 'Logout failed' });
  }
});

// Automatic authentication endpoints
// Auto-login: Creates or retrieves a guest account automatically
app.post('/api/auth/auto-login', async (req, res) => {
  try {
    const { deviceId, userAgent, ip } = req.body || {};
    
    // Generate a unique device identifier if not provided
    const deviceIdentifier = deviceId || `device_${crypto.randomUUID ? crypto.randomUUID() : String(Date.now())}`;
    
    // Check if a guest account already exists for this device
    const guestEmail = `guest_${deviceIdentifier}@maijjd.auto`;
    let user = userStore.get(guestEmail);
    
    if (!user) {
      // Create a new guest account
      const guestId = crypto.randomUUID ? crypto.randomUUID() : String(Date.now());
      const guestPassword = crypto.randomUUID ? crypto.randomUUID() : String(Date.now());
      
      user = {
        id: guestId,
        name: `Guest User ${deviceIdentifier.slice(-6)}`,
        email: guestEmail,
        phone: null,
        role: 'user',
        isGuest: true,
        deviceId: deviceIdentifier,
        createdAt: new Date().toISOString(),
        lastLogin: new Date().toISOString(),
        passwordHash: hashPassword(guestPassword)
      };
      
      userStore.set(guestEmail, user);
      
      // Log the auto-account creation
      console.log(`🆕 Auto-created guest account: ${guestEmail}`);
    } else {
      // Update last login for existing guest account
      user.lastLogin = new Date().toISOString();
      userStore.set(guestEmail, user);
    }
    
    // Create session
    const sessionId = crypto.randomUUID ? crypto.randomUUID() : String(Date.now());
    const session = {
      id: sessionId,
      userEmail: user.email,
      createdAt: new Date().toISOString(),
      ip: ip || req.ip || 'unknown',
      userAgent: userAgent || req.headers['user-agent'] || 'unknown'
    };
    sessionStore.set(sessionId, session);
    
    // Create tokens
    const { accessToken, refreshToken } = createTokens(user);
    
    // Log the auto-login
    console.log(`🔐 Auto-login successful: ${user.email}`);
    
    res.json({
      success: true,
      message: 'Auto-login successful',
      data: {
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          role: user.role,
          isGuest: user.isGuest,
          deviceId: user.deviceId
        },
        authentication: {
          accessToken,
          refreshToken
        },
        sessionId
      }
    });
    
  } catch (error) {
    console.error('Auto-login error:', error);
    res.status(500).json({ message: 'Auto-login failed' });
  }
});

// Auto-signup: Converts guest account to regular account
app.post('/api/auth/auto-signup', async (req, res) => {
  try {
    const { deviceId, name, email, phone, password } = req.body || {};
    
    if (!deviceId) {
      return res.status(400).json({ message: 'Device ID is required' });
    }
    
    // Find existing guest account
    const guestEmail = `guest_${deviceId}@maijjd.auto`;
    const guestUser = userStore.get(guestEmail);
    
    if (!guestUser) {
      return res.status(404).json({ message: 'No guest account found for this device' });
    }
    
    // Validate new account details
    if (!name || !email) {
      return res.status(400).json({ message: 'Name and email are required' });
    }
    
    // Check if email is already taken
    if (userStore.has(email)) {
      return res.status(409).json({ message: 'Email already registered' });
    }
    
    // Create new regular account
    const newUserId = crypto.randomUUID ? crypto.randomUUID() : String(Date.now());
    const newUser = {
      id: newUserId,
      name: name.trim(),
      email: email.trim(),
      phone: phone ? normalizePhone(phone) : null,
      role: 'user',
      isGuest: false,
      deviceId: deviceId,
      createdAt: new Date().toISOString(),
      lastLogin: new Date().toISOString(),
      passwordHash: password ? hashPassword(password) : guestUser.passwordHash
    };
    
    // Store new user
    userStore.set(email, newUser);
    
    // Remove guest account
    userStore.delete(guestEmail);
    
    // Create session
    const sessionId = crypto.randomUUID ? crypto.randomUUID() : String(Date.now());
    const session = {
      id: sessionId,
      userEmail: newUser.email,
      createdAt: new Date().toISOString(),
      ip: req.ip || 'unknown',
      userAgent: req.headers['user-agent'] || 'unknown'
    };
    sessionStore.set(sessionId, session);
    
    // Create tokens
    const { accessToken, refreshToken } = createTokens(newUser);
    
    // Log the conversion
    console.log(`🔄 Guest account converted to regular: ${guestEmail} → ${email}`);
    
    res.json({
      success: true,
      message: 'Account created successfully',
      data: {
        user: {
          id: newUser.id,
          name: newUser.name,
          email: newUser.email,
          phone: newUser.phone,
          role: newUser.role,
          isGuest: newUser.isGuest
        },
        authentication: {
          accessToken,
          refreshToken
        },
        sessionId
      }
    });
    
  } catch (error) {
    console.error('Auto-signup error:', error);
    res.status(500).json({ message: 'Auto-signup failed' });
  }
});

// Get device info for auto-authentication
app.get('/api/auth/device-info', (req, res) => {
  try {
    const deviceInfo = {
      userAgent: req.headers['user-agent'] || 'unknown',
      ip: req.ip || req.connection.remoteAddress || 'unknown',
      timestamp: new Date().toISOString()
    };
    
    res.json({
      success: true,
      data: deviceInfo
    });
    
  } catch (error) {
    console.error('Device info error:', error);
    res.status(500).json({ message: 'Failed to get device info' });
  }
});

// Public feedback submission
app.post('/api/feedback', (req, res) => {
  const { email, message, category } = req.body || {};
  if (!message) return res.status(400).json({ message: 'message is required' });
  const item = { id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()), email: email||null, category: category||'general', message: String(message), createdAt: new Date().toISOString(), status: 'new' };
  feedbackStore.push(item);
  // persist when DB is configured
  (async () => {
    try {
      const pool = db.getPool && db.getPool();
      if (pool) {
        await db.query('insert into feedback(id,email,category,message,status) values($1,$2,$3,$4,$5)', [item.id, item.email, item.category, item.message, item.status]);
      }
    } catch (_) {}
  })();
  res.status(201).json({ data: item });
});

// Public contact endpoint (alias of feedback) so the frontend can post customer messages
app.post('/api/contact', (req, res) => {
  const { email, message, category } = req.body || {};
  if (!message) return res.status(400).json({ message: 'message is required' });
  const item = { id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()), email: email||null, category: category||'contact', message: String(message), createdAt: new Date().toISOString(), status: 'new' };
  feedbackStore.push(item);
  (async () => {
    try {
      const pool = db.getPool && db.getPool();
      if (pool) {
        await db.query('insert into feedback(id,email,category,message,status) values($1,$2,$3,$4,$5)', [item.id, item.email, item.category, item.message, item.status]);
      }
    } catch (_) {}
  })();
  res.status(201).json({ data: item });
});

// Public tracking endpoint
app.post('/api/track', (req, res) => {
  const { event, meta } = req.body || {};
  if (!event) return res.status(400).json({ message: 'event is required' });
  const item = { id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()), event: String(event), meta: meta||{}, t: Date.now() };
  eventStore.push(item);
  // persist when DB is configured
  (async () => {
    try {
      const pool = db.getPool && db.getPool();
      if (pool) {
        await db.query('insert into events(id,event,meta,t) values($1,$2,$3,$4)', [item.id, item.event, item.meta, item.t]);
      }
    } catch (_) {}
  })();
  res.status(201).json({ data: item });
});

// --- Admin endpoints ---
app.get('/api/admin/metrics', authMiddleware, requireAdmin, async (req, res) => {
  const pool = db.getPool && db.getPool();
  try {
    if (pool) {
      const activeSessions = Number((await db.query('select count(*) from sessions')).rows[0].count);
      const pv = (await db.query("select to_char(to_timestamp(t/1000),'YYYY-MM-DD') d, count(*) c from events where event='page_view' and to_timestamp(t/1000) >= now() - interval '30 days' group by d order by d asc")).rows;
      const su = (await db.query("select to_char(to_timestamp(t/1000),'YYYY-MM-DD') d, count(*) c from events where event='signup' and to_timestamp(t/1000) >= now() - interval '30 days' group by d order by d asc")).rows;
      const rv = (await db.query("select to_char(created_at,'YYYY-MM-DD') d, coalesce(sum(amount),0) s from invoices where status='paid' and created_at >= now() - interval '30 days' group by d order by d asc")).rows;
      const pageViews30d = pv.reduce((a,b)=>a+Number(b.c),0);
      const signups30d = su.reduce((a,b)=>a+Number(b.c),0);
      const revenue30d = rv.reduce((a,b)=>a+Number(b.s),0);
      return res.json({ activeSessions, pageViews30d, signups30d, revenue30d, dailyPageViews: pv, dailySignups: su, dailyRevenue: rv });
    }
    const activeSessions = sessionStore.size;
    const rangeMs = 30*24*3600*1000;
    const toKey = (ts)=> new Date(ts).toISOString().slice(0,10);
    const pvMap = {}; const suMap = {}; const rvMap = {};
    eventStore.filter(e => (Date.now() - e.t) <= rangeMs).forEach(e=>{
      const k=toKey(e.t); if(e.event==='page_view') pvMap[k]=(pvMap[k]||0)+1; if(e.event==='signup') suMap[k]=(suMap[k]||0)+1;
    });
    invoiceStore.filter(i=>i.status==='paid' && (Date.now()-new Date(i.createdAt).getTime())<=rangeMs).forEach(i=>{ const k=toKey(i.createdAt); rvMap[k]=(rvMap[k]||0)+(i.amount||0); });
    const pv = Object.keys(pvMap).sort().map(d=>({ d, c: pvMap[d] }));
    const su = Object.keys(suMap).sort().map(d=>({ d, c: suMap[d] }));
    const rv = Object.keys(rvMap).sort().map(d=>({ d, s: rvMap[d] }));
    const pageViews30d = pv.reduce((a,b)=>a+Number(b.c),0);
    const signups30d = su.reduce((a,b)=>a+Number(b.c),0);
    const revenue30d = rv.reduce((a,b)=>a+Number(b.s),0);
    return res.json({ activeSessions, pageViews30d, signups30d, revenue30d, dailyPageViews: pv, dailySignups: su, dailyRevenue: rv });
  } catch (e) {
    return res.status(500).json({ message: 'Metrics failed' });
  }
});

app.get('/api/admin/sessions', authMiddleware, requireAdmin, async (req, res) => {
  const { email = '', page = '1', pageSize = '20', from = '', to = '', sortBy = 'created_at', sortDir = 'desc' } = req.query || {};
  const p = Math.max(parseInt(page)||1, 1);
  const ps = Math.max(Math.min(parseInt(pageSize)||20, 200), 1);
  const pool = db.getPool && db.getPool();
  try {
    if (pool) {
      const where = [];
      const vals = [];
      if (email) { vals.push(`%${email}%`); where.push(`user_email ilike $${vals.length}`); }
      if (from) { vals.push(new Date(from)); where.push(`created_at >= $${vals.length}`); }
      if (to) { vals.push(new Date(to)); where.push(`created_at <= $${vals.length}`); }
      const whereSql = where.length? `where ${where.join(' and ')}` : '';
      const total = (await db.query(`select count(*) from sessions ${whereSql}`, vals)).rows[0].count;
      const orderCol = ['user_email','created_at','ip'].includes(String(sortBy).toLowerCase()) ? sortBy : 'created_at';
      const orderDir = String(sortDir).toLowerCase() === 'asc' ? 'asc' : 'desc';
      vals.push(ps, (p-1)*ps);
      const rows = (await db.query(`select * from sessions ${whereSql} order by ${orderCol} ${orderDir} limit $${vals.length-1} offset $${vals.length}`, vals)).rows;
      return res.json({ data: rows, paging: { total: Number(total), page: p, pageSize: ps } });
    }
    // in-memory fallback
    let rows = Array.from(sessionStore.values());
    if (email) rows = rows.filter(r => (r.userEmail||'').includes(email));
    if (from) rows = rows.filter(r => new Date(r.createdAt) >= new Date(from));
    if (to) rows = rows.filter(r => new Date(r.createdAt) <= new Date(to));
    if (sortBy) {
      rows.sort((a,b)=>{
        const dir = (String(sortDir).toLowerCase()==='asc')?1:-1;
        const av = a[sortBy]||''; const bv = b[sortBy]||'';
        return av>bv?dir:(av<bv?-dir:0);
      });
    }
    const total = rows.length; const start = (p-1)*ps; rows = rows.slice(start, start+ps);
    return res.json({ data: rows, paging: { total, page: p, pageSize: ps } });
  } catch (e) {
    return res.status(500).json({ message: 'Failed to list sessions' });
  }
});

// Revoke a session
app.delete('/api/admin/sessions/:id', authMiddleware, requireAdmin, (req, res) => {
  const { id } = req.params;
  const existed = sessionStore.delete(id);
  return res.json({ success: existed });
});

// Bulk revoke sessions
app.post('/api/admin/sessions/bulk-delete', authMiddleware, requireAdmin, async (req, res) => {
  const { ids = [], allFiltered = false, filters = {} } = req.body || {};
  const pool = db.getPool && db.getPool();
  try {
    if (pool) {
      if (allFiltered) {
        const where=[]; const vals=[];
        if (filters.email) { vals.push(`%${filters.email}%`); where.push(`user_email ilike $${vals.length}`); }
        if (filters.from) { vals.push(new Date(filters.from)); where.push(`created_at >= $${vals.length}`); }
        if (filters.to) { vals.push(new Date(filters.to)); where.push(`created_at <= $${vals.length}`); }
        const whereSql = where.length? `where ${where.join(' and ')}`:'';
        const result = await db.query(`delete from sessions ${whereSql}`, vals);
        return res.json({ success: true, count: result.rowCount||0 });
      } else {
        for (const id of ids) { await db.query('delete from sessions where id = $1', [id]); }
        return res.json({ success: true, count: ids.length });
      }
    }
    let rows = Array.from(sessionStore.values());
    if (allFiltered) {
      rows.forEach(r => {
        const match = (!filters.email || (r.userEmail||'').includes(filters.email)) && (!filters.from || new Date(r.createdAt)>=new Date(filters.from)) && (!filters.to || new Date(r.createdAt)<=new Date(filters.to));
        if (match) sessionStore.delete(r.id);
      });
      return res.json({ success: true, count: 0 });
    }
    let count = 0; ids.forEach(id => { if (sessionStore.delete(id)) count++; });
    return res.json({ success: true, count });
  } catch (e) { return res.status(500).json({ message: 'Bulk delete failed' }); }
});

app.get('/api/admin/feedback', authMiddleware, requireAdmin, async (req, res) => {
  const { status = '', category = '', email = '', from = '', to = '', page='1', pageSize='20', sortBy='created_at', sortDir='desc' } = req.query || {};
  const p = Math.max(parseInt(page)||1, 1);
  const ps = Math.max(Math.min(parseInt(pageSize)||20, 200), 1);
  const pool = db.getPool && db.getPool();
  try {
    if (pool) {
      const where = []; const vals = [];
      if (status) { vals.push(status); where.push(`status = $${vals.length}`); }
      if (category) { vals.push(category); where.push(`category = $${vals.length}`); }
      if (email) { vals.push(`%${email}%`); where.push(`email ilike $${vals.length}`); }
      if (from) { vals.push(new Date(from)); where.push(`created_at >= $${vals.length}`); }
      if (to) { vals.push(new Date(to)); where.push(`created_at <= $${vals.length}`); }
      const whereSql = where.length? `where ${where.join(' and ')}` : '';
      const total = (await db.query(`select count(*) from feedback ${whereSql}`, vals)).rows[0].count;
      const orderCol = ['email','category','status','created_at'].includes(String(sortBy).toLowerCase()) ? sortBy : 'created_at';
      const orderDir = String(sortDir).toLowerCase() === 'asc' ? 'asc' : 'desc';
      vals.push(ps, (p-1)*ps);
      const rows = (await db.query(`select * from feedback ${whereSql} order by ${orderCol} ${orderDir} limit $${vals.length-1} offset $${vals.length}`, vals)).rows;
      return res.json({ data: rows, paging: { total: Number(total), page: p, pageSize: ps } });
    }
    let rows = feedbackStore.slice();
    if (status) rows = rows.filter(r => r.status===status);
    if (category) rows = rows.filter(r => r.category===category);
    if (email) rows = rows.filter(r => (r.email||'').includes(email));
    if (from) rows = rows.filter(r => new Date(r.createdAt) >= new Date(from));
    if (to) rows = rows.filter(r => new Date(r.createdAt) <= new Date(to));
    if (sortBy) {
      rows.sort((a,b)=>{ const dir = (String(sortDir).toLowerCase()==='asc')?1:-1; const av=a[sortBy]||''; const bv=b[sortBy]||''; return av>bv?dir:(av<bv?-dir:0); });
    }
    const total = rows.length; const start = (p-1)*ps; rows = rows.slice(start, start+ps);
    return res.json({ data: rows, paging: { total, page: p, pageSize: ps } });
  } catch (e) {
    return res.status(500).json({ message: 'Failed to list feedback' });
  }
});

// Update feedback status
app.patch('/api/admin/feedback/:id', authMiddleware, requireAdmin, (req, res) => {
  const { id } = req.params;
  const { status = 'resolved' } = req.body || {};
  const idx = feedbackStore.findIndex(f => f.id === id);
  if (idx === -1) return res.status(404).json({ message: 'Feedback not found' });
  feedbackStore[idx].status = status;
  return res.json({ data: feedbackStore[idx] });
});

// Delete feedback
app.delete('/api/admin/feedback/:id', authMiddleware, requireAdmin, (req, res) => {
  const { id } = req.params;
  const before = feedbackStore.length;
  const remaining = feedbackStore.filter(f => f.id !== id);
  feedbackStore.length = 0;
  feedbackStore.push(...remaining);
  return res.json({ success: remaining.length !== before });
});

// Bulk feedback actions
app.post('/api/admin/feedback/bulk', authMiddleware, requireAdmin, async (req, res) => {
  const { ids = [], action = 'resolve', allFiltered = false, filters = {} } = req.body || {};
  const pool = db.getPool && db.getPool();
  try {
    if (pool) {
      if (allFiltered) {
        const where=[]; const vals=[];
        if (filters.status) { vals.push(filters.status); where.push(`status=$${vals.length}`); }
        if (filters.category) { vals.push(filters.category); where.push(`category=$${vals.length}`); }
        if (filters.email) { vals.push(`%${filters.email}%`); where.push(`email ilike $${vals.length}`); }
        if (filters.from) { vals.push(new Date(filters.from)); where.push(`created_at >= $${vals.length}`); }
        if (filters.to) { vals.push(new Date(filters.to)); where.push(`created_at <= $${vals.length}`); }
        const whereSql = where.length? `where ${where.join(' and ')}`:'';
        if (action==='resolve') {
          const result = await db.query(`update feedback set status='resolved' ${whereSql}`, vals);
          return res.json({ success: true, count: result.rowCount||0 });
        } else if (action==='delete') {
          const result = await db.query(`delete from feedback ${whereSql}`, vals);
          return res.json({ success: true, count: result.rowCount||0 });
        }
      } else {
        if (action === 'resolve') { for (const id of ids) await db.query('update feedback set status=$1 where id=$2', ['resolved', id]); }
        else if (action === 'delete') { for (const id of ids) await db.query('delete from feedback where id=$1', [id]); }
        return res.json({ success: true, count: ids.length });
      }
    }
    let rows = feedbackStore.slice();
    if (allFiltered) {
      rows.forEach(f => {
        const match = (!filters.status || f.status===filters.status) && (!filters.category || f.category===filters.category) && (!filters.email || (f.email||'').includes(filters.email)) && (!filters.from || new Date(f.createdAt)>=new Date(filters.from)) && (!filters.to || new Date(f.createdAt)<=new Date(filters.to));
        if (match) {
          if (action==='resolve') f.status='resolved';
        }
      });
      if (action==='delete') {
        const remaining = rows.filter(f => {
          const match = (!filters.status || f.status===filters.status) && (!filters.category || f.category===filters.category) && (!filters.email || (f.email||'').includes(filters.email)) && (!filters.from || new Date(f.createdAt)>=new Date(filters.from)) && (!filters.to || new Date(f.createdAt)<=new Date(filters.to));
          return !match;
        });
        feedbackStore.length = 0; feedbackStore.push(...remaining);
      }
      return res.json({ success: true, count: 0 });
    }
    if (action === 'resolve') { ids.forEach(id => { const i = feedbackStore.findIndex(f=>f.id===id); if (i>-1) feedbackStore[i].status='resolved'; }); }
    else if (action === 'delete') { const remaining = feedbackStore.filter(f => !ids.includes(f.id)); feedbackStore.length = 0; feedbackStore.push(...remaining); }
    return res.json({ success: true, count: ids.length });
  } catch (e) { return res.status(500).json({ message: 'Bulk feedback action failed' }); }
});

app.get('/api/admin/invoices', authMiddleware, requireAdmin, async (req, res) => {
  const { status = '', minAmount = '', maxAmount = '', from = '', to = '', page='1', pageSize='20', sortBy='created_at', sortDir='desc' } = req.query || {};
  const p = Math.max(parseInt(page)||1, 1);
  const ps = Math.max(Math.min(parseInt(pageSize)||20, 200), 1);
  const pool = db.getPool && db.getPool();
  try {
    if (pool) {
      const where = []; const vals = [];
      if (status) { vals.push(status); where.push(`status = $${vals.length}`); }
      if (minAmount) { vals.push(Number(minAmount)||0); where.push(`amount >= $${vals.length}`); }
      if (maxAmount) { vals.push(Number(maxAmount)||0); where.push(`amount <= $${vals.length}`); }
      if (from) { vals.push(new Date(from)); where.push(`created_at >= $${vals.length}`); }
      if (to) { vals.push(new Date(to)); where.push(`created_at <= $${vals.length}`); }
      const whereSql = where.length? `where ${where.join(' and ')}` : '';
      const total = (await db.query(`select count(*) from invoices ${whereSql}`, vals)).rows[0].count;
      const orderCol = ['status','amount','created_at'].includes(String(sortBy).toLowerCase()) ? sortBy : 'created_at';
      const orderDir = String(sortDir).toLowerCase() === 'asc' ? 'asc' : 'desc';
      vals.push(ps, (p-1)*ps);
      const rows = (await db.query(`select * from invoices ${whereSql} order by ${orderCol} ${orderDir} limit $${vals.length-1} offset $${vals.length}`, vals)).rows;
      return res.json({ data: rows, paging: { total: Number(total), page: p, pageSize: ps } });
    }
    let rows = invoiceStore.slice();
    if (status) rows = rows.filter(r => r.status===status);
    if (minAmount) rows = rows.filter(r => (r.amount||0) >= Number(minAmount));
    if (maxAmount) rows = rows.filter(r => (r.amount||0) <= Number(maxAmount));
    if (from) rows = rows.filter(r => new Date(r.createdAt) >= new Date(from));
    if (to) rows = rows.filter(r => new Date(r.createdAt) <= new Date(to));
    if (sortBy) { rows.sort((a,b)=>{ const dir=(String(sortDir).toLowerCase()==='asc')?1:-1; const av=a[sortBy]||''; const bv=b[sortBy]||''; return av>bv?dir:(av<bv?-dir:0); }); }
    const total = rows.length; const start = (p-1)*ps; rows = rows.slice(start, start+ps);
    return res.json({ data: rows, paging: { total, page: p, pageSize: ps } });
  } catch (e) {
    return res.status(500).json({ message: 'Failed to list invoices' });
  }
});

// Create / update / delete invoices (demo)
app.post('/api/admin/invoices', authMiddleware, requireAdmin, (req, res) => {
  const { amount = 0, status = 'paid' } = req.body || {};
  const inv = { id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()), amount: Number(amount)||0, status, createdAt: new Date().toISOString() };
  invoiceStore.push(inv);
  // persist when DB is configured
  (async () => {
    try {
      const pool = db.getPool && db.getPool();
      if (pool) {
        await db.query('insert into invoices(id,amount,status) values($1,$2,$3)', [inv.id, inv.amount, inv.status]);
      }
    } catch (_) {}
  })();
  res.status(201).json({ data: inv });
});
app.patch('/api/admin/invoices/:id', authMiddleware, requireAdmin, (req, res) => {
  const { id } = req.params; const { status, amount } = req.body || {};
  const idx = invoiceStore.findIndex(i => i.id === id);
  if (idx === -1) return res.status(404).json({ message: 'Invoice not found' });
  if (status) invoiceStore[idx].status = status;
  if (amount !== undefined) invoiceStore[idx].amount = Number(amount)||0;
  return res.json({ data: invoiceStore[idx] });
});
app.delete('/api/admin/invoices/:id', authMiddleware, requireAdmin, (req, res) => {
  const { id } = req.params;
  const before = invoiceStore.length;
  const remaining = invoiceStore.filter(i => i.id !== id);
  invoiceStore.length = 0; invoiceStore.push(...remaining);
  return res.json({ success: remaining.length !== before });
});

// Bulk invoices actions
app.post('/api/admin/invoices/bulk', authMiddleware, requireAdmin, async (req, res) => {
  const { ids = [], action = 'delete', allFiltered = false, filters = {} } = req.body || {};
  const pool = db.getPool && db.getPool();
  try {
    if (pool) {
      if (allFiltered) {
        const where=[]; const vals=[];
        if (filters.status) { vals.push(filters.status); where.push(`status=$${vals.length}`); }
        if (filters.minAmount) { vals.push(Number(filters.minAmount)||0); where.push(`amount >= $${vals.length}`); }
        if (filters.maxAmount) { vals.push(Number(filters.maxAmount)||0); where.push(`amount <= $${vals.length}`); }
        if (filters.from) { vals.push(new Date(filters.from)); where.push(`created_at >= $${vals.length}`); }
        if (filters.to) { vals.push(new Date(filters.to)); where.push(`created_at <= $${vals.length}`); }
        const whereSql = where.length? `where ${where.join(' and ')}`:'';
        if (action==='delete') { const result = await db.query(`delete from invoices ${whereSql}`, vals); return res.json({ success: true, count: result.rowCount||0 }); }
        if (action==='refund') { const result = await db.query(`update invoices set status='refunded' ${whereSql}`, vals); return res.json({ success: true, count: result.rowCount||0 }); }
      } else {
        if (action === 'delete') { for (const id of ids) await db.query('delete from invoices where id=$1', [id]); }
        else if (action === 'refund') { for (const id of ids) await db.query('update invoices set status=$1 where id=$2', ['refunded', id]); }
        return res.json({ success: true, count: ids.length });
      }
    }
    let rows = invoiceStore.slice();
    if (allFiltered) {
      if (action==='delete') { const remaining = rows.filter(i => !((!filters.status || i.status===filters.status) && (!filters.minAmount || (i.amount||0) >= Number(filters.minAmount)) && (!filters.maxAmount || (i.amount||0) <= Number(filters.maxAmount)) && (!filters.from || new Date(i.createdAt)>=new Date(filters.from)) && (!filters.to || new Date(i.createdAt)<=new Date(filters.to)))); invoiceStore.length=0; invoiceStore.push(...remaining); }
      if (action==='refund') { invoiceStore.forEach(i => { const match = ((!filters.status || i.status===filters.status) && (!filters.minAmount || (i.amount||0) >= Number(filters.minAmount)) && (!filters.maxAmount || (i.amount||0) <= Number(filters.maxAmount)) && (!filters.from || new Date(i.createdAt)>=new Date(filters.from)) && (!filters.to || new Date(i.createdAt)<=new Date(filters.to))); if (match) i.status='refunded'; }); }
      return res.json({ success: true, count: 0 });
    }
    if (action === 'delete') { const remaining = invoiceStore.filter(i => !ids.includes(i.id)); invoiceStore.length = 0; invoiceStore.push(...remaining); }
    else if (action === 'refund') { invoiceStore.forEach(i => { if (ids.includes(i.id)) i.status='refunded'; }); }
    return res.json({ success: true, count: ids.length });
  } catch (e) { return res.status(500).json({ message: 'Bulk invoice action failed' }); }
});

app.get('/api/admin/tracking', authMiddleware, requireAdmin, async (req, res) => {
  const { event = '', from = '', to = '', page='1', pageSize='50', sortBy='t', sortDir='desc' } = req.query || {};
  const p = Math.max(parseInt(page)||1, 1);
  const ps = Math.max(Math.min(parseInt(pageSize)||50, 200), 1);
  const pool = db.getPool && db.getPool();
  try {
    if (pool) {
      const where = []; const vals = [];
      if (event) { vals.push(event); where.push(`event = $${vals.length}`); }
      if (from) { vals.push(Number(new Date(from).getTime())); where.push(`t >= $${vals.length}`); }
      if (to) { vals.push(Number(new Date(to).getTime())); where.push(`t <= $${vals.length}`); }
      const whereSql = where.length? `where ${where.join(' and ')}` : '';
      const total = (await db.query(`select count(*) from events ${whereSql}`, vals)).rows[0].count;
      const orderCol = ['event','t'].includes(String(sortBy).toLowerCase()) ? sortBy : 't';
      const orderDir = String(sortDir).toLowerCase() === 'asc' ? 'asc' : 'desc';
      vals.push(ps, (p-1)*ps);
      const rows = (await db.query(`select * from events ${whereSql} order by ${orderCol} ${orderDir} limit $${vals.length-1} offset $${vals.length}`, vals)).rows;
      return res.json({ data: rows, paging: { total: Number(total), page: p, pageSize: ps } });
    }
    let rows = eventStore.slice().reverse();
    if (event) rows = rows.filter(r => r.event===event);
    if (from) rows = rows.filter(r => new Date(r.t) >= new Date(from));
    if (to) rows = rows.filter(r => new Date(r.t) <= new Date(to));
    if (sortBy) { rows.sort((a,b)=>{ const dir=(String(sortDir).toLowerCase()==='asc')?1:-1; const av=a[sortBy]||''; const bv=b[sortBy]||''; return av>bv?dir:(av<bv?-dir:0); }); }
    const total = rows.length; const start = (p-1)*ps; rows = rows.slice(start, start+ps);
    return res.json({ data: rows, paging: { total, page: p, pageSize: ps } });
  } catch (e) {
    return res.status(500).json({ message: 'Failed to list events' });
  }
});

// Bulk tracking actions (delete only)
app.post('/api/admin/tracking/bulk', authMiddleware, requireAdmin, async (req, res) => {
  const { ids = [], allFiltered = false, filters = {} } = req.body || {};
  const pool = db.getPool && db.getPool();
  try {
    if (pool) {
      if (allFiltered) {
        const where=[]; const vals=[];
        if (filters.event) { vals.push(filters.event); where.push(`event=$${vals.length}`); }
        if (filters.from) { vals.push(Number(new Date(filters.from).getTime())); where.push(`t >= $${vals.length}`); }
        if (filters.to) { vals.push(Number(new Date(filters.to).getTime())); where.push(`t <= $${vals.length}`); }
        const whereSql = where.length? `where ${where.join(' and ')}`:'';
        const result = await db.query(`delete from events ${whereSql}`, vals);
        return res.json({ success: true, count: result.rowCount||0 });
      } else {
        for (const id of ids) await db.query('delete from events where id=$1', [id]);
        return res.json({ success: true, count: ids.length });
      }
    }
    let rows = eventStore.slice();
    if (allFiltered) {
      const remaining = rows.filter(e => !((!filters.event || e.event===filters.event) && (!filters.from || new Date(e.t)>=new Date(filters.from)) && (!filters.to || new Date(e.t)<=new Date(filters.to))));
      eventStore.length = 0; eventStore.push(...remaining);
      return res.json({ success: true, count: 0 });
    }
    const remaining = rows.filter(e => !ids.includes(e.id)); eventStore.length=0; eventStore.push(...remaining);
    return res.json({ success: true, count: ids.length });
  } catch (e) { return res.status(500).json({ message: 'Bulk tracking action failed' }); }
});

// --- CSV Exports ---
function toCSV(rows, headers) {
  const esc = (v) => '"' + String(v ?? '').replace(/"/g, '""') + '"';
  const head = headers.map(h => esc(h.label)).join(',');
  const body = rows.map(r => headers.map(h => esc(r[h.key])).join(',')).join('\n');
  return head + '\n' + body + '\n';
}

app.get('/api/admin/sessions/export.csv', authMiddleware, requireAdmin, async (req, res) => {
  const { email = '', from = '', to = '', sortBy='created_at', sortDir='desc' } = req.query || {};
  let rows;
  const pool = db.getPool && db.getPool();
  if (pool) {
    const vals=[]; const where=[];
    if (email) { vals.push(`%${email}%`); where.push(`user_email ilike $${vals.length}`); }
    if (from) { vals.push(new Date(from)); where.push(`created_at >= $${vals.length}`); }
    if (to) { vals.push(new Date(to)); where.push(`created_at <= $${vals.length}`); }
    const whereSql = where.length? `where ${where.join(' and ')}`: '';
    const orderCol = ['user_email','created_at','ip'].includes(String(sortBy).toLowerCase()) ? sortBy : 'created_at';
    const orderDir = String(sortDir).toLowerCase() === 'asc' ? 'asc' : 'desc';
    rows = (await db.query(`select * from sessions ${whereSql} order by ${orderCol} ${orderDir}`, vals)).rows;
  } else {
    rows = Array.from(sessionStore.values()).filter(r => email? (r.userEmail||'').includes(email) : true);
    if (from) rows = rows.filter(r => new Date(r.createdAt)>=new Date(from));
    if (to) rows = rows.filter(r => new Date(r.createdAt)<=new Date(to));
  }
  const csv = toCSV(rows, [
    { key: 'id', label: 'id' },
    { key: 'userEmail', label: 'userEmail' },
    { key: 'ip', label: 'ip' },
    { key: 'createdAt', label: 'createdAt' },
  ]);
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="sessions.csv"');
  res.send(csv);
});

app.get('/api/admin/feedback/export.csv', authMiddleware, requireAdmin, async (req, res) => {
  const { status='', category='', email='', from='', to='', sortBy='created_at', sortDir='desc' } = req.query || {};
  let rows;
  const pool = db.getPool && db.getPool();
  if (pool) {
    const where=[]; const vals=[];
    if (status) { vals.push(status); where.push(`status = $${vals.length}`); }
    if (category) { vals.push(category); where.push(`category = $${vals.length}`); }
    if (email) { vals.push(`%${email}%`); where.push(`email ilike $${vals.length}`); }
    if (from) { vals.push(new Date(from)); where.push(`created_at >= $${vals.length}`); }
    if (to) { vals.push(new Date(to)); where.push(`created_at <= $${vals.length}`); }
    const whereSql = where.length? `where ${where.join(' and ')}` : '';
    const orderCol = ['email','category','status','created_at'].includes(String(sortBy).toLowerCase()) ? sortBy : 'created_at';
    const orderDir = String(sortDir).toLowerCase() === 'asc' ? 'asc' : 'desc';
    rows = (await db.query(`select * from feedback ${whereSql} order by ${orderCol} ${orderDir}`, vals)).rows;
  } else {
    rows = feedbackStore.filter(r => (
      (!status || r.status===status) && (!category || r.category===category) && (!email || (r.email||'').includes(email))
    ));
    if (from) rows = rows.filter(r => new Date(r.createdAt)>=new Date(from));
    if (to) rows = rows.filter(r => new Date(r.createdAt)<=new Date(to));
  }
  const csv = toCSV(rows, [
    { key: 'id', label: 'id' }, { key: 'email', label: 'email' }, { key: 'category', label: 'category' }, { key: 'message', label: 'message' }, { key: 'status', label: 'status' }, { key: 'createdAt', label: 'createdAt' },
  ]);
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="feedback.csv"');
  res.send(csv);
});

app.get('/api/admin/invoices/export.csv', authMiddleware, requireAdmin, async (req, res) => {
  const { status='', minAmount='', maxAmount='', from='', to='', sortBy='created_at', sortDir='desc' } = req.query || {};
  let rows;
  const pool = db.getPool && db.getPool();
  if (pool) {
    const where=[]; const vals=[];
    if (status) { vals.push(status); where.push(`status = $${vals.length}`); }
    if (minAmount) { vals.push(Number(minAmount)||0); where.push(`amount >= $${vals.length}`); }
    if (maxAmount) { vals.push(Number(maxAmount)||0); where.push(`amount <= $${vals.length}`); }
    if (from) { vals.push(new Date(from)); where.push(`created_at >= $${vals.length}`); }
    if (to) { vals.push(new Date(to)); where.push(`created_at <= $${vals.length}`); }
    const whereSql = where.length? `where ${where.join(' and ')}` : '';
    const orderCol = ['status','amount','created_at'].includes(String(sortBy).toLowerCase()) ? sortBy : 'created_at';
    const orderDir = String(sortDir).toLowerCase() === 'asc' ? 'asc' : 'desc';
    rows = (await db.query(`select * from invoices ${whereSql} order by ${orderCol} ${orderDir}`, vals)).rows;
  } else {
    rows = invoiceStore.filter(r => (
      (!status || r.status===status) && (!minAmount || (r.amount||0) >= Number(minAmount)) && (!maxAmount || (r.amount||0) <= Number(maxAmount))
    ));
    if (from) rows = rows.filter(r => new Date(r.createdAt)>=new Date(from));
    if (to) rows = rows.filter(r => new Date(r.createdAt)<=new Date(to));
  }
  const csv = toCSV(rows, [
    { key: 'id', label: 'id' }, { key: 'amount', label: 'amount' }, { key: 'status', label: 'status' }, { key: 'createdAt', label: 'createdAt' },
  ]);
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="invoices.csv"');
  res.send(csv);
});

// Users admin endpoints (role management)
app.get('/api/admin/users', authMiddleware, requireAdmin, async (req, res) => {
  const { q = '', page='1', pageSize='20', sortBy='created_at', sortDir='desc' } = req.query || {};
  const p = Math.max(parseInt(page)||1, 1);
  const ps = Math.max(Math.min(parseInt(pageSize)||20, 200), 1);
  const pool = db.getPool && db.getPool();
  try {
    if (pool) {
      const where=[]; const vals=[];
      if (q) { vals.push(`%${q}%`, `%${q}%`); where.push(`(email ilike $${vals.length-1} or name ilike $${vals.length})`); }
      const whereSql = where.length? `where ${where.join(' and ')}`: '';
      const total = (await db.query(`select count(*) from users ${whereSql}`, vals)).rows[0].count;
      const orderCol = ['email','name','role','created_at'].includes(String(sortBy).toLowerCase()) ? sortBy : 'created_at';
      const orderDir = String(sortDir).toLowerCase() === 'asc' ? 'asc' : 'desc';
      vals.push(ps, (p-1)*ps);
      const rows = (await db.query(`select id,name,email,role,created_at from users ${whereSql} order by ${orderCol} ${orderDir} limit $${vals.length-1} offset $${vals.length}`, vals)).rows;
      return res.json({ data: rows, paging: { total: Number(total), page: p, pageSize: ps } });
    }
    let rows = Array.from(userStore.values());
    if (q) rows = rows.filter(u => (u.email||'').includes(q) || (u.name||'').includes(q));
    if (sortBy) rows.sort((a,b)=>{ const dir=(String(sortDir).toLowerCase()==='asc')?1:-1; const av=a[sortBy]||''; const bv=b[sortBy]||''; return av>bv?dir:(av<bv?-dir:0); });
    const total = rows.length; const start=(p-1)*ps; rows = rows.slice(start, start+ps);
    return res.json({ data: rows.map(u=>({id:u.id,name:u.name,email:u.email,role:u.role,created_at:new Date().toISOString()})), paging:{ total, page:p, pageSize:ps } });
  } catch (e) {
    return res.status(500).json({ message: 'Failed to list users' });
  }
});

app.patch('/api/admin/users/:id/role', authMiddleware, requireAdmin, async (req, res) => {
  const { id } = req.params; const { role } = req.body || {};
  if (!role || !['user','admin'].includes(role)) return res.status(400).json({ message: 'Invalid role' });
  const pool = db.getPool && db.getPool();
  try {
    if (pool) {
      const result = await db.query('update users set role=$1 where id=$2', [role, id]);
      return res.json({ success: true, count: result.rowCount||0 });
    }
    const user = [...userStore.values()].find(u => u.id===id);
    if (user) { user.role = role; return res.json({ success: true, count: 1 }); }
    return res.status(404).json({ message: 'User not found' });
  } catch (e) { return res.status(500).json({ message: 'Failed to update role' }); }
});

// Tracking CSV export (with filters)
app.get('/api/admin/tracking/export.csv', authMiddleware, requireAdmin, async (req, res) => {
  const { event='', from='', to='', sortBy='t', sortDir='desc' } = req.query || {};
  let rows;
  const pool = db.getPool && db.getPool();
  if (pool) {
    const where=[]; const vals=[];
    if (event) { vals.push(event); where.push(`event = $${vals.length}`); }
    if (from) { vals.push(Number(new Date(from).getTime())); where.push(`t >= $${vals.length}`); }
    if (to) { vals.push(Number(new Date(to).getTime())); where.push(`t <= $${vals.length}`); }
    const whereSql = where.length? `where ${where.join(' and ')}` : '';
    const orderCol = ['event','t'].includes(String(sortBy).toLowerCase()) ? sortBy : 't';
    const orderDir = String(sortDir).toLowerCase() === 'asc' ? 'asc' : 'desc';
    rows = (await db.query(`select * from events ${whereSql} order by ${orderCol} ${orderDir}`, vals)).rows;
  } else {
    rows = eventStore.slice();
    if (event) rows = rows.filter(r => r.event===event);
    if (from) rows = rows.filter(r => new Date(r.t)>=new Date(from));
    if (to) rows = rows.filter(r => new Date(r.t)<=new Date(to));
  }
  const csv = toCSV(rows, [ { key: 'id', label: 'id' }, { key: 'event', label: 'event' }, { key: 't', label: 'timestamp' } ]);
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="events.csv"');
  res.send(csv);
});

// Customer Messages API
app.post('/api/customer-messages/submit', async (req, res) => {
  try {
    const {
      type,
      message,
      packageId,
      userAgent,
      platform,
      email,
      phone,
      company,
      preferredContact
    } = req.body;

    if (!type || !['upgrade_request', 'support_request', 'general_inquiry'].includes(type)) {
      return res.status(400).json({ 
        error: 'Invalid message type. Must be upgrade_request, support_request, or general_inquiry' 
      });
    }
    
    if (type === 'upgrade_request' && !packageId) {
      return res.status(400).json({ error: 'Package ID is required for upgrade requests' });
    }
    
    if (!message || message.trim().length === 0) {
      return res.status(400).json({ error: 'Message cannot be empty' });
    }
    
    if (message.length > 2000) {
      return res.status(400).json({ error: 'Message too long. Maximum 2000 characters.' });
    }

    const messageId = crypto.randomUUID();
    const timestamp = new Date().toISOString();
    
    const messageData = {
      id: messageId,
      type,
      message: message.trim(),
      packageId,
      userAgent,
      platform,
      email,
      phone,
      company,
      preferredContact,
      timestamp,
      status: 'pending',
      priority: type === 'upgrade_request' ? 'high' : 'medium'
    };

    // Store message based on type
    switch (type) {
      case 'upgrade_request':
        upgradeRequests.push(messageData);
        break;
      case 'support_request':
        supportRequests.push(messageData);
        break;
      default:
        customerMessages.push(messageData);
    }

    // Log the message for admin review
    console.log(`📧 New ${type}:`, {
      id: messageId,
      packageId,
      message: message.substring(0, 100) + (message.length > 100 ? '...' : ''),
      timestamp
    });

    res.status(201).json({
      success: true,
      messageId,
      message: `${type.replace('_', ' ')} submitted successfully`,
      estimatedResponseTime: type === 'upgrade_request' ? '2-4 hours' : type === 'support_request' ? '24 hours' : '48 hours'
    });

  } catch (error) {
    console.error('Error submitting customer message:', error);
    res.status(500).json({ 
      error: 'Failed to submit message. Please try again.' 
    });
  }
});

// Get customer messages (admin only)
app.get('/api/customer-messages/admin/messages', authMiddleware, requireAdmin, async (req, res) => {
  try {
    const { type, status, limit = 50, offset = 0 } = req.query;
    
    let messages = [];
    
    switch (type) {
      case 'upgrade_requests':
        messages = upgradeRequests;
        break;
      case 'support_requests':
        messages = supportRequests;
        break;
      case 'all':
        messages = [...upgradeRequests, ...supportRequests, ...customerMessages];
        break;
      default:
        messages = [...upgradeRequests, ...supportRequests, ...customerMessages];
    }

    // Filter by status if provided
    if (status) {
      messages = messages.filter(msg => msg.status === status);
    }

    // Sort by timestamp (newest first)
    messages.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));

    // Apply pagination
    const paginatedMessages = messages.slice(offset, offset + parseInt(limit));

    res.json({
      messages: paginatedMessages,
      total: messages.length,
      hasMore: offset + parseInt(limit) < messages.length
    });

  } catch (error) {
    console.error('Error fetching customer messages:', error);
    res.status(500).json({ error: 'Failed to fetch messages' });
  }
});

// Update message status (admin only)
app.patch('/api/customer-messages/admin/messages/:messageId', authMiddleware, requireAdmin, async (req, res) => {
  try {
    const { messageId } = req.params;
    const { status, adminResponse, assignedTo } = req.body;

    // Find message in all collections
    let message = upgradeRequests.find(m => m.id === messageId) ||
                  supportRequests.find(m => m.id === messageId) ||
                  customerMessages.find(m => m.id === messageId);

    if (!message) {
      return res.status(404).json({ error: 'Message not found' });
    }

    // Update message
    message.status = status || message.status;
    message.adminResponse = adminResponse || message.adminResponse;
    message.assignedTo = assignedTo || message.assignedTo;
    message.updatedAt = new Date().toISOString();

    res.json({
      success: true,
      message: 'Message status updated successfully',
      updatedMessage: message
    });

  } catch (error) {
    console.error('Error updating message status:', error);
    res.status(500).json({ error: 'Failed to update message status' });
  }
});

// Get message statistics (admin only)
app.get('/api/customer-messages/admin/stats', authMiddleware, requireAdmin, async (req, res) => {
  try {
    const now = new Date();
    const last24h = new Date(now.getTime() - 24 * 60 * 60 * 1000);
    const last7d = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);

    const allMessages = [...upgradeRequests, ...supportRequests, ...customerMessages];

    const stats = {
      total: allMessages.length,
      last24h: allMessages.filter(m => new Date(m.timestamp) > last24h).length,
      last7d: allMessages.filter(m => new Date(m.timestamp) > last7d).length,
      byType: {
        upgrade_requests: upgradeRequests.length,
        support_requests: supportRequests.length,
        general_inquiries: customerMessages.length
      },
      byStatus: {
        pending: allMessages.filter(m => m.status === 'pending').length,
        in_progress: allMessages.filter(m => m.status === 'in_progress').length,
        resolved: allMessages.filter(m => m.status === 'resolved').length,
        closed: allMessages.filter(m => m.status === 'closed').length
      },
      byPriority: {
        high: allMessages.filter(m => m.priority === 'high').length,
        medium: allMessages.filter(m => m.priority === 'medium').length,
        low: allMessages.filter(m => m.priority === 'low').length
      }
    };

    res.json(stats);

  } catch (error) {
    console.error('Error fetching message statistics:', error);
    res.status(500).json({ error: 'Failed to fetch statistics' });
  }
});

// Stripe Payment Integration
// Payment configuration endpoint
app.get('/api/payments/config', async (req, res) => {
  try {
    res.json({
      success: true,
      config: {
        publishableKey: process.env.STRIPE_PUBLISHABLE_KEY || 'pk_test_placeholder',
        currency: 'usd',
        supportedPaymentMethods: ['card', 'bank_transfer'],
        testMode: process.env.NODE_ENV !== 'production'
      }
    });
  } catch (error) {
    console.error('Error fetching payment config:', error);
    res.status(500).json({ error: 'Failed to fetch payment configuration' });
  }
});

// Start checkout session
app.post('/api/payments/checkout', async (req, res) => {
  try {
    const { planId, customCents, softwareName, category } = req.body;
    
    // Validate input
    if (!planId && !customCents) {
      return res.status(400).json({ error: 'Plan ID or custom amount required' });
    }

    // Map plan IDs to Stripe checkout URLs
    const stripeUrls = {
      'standard': 'https://buy.stripe.com/test_28EbJ3gBr1dF5kIbua8k80j',
      'premium': 'https://buy.stripe.com/test_28E9AVgBr6xZ00ogOu8k80k',
      'basic': 'https://buy.stripe.com/test_3cI6oJbh74pR3cA55M8k801',
      'pro': 'https://buy.stripe.com/test_14AcN74SJ7C328wdCi8k807',
      'enterprise': 'https://buy.stripe.com/test_14A8wRgBrg8z4gEeGm8k80f',
      'starter': 'https://buy.stripe.com/test_3cI6oJbh74pR3cA55M8k801',
      'business': 'https://buy.stripe.com/test_14AcN74SJ7C328wdCi8k807',
      'corporate': 'https://buy.stripe.com/test_14A8wRgBrg8z4gEeGm8k80f'
    };

    // Price mapping for custom amounts
    const priceToUrl = {
      2500: 'https://buy.stripe.com/test_3cI6oJbh74pR3cA55M8k801',
      2900: 'https://buy.stripe.com/test_3cI6oJbh74pR3cA55M8k801',
      3500: 'https://buy.stripe.com/test_fZu8wRfxn5tVaF2cye8k80c',
      3900: 'https://buy.stripe.com/test_3cI6oJbh74pR3cA55M8k801',
      4900: 'https://buy.stripe.com/test_00w28t3OFf4veVi55M8k802',
      5900: 'https://buy.stripe.com/test_dRm8wR70R6xZ28waq68k804',
      6900: 'https://buy.stripe.com/test_3cI6oJbh74pR3cA55M8k801',
      7900: 'https://buy.stripe.com/test_14AcN74SJ7C328wdCi8k807',
      8900: 'https://buy.stripe.com/test_6oUeVfclbf4vaF28hY8k806',
      9900: 'https://buy.stripe.com/test_14AcN74SJ7C328wdCi8k807',
      11900: 'https://buy.stripe.com/test_9B6aEZetj3lN5kI2XE8k808',
      12900: 'https://buy.stripe.com/test_28E9AV98Z4pR5kIcye8k809',
      14900: 'https://buy.stripe.com/test_5kQfZjbh7aOf8wU1TA8k80a',
      15900: 'https://buy.stripe.com/test_bJefZjclb8G75kI8hY8k80b',
      17900: 'https://buy.stripe.com/test_fZu8wRfxn5tVaF2cye8k80c',
      19900: 'https://buy.stripe.com/test_dRmfZjdpf1dFbJ6bua8k80d',
      24900: 'https://buy.stripe.com/test_9B6dRbgBr1dF8wUfKq8k80e',
      29900: 'https://buy.stripe.com/test_14A8wRgBrg8z4gEeGm8k80f',
      34900: 'https://buy.stripe.com/test_14A8wRgBrg8z4gEeGm8k80f',
      39900: 'https://buy.stripe.com/test_3cI8wR70Rf4v28w69Q8k805',
      42900: 'https://buy.stripe.com/test_3cI8wR70Rf4v28w69Q8k805',
      49900: 'https://buy.stripe.com/test_eVq6oJ1Gx7C38wUbua8k803',
      59900: 'https://buy.stripe.com/test_00w28t3OFf4veVi55M8k802',
      69900: 'https://buy.stripe.com/test_28E9AV98Z4pR5kIcye8k809'
    };

    let checkoutUrl = null;

    // Try plan-based URL first
    if (planId && stripeUrls[planId]) {
      checkoutUrl = stripeUrls[planId];
    }
    // Try price-based URL
    else if (customCents && priceToUrl[customCents]) {
      checkoutUrl = priceToUrl[customCents];
    }
    // Fallback to default URL
    else {
      checkoutUrl = 'https://buy.stripe.com/test_4gM14pad3aOf6oM55M8k80g';
    }

    // Log payment attempt
    console.log(`💳 Payment checkout initiated:`, {
      planId,
      customCents,
      softwareName,
      category,
      checkoutUrl: checkoutUrl.substring(0, 50) + '...',
      timestamp: new Date().toISOString()
    });

    res.json({
      success: true,
      url: checkoutUrl,
      message: 'Checkout URL generated successfully'
    });

  } catch (error) {
    console.error('Error creating checkout session:', error);
    res.status(500).json({ error: 'Failed to create checkout session' });
  }
});

// Get Stripe public key
app.get('/api/payments/public-key', async (req, res) => {
  try {
    res.json({
      success: true,
      publishableKey: process.env.STRIPE_PUBLISHABLE_KEY || 'pk_test_placeholder'
    });
  } catch (error) {
    console.error('Error fetching Stripe public key:', error);
    res.status(500).json({ error: 'Failed to fetch Stripe public key' });
  }
});

// Customer billing portal
app.post('/api/payments/portal', async (req, res) => {
  try {
    const { customerId } = req.body;
    
    if (!customerId) {
      return res.status(400).json({ error: 'Customer ID required' });
    }

    // For demo purposes, return a placeholder portal URL
    // In production, this would integrate with Stripe's customer portal
    const portalUrl = `https://billing.stripe.com/session/test_${customerId}`;

    console.log(`🔗 Billing portal accessed for customer: ${customerId}`);

    res.json({
      success: true,
      url: portalUrl,
      message: 'Billing portal URL generated'
    });

  } catch (error) {
    console.error('Error creating billing portal session:', error);
    res.status(500).json({ error: 'Failed to create billing portal session' });
  }
});

// Payment webhook handler (for future use)
app.post('/api/payments/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  try {
    const sig = req.headers['stripe-signature'];
    
    // In production, verify webhook signature
    // const event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
    
    console.log('🔔 Payment webhook received:', {
      type: 'payment_intent.succeeded',
      timestamp: new Date().toISOString()
    });

    res.json({ received: true });

  } catch (error) {
    console.error('Error processing webhook:', error);
    res.status(400).json({ error: 'Webhook processing failed' });
  }
});

// 404 handler
app.use('*', (req, res) => {
  res.status(404).json({
    error: 'Not Found',
    message: `Route ${req.originalUrl} not found`,
    availableEndpoints: [
      '/',
      '/health',
      '/api/health',
      '/api',
      '/api/info'
    ]
  });
});

// Error handling middleware
app.use((err, req, res, next) => {
  console.error('Error:', err);
  res.status(500).json({ error: 'Internal Server Error', message: process.env.NODE_ENV === 'production' ? 'Something went wrong' : err.message });
});

// Start server
const server = app.listen(PORT, '0.0.0.0', () => {
  console.log(`🚀 Maijjd Backend running on port ${PORT}`);
  console.log(`🔍 Root Health Check: http://localhost:${PORT}/`);
  console.log(`🔍 Health Check: http://localhost:${PORT}/health`);
  console.log(`🌐 API: http://localhost:${PORT}/api`);
  console.log(`🌍 Environment: ${process.env.NODE_ENV || 'development'}`);
  // init db if configured
  db.init().then(ok => {
    if (ok) console.log('🗄️  Database initialized');
    else console.log('🗄️  DATABASE_URL not set, using in-memory stores');
  }).catch(e => console.error('DB init failed:', e));
});

// Graceful shutdown
process.on('SIGTERM', () => {
  console.log('SIGTERM received, shutting down gracefully');
  server.close(() => { console.log('Process terminated'); });
});
process.on('SIGINT', () => {
  console.log('SIGINT received, shutting down gracefully');
  server.close(() => { console.log('Process terminated'); });
});

module.exports = app; 