const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const axios = require('axios');
const dns = require('dns').promises;
const tls = require('tls');
const net = require('net');
const whois = require('whois-json');
const path = require('path');
const fs = require('fs');

const envPath = path.join(__dirname, '.env');
require('dotenv').config({ path: envPath });

// Normalize API key (trim, strip BOM) in case .env was saved with BOM or extra spaces
let rawKey = process.env.OPENAI_API_KEY || process.env['\uFEFFOPENAI_API_KEY'];
if (rawKey && typeof rawKey === 'string') {
  process.env.OPENAI_API_KEY = rawKey.replace(/^\uFEFF/, '').trim();
}

// Fallback: if still missing, read .env file manually (handles encoding issues)
if (!process.env.OPENAI_API_KEY && fs.existsSync(envPath)) {
  try {
    const content = fs.readFileSync(envPath, 'utf8');
    const match = content.match(/OPENAI_API_KEY\s*=\s*(.+)/m);
    if (match) {
      process.env.OPENAI_API_KEY = match[1].trim().replace(/^["']|["']$/g, '');
    }
  } catch (_) {
    // ignore
  }
}

const app = express();
const PORT = process.env.PORT || 3000;

// Simple IP range check for private / local networks
function isPrivateIp(target) {
  // Very basic check – we intentionally bias towards blocking questionable targets
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(target);
}

function normalizeTarget(input) {
  let value = (input || '').trim();
  if (!value) {
    throw new Error('Target is required.');
  }

  // Disallow raw IPs to keep focus on domains / public properties
  if (isPrivateIp(value)) {
    throw new Error('Direct IP addresses are not supported. Use a public domain name instead.');
  }

  if (!/^https?:\/\//i.test(value)) {
    value = 'https://' + value;
  }

  let url;
  try {
    url = new URL(value);
  } catch (err) {
    throw new Error('Target must be a valid URL or domain.');
  }

  if (!url.hostname) {
    throw new Error('Target must include a valid hostname.');
  }

  return {
    url: url.toString(),
    hostname: url.hostname,
    origin: url.origin
  };
}

async function getDnsInfo(hostname) {
  const result = { a: [], aaaa: [], mx: [], txt: [], ns: [], errors: [] };

  async function safeResolve(type, fn) {
    try {
      result[type] = await fn(hostname);
    } catch (err) {
      result.errors.push(`DNS ${type.toUpperCase()} lookup failed: ${err.message}`);
    }
  }

  await Promise.all([
    safeResolve('a', dns.resolve4),
    safeResolve('aaaa', dns.resolve6),
    safeResolve('mx', dns.resolveMx),
    safeResolve('txt', dns.resolveTxt),
    safeResolve('ns', dns.resolveNs)
  ]);

  return result;
}

async function getTlsInfo(hostname) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 8000
      },
      () => {
        const cert = socket.getPeerCertificate(true);
        const info = {
          subject: cert.subject || null,
          issuer: cert.issuer || null,
          valid_from: cert.valid_from || null,
          valid_to: cert.valid_to || null,
          san: cert.subjectaltname || null,
          fingerprint: cert.fingerprint || null
        };
        socket.end();
        resolve(info);
      }
    );

    socket.on('error', () => {
      resolve({ error: 'Unable to retrieve TLS certificate details (likely no HTTPS or blocked).' });
    });

    socket.on('timeout', () => {
      socket.destroy();
      resolve({ error: 'TLS connection timed out.' });
    });
  });
}

async function getHttpInfo(targetUrl) {
  try {
    const response = await axios.get(targetUrl, {
      maxRedirects: 5,
      validateStatus: () => true,
      timeout: 10000
    });

    const headers = response.headers || {};
    const status = response.status;
    const contentType = headers['content-type'] || '';
    const body = typeof response.data === 'string' ? response.data : '';

    const pages = [];
    const scripts = [];
    const endpoints = [];

    if (contentType.includes('text/html') && body) {
      // Very lightweight HTML link parsing – strictly GET-based, no crawling
      const anchorRegex = /<a\s+[^>]*href=['"]([^'"]+)['"]/gi;
      let match;
      while ((match = anchorRegex.exec(body)) !== null) {
        pages.push(match[1]);
      }

      const scriptRegex = /<script\s+[^>]*src=['"]([^'"]+)['"]/gi;
      while ((match = scriptRegex.exec(body)) !== null) {
        scripts.push(match[1]);
      }

      const endpointRegex = /['"](\/[a-zA-Z0-9_\-\/.?=&]+)['"]/g;
      while ((match = endpointRegex.exec(body)) !== null) {
        const value = match[1];
        if (value.includes('/api') || value.includes('/auth') || value.includes('/v1') || value.includes('/v2')) {
          endpoints.push(value);
        }
      }
    }

    // Simple tech fingerprint heuristics
    const tech = [];
    if (headers['x-powered-by']) {
      tech.push({ source: 'header', key: 'x-powered-by', value: headers['x-powered-by'] });
    }
    if (headers['server']) {
      tech.push({ source: 'header', key: 'server', value: headers['server'] });
    }
    if (body.includes('wp-content')) {
      tech.push({ source: 'body', key: 'cms', value: 'Likely WordPress (wp-content present)' });
    }
    if (body.includes('content="Joomla!')) {
      tech.push({ source: 'body', key: 'cms', value: 'Likely Joomla (meta generator)' });
    }
    if (body.includes('content="Drupal')) {
      tech.push({ source: 'body', key: 'cms', value: 'Likely Drupal (meta generator)' });
    }

    return {
      status,
      headers,
      contentType,
      pages: Array.from(new Set(pages)).slice(0, 200),
      scripts: Array.from(new Set(scripts)).slice(0, 200),
      endpoints: Array.from(new Set(endpoints)).slice(0, 200),
      tech
    };
  } catch (err) {
    return {
      error: `HTTP request failed: ${err.message}`
    };
  }
}

async function getRobots(origin) {
  try {
    const url = origin.replace(/\/+$/, '') + '/robots.txt';
    const response = await axios.get(url, {
      maxRedirects: 3,
      validateStatus: () => true,
      timeout: 8000
    });
    return {
      status: response.status,
      content: typeof response.data === 'string' ? response.data : ''
    };
  } catch (err) {
    return { error: `robots.txt request failed: ${err.message}` };
  }
}

async function getWhoisInfo(hostname) {
  try {
    const data = await whois(hostname, { timeout: 8000 });
    return data;
  } catch (err) {
    return { error: `WHOIS lookup failed: ${err.message}` };
  }
}

async function getPassiveSubdomains(domain) {
  // Passive-only: use certificate transparency logs via crt.sh
  try {
    const url = `https://crt.sh/?q=%25.${domain}&output=json`;
    const response = await axios.get(url, {
      timeout: 10000,
      validateStatus: () => true
    });

    if (!Array.isArray(response.data)) {
      return { subdomains: [], note: 'No structured CT log data returned.' };
    }

    const set = new Set();
    for (const entry of response.data) {
      const names = (entry.name_value || '').split('\n');
      for (const name of names) {
        const trimmed = name.trim().toLowerCase();
        if (trimmed && trimmed.endsWith(domain.toLowerCase())) {
          set.add(trimmed);
        }
      }
    }

    return { subdomains: Array.from(set).slice(0, 300) };
  } catch (err) {
    return { error: `Passive subdomain lookup failed: ${err.message}` };
  }
}

// Middleware
app.use(express.json());
app.use(
  cors({
    origin: true,
    credentials: false
  })
);
app.use(helmet());

// Strict rate limiting – this is an educational tool, not a scanner
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error:
      'Rate limit exceeded. This educational tool is intentionally slow and low-volume to encourage ethical, passive use only.'
  }
});
app.use('/api/', limiter);

// Static assets (frontend dashboard)
app.use(express.static(path.join(__dirname, 'public')));

// Health check
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    message: 'AI-assisted passive recon dashboard backend is running.',
    mode: 'passive-only',
    disclaimer:
      'This system is for authorized, educational, and defensive security reconnaissance only. No exploitation or intrusive actions are performed.'
  });
});

// Main recon endpoint
app.post('/api/recon', async (req, res) => {
  const { target, scopeDescription, intendedUse, authorizationConfirmed } = req.body || {};

  if (!authorizationConfirmed) {
    return res.status(400).json({
      error:
        'Authorization confirmation is required. Only perform reconnaissance on systems you are explicitly allowed to test.'
    });
  }

  if (!target || typeof target !== 'string') {
    return res.status(400).json({ error: 'A target domain or URL is required.' });
  }

  if (!scopeDescription || typeof scopeDescription !== 'string' || !scopeDescription.trim()) {
    return res
      .status(400)
      .json({ error: 'Please describe the authorized scope and boundaries for this assessment.' });
  }

  try {
    const normalized = normalizeTarget(target);

    const baseMetadata = {
      targetInput: target,
      normalizedUrl: normalized.url,
      hostname: normalized.hostname,
      origin: normalized.origin,
      scopeDescription: scopeDescription.trim(),
      intendedUse: (intendedUse || '').trim(),
      timestamp: new Date().toISOString(),
      ethicalUseNotice:
        'Results are for educational, blue-team, and authorized security assessment purposes only. No exploitation steps are included or supported.'
    };

    // Run passive tasks in parallel where safe
    const [dnsInfo, tlsInfo, httpInfo, robotsInfo, whoisInfo, subdomainsInfo] = await Promise.all([
      getDnsInfo(normalized.hostname),
      getTlsInfo(normalized.hostname),
      getHttpInfo(normalized.url),
      getRobots(normalized.origin),
      getWhoisInfo(normalized.hostname),
      getPassiveSubdomains(normalized.hostname)
    ]);

    const relationshipMap = {
      root: normalized.hostname,
      pages: httpInfo.pages || [],
      scripts: httpInfo.scripts || [],
      endpoints: httpInfo.endpoints || [],
      subdomains: subdomainsInfo.subdomains || []
    };

    res.json({
      meta: baseMetadata,
      dns: dnsInfo,
      tls: tlsInfo,
      http: httpInfo,
      robots: robotsInfo,
      whois: whoisInfo,
      subdomains: subdomainsInfo,
      relationships: relationshipMap
    });
  } catch (err) {
    res.status(400).json({
      error: err.message || 'Reconnaissance failed due to invalid input or network error.'
    });
  }
});

// AI-assisted summary endpoint
app.post('/api/ai/summarize', async (req, res) => {
  const apiKey = process.env.OPENAI_API_KEY;
  if (!apiKey) {
    return res.status(500).json({
      error:
        'AI summarization is not configured. Set OPENAI_API_KEY in the server environment to enable this feature.'
    });
  }

  const recon = req.body;
  if (!recon || !recon.meta || !recon.meta.hostname) {
    return res.status(400).json({ error: 'Recon data is required for AI summarization.' });
  }

  const systemPrompt =
    'You are an experienced defensive security engineer and instructor. ' +
    'You are assisting with authorized, passive-only reconnaissance for educational and blue-team awareness purposes. ' +
    'Summarize findings in calm, professional language. ' +
    'Do NOT suggest or describe exploitation techniques. ' +
    'For each notable item, explain why it matters from a security-hardening perspective and classify it as "informational" or "low-risk". ' +
    'Focus on configuration hygiene, attack surface reduction, and documentation quality.';

  const userPrompt = `Passive reconnaissance results (JSON):

${JSON.stringify(recon, null, 2)}

Provide:
1) A concise executive summary (2–4 paragraphs).
2) Bullet-pointed key observations grouped by category (DNS/Infrastructure, TLS/Certificates, HTTP/Headers & Application Surface, Subdomains & Asset Inventory, robots.txt & Discovery Controls).
3) For each bullet, include a short rationale and a label in square brackets: [informational] or [low-risk].
4) A short set of defensive recommendations suitable for an academic reconnaissance report, explicitly avoiding exploitation or attack instructions.`;

  try {
    const response = await axios.post(
      'https://api.openai.com/v1/chat/completions',
      {
        model: 'gpt-4.1-mini',
        messages: [
          { role: 'system', content: systemPrompt },
          { role: 'user', content: userPrompt }
        ],
        temperature: 0.2
      },
      {
        headers: {
          Authorization: `Bearer ${apiKey}`,
          'Content-Type': 'application/json'
        },
        timeout: 30000
      }
    );

    const text = response.data.choices?.[0]?.message?.content || '';
    res.json({ summary: text });
  } catch (err) {
    const status = err.response?.status;
    const msg = status === 429
      ? 'OpenAI rate limit (429). Wait a minute and try again, or check your usage at platform.openai.com.'
      : `AI summarization request failed: ${err.message}`;
    res.status(status && status >= 400 ? status : 500).json({ error: msg });
  }
});

app.listen(PORT, () => {
  // eslint-disable-next-line no-console
  console.log(
    `Passive recon dashboard listening on port ${PORT}. Use for authorized, educational, defensive testing only.`
  );
  // eslint-disable-next-line no-console
  console.log(
    `AI summarization: ${process.env.OPENAI_API_KEY ? 'enabled' : 'disabled (OPENAI_API_KEY not set)'}`
  );
});

