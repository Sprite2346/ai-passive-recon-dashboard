(() => {
  const form = document.getElementById('recon-form');
  const runReconBtn = document.getElementById('runReconBtn');
  const spinner = document.getElementById('spinner');
  const progressText = document.getElementById('progressText');
  const formMessage = document.getElementById('formMessage');

  const dnsContent = document.getElementById('dnsContent');
  const tlsContent = document.getElementById('tlsContent');
  const httpContent = document.getElementById('httpContent');
  const subdomainContent = document.getElementById('subdomainContent');
  const robotsContent = document.getElementById('robotsContent');
  const relationshipContent = document.getElementById('relationshipContent');

  const aiSummaryBtn = document.getElementById('aiSummaryBtn');
  const aiStatus = document.getElementById('aiStatus');
  const aiSummary = document.getElementById('aiSummary');

  const exportJsonBtn = document.getElementById('exportJsonBtn');
  const exportMarkdownBtn = document.getElementById('exportMarkdownBtn');
  const exportPdfBtn = document.getElementById('exportPdfBtn');

  let lastRecon = null;
  let lastAiSummary = '';

  function setLoading(isLoading, label) {
    if (isLoading) {
      runReconBtn.disabled = true;
      spinner.hidden = false;
      progressText.textContent = label || 'Running passive reconnaissance…';
      formMessage.textContent = '';
    } else {
      runReconBtn.disabled = false;
      spinner.hidden = true;
      progressText.textContent = label || 'Idle';
    }
  }

  function setError(msg) {
    formMessage.textContent = msg || '';
    formMessage.classList.toggle('has-error', !!msg);
  }

  function renderDns(dns) {
    if (!dns) {
      dnsContent.textContent = 'No DNS data available.';
      return;
    }

    const parts = [];
    if (dns.a && dns.a.length) parts.push(`<strong>A</strong>: ${dns.a.join(', ')}`);
    if (dns.aaaa && dns.aaaa.length) parts.push(`<strong>AAAA</strong>: ${dns.aaaa.join(', ')}`);
    if (dns.mx && dns.mx.length)
      parts.push(
        `<strong>MX</strong>: ${dns.mx
          .map((m) => `${m.exchange} (priority ${m.priority})`)
          .join(', ')}`
      );
    if (dns.ns && dns.ns.length) parts.push(`<strong>NS</strong>: ${dns.ns.join(', ')}`);

    const txtBrief =
      dns.txt && dns.txt.length
        ? dns.txt
            .slice(0, 5)
            .map((t) => t.join(' '))
            .join(' | ')
        : null;

    const errors =
      dns.errors && dns.errors.length
        ? `<p><span class="badge info">Note</span> Some DNS lookups failed: ${dns.errors.join(
            ' | '
          )}</p>`
        : '';

    dnsContent.innerHTML = `
      <p><span class="pill">Passive lookup · <span>informational</span></span></p>
      <p>${parts.length ? parts.join('<br>') : 'No standard DNS records could be retrieved.'}</p>
      ${
        txtBrief
          ? `<p><strong>TXT (truncated)</strong>: <span class="muted">${txtBrief}</span></p>`
          : ''
      }
      ${errors}
      <p class="small-text muted">
        From a defensive perspective, DNS records reveal where services are hosted and which third parties are involved
        (e.g. MX providers or CDNs). Keeping this inventory current helps with asset management and dependency review.
      </p>
    `;
  }

  function renderTls(tls) {
    if (!tls || tls.error) {
      tlsContent.innerHTML = `
        <p><span class="pill">TLS overview · <span>informational</span></span></p>
        <p>${tls && tls.error ? tls.error : 'No TLS data available for this host.'}</p>
        <p class="small-text muted">
          If HTTPS is not enabled, consider enabling it with modern TLS settings and certificate management. This is a
          foundational improvement for transport security.
        </p>
      `;
      return;
    }

    const subject = tls.subject || {};
    const issuer = tls.issuer || {};

    tlsContent.innerHTML = `
      <p><span class="pill">Certificate details · <span>informational</span></span></p>
      <p><strong>Subject</strong>: ${(subject.CN || subject.commonName || 'N/A')}</p>
      <p><strong>Issuer</strong>: ${(issuer.CN || issuer.commonName || 'N/A')}</p>
      <p><strong>Validity</strong>: ${tls.valid_from || '?'} → ${tls.valid_to || '?'}</p>
      ${tls.san ? `<p><strong>Subject Alt Names</strong>: <span class="muted">${tls.san}</span></p>` : ''}
      <p class="small-text muted">
        Certificate metadata is helpful for tracking certificate lifecycle, ensuring coverage for all required hostnames,
        and confirming that issuance aligns with organizational expectations.
      </p>
    `;
  }

  function renderHttp(http) {
    if (!http || http.error) {
      httpContent.innerHTML = `
        <p><span class="pill">HTTP surface · <span>informational</span></span></p>
        <p>${http && http.error ? http.error : 'No HTTP response details available.'}</p>
      `;
      return;
    }

    const lines = [];
    lines.push(`<p><strong>Status</strong>: ${http.status} (${http.contentType || 'unknown content-type'})</p>`);

    const headers = http.headers || {};
    const headerKeys = Object.keys(headers);
    const interestingKeys = ['server', 'x-powered-by', 'content-security-policy', 'strict-transport-security'];
    if (headerKeys.length) {
      const interesting = headerKeys
        .filter((k) => interestingKeys.includes(k.toLowerCase()))
        .map((k) => `<code>${k}</code>: ${headers[k]}`);
      if (interesting.length) {
        lines.push(`<p><strong>Notable headers</strong>: ${interesting.join(' · ')}</p>`);
      }
    }

    const tech = http.tech || [];
    if (tech.length) {
      lines.push(
        `<p><strong>Technology hints</strong>: ${tech
          .map((t) => `<span class="chip">${t.value}</span>`)
          .join(' ')}</p>`
      );
    }

    const pages = (http.pages || []).slice(0, 15);
    const scripts = (http.scripts || []).slice(0, 10);
    const endpoints = (http.endpoints || []).slice(0, 10);

    if (pages.length || scripts.length || endpoints.length) {
      lines.push('<p><strong>Mapped surface (top items)</strong></p>');
      lines.push('<ul>');
      if (pages.length) {
        lines.push(
          `<li><strong>Pages</strong>: ${pages
            .map((p) => `<span class="chip page">${escapeHtml(p)}</span>`)
            .join(' ')}</li>`
        );
      }
      if (scripts.length) {
        lines.push(
          `<li><strong>Scripts</strong>: ${scripts
            .map((s) => `<span class="chip script">${escapeHtml(s)}</span>`)
            .join(' ')}</li>`
        );
      }
      if (endpoints.length) {
        lines.push(
          `<li><strong>Endpoints</strong>: ${endpoints
            .map((e) => `<span class="chip endpoint">${escapeHtml(e)}</span>`)
            .join(' ')}</li>`
        );
      }
      lines.push('</ul>');
    }

    lines.push(
      '<p class="small-text muted">From a defensive perspective, these elements describe the public attack surface. ' +
        'Maintaining an inventory of pages, scripts, and API endpoints helps teams review exposure and apply appropriate ' +
        'controls such as authentication, rate limiting, and input validation.</p>'
    );

    httpContent.innerHTML = `<p><span class="pill">HTTP surface · <span>informational / low-risk</span></span></p>${lines.join(
      ''
    )}`;
  }

  function renderSubdomains(subdomainsInfo, hostname) {
    if (!subdomainsInfo) {
      subdomainContent.textContent = 'No subdomain data available.';
      return;
    }

    if (subdomainsInfo.error) {
      subdomainContent.innerHTML = `
        <p><span class="pill">CT logs · <span>informational</span></span></p>
        <p>${subdomainsInfo.error}</p>
      `;
      return;
    }

    const list = subdomainsInfo.subdomains || [];
    if (!list.length) {
      subdomainContent.innerHTML = `
        <p><span class="pill">CT logs · <span>informational</span></span></p>
        <p>No subdomains were identified in public certificate transparency logs for ${hostname}.</p>
      `;
      return;
    }

    const top = list.slice(0, 25);

    subdomainContent.innerHTML = `
      <p><span class="pill">CT logs · <span>informational</span></span></p>
      <p><strong>Discovered subdomains</strong> (top ${top.length} of ${list.length}):</p>
      <ul>
        ${top.map((s) => `<li><span class="chip subdomain">${escapeHtml(s)}</span></li>`).join('')}
      </ul>
      <p class="small-text muted">
        Passive subdomain discovery via public CT logs helps inventory externally visible services
        without active scanning. Security teams can cross-check this list against their intended
        exposure and decommission or restrict anything unexpected.
      </p>
    `;
  }

  function renderRobots(robots, origin) {
    if (!robots || robots.error) {
      robotsContent.innerHTML = `
        <p><span class="pill">robots.txt · <span>informational</span></span></p>
        <p>${robots && robots.error ? robots.error : 'No robots.txt information available.'}</p>
      `;
      return;
    }

    let originTrimmed = origin || '';
    while (originTrimmed.endsWith('/')) {
      originTrimmed = originTrimmed.slice(0, -1);
    }
    const url = `${originTrimmed}/robots.txt`;
    const content = robots.content || '';

    robotsContent.innerHTML = `
      <p><span class="pill">robots.txt · <span>informational</span></span></p>
      <p><strong>Status</strong>: ${robots.status}</p>
      <p><strong>Location</strong>: <code>${escapeHtml(url)}</code></p>
      ${
        content
          ? `<details>
               <summary>View directives</summary>
               <pre class="ai-output" style="margin-top:6px; max-height:140px;">${escapeHtml(content)}</pre>
             </details>`
          : '<p class="muted small-text">No content returned. The target may not publish robots.txt.</p>'
      }
      <p class="small-text muted">
        While robots.txt is not a security boundary, it can hint at which paths operators expect to be indexed or hidden
        from crawlers. This information is primarily useful for documentation and understanding intended discovery patterns.
      </p>
    `;
  }

  function renderRelationships(rel, hostname) {
    if (!rel) {
      relationshipContent.textContent = 'No relationship data available.';
      return;
    }

    const pages = rel.pages || [];
    const scripts = rel.scripts || [];
    const endpoints = rel.endpoints || [];
    const subs = rel.subdomains || [];

    relationshipContent.innerHTML = `
      <ul class="relationship-list">
        <li>
          <div class="relationship-node">
            <span class="relationship-type">root</span>
            <span class="relationship-label"><strong>${escapeHtml(hostname)}</strong></span>
          </div>
          <ul class="relationship-children">
            ${
              pages.length
                ? `<li>
                    <div class="relationship-node">
                      <span class="relationship-type">pages</span>
                      <span class="relationship-label">${pages.length} mapped</span>
                    </div>
                    <ul class="relationship-children">
                      ${pages
                        .slice(0, 12)
                        .map(
                          (p) =>
                            `<li class="relationship-node"><span class="relationship-label">${escapeHtml(
                              p
                            )}</span></li>`
                        )
                        .join('')}
                    </ul>
                  </li>`
                : ''
            }
            ${
              scripts.length
                ? `<li>
                    <div class="relationship-node">
                      <span class="relationship-type">scripts</span>
                      <span class="relationship-label">${scripts.length} referenced</span>
                    </div>
                    <ul class="relationship-children">
                      ${scripts
                        .slice(0, 10)
                        .map(
                          (s) =>
                            `<li class="relationship-node"><span class="relationship-label">${escapeHtml(
                              s
                            )}</span></li>`
                        )
                        .join('')}
                    </ul>
                  </li>`
                : ''
            }
            ${
              endpoints.length
                ? `<li>
                    <div class="relationship-node">
                      <span class="relationship-type">endpoints</span>
                      <span class="relationship-label">${endpoints.length} seen in markup</span>
                    </div>
                    <ul class="relationship-children">
                      ${endpoints
                        .slice(0, 10)
                        .map(
                          (e) =>
                            `<li class="relationship-node"><span class="relationship-label">${escapeHtml(
                              e
                            )}</span></li>`
                        )
                        .join('')}
                    </ul>
                  </li>`
                : ''
            }
            ${
              subs.length
                ? `<li>
                    <div class="relationship-node">
                      <span class="relationship-type">subdomains</span>
                      <span class="relationship-label">${subs.length} from CT logs</span>
                    </div>
                    <ul class="relationship-children">
                      ${subs
                        .slice(0, 10)
                        .map(
                          (d) =>
                            `<li class="relationship-node"><span class="relationship-label">${escapeHtml(
                              d
                            )}</span></li>`
                        )
                        .join('')}
                    </ul>
                  </li>`
                : ''
            }
          </ul>
        </li>
      </ul>
      <p class="small-text muted" style="margin-top:6px;">
        This tree is intended as a visual overview of how public assets relate to the primary hostname. It helps
        defenders reason about which components are in scope, and where configuration reviews may be needed.
      </p>
    `;
  }

  function escapeHtml(value) {
    return String(value || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function enableExports(enabled) {
    exportJsonBtn.disabled = !enabled;
    exportMarkdownBtn.disabled = !enabled;
    exportPdfBtn.disabled = !enabled;
  }

  function enableAi(enabled) {
    aiSummaryBtn.disabled = !enabled;
  }

  function toMarkdown(recon, aiText) {
    if (!recon || !recon.meta) return '# Passive Recon Report\n';
    const { meta, dns, tls, http, whois, subdomains, robots } = recon;

    let md = `# Passive Reconnaissance Report (Educational / Authorized Use)\n\n`;
    md += `**Target:** ${meta.hostname}  \n`;
    md += `**Normalized URL:** ${meta.normalizedUrl}  \n`;
    md += `**Scope:** ${meta.scopeDescription}  \n`;
    if (meta.intendedUse) md += `**Intended Use:** ${meta.intendedUse}  \n`;
    md += `**Timestamp:** ${meta.timestamp}\n\n`;
    md += `> This report is based on **passive-only** data collection from publicly available sources. It is intended for academic, blue-team, and authorized assessment purposes, and does not describe exploitation steps.\n\n`;

    if (aiText) {
      md += `## AI-Assisted Summary\n\n`;
      md += aiText + '\n\n';
    }

    md += `## DNS & Infrastructure (Informational)\n\n`;
    if (dns) {
      md += `- A: ${JSON.stringify(dns.a || [])}\n`;
      md += `- AAAA: ${JSON.stringify(dns.aaaa || [])}\n`;
      md += `- MX: ${JSON.stringify(dns.mx || [])}\n`;
      md += `- NS: ${JSON.stringify(dns.ns || [])}\n`;
      if (dns.errors && dns.errors.length) {
        md += `- Notes: ${dns.errors.join(' | ')}\n`;
      }
    } else {
      md += `- No DNS data available.\n`;
    }

    md += `\n## TLS / Certificates (Informational)\n\n`;
    if (tls) {
      if (tls.error) {
        md += `- Note: ${tls.error}\n`;
      } else {
        md += `- Subject: ${JSON.stringify(tls.subject || {})}\n`;
        md += `- Issuer: ${JSON.stringify(tls.issuer || {})}\n`;
        md += `- Validity: ${tls.valid_from || '?'} → ${tls.valid_to || '?'}\n`;
        if (tls.san) md += `- Subject Alt Names: ${tls.san}\n`;
      }
    }

    md += `\n## HTTP Surface & Technology Fingerprinting (Informational / Low-Risk)\n\n`;
    if (http) {
      if (http.error) {
        md += `- Note: ${http.error}\n`;
      } else {
        md += `- Status: ${http.status}\n`;
        md += `- Content-Type: ${http.contentType || 'n/a'}\n`;
        if (http.tech && http.tech.length) {
          md += `- Technology hints:\n`;
          http.tech.forEach((t) => {
            md += `  - ${t.value} (source: ${t.source}, key: ${t.key})\n`;
          });
        }
        if (http.pages && http.pages.length) {
          md += `- Mapped pages (truncated):\n`;
          http.pages.slice(0, 25).forEach((p) => (md += `  - ${p}\n`));
        }
        if (http.scripts && http.scripts.length) {
          md += `- Referenced scripts (truncated):\n`;
          http.scripts.slice(0, 20).forEach((s) => (md += `  - ${s}\n`));
        }
        if (http.endpoints && http.endpoints.length) {
          md += `- Endpoints observed in markup (truncated):\n`;
          http.endpoints.slice(0, 20).forEach((e) => (md += `  - ${e}\n`));
        }
      }
    }

    md += `\n## Subdomains from CT Logs (Informational)\n\n`;
    if (subdomains) {
      if (subdomains.error) {
        md += `- Note: ${subdomains.error}\n`;
      } else if (subdomains.subdomains && subdomains.subdomains.length) {
        md += `- Discovered subdomains (truncated):\n`;
        subdomains.subdomains.slice(0, 50).forEach((d) => (md += `  - ${d}\n`));
      } else {
        md += `- No subdomains discovered in public CT logs.\n`;
      }
    }

    md += `\n## robots.txt (Informational)\n\n`;
    if (robots) {
      if (robots.error) {
        md += `- Note: ${robots.error}\n`;
      } else {
        md += `- Status: ${robots.status}\n`;
        md += `- Content (truncated):\n`;
        if (robots.content) {
          robots.content
            .split('\n')
            .slice(0, 40)
            .forEach((line) => (md += `  ${line}\n`));
        } else {
          md += '  (no content returned)\n';
        }
      }
    }

    md += `\n## Ethical & Operational Notes\n\n`;
    md += `- Classification: informational / low-risk only.\n`;
    md += `- Technique profile: passive reconnaissance using publicly available information (DNS, CT logs, HTTP responses, etc.).\n`;
    md += `- This report intentionally omits exploitation techniques and focuses on documentation, inventory, and configuration awareness.\n`;

    return md;
  }

  async function generatePdf(markdown, filename) {
    if (!window.jspdf || !window.jspdf.jsPDF) {
      alert('PDF library not loaded. Ensure jsPDF is available.');
      return;
    }
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    const margin = 36;
    const maxWidth = 523;
    const lines = doc.splitTextToSize(markdown.replace(/\n/g, '\r\n'), maxWidth);

    let y = margin;
    lines.forEach((line) => {
      if (y > 800) {
        doc.addPage();
        y = margin;
      }
      doc.text(line, margin, y);
      y += 14;
    });

    doc.save(filename);
  }

  async function handleReconSubmit(event) {
    event.preventDefault();
    setError('');

    const target = form.target.value.trim();
    const scopeDescription = form.scopeDescription.value.trim();
    const intendedUse = form.intendedUse.value.trim();
    const authorizationConfirmed = form.authorizationConfirmed.checked;

    if (!authorizationConfirmed) {
      setError(
        'You must explicitly confirm authorization and ethical use before running reconnaissance on a target.'
      );
      return;
    }

    if (!target) {
      setError('Please specify a target domain or URL.');
      return;
    }

    if (!scopeDescription) {
      setError('Please describe the authorized scope and boundaries for this assessment.');
      return;
    }

    setLoading(true, 'Contacting backend and collecting passive data…');
    lastRecon = null;
    lastAiSummary = '';
    aiSummary.textContent = '';
    aiStatus.textContent = 'AI summary is available after a successful recon run.';
    enableExports(false);
    enableAi(false);

    try {
      const response = await fetch('/api/recon', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          target,
          scopeDescription,
          intendedUse,
          authorizationConfirmed: true
        })
      });

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Reconnaissance failed.');
      }

      lastRecon = data;

      renderDns(data.dns);
      renderTls(data.tls);
      renderHttp(data.http);
      renderSubdomains(data.subdomains, data.meta.hostname);
      renderRobots(data.robots, data.meta.origin);
      renderRelationships(data.relationships, data.meta.hostname);

      enableExports(true);
      enableAi(true);
      aiStatus.textContent =
        'AI summary will be generated on demand using the current recon snapshot (if the server is configured with an API key).';

      setLoading(false, 'Recon complete');
    } catch (err) {
      console.error(err);
      let msg = err.message || 'Reconnaissance failed due to a network or server error.';
      if (err.message && (err.message === 'Failed to fetch' || err.message.includes('Load failed'))) {
        msg += ' Make sure you opened this page at http://localhost:3000 (with the server running) and not by opening the HTML file directly.';
      }
      setError(msg);
      setLoading(false, 'Idle');
    }
  }

  async function handleAiSummary() {
    if (!lastRecon) {
      return;
    }
    aiStatus.textContent = 'Requesting AI summary (defensive / low-risk)…';
    aiSummary.textContent = '';
    aiSummaryBtn.disabled = true;

    try {
      const response = await fetch('/api/ai/summarize', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(lastRecon)
      });

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'AI summarization failed.');
      }

      lastAiSummary = data.summary || '';
      aiSummary.textContent = lastAiSummary;
      aiStatus.textContent =
        'AI summary generated. You can include this directly in academic or defensive documentation.';
    } catch (err) {
      console.error(err);
      aiStatus.textContent = err.message || 'AI summarization failed.';
    } finally {
      aiSummaryBtn.disabled = false;
    }
  }

  function handleExportJson() {
    if (!lastRecon) return;
    const blob = new Blob([JSON.stringify(lastRecon, null, 2)], {
      type: 'application/json'
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `passive-recon-${(lastRecon.meta.hostname || 'target')
      .replace(/[^a-z0-9.-]/gi, '_')
      .toLowerCase()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function handleExportMarkdown() {
    if (!lastRecon) return;
    const md = toMarkdown(lastRecon, lastAiSummary);
    const blob = new Blob([md], {
      type: 'text/markdown'
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `passive-recon-${(lastRecon.meta.hostname || 'target')
      .replace(/[^a-z0-9.-]/gi, '_')
      .toLowerCase()}.md`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function handleExportPdf() {
    if (!lastRecon) return;
    const md = toMarkdown(lastRecon, lastAiSummary);
    const filename = `passive-recon-${(lastRecon.meta.hostname || 'target')
      .replace(/[^a-z0-9.-]/gi, '_')
      .toLowerCase()}.pdf`;
    generatePdf(md, filename);
  }

  form.addEventListener('submit', handleReconSubmit);
  aiSummaryBtn.addEventListener('click', handleAiSummary);

  exportJsonBtn.addEventListener('click', handleExportJson);
  exportMarkdownBtn.addEventListener('click', handleExportMarkdown);
  exportPdfBtn.addEventListener('click', handleExportPdf);
})();

