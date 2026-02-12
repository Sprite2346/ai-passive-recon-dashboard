# AI-Assisted Passive Reconnaissance Dashboard

A **passive-only**, educational web reconnaissance interface for authorized penetration testing and blue-team awareness. It collects publicly available information (DNS, WHOIS, TLS, HTTP headers, technology hints, passive subdomains via CT logs, robots.txt) and maps exposed pages, scripts, and endpoints **without** brute-force or intrusive techniques.

## Purpose

- **Authorized use only**: Designed for learning, academic pentest documentation, and defensive security assessments.
- **Reconnaissance phase only**: No exploitation capabilities; focuses on information gathering and reporting.
- **Ethical safeguards**: Explicit authorization and scope confirmation, rate limiting, and clear disclaimers.

## Features

- **Passive data collection**: DNS (A, AAAA, MX, NS, TXT), WHOIS, SSL/TLS certificate details, HTTP response headers, technology stack fingerprinting, passive subdomain discovery (Certificate Transparency logs), robots.txt.
- **Surface mapping**: Exposed pages, directories, JavaScript files, and referenced endpoints inferred from a single page response (no crawling or brute-force).
- **AI layer**: Optional OpenAI-powered summary of findings in defensive language, with informational/low-risk classification and recommendations suitable for academic reports.
- **Dashboard**: Categorized views, asset relationship map, progress tracking.
- **Export**: PDF, JSON, and Markdown reports for documentation.

## Requirements

- Node.js 18+
- (Optional) OpenAI API key for AI summarization

## Setup

1. **Clone or copy this project** and open a terminal in the project directory.

2. **Install dependencies**:
   ```bash
   npm install
   ```

3. **Environment (optional)**:
   - Copy `.env.example` to `.env`.
   - Add `OPENAI_API_KEY=your_key` to enable AI summarization. If unset, the dashboard works normally and the "Generate AI Recon Summary" button will report that AI is not configured.

4. **Start the server**:
   ```bash
   npm start
   ```

5. **Open the dashboard**: In a browser, go to [http://localhost:3000](http://localhost:3000).

## Usage

1. **Confirm authorization**: Read the ethical use disclaimer.
2. **Enter target**: A domain (e.g. `example.org`) or full URL (e.g. `https://app.example.org`). Direct IP addresses are not accepted.
3. **Define scope**: Describe the authorized scope and boundaries (e.g. lab environment, in-scope domains).
4. **Check the box**: Confirm that you are explicitly authorized to perform passive reconnaissance on the target.
5. **Run Passive Recon**: Click to run. Results appear in the categorized cards.
6. **AI summary** (if configured): Click "Generate AI Recon Summary" to get a defensive, report-ready summary.
7. **Export**: Use Download JSON, Markdown, or PDF to save findings for reports.

## Rate limiting

The API is rate-limited (e.g. 30 requests per 15 minutes per client) to encourage low-volume, ethical use.

## Disclaimer

This tool is for **authorized**, **educational**, and **defensive** use only. Use only on systems you are explicitly permitted to assess. Misuse may violate laws and professional codes of conduct. No warranty is provided.

## License

MIT
"# ai-passive-recon-dashboard" 
