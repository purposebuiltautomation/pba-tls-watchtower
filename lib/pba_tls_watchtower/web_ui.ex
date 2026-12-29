defmodule PbaTlsWatchtower.WebUi do
  @moduledoc """
  Zero-overflow, mobile-first dark editorial HTML console for PBA TLS Watchtower.

  Follows PBA Zero-Overflow Mobile-First UI Standard (375px-1280px), strict CSP
  with per-request script nonces, zero `innerHTML` injection of untrusted data,
  and zero Unicode em-dashes.
  """

  alias PbaTlsWatchtower

  @spec render_html(String.t(), String.t(), boolean(), keyword()) :: String.t()
  def render_html(base_path, nonce, demo_fault_probe, opts \\ [])
      when is_binary(base_path) and is_binary(nonce) and is_boolean(demo_fault_probe) do
    escaped_base = html_escape(base_path)

    config_json =
      %{basePath: base_path, demoFaultProbe: demo_fault_probe, version: PbaTlsWatchtower.version()}
      |> JSON.encode!()
      |> escape_script_json()

    umami_tag =
      render_umami_tag(
        Keyword.get(opts, :umami_script_url, ""),
        Keyword.get(opts, :umami_website_id, ""),
        nonce
      )

    """
    <!doctype html>
    <html lang="en">
    <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>PBA TLS Watchtower v#{PbaTlsWatchtower.version()} | Elixir/OTP Edge &amp; PQC Monitor</title>
    <meta name="description" content="Zero-credential Elixir/OTP Edge TLS, X.509 expiry, and NIST PQC hybrid key-exchange (X25519MLKEM768) watchtower with live DynamicSupervisor fault-isolation proof and CycloneDX 1.6 CBOM export.">
    #{umami_tag}<style>
      *, *::before, *::after { box-sizing: border-box; }
      html, body { max-width: 100%; overflow-x: clip; margin: 0; padding: 0; }
      :root {
        --bg: #0b101b;
        --surface: #121a2b;
        --surface-2: #172238;
        --border: #253452;
        --text: #e2e8f0;
        --muted: #94a3b8;
        --gold: #f5c451;
        --gold-soft: rgba(245, 196, 81, 0.14);
        --green: #34d399;
        --amber: #fbbf24;
        --red: #fb7185;
        --blue: #60a5fa;
      }
      body {
        font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        background: var(--bg);
        color: var(--text);
        line-height: 1.55;
        overflow-wrap: break-word;
      }
      .shell {
        width: 100%;
        max-width: 1120px;
        margin: 0 auto;
        padding: 1.5rem 1.25rem 3.5rem;
        min-width: 0;
      }
      header, main, section, footer, .card, .grid, .stat, .panel, .kv, .row, .actions {
        min-width: 0;
        max-width: 100%;
      }
      .hero {
        border: 1px solid var(--border);
        background: linear-gradient(160deg, #131c2f 0%, #0d1424 100%);
        border-radius: 14px;
        padding: 1.4rem;
        margin-bottom: 1.25rem;
      }
      .eyebrow {
        display: inline-block;
        padding: 0.22rem 0.65rem;
        border-radius: 999px;
        border: 1px solid rgba(245, 196, 81, 0.55);
        background: var(--gold-soft);
        color: var(--gold);
        font-size: 0.78rem;
        font-weight: 600;
        margin-bottom: 0.75rem;
        max-width: 100%;
      }
      h1 {
        margin: 0 0 0.5rem;
        font-size: clamp(1.45rem, 3.8vw, 2.05rem);
        color: #f8fafc;
        letter-spacing: -0.015em;
        overflow-wrap: break-word;
      }
      h2 {
        margin: 0 0 0.6rem;
        font-size: 1.12rem;
        color: var(--gold);
        overflow-wrap: break-word;
      }
      .lead {
        margin: 0;
        color: #cbd5e1;
        font-size: 0.96rem;
      }
      .stat-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(min(100%, 155px), 1fr));
        gap: 0.75rem;
        margin-top: 1.1rem;
      }
      .stat {
        background: rgba(11, 16, 27, 0.75);
        border: 1px solid var(--border);
        border-radius: 10px;
        padding: 0.75rem 0.85rem;
      }
      .stat-label {
        font-size: 0.72rem;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        color: var(--muted);
      }
      .stat-value {
        font-size: 1.15rem;
        font-weight: 700;
        color: #f8fafc;
        margin-top: 0.15rem;
        font-variant-numeric: tabular-nums;
      }
      .card {
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 1.25rem;
        margin-bottom: 1.15rem;
      }
      .card-head {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 0.6rem;
        margin-bottom: 0.85rem;
      }
      .card-head h2 { margin: 0; }
      .subtext {
        color: var(--muted);
        font-size: 0.88rem;
        margin: 0 0 0.85rem;
      }
      .actions {
        display: flex;
        flex-wrap: wrap;
        gap: 0.6rem;
        align-items: center;
      }
      button, .btn-link {
        appearance: none;
        border: 1px solid rgba(245, 196, 81, 0.55);
        background: var(--gold);
        color: #0b101b;
        font-weight: 700;
        font-size: 0.86rem;
        padding: 0.56rem 0.95rem;
        border-radius: 8px;
        cursor: pointer;
        text-decoration: none;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        max-width: 100%;
        line-height: 1.25;
      }
      button:hover, .btn-link:hover { filter: brightness(1.06); }
      button:disabled { opacity: 0.55; cursor: not-allowed; }
      .btn-secondary {
        background: var(--surface-2);
        color: var(--text);
        border-color: var(--border);
      }
      .btn-danger {
        background: rgba(251, 113, 133, 0.16);
        color: #fecdd3;
        border-color: rgba(251, 113, 133, 0.55);
      }
      .form-row {
        display: grid;
        grid-template-columns: minmax(min(100%, 240px), 1fr) auto;
        gap: 0.6rem;
        align-items: stretch;
      }
      .form-grid-3 {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(min(100%, 210px), 1fr));
        gap: 0.65rem;
        margin-bottom: 0.75rem;
      }
      label {
        display: block;
        font-size: 0.78rem;
        color: var(--muted);
        margin-bottom: 0.28rem;
      }
      input, select {
        width: 100%;
        max-width: 100%;
        min-width: 0;
        background: #0b101b;
        color: var(--text);
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 0.56rem 0.75rem;
        font-size: 0.9rem;
      }
      input:focus, select:focus {
        outline: 2px solid rgba(245, 196, 81, 0.5);
        border-color: var(--gold);
      }
      .mono, code {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.82rem;
        overflow-wrap: anywhere;
        word-break: break-word;
      }
      code {
        background: #0b101b;
        border: 1px solid #1f2c46;
        border-radius: 5px;
        padding: 0.1rem 0.35rem;
      }
      pre {
        margin: 0.75rem 0 0;
        background: #0a0f1a;
        border: 1px solid #1e2b45;
        border-radius: 8px;
        padding: 0.85rem;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.78rem;
        line-height: 1.45;
        color: #cbd5e1;
        max-width: 100%;
        white-space: pre-wrap;
        overflow-wrap: anywhere;
        word-break: break-word;
      }
      .badge {
        display: inline-block;
        padding: 0.16rem 0.52rem;
        border-radius: 999px;
        font-size: 0.74rem;
        font-weight: 700;
        white-space: nowrap;
        border: 1px solid transparent;
      }
      .b-pass { background: rgba(52, 211, 153, 0.14); color: var(--green); border-color: rgba(52, 211, 153, 0.45); }
      .b-warn { background: rgba(251, 191, 36, 0.14); color: var(--amber); border-color: rgba(251, 191, 36, 0.45); }
      .b-fail { background: rgba(251, 113, 133, 0.16); color: var(--red); border-color: rgba(251, 113, 133, 0.45); }
      .b-info { background: rgba(96, 165, 250, 0.14); color: var(--blue); border-color: rgba(96, 165, 250, 0.45); }
      .table-wrap {
        width: 100%;
        max-width: 100%;
        overflow-x: auto;
        -webkit-overflow-scrolling: touch;
      }
      table.responsive-table {
        width: 100%;
        border-collapse: collapse;
        font-size: 0.86rem;
      }
      table.responsive-table th,
      table.responsive-table td {
        text-align: left;
        padding: 0.68rem 0.65rem;
        border-bottom: 1px solid #1e2b45;
        vertical-align: top;
        min-width: 0;
        overflow-wrap: break-word;
      }
      table.responsive-table th {
        color: var(--muted);
        font-size: 0.74rem;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        font-weight: 700;
      }
      .stack-cell { display: flex; flex-direction: column; gap: 0.25rem; min-width: 0; }
      .badge-row { display: flex; flex-wrap: wrap; gap: 0.3rem; align-items: center; }
      .kv {
        display: grid;
        grid-template-columns: repeat(2, minmax(min(100%, 240px), 1fr));
        gap: 0.65rem;
        margin-top: 0.75rem;
      }
      .kv-item {
        background: #0d1424;
        border: 1px solid #1e2b45;
        border-radius: 8px;
        padding: 0.65rem 0.75rem;
        min-width: 0;
      }
      .kv-k { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
      .kv-v { font-size: 0.88rem; margin-top: 0.2rem; color: #f8fafc; overflow-wrap: anywhere; }
      .status-banner {
        margin-top: 0.75rem;
        padding: 0.65rem 0.8rem;
        border-radius: 8px;
        border: 1px solid var(--border);
        background: #0d1424;
        font-size: 0.85rem;
      }
      .hidden { display: none !important; }
      a { color: var(--gold); overflow-wrap: anywhere; }
      footer {
        margin-top: 1.5rem;
        padding-top: 1rem;
        border-top: 1px solid #1e2b45;
        color: var(--muted);
        font-size: 0.82rem;
      }
      @media (max-width: 760px) {
        .shell { padding: 1rem 0.8rem 2.5rem; }
        .hero, .card { padding: 1rem 0.9rem; }
        .form-row { grid-template-columns: 1fr; }
        .kv { grid-template-columns: 1fr; }
        table.responsive-table thead { display: none; }
        table.responsive-table,
        table.responsive-table tbody,
        table.responsive-table tr,
        table.responsive-table td { display: block; width: 100%; }
        table.responsive-table tr {
          background: #0d1424;
          border: 1px solid #1f2d47;
          border-radius: 10px;
          padding: 0.55rem 0.75rem;
          margin-bottom: 0.75rem;
        }
        table.responsive-table td {
          border-bottom: 1px solid #19243a;
          padding: 0.45rem 0;
        }
        table.responsive-table td:last-child { border-bottom: none; }
        table.responsive-table td::before {
          content: attr(data-label);
          display: block;
          font-size: 0.7rem;
          text-transform: uppercase;
          letter-spacing: 0.05em;
          color: var(--muted);
          margin-bottom: 0.2rem;
          font-weight: 700;
        }
      }
    </style>
    </head>
    <body>
      <div class="shell">
        <header class="hero">
          <div class="eyebrow">Elixir 1.18 + Erlang/OTP 27 | Zero Hex Deps | Zero Credentials</div>
          <h1>PBA TLS Watchtower v#{PbaTlsWatchtower.version()}</h1>
          <p class="lead">Isolated OTP supervision for public edge TLS, X.509 certificate expiry, and NIST PQC hybrid key exchange (<code>X25519MLKEM768</code>). Each monitored domain runs in its own <code>TargetWorker</code> GenServer under <code>DynamicSupervisor</code> with ETS read-concurrency snapshots and CycloneDX 1.6 CBOM export.</p>
          <div class="stat-grid" aria-label="BEAM runtime telemetry">
            <div class="stat"><div class="stat-label">OTP Workers</div><div class="stat-value" id="stat-workers">...</div></div>
            <div class="stat"><div class="stat-label">PQC Hybrid Ready</div><div class="stat-value" id="stat-pqc">...</div></div>
            <div class="stat"><div class="stat-label">BEAM Processes</div><div class="stat-value" id="stat-procs">...</div></div>
            <div class="stat"><div class="stat-label">BEAM Memory</div><div class="stat-value" id="stat-mem">...</div></div>
            <div class="stat"><div class="stat-label">OTP Release</div><div class="stat-value" id="stat-otp">...</div></div>
          </div>
        </header>

        <main>
          <section class="card" aria-labelledby="fleet-heading">
            <div class="card-head">
              <h2 id="fleet-heading">Supervised TLS Target Fleet (ETS Snapshot)</h2>
              <div class="actions">
                <button type="button" class="btn-secondary" id="btn-refresh">Refresh Fleet</button>
                <a class="btn-link" id="link-cbom-download" href="#{escaped_base}/api/cbom?download=1">Download CycloneDX 1.6 CBOM</a>
              </div>
            </div>
            <p class="subtext">Each row is owned by one isolated BEAM process registered in <code>WatchRegistry</code>. Synthetic fixtures are explicitly labeled offline.</p>
            <div class="table-wrap">
              <table class="responsive-table" id="fleet-table">
                <thead>
                  <tr>
                    <th>Target</th>
                    <th>CNSA 2.0 Grade</th>
                    <th>TLS &amp; Key Exchange</th>
                    <th>Certificate &amp; Expiry</th>
                    <th>OTP Worker PID</th>
                    <th>Observation Receipt</th>
                  </tr>
                </thead>
                <tbody id="fleet-tbody">
                  <tr><td colspan="6" data-label="Status">Loading ETS observations...</td></tr>
                </tbody>
              </table>
            </div>
          </section>

          <section class="card" aria-labelledby="fault-heading">
            <div class="card-head">
              <h2 id="fault-heading">Live OTP Fault-Isolation Proof (DynamicSupervisor)</h2>
              <div class="actions">
                <button type="button" class="btn-danger" id="btn-fault-proof">Simulate Synthetic Worker Crash</button>
              </div>
            </div>
            <p class="subtext">Sends <code>Process.exit(pid, :simulated_fault)</code> to the offline synthetic target worker ONLY. <code>DynamicSupervisor</code> respawns that single worker in milliseconds, increments its ETS restart count, and proves every live sibling worker kept its exact original BEAM PID.</p>
            <div id="fault-output" class="hidden">
              <div class="kv" id="fault-kv"></div>
              <div class="table-wrap" style="margin-top:0.75rem;">
                <table class="responsive-table" id="fault-siblings-table">
                  <thead>
                    <tr>
                      <th>Sibling Target</th>
                      <th>PID Before Crash</th>
                      <th>PID After Crash</th>
                      <th>Isolation Proof</th>
                    </tr>
                  </thead>
                  <tbody id="fault-siblings-tbody"></tbody>
                </table>
              </div>
            </div>
            <div id="fault-status" class="status-banner hidden"></div>
          </section>

          <section class="card" aria-labelledby="inspect-heading">
            <h2 id="inspect-heading">On-Demand Single-Domain TLS &amp; PQC Inspect</h2>
            <p class="subtext">Strict SSRF-pinned public DNS only (port 443 locked; loopback, RFC 1918, link-local, CGNAT, and non-global IPv6 fail closed before TCP connect). Rate-limited per client IP.</p>
            <form id="inspect-form" class="form-row">
              <div>
                <label for="inspect-host">Public Domain Hostname (Port 443)</label>
                <input id="inspect-host" name="host" type="text" placeholder="example.com" autocomplete="off" spellcheck="false" maxlength="253" required>
              </div>
              <div style="display:flex;align-items:flex-end;">
                <button type="submit" id="btn-inspect" style="width:100%;">Inspect TLS &amp; PQC</button>
              </div>
            </form>
            <div id="inspect-status" class="status-banner hidden"></div>
            <div id="inspect-result" class="hidden">
              <div class="kv" id="inspect-kv"></div>
              <pre id="inspect-findings"></pre>
            </div>
          </section>

          <section class="card" aria-labelledby="alert-heading">
            <h2 id="alert-heading">Dry-Run Alert Preview (ntfy / Slack / JSON) &amp; CBOM Inspector</h2>
            <p class="subtext">Generates zero-credential, metadata-only alert payloads in strict dry-run mode (zero outbound webhooks sent). Optional webhook URLs are verified against SSRF rules.</p>
            <form id="alert-form">
              <div class="form-grid-3">
                <div>
                  <label for="alert-target">Monitored Target</label>
                  <select id="alert-target"></select>
                </div>
                <div>
                  <label for="alert-format">Sink Format</label>
                  <select id="alert-format">
                    <option value="ntfy">ntfy (JSON)</option>
                    <option value="slack">Slack Block Kit</option>
                    <option value="json">Generic Alert JSON</option>
                  </select>
                </div>
                <div>
                  <label for="alert-webhook">Optional Webhook URL (SSRF Checked)</label>
                  <input id="alert-webhook" type="url" placeholder="https://ntfy.sh/pba-tls-alerts" maxlength="512">
                </div>
              </div>
              <div class="actions">
                <button type="submit" id="btn-alert-preview">Generate Dry-Run Alert</button>
                <button type="button" class="btn-secondary" id="btn-cbom-preview">Preview CycloneDX 1.6 CBOM</button>
              </div>
            </form>
            <div id="alert-status" class="status-banner hidden"></div>
            <pre id="alert-json" class="hidden"></pre>
          </section>
        </main>

        <footer>
          Purpose Built Automation LLC | Apache-2.0 Elixir/OTP Reference Tool | Pairs with <a href="/downloads/pba-cbom-diff-v0.1.0/">PBA CBOM-Diff</a> and <a href="/pqc-workbench/">PBA PQC Workbench</a>. Advisory and enterprise edge PQC remediation engagements are custom-scoped after formal discovery and requirements gathering.
        </footer>
      </div>

      <script nonce="#{nonce}">
      (function () {
        const CFG = #{config_json};
        const BASE = CFG.basePath || "";
        const apiUrl = (path) => BASE + path;

        const el = (tag, cls, text) => {
          const node = document.createElement(tag);
          if (cls) node.className = cls;
          if (text !== undefined && text !== null) node.textContent = String(text);
          return node;
        };

        const badge = (text, tone) => el("span", "badge b-" + tone, text);

        const gradeTone = (g) => {
          if (g === "A") return "pass";
          if (g === "B") return "info";
          if (g === "C") return "warn";
          return "fail";
        };

        const expiryTone = (status) => {
          if (status === "ok") return "pass";
          if (status === "warning") return "warn";
          return "fail";
        };

        const setBanner = (id, msg, isError) => {
          const box = document.getElementById(id);
          box.textContent = msg;
          box.style.borderColor = isError ? "rgba(251, 113, 133, 0.55)" : "rgba(52, 211, 153, 0.45)";
          box.classList.remove("hidden");
        };

        const addKv = (container, key, val, mono) => {
          const item = el("div", "kv-item");
          item.appendChild(el("div", "kv-k", key));
          item.appendChild(el("div", mono ? "kv-v mono" : "kv-v", val));
          container.appendChild(item);
        };

        async function loadFleet() {
          try {
            const resp = await fetch(apiUrl("/api/targets"), { headers: { "Accept": "application/json" } });
            if (!resp.ok) throw new Error("HTTP " + resp.status);
            const data = await resp.json();

            const targets = data.targets || [];
            const vm = data.beam || {};
            const pqcCount = targets.filter((t) => t.pqc_hybrid).length;

            document.getElementById("stat-workers").textContent = String(vm.worker_count ?? targets.length);
            document.getElementById("stat-pqc").textContent = pqcCount + " / " + targets.length;
            document.getElementById("stat-procs").textContent = String(vm.process_count ?? "n/a");
            document.getElementById("stat-mem").textContent = (vm.memory_mb ?? "n/a") + " MB";
            document.getElementById("stat-otp").textContent = "OTP " + (vm.otp_release || "27");

            const tbody = document.getElementById("fleet-tbody");
            tbody.replaceChildren();

            const select = document.getElementById("alert-target");
            const prevVal = select.value;
            select.replaceChildren();

            if (targets.length === 0) {
              const tr = document.createElement("tr");
              const td = el("td", "", "No supervised targets active.");
              td.colSpan = 6;
              td.dataset.label = "Status";
              tr.appendChild(td);
              tbody.appendChild(tr);
              return;
            }

            for (const t of targets) {
              const opt = document.createElement("option");
              opt.value = t.target_id;
              opt.textContent = t.target_id + (t.synthetic ? " [Demo]" : "");
              select.appendChild(opt);

              const tr = document.createElement("tr");
              const cert = t.cert || {};

              // Col 1: Target
              const td1 = document.createElement("td");
              td1.dataset.label = "Target";
              const c1 = el("div", "stack-cell");
              c1.appendChild(el("strong", "mono", t.target_id));
              const b1 = el("div", "badge-row");
              if (t.synthetic) {
                b1.appendChild(badge("Synthetic Fixture", "warn"));
              } else {
                b1.appendChild(badge("Live Public Edge", "info"));
              }
              if (t.resolved_ip) b1.appendChild(el("span", "mono", t.resolved_ip));
              c1.appendChild(b1);
              td1.appendChild(c1);
              tr.appendChild(td1);

              // Col 2: Grade
              const td2 = document.createElement("td");
              td2.dataset.label = "CNSA 2.0 Grade";
              const c2 = el("div", "stack-cell");
              const b2 = el("div", "badge-row");
              b2.appendChild(badge("Grade " + (t.grade || "?"), gradeTone(t.grade)));
              if (t.pqc_hybrid) {
                b2.appendChild(badge("PQC Hybrid", "pass"));
              } else {
                b2.appendChild(badge("Classical Only", "warn"));
              }
              c2.appendChild(b2);
              c2.appendChild(el("span", "", (t.cnsa20_status || t.status || "initializing") + " (" + (t.score ?? 0) + "/100)"));
              td2.appendChild(c2);
              tr.appendChild(td2);

              // Col 3: TLS & KEX
              const td3 = document.createElement("td");
              td3.dataset.label = "TLS & Key Exchange";
              const c3 = el("div", "stack-cell");
              c3.appendChild(el("span", "mono", (t.tls_version || "pending") + " | " + (t.key_exchange_group || "pending")));
              c3.appendChild(el("span", "mono", t.cipher_suite || "waiting for poll"));
              td3.appendChild(c3);
              tr.appendChild(td3);

              // Col 4: Cert & Expiry
              const td4 = document.createElement("td");
              td4.dataset.label = "Certificate & Expiry";
              const c4 = el("div", "stack-cell");
              if (cert.subject_cn) {
                const days = cert.days_remaining;
                const dLabel = days <= 0 ? ("Expired " + Math.abs(days) + "d ago") : (days + "d left");
                const b4 = el("div", "badge-row");
                b4.appendChild(badge(dLabel, expiryTone(cert.expiry_status)));
                b4.appendChild(el("span", "mono", cert.key_label || ""));
                c4.appendChild(b4);
                c4.appendChild(el("span", "", (cert.issuer_cn || "unknown CA") + " | " + (cert.signature_algorithm || "")));
              } else {
                c4.appendChild(el("span", "", t.error_reason || "Polling..."));
              }
              td4.appendChild(c4);
              tr.appendChild(td4);

              // Col 5: Worker PID
              const td5 = document.createElement("td");
              td5.dataset.label = "OTP Worker PID";
              const c5 = el("div", "stack-cell");
              c5.appendChild(el("span", "mono", t.worker_pid || "n/a"));
              c5.appendChild(el("span", "", "Restarts: " + (t.restart_count ?? 0)));
              td5.appendChild(c5);
              tr.appendChild(td5);

              // Col 6: Receipt
              const td6 = document.createElement("td");
              td6.dataset.label = "Observation Receipt";
              const rc = t.observation_receipt_sha256 || "pending";
              td6.appendChild(el("span", "mono", rc.slice(0, 24) + (rc.length > 24 ? "..." : "")));
              tr.appendChild(td6);

              tbody.appendChild(tr);
            }

            if (prevVal && Array.from(select.options).some((o) => o.value === prevVal)) {
              select.value = prevVal;
            } else {
              const syn = Array.from(select.options).find((o) => o.value.startsWith("synthetic://"));
              if (syn) select.value = syn.value;
            }
          } catch (err) {
            setBanner("fault-status", "Failed to load fleet telemetry: " + err.message, true);
          }
        }

        document.getElementById("btn-refresh").addEventListener("click", loadFleet);

        document.getElementById("btn-fault-proof").addEventListener("click", async () => {
          const btn = document.getElementById("btn-fault-proof");
          btn.disabled = true;
          try {
            const resp = await fetch(apiUrl("/api/fault-test"), {
              method: "POST",
              headers: { "Content-Type": "application/json", "Accept": "application/json" },
              body: JSON.stringify({ target_id: "synthetic://expired-rsa1024-demo" })
            });
            const data = await resp.json();
            if (!resp.ok) {
              setBanner("fault-status", "Fault test blocked (" + resp.status + "): " + (data.error || "failed"), true);
              return;
            }
            const kv = document.getElementById("fault-kv");
            kv.replaceChildren();
            addKv(kv, "Crashed Target", data.target_id, true);
            addKv(kv, "PID Transition", data.old_pid + " -> " + data.new_pid, true);
            addKv(kv, "Supervisor Recovery", data.recovery_latency_ms + " ms (restarts: " + data.restart_count + ")", false);
            addKv(kv, "Receipt SHA-256", data.receipt_sha256, true);

            const stbody = document.getElementById("fault-siblings-tbody");
            stbody.replaceChildren();
            for (const s of (data.sibling_pids || [])) {
              const tr = document.createElement("tr");
              const c1 = el("td", "mono", s.target_id); c1.dataset.label = "Sibling Target";
              const c2 = el("td", "mono", s.pid_before); c2.dataset.label = "PID Before Crash";
              const c3 = el("td", "mono", s.pid_after); c3.dataset.label = "PID After Crash";
              const c4 = document.createElement("td"); c4.dataset.label = "Isolation Proof";
              c4.appendChild(badge(s.unchanged ? "100% Unchanged" : "Changed", s.unchanged ? "pass" : "fail"));
              tr.append(c1, c2, c3, c4);
              stbody.appendChild(tr);
            }
            document.getElementById("fault-output").classList.remove("hidden");
            setBanner("fault-status", "OTP DynamicSupervisor respawned synthetic worker in " + data.recovery_latency_ms + " ms. All " + data.sibling_count + " sibling PIDs remained 100% unchanged.", false);
            await loadFleet();
          } catch (err) {
            setBanner("fault-status", "Fault proof request failed: " + err.message, true);
          } finally {
            btn.disabled = false;
          }
        });

        document.getElementById("inspect-form").addEventListener("submit", async (e) => {
          e.preventDefault();
          const host = document.getElementById("inspect-host").value.trim();
          const btn = document.getElementById("btn-inspect");
          btn.disabled = true;
          setBanner("inspect-status", "Probing " + host + " via SSRF-pinned TCP/TLS socket...", false);
          try {
            const resp = await fetch(apiUrl("/api/inspect"), {
              method: "POST",
              headers: { "Content-Type": "application/json", "Accept": "application/json" },
              body: JSON.stringify({ host })
            });
            const data = await resp.json();
            if (!resp.ok) {
              document.getElementById("inspect-result").classList.add("hidden");
              setBanner("inspect-status", "Blocked or failed (" + resp.status + "): " + (data.error || "error"), true);
              return;
            }
            const obs = data.observation;
            const cert = obs.cert || {};
            const kv = document.getElementById("inspect-kv");
            kv.replaceChildren();
            addKv(kv, "Target & Pinned IP", obs.target_id + " (" + obs.resolved_ip + ")", true);
            addKv(kv, "CNSA 2.0 Grade", "Grade " + obs.grade + " (" + obs.score + "/100, " + obs.cnsa20_status + ")", false);
            addKv(kv, "TLS & Key Exchange", obs.tls_version + " | " + obs.key_exchange_group + (obs.pqc_hybrid ? " (PQC Hybrid)" : " (Classical)"), true);
            addKv(kv, "Cert Key & Expiry", (cert.key_label || "") + " | " + (cert.days_remaining ?? "?") + "d remaining | " + (cert.signature_algorithm || ""), false);
            addKv(kv, "Issuer & Subject CN", (cert.issuer_cn || "") + " -> " + (cert.subject_cn || ""), false);
            addKv(kv, "Observation Receipt SHA-256", obs.observation_receipt_sha256, true);

            document.getElementById("inspect-findings").textContent = JSON.stringify(obs.findings || [], null, 2);
            document.getElementById("inspect-result").classList.remove("hidden");
            setBanner("inspect-status", "Inspection completed in " + obs.latency_ms + " ms.", false);
          } catch (err) {
            setBanner("inspect-status", "Inspection request failed: " + err.message, true);
          } finally {
            btn.disabled = false;
          }
        });

        document.getElementById("alert-form").addEventListener("submit", async (e) => {
          e.preventDefault();
          const target_id = document.getElementById("alert-target").value;
          const format = document.getElementById("alert-format").value;
          const webhook_url = document.getElementById("alert-webhook").value.trim();
          try {
            const resp = await fetch(apiUrl("/api/alert-preview"), {
              method: "POST",
              headers: { "Content-Type": "application/json", "Accept": "application/json" },
              body: JSON.stringify({ target_id, format, webhook_url: webhook_url || null })
            });
            const data = await resp.json();
            if (!resp.ok) {
              document.getElementById("alert-json").classList.add("hidden");
              setBanner("alert-status", "Alert preview rejected (" + resp.status + "): " + (data.error || "error"), true);
              return;
            }
            const pre = document.getElementById("alert-json");
            pre.textContent = JSON.stringify(data, null, 2);
            pre.classList.remove("hidden");
            setBanner("alert-status", "Dry-run " + format + " payload ready (outbound_sent: false, SHA-256: " + data.payload_sha256.slice(0, 16) + "...).", false);
          } catch (err) {
            setBanner("alert-status", "Alert preview failed: " + err.message, true);
          }
        });

        document.getElementById("btn-cbom-preview").addEventListener("click", async () => {
          try {
            const resp = await fetch(apiUrl("/api/cbom"), { headers: { "Accept": "application/json" } });
            const data = await resp.json();
            const pre = document.getElementById("alert-json");
            pre.textContent = JSON.stringify(data, null, 2);
            pre.classList.remove("hidden");
            setBanner("alert-status", "Loaded CycloneDX " + data.specVersion + " CBOM with " + (data.components || []).length + " cryptographic assets.", false);
          } catch (err) {
            setBanner("alert-status", "CBOM preview failed: " + err.message, true);
          }
        });

        if (!CFG.demoFaultProbe) {
          document.getElementById("btn-fault-proof").disabled = true;
        }
        loadFleet();
      })();
      </script>
    </body>
    </html>
    """
  end

  defp render_umami_tag("", _id, _nonce), do: ""
  defp render_umami_tag(_url, "", _nonce), do: ""

  defp render_umami_tag(script_url, website_id, nonce) do
    case URI.parse(script_url) do
      %URI{scheme: "https", host: host} when is_binary(host) and host != "" ->
        host_url = "https://" <> host

        ~s(<script defer nonce="#{html_escape(nonce)}" src="#{html_escape(script_url)}" data-website-id="#{html_escape(website_id)}" data-host-url="#{html_escape(host_url)}" data-domains="purposebuiltautomation.com" data-do-not-track="true"></script>\n)

      _ ->
        ""
    end
  end

  defp escape_script_json(json) do
    json
    |> String.replace("<", "\\u003c")
    |> String.replace(">", "\\u003e")
    |> String.replace("&", "\\u0026")
  end

  defp html_escape(str) do
    str
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
    |> String.replace("\"", "&quot;")
    |> String.replace("'", "&#39;")
  end
end
