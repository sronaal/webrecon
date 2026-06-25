import os
from datetime import datetime

from jinja2 import Template

from lib.utils.helpers import ensure_dir, safe_filename


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>WebRecon - {{ target }}</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
         background: #0f172a; color: #e2e8f0; padding: 20px; }
  .container { max-width: 1200px; margin: 0 auto; }
  h1 { color: #38bdf8; font-size: 1.8em; margin-bottom: 5px; }
  h2 { color: #facc15; margin: 25px 0 15px; padding-bottom: 8px; border-bottom: 2px solid #334155; }
  h3 { color: #94a3b8; margin: 15px 0 8px; }
  .meta { color: #64748b; font-size: 0.9em; margin-bottom: 20px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin: 15px 0; }
  .card { background: #1e293b; border-radius: 8px; padding: 18px; border: 1px solid #334155; }
  .card .num { font-size: 2em; font-weight: bold; color: #38bdf8; }
  .card .label { color: #94a3b8; font-size: 0.85em; margin-top: 5px; }
  .sev-critical { color: #ef4444; }
  .sev-high { color: #f97316; }
  .sev-medium { color: #eab308; }
  .sev-low { color: #22c55e; }
  .sev-info { color: #64748b; }
  .tag { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.8em;
         font-weight: bold; margin: 2px; }
  .tag-wp { background: #21759b; }
  .tag-php { background: #777bb3; }
  table { width: 100%; border-collapse: collapse; margin: 10px 0; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #334155; }
  th { background: #1e293b; color: #94a3b8; font-weight: 600; }
  tr:hover td { background: #1e293b; }
  .badge { display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 0.75em;
           font-weight: bold; }
  .badge-critical { background: #ef4444; color: #000; }
  .badge-high { background: #f97316; color: #000; }
  .badge-medium { background: #eab308; color: #000; }
  .badge-low { background: #22c55e; color: #000; }
  .tab-bar { display: flex; gap: 2px; margin: 20px 0; flex-wrap: wrap; }
  .tab-btn { padding: 10px 20px; background: #1e293b; border: none; color: #94a3b8;
             cursor: pointer; border-radius: 6px 6px 0 0; font-size: 0.9em; }
  .tab-btn.active { background: #334155; color: #38bdf8; font-weight: bold; }
  .tab-content { display: none; }
  .tab-content.active { display: block; }
  a { color: #38bdf8; text-decoration: none; }
  a:hover { text-decoration: underline; }
</style>
</head>
<body>
<div class="container">
  <h1>WebRecon</h1>
  <p style="color:#38bdf8;font-weight:bold">{{ target }}</p>
  <p class="meta">Generado: {{ timestamp }} | Fases ejecutadas: {{ phases | join(', ') }}</p>

  <!-- Summary Cards -->
  <div class="grid">
    <div class="card"><div class="num">{{ summary.passive.subdomains }}</div><div class="label">Subdominios</div></div>
    <div class="card"><div class="num">{{ summary.tech_recon.technologies }}</div><div class="label">Tecnologias</div></div>
    <div class="card"><div class="num">{{ summary.active.open_ports }}</div><div class="label">Puertos abiertos</div></div>
    <div class="card"><div class="num">{{ summary.vuln_scan.total_vulnerabilities }}</div><div class="label">Vulnerabilidades</div></div>
  </div>

  {% if summary.vuln_scan.severity %}
  <div class="grid">
    <div class="card"><div class="num sev-critical">{{ summary.vuln_scan.severity.get('critical', 0) }}</div><div class="label">Criticas</div></div>
    <div class="card"><div class="num sev-high">{{ summary.vuln_scan.severity.get('high', 0) }}</div><div class="label">Altas</div></div>
    <div class="card"><div class="num sev-medium">{{ summary.vuln_scan.severity.get('medium', 0) }}</div><div class="label">Medias</div></div>
    <div class="card"><div class="num sev-low">{{ summary.vuln_scan.severity.get('low', 0) }}</div><div class="label">Bajas</div></div>
  </div>
  {% endif %}

  <!-- Tabs -->
  <div class="tab-bar">
    {% for phase in phases %}<button class="tab-btn {% if loop.first %}active{% endif %}" onclick="showTab('{{ phase }}')">{{ phase | upper }}</button>{% endfor %}
  </div>

  {% if 'passive' in phases %}
  <div id="tab-passive" class="tab-content active">
    <h2>Reconocimiento Pasivo</h2>
    {% if data.passive.subdomains.subdomains %}
    <h3>Subdominios ({{ data.passive.subdomains.subdomains | length }})</h3>
    <table><tr><th>Subdominio</th></tr>
    {% for s in data.passive.subdomains.subdomains %}<tr><td>{{ s }}</td></tr>{% endfor %}
    </table>
    {% endif %}
    {% if data.passive.dns.a or data.passive.dns.mx %}
    <h3>Registros DNS</h3>
    <table><tr><th>Tipo</th><th>Valores</th></tr>
    {% for type, vals in data.passive.dns.items() if vals is mapping or vals is iterable and vals is not string %}
    <tr><td>{{ type }}</td><td>{{ vals | join(', ') }}</td></tr>
    {% endfor %}
    </table>
    {% endif %}
    {% if data.passive.emails.emails %}
    <h3>Emails</h3>
    <table>{% for e in data.passive.emails.emails %}<tr><td>{{ e }}</td></tr>{% endfor %}</table>
    {% endif %}
    {% if data.passive.whois.registrar %}
    <h3>WHOIS</h3>
    <table>
      <tr><td>Registrar</td><td>{{ data.passive.whois.registrar }}</td></tr>
      <tr><td>Creacion</td><td>{{ data.passive.whois.creation_date }}</td></tr>
      <tr><td>Vencimiento</td><td>{{ data.passive.whois.expiration_date }}</td></tr>
    </table>
    {% endif %}
  </div>
  {% endif %}

  {% if 'tech_recon' in phases %}
  <div id="tab-tech_recon" class="tab-content">
    <h2>Tecnologias Detectadas</h2>
    {% if data.tech_recon.technologies %}
    <table><tr><th>Tecnologia</th><th>Version</th><th>Confianza</th></tr>
    {% for t in data.tech_recon.technologies %}
    <tr><td>{{ t.name }}</td><td>{{ t.get('version', '') }}</td><td>{{ t.get('confidence', '') }}</td></tr>
    {% endfor %}
    </table>
    {% else %}
    <p>No se detectaron tecnologias.</p>
    {% endif %}
    {% if data.tech_recon.meta_tags %}
    <h3>Meta Tags</h3>
    <table>{% for k,v in data.tech_recon.meta_tags.items() %}<tr><td>{{ k }}</td><td>{{ v }}</td></tr>{% endfor %}</table>
    {% endif %}
  </div>
  {% endif %}

  {% if 'active' in phases %}
  <div id="tab-active" class="tab-content">
    <h2>Reconocimiento Activo</h2>
    {% if data.active.ports.open_ports %}
    <h3>Puertos Abiertos ({{ data.active.ports.open_ports | length }})</h3>
    <table><tr><th>Puerto</th><th>Protocolo</th><th>Servicio</th><th>Producto</th><th>Version</th></tr>
    {% for p in data.active.ports.open_ports %}
    <tr><td>{{ p.port }}</td><td>{{ p.protocol }}</td><td>{{ p.service }}</td><td>{{ p.get('product', '') }}</td><td>{{ p.get('version', '') }}</td></tr>
    {% endfor %}
    </table>
    {% endif %}
    {% if data.active.directories.directories %}
    <h3>Directorios ({{ data.active.directories.directories | length }})</h3>
    <table>{% for d in data.active.directories.directories %}<tr><td>/{{ d }}</td></tr>{% endfor %}</table>
    {% endif %}
  </div>
  {% endif %}

  {% if 'vuln_scan' in phases %}
  <div id="tab-vuln_scan" class="tab-content">
    <h2>Vulnerabilidades</h2>
    {% if data.vuln_scan.waf.detected %}
    <p>WAF Detectado: <strong>{{ data.vuln_scan.waf.name }}</strong></p>
    {% endif %}
    {% if data.vuln_scan.vulnerabilities %}
    <table><tr><th>Severidad</th><th>Nombre</th><th>CVE</th><th>Herramienta</th></tr>
    {% for v in data.vuln_scan.vulnerabilities %}
    <tr>
      <td><span class="badge badge-{{ v.severity }}">{{ v.severity }}</span></td>
      <td>{{ v.name }}</td>
      <td>{% if v.cve %}<a href="https://cve.mitre.org/cgi-bin/cvename.cgi?name={{ v.cve }}" target="_blank">{{ v.cve }}</a>{% endif %}</td>
      <td>{{ v.get('tool', '') }}</td>
    </tr>
    {% endfor %}
    </table>
    {% endif %}
    {% if data.vuln_scan.exploits %}
    <h3>Exploits Relacionados ({{ data.vuln_scan.exploits | length }})</h3>
    <table><tr><th>EDB-ID</th><th>Titulo</th><th>CVE</th></tr>
    {% for e in data.vuln_scan.exploits %}
    <tr><td>{{ e.get('edb_id', '') }}</td><td>{{ e.get('title', '')[:80] }}</td><td>{{ e.get('cve', '') }}</td></tr>
    {% endfor %}
    </table>
    {% endif %}
  </div>
  {% endif %}
</div>

<script>
function showTab(name) {
  document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  document.querySelector(`.tab-btn[onclick*="'${name}'"]`).classList.add('active');
}
</script>
</body>
</html>"""


class HTMLReport:

    def __init__(self, output_dir: str):
        self.output_dir = output_dir

    def generate(self, target: str, data: dict, phases: list[str]) -> str:
        safe = safe_filename(target)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        dir_path = ensure_dir(os.path.join(self.output_dir, safe))
        filepath = os.path.join(dir_path, "report.html")

        summary = self._build_summary(data)

        template = Template(HTML_TEMPLATE)
        html = template.render(
            target=target,
            timestamp=timestamp,
            phases=phases,
            summary=summary,
            data=data,
        )

        with open(filepath, "w") as f:
            f.write(html)

        return filepath

    def _build_summary(self, data: dict) -> dict:
        summary = {
            "passive": {"subdomains": 0},
            "tech_recon": {"technologies": 0},
            "active": {"open_ports": 0},
            "vuln_scan": {"total_vulnerabilities": 0, "severity": {}},
        }

        if "passive" in data:
            p = data["passive"]
            summary["passive"]["subdomains"] = len(
                p.get("subdomains", {}).get("subdomains", [])
            )
        if "tech_recon" in data:
            summary["tech_recon"]["technologies"] = len(
                data["tech_recon"].get("technologies", [])
            )
        if "active" in data:
            summary["active"]["open_ports"] = data["active"].get("ports", {}).get("total_open", 0)
        if "vuln_scan" in data:
            v = data["vuln_scan"]
            summary["vuln_scan"]["total_vulnerabilities"] = v.get("total_vulnerabilities", 0)
            summary["vuln_scan"]["severity"] = v.get("summary", {})

        return summary
