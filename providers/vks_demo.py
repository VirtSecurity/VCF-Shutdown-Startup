"""3-Tier Fruit Inventory Kubernetes Demo generator & VKS/kubectl orchestrator."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any


DEMO_NAMESPACE = "fruit-inventory"


def normalize_k8s_name(raw: str, default: str = "wld01-nfs-policy") -> str:
    cleaned = "".join(ch.lower() if ch.isalnum() else "-" for ch in str(raw or "")).strip("-")
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    return cleaned or default


def build_vks_cluster_manifest(
    cluster_name: str = "vks-cl01",
    namespace: str = "wld01-vks-ns01",
    storage_class: str = "wld01-nfs-policy",
    k8s_version: str = "v1.33.0---vmware.1-fips-vkr.1",
    cluster_class: str = "builtin-generic-v3.2.0",
    vm_class: str = "best-effort-medium",
    worker_replicas: int = 2,
) -> str:
    sc = normalize_k8s_name(storage_class)
    return f"""apiVersion: cluster.x-k8s.io/v1beta1
kind: Cluster
metadata:
  name: {cluster_name}
  namespace: {namespace}
spec:
  clusterNetwork:
    services:
      cidrBlocks: ["10.96.0.0/16"]
    pods:
      cidrBlocks: ["10.244.0.0/16"]
    serviceDomain: cluster.local
  topology:
    class: {cluster_class}
    version: {k8s_version}
    controlPlane:
      replicas: 1
    workers:
      machineDeployments:
        - class: node-pool
          name: workers-01
          replicas: {worker_replicas}
    variables:
      - name: vmClass
        value: {vm_class}
      - name: storageClass
        value: {sc}
"""


def build_fruit_inventory_manifest(
    app_namespace: str = DEMO_NAMESPACE,
    storage_class: str = "wld01-nfs-policy",
    supervisor_vip: str = "",
    vks_cluster_name: str = "vks-cl01",
) -> str:
    """Return a complete, self-contained 3-tier Kubernetes YAML for the Fruit Inventory demo app."""
    sc = normalize_k8s_name(storage_class)
    cluster_label = vks_cluster_name or "vks-cl01"
    sup_label = supervisor_vip or "VKS Supervisor"
    return f"""# ==============================================================================
# 3-Tier Fruit Inventory Demo App for VMware VKS (vSphere Kubernetes Service)
#   Tier 1 (Web):  Nginx frontend + reverse proxy (LoadBalancer -> NSX VPC VIP)
#   Tier 2 (API):  Python REST API (2 replicas, ClusterIP -> fruit-api:5000)
#   Tier 3 (Data): PostgreSQL 16 + PersistentVolumeClaim ({sc})
# ==============================================================================
apiVersion: v1
kind: Namespace
metadata:
  name: {app_namespace}
  labels:
    app.kubernetes.io/part-of: fruit-inventory-demo
    pod-security.kubernetes.io/enforce: baseline
---
apiVersion: v1
kind: Secret
metadata:
  name: fruit-db-secret
  namespace: {app_namespace}
type: Opaque
stringData:
  POSTGRES_DB: fruitdb
  POSTGRES_USER: fruitapp
  POSTGRES_PASSWORD: FruitDemoPassword123!
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: fruit-db-pvc
  namespace: {app_namespace}
  labels:
    app: fruit-db
    tier: database
spec:
  accessModes:
    - ReadWriteOnce
  storageClassName: {sc}
  resources:
    requests:
      storage: 1Gi
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: fruit-db
  namespace: {app_namespace}
  labels:
    app: fruit-db
    tier: database
spec:
  replicas: 1
  strategy:
    type: Recreate
  selector:
    matchLabels:
      app: fruit-db
  template:
    metadata:
      labels:
        app: fruit-db
        tier: database
    spec:
      containers:
        - name: postgres
          image: postgres:16-alpine
          ports:
            - containerPort: 5432
              name: postgres
          envFrom:
            - secretRef:
                name: fruit-db-secret
          env:
            - name: PGDATA
              value: /var/lib/postgresql/data/pgdata
          volumeMounts:
            - name: fruit-db-data
              mountPath: /var/lib/postgresql/data
          readinessProbe:
            exec:
              command: ["pg_isready", "-U", "fruitapp", "-d", "fruitdb"]
            initialDelaySeconds: 5
            periodSeconds: 5
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 512Mi
      volumes:
        - name: fruit-db-data
          persistentVolumeClaim:
            claimName: fruit-db-pvc
---
apiVersion: v1
kind: Service
metadata:
  name: fruit-db
  namespace: {app_namespace}
  labels:
    app: fruit-db
    tier: database
spec:
  type: ClusterIP
  selector:
    app: fruit-db
  ports:
    - name: postgres
      port: 5432
      targetPort: 5432
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: fruit-api-code
  namespace: {app_namespace}
data:
  app.py: |
    import json
    import os
    import socket
    import time
    from http import HTTPStatus
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlparse
    import psycopg2
    import psycopg2.extras

    DB_HOST = os.environ.get("DB_HOST", "fruit-db")
    DB_NAME = os.environ.get("POSTGRES_DB", "fruitdb")
    DB_USER = os.environ.get("POSTGRES_USER", "fruitapp")
    DB_PASS = os.environ.get("POSTGRES_PASSWORD", "FruitDemoPassword123!")
    POD_NAME = socket.gethostname()
    CLUSTER_NAME = os.environ.get("VKS_CLUSTER_NAME", "{cluster_label}")
    SUPERVISOR_VIP = os.environ.get("SUPERVISOR_VIP", "{sup_label}")
    STORAGE_CLASS = os.environ.get("STORAGE_CLASS", "{sc}")

    def get_conn():
        return psycopg2.connect(host=DB_HOST, dbname=DB_NAME, user=DB_USER, password=DB_PASS, connect_timeout=5)

    def init_db():
        for _ in range(30):
            try:
                with get_conn() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            \"\"\"
                            CREATE TABLE IF NOT EXISTS fruits (
                                id SERIAL PRIMARY KEY,
                                name VARCHAR(80) NOT NULL UNIQUE,
                                category VARCHAR(60) NOT NULL DEFAULT 'Fresh',
                                quantity INTEGER NOT NULL DEFAULT 0,
                                unit_price NUMERIC(8,2) NOT NULL DEFAULT 1.00,
                                bin_location VARCHAR(40) NOT NULL DEFAULT 'A-01',
                                updated_at TIMESTAMP NOT NULL DEFAULT NOW()
                            )
                            \"\"\"
                        )
                        cur.execute("SELECT COUNT(*) FROM fruits")
                        if cur.fetchone()[0] == 0:
                            seed = [
                                ("Honeycrisp Apples", "Orchard", 145, 2.49, "A-01"),
                                ("Cavendish Bananas", "Tropical", 220, 0.79, "A-02"),
                                ("Navel Oranges", "Citrus", 180, 1.39, "B-01"),
                                ("Organic Strawberries", "Berries", 64, 4.99, "C-01"),
                                ("Ataulfo Mangoes", "Tropical", 92, 1.99, "A-04"),
                                ("Wild Blueberries", "Berries", 58, 5.49, "C-02"),
                                ("Golden Pineapples", "Tropical", 40, 3.99, "B-03"),
                            ]
                            cur.executemany(
                                "INSERT INTO fruits (name, category, quantity, unit_price, bin_location) VALUES (%s, %s, %s, %s, %s)",
                                seed,
                            )
                    conn.commit()
                return
            except Exception as exc:
                print(f"Waiting for PostgreSQL ({{DB_HOST}}): {{exc}}", flush=True)
                time.sleep(2)
        raise RuntimeError("Could not initialize PostgreSQL database.")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send(self, code, payload):
            raw = json.dumps(payload, default=str).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{{}}"
            return json.loads(raw.decode("utf-8"))

        def do_GET(self):
            path = urlparse(self.path).path
            if path == "/api/health":
                try:
                    with get_conn() as conn:
                        with conn.cursor() as cur:
                            cur.execute("SELECT COUNT(*) FROM fruits")
                            cnt = cur.fetchone()[0]
                    self._send(HTTPStatus.OK, {{
                        "ok": True,
                        "api_pod": POD_NAME,
                        "db_host": DB_HOST,
                        "fruit_count": cnt,
                        "vks_cluster": CLUSTER_NAME,
                        "supervisor_vip": SUPERVISOR_VIP,
                        "storage_class": STORAGE_CLASS,
                    }})
                except Exception as exc:
                    self._send(HTTPStatus.SERVICE_UNAVAILABLE, {{"ok": False, "error": str(exc), "api_pod": POD_NAME}})
                return

            if path == "/api/fruits":
                try:
                    with get_conn() as conn:
                        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                            cur.execute("SELECT id, name, category, quantity, unit_price::float AS unit_price, bin_location, updated_at FROM fruits ORDER BY id ASC")
                            rows = list(cur.fetchall())
                    self._send(HTTPStatus.OK, {{
                        "ok": True,
                        "api_pod": POD_NAME,
                        "vks_cluster": CLUSTER_NAME,
                        "storage_class": STORAGE_CLASS,
                        "items": rows,
                    }})
                except Exception as exc:
                    self._send(HTTPStatus.INTERNAL_SERVER_ERROR, {{"ok": False, "error": str(exc)}})
                return

            self._send(HTTPStatus.NOT_FOUND, {{"error": f"Unknown endpoint: {{path}}"}})

        def do_POST(self):
            path = urlparse(self.path).path
            if path == "/api/fruits":
                try:
                    body = self._read_json()
                    name = str(body.get("name") or "").strip()
                    category = str(body.get("category") or "Fresh").strip() or "Fresh"
                    quantity = int(body.get("quantity", 0))
                    unit_price = float(body.get("unit_price", 1.0))
                    bin_loc = str(body.get("bin_location") or "A-01").strip() or "A-01"
                    if not name:
                        self._send(HTTPStatus.BAD_REQUEST, {{"error": "Fruit name is required."}})
                        return
                    with get_conn() as conn:
                        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                            cur.execute(
                                \"\"\"
                                INSERT INTO fruits (name, category, quantity, unit_price, bin_location)
                                VALUES (%s, %s, %s, %s, %s)
                                ON CONFLICT (name) DO UPDATE SET
                                    category = EXCLUDED.category,
                                    quantity = EXCLUDED.quantity,
                                    unit_price = EXCLUDED.unit_price,
                                    bin_location = EXCLUDED.bin_location,
                                    updated_at = NOW()
                                RETURNING id, name, category, quantity, unit_price::float AS unit_price, bin_location, updated_at
                                \"\"\",
                                (name, category, quantity, unit_price, bin_loc),
                            )
                            item = dict(cur.fetchone())
                        conn.commit()
                    self._send(HTTPStatus.CREATED, {{"ok": True, "api_pod": POD_NAME, "item": item}})
                except Exception as exc:
                    self._send(HTTPStatus.BAD_REQUEST, {{"error": str(exc)}})
                return

            if path.startswith("/api/fruits/") and path.endswith("/adjust"):
                try:
                    fid = int(path.split("/")[3])
                    body = self._read_json()
                    delta = int(body.get("delta", 0))
                    with get_conn() as conn:
                        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                            cur.execute(
                                "UPDATE fruits SET quantity = GREATEST(0, quantity + %s), updated_at = NOW() WHERE id = %s RETURNING id, name, category, quantity, unit_price::float AS unit_price, bin_location, updated_at",
                                (delta, fid),
                            )
                            row = cur.fetchone()
                        conn.commit()
                    if not row:
                        self._send(HTTPStatus.NOT_FOUND, {{"error": "Fruit not found."}})
                        return
                    self._send(HTTPStatus.OK, {{"ok": True, "api_pod": POD_NAME, "item": dict(row)}})
                except Exception as exc:
                    self._send(HTTPStatus.BAD_REQUEST, {{"error": str(exc)}})
                return

            self._send(HTTPStatus.NOT_FOUND, {{"error": f"Unknown endpoint: {{path}}"}})

        def do_DELETE(self):
            path = urlparse(self.path).path
            if path.startswith("/api/fruits/"):
                try:
                    fid = int(path.split("/")[3])
                    with get_conn() as conn:
                        with conn.cursor() as cur:
                            cur.execute("DELETE FROM fruits WHERE id = %s", (fid,))
                        conn.commit()
                    self._send(HTTPStatus.OK, {{"ok": True, "api_pod": POD_NAME, "deleted_id": fid}})
                except Exception as exc:
                    self._send(HTTPStatus.BAD_REQUEST, {{"error": str(exc)}})
                return
            self._send(HTTPStatus.NOT_FOUND, {{"error": f"Unknown endpoint: {{path}}"}})

    if __name__ == "__main__":
        init_db()
        print(f"Fruit Inventory API listening on :5000 (pod={{POD_NAME}})", flush=True)
        ThreadingHTTPServer(("0.0.0.0", 5000), Handler).serve_forever()
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: fruit-api
  namespace: {app_namespace}
  labels:
    app: fruit-api
    tier: api
spec:
  replicas: 2
  selector:
    matchLabels:
      app: fruit-api
  template:
    metadata:
      labels:
        app: fruit-api
        tier: api
    spec:
      containers:
        - name: api
          image: python:3.12-slim
          command: ["/bin/sh", "-c"]
          args:
            - pip install --no-cache-dir --quiet psycopg2-binary && python /app/app.py
          ports:
            - containerPort: 5000
              name: http
          envFrom:
            - secretRef:
                name: fruit-db-secret
          env:
            - name: DB_HOST
              value: fruit-db
            - name: VKS_CLUSTER_NAME
              value: "{cluster_label}"
            - name: SUPERVISOR_VIP
              value: "{sup_label}"
            - name: STORAGE_CLASS
              value: "{sc}"
          volumeMounts:
            - name: api-code
              mountPath: /app
          readinessProbe:
            httpGet:
              path: /api/health
              port: 5000
            initialDelaySeconds: 15
            periodSeconds: 5
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 384Mi
      volumes:
        - name: api-code
          configMap:
            name: fruit-api-code
---
apiVersion: v1
kind: Service
metadata:
  name: fruit-api
  namespace: {app_namespace}
  labels:
    app: fruit-api
    tier: api
spec:
  type: ClusterIP
  selector:
    app: fruit-api
  ports:
    - name: http
      port: 5000
      targetPort: 5000
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: fruit-web-nginx
  namespace: {app_namespace}
data:
  default.conf: |
    server {{
      listen 80;
      server_name _;
      root /usr/share/nginx/html;
      index index.html;

      location /api/ {{
        proxy_pass http://fruit-api:5000/api/;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
      }}

      location / {{
        try_files $uri $uri/ /index.html;
      }}
    }}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: fruit-web-html
  namespace: {app_namespace}
data:
  index.html: |
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      <title>Fruit Inventory — VCF 9 VKS 3-Tier Demo</title>
      <style>
        :root {{ --bg:#0f172a; --card:#1e293b; --border:#334155; --text:#f8fafc; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --danger:#ef4444; }}
        * {{ box-sizing:border-box; }}
        body {{ margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); padding:24px; }}
        .wrap {{ max-width:1040px; margin:0 auto; }}
        .hdr {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:20px; }}
        .pill {{ display:inline-block; padding:4px 10px; border-radius:999px; font-size:0.78rem; font-weight:600; background:rgba(56,189,248,0.15); color:var(--accent); border:1px solid rgba(56,189,248,0.35); }}
        .pill-ok {{ background:rgba(34,197,94,0.15); color:var(--ok); border-color:rgba(34,197,94,0.35); }}
        .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:12px; margin-bottom:18px; }}
        .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; margin-bottom:16px; }}
        .kpi {{ font-size:1.6rem; font-weight:700; margin-top:4px; }}
        .muted {{ color:var(--muted); font-size:0.84rem; }}
        table {{ width:100%; border-collapse:collapse; }}
        th, td {{ text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); font-size:0.9rem; }}
        th {{ color:var(--muted); font-size:0.78rem; text-transform:uppercase; }}
        input, select {{ background:#0f172a; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:8px 10px; font-size:0.9rem; }}
        button {{ background:var(--accent); color:#0f172a; border:none; border-radius:8px; padding:8px 12px; font-weight:600; cursor:pointer; }}
        button.sm {{ padding:4px 9px; font-size:0.8rem; }}
        button.ghost {{ background:transparent; color:var(--text); border:1px solid var(--border); }}
        button.danger {{ background:transparent; color:var(--danger); border:1px solid rgba(239,68,68,0.45); }}
        .row-form {{ display:grid; grid-template-columns:2fr 1.2fr 0.8fr 0.8fr 0.8fr auto; gap:8px; }}
        @media (max-width:760px) {{ .row-form {{ grid-template-columns:1fr 1fr; }} }}
      </style>
    </head>
    <body>
      <div class="wrap">
        <div class="hdr">
          <div>
            <h1 style="margin:0 0 4px;">🍎 Fruit Inventory — 3-Tier VKS Demo</h1>
            <div class="muted">Tier 1: Nginx Web (LoadBalancer) &rarr; Tier 2: Python API (2 pods) &rarr; Tier 3: PostgreSQL 16 + PersistentVolumeClaim</div>
          </div>
          <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
            <span id="podBadge" class="pill">API Pod: loading...</span>
            <span id="dbBadge" class="pill pill-ok">PostgreSQL: checking...</span>
          </div>
        </div>

        <div class="grid">
          <div class="card" style="margin:0;"><div class="muted">Fruit Varieties</div><div class="kpi" id="kpiTypes">—</div></div>
          <div class="card" style="margin:0;"><div class="muted">Total Units in Stock</div><div class="kpi" id="kpiUnits">—</div></div>
          <div class="card" style="margin:0;"><div class="muted">Inventory Value</div><div class="kpi" id="kpiValue">—</div></div>
          <div class="card" style="margin:0;"><div class="muted">VKS Cluster / Storage</div><div class="kpi" style="font-size:1rem;" id="kpiCluster">—</div></div>
        </div>

        <div class="card">
          <strong style="display:block; margin-bottom:10px;">Add / Update Fruit Item</strong>
          <form id="addForm" class="row-form">
            <input id="fName" placeholder="Fruit Name (e.g. Fuji Apples)" required />
            <select id="fCat">
              <option>Orchard</option><option>Tropical</option><option>Citrus</option><option>Berries</option><option>Melons</option>
            </select>
            <input id="fQty" type="number" min="0" value="50" placeholder="Qty" required />
            <input id="fPrice" type="number" step="0.01" min="0" value="2.50" placeholder="Price" required />
            <input id="fBin" value="D-01" placeholder="Bin" required />
            <button type="submit">Save Fruit</button>
          </form>
        </div>

        <div class="card">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
            <strong>Live PostgreSQL Inventory</strong>
            <button type="button" class="ghost sm" id="refreshBtn">Refresh (watch API pod load-balancing)</button>
          </div>
          <table>
            <thead><tr><th>Fruit</th><th>Category</th><th>Bin</th><th>Unit Price</th><th>Stock</th><th>Actions</th></tr></thead>
            <tbody id="fruitBody"><tr><td colspan="6" class="muted">Loading inventory from PostgreSQL...</td></tr></tbody>
          </table>
        </div>
      </div>
      <script>
        async function load() {{
          const [h, r] = await Promise.all([
            fetch("/api/health").then(x => x.json()),
            fetch("/api/fruits").then(x => x.json())
          ]);
          document.getElementById("podBadge").textContent = "API Pod: " + (r.api_pod || h.api_pod || "unknown");
          document.getElementById("dbBadge").textContent = h.ok ? "PostgreSQL: Connected" : "PostgreSQL: Error";
          document.getElementById("kpiCluster").textContent = (h.vks_cluster || "vks-cl01") + " · " + (h.storage_class || "pvc");
          const items = r.items || [];
          document.getElementById("kpiTypes").textContent = items.length;
          const totalUnits = items.reduce((s, i) => s + Number(i.quantity || 0), 0);
          const totalVal = items.reduce((s, i) => s + Number(i.quantity || 0) * Number(i.unit_price || 0), 0);
          document.getElementById("kpiUnits").textContent = totalUnits.toLocaleString();
          document.getElementById("kpiValue").textContent = "$" + totalVal.toFixed(2);
          document.getElementById("fruitBody").innerHTML = items.map(i => `
            <tr>
              <td><strong>${{i.name}}</strong></td>
              <td>${{i.category}}</td>
              <td><code>${{i.bin_location}}</code></td>
              <td>$${{Number(i.unit_price).toFixed(2)}}</td>
              <td><strong>${{i.quantity}}</strong></td>
              <td style="display:flex; gap:6px;">
                <button class="ghost sm" onclick="adj(${{i.id}}, 10)">+10</button>
                <button class="ghost sm" onclick="adj(${{i.id}}, -10)">-10</button>
                <button class="danger sm" onclick="delItem(${{i.id}})">Delete</button>
              </td>
            </tr>`).join("") || '<tr><td colspan="6" class="muted">No fruits in inventory.</td></tr>';
        }}
        async function adj(id, delta) {{
          await fetch(`/api/fruits/${{id}}/adjust`, {{ method:"POST", headers:{{"Content-Type":"application/json"}}, body:JSON.stringify({{delta}}) }});
          load();
        }}
        async function delItem(id) {{
          await fetch(`/api/fruits/${{id}}`, {{ method:"DELETE" }});
          load();
        }}
        document.getElementById("addForm").addEventListener("submit", async (e) => {{
          e.preventDefault();
          await fetch("/api/fruits", {{
            method:"POST",
            headers:{{"Content-Type":"application/json"}},
            body:JSON.stringify({{
              name: document.getElementById("fName").value,
              category: document.getElementById("fCat").value,
              quantity: Number(document.getElementById("fQty").value),
              unit_price: Number(document.getElementById("fPrice").value),
              bin_location: document.getElementById("fBin").value
            }})
          }});
          document.getElementById("fName").value = "";
          load();
        }});
        document.getElementById("refreshBtn").addEventListener("click", load);
        load();
      </script>
    </body>
    </html>
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: fruit-web
  namespace: {app_namespace}
  labels:
    app: fruit-web
    tier: frontend
spec:
  replicas: 2
  selector:
    matchLabels:
      app: fruit-web
  template:
    metadata:
      labels:
        app: fruit-web
        tier: frontend
    spec:
      containers:
        - name: nginx
          image: nginx:alpine
          ports:
            - containerPort: 80
              name: http
          volumeMounts:
            - name: web-html
              mountPath: /usr/share/nginx/html
            - name: web-nginx
              mountPath: /etc/nginx/conf.d/default.conf
              subPath: default.conf
          readinessProbe:
            httpGet:
              path: /
              port: 80
            initialDelaySeconds: 3
            periodSeconds: 5
          resources:
            requests:
              cpu: 50m
              memory: 64Mi
            limits:
              cpu: 250m
              memory: 128Mi
      volumes:
        - name: web-html
          configMap:
            name: fruit-web-html
        - name: web-nginx
          configMap:
            name: fruit-web-nginx
---
apiVersion: v1
kind: Service
metadata:
  name: fruit-web
  namespace: {app_namespace}
  labels:
    app: fruit-web
    tier: frontend
spec:
  type: LoadBalancer
  selector:
    app: fruit-web
  ports:
    - name: http
      port: 80
      targetPort: 80
"""


def _run_cli(
    args: list[str],
    stdin_text: str | None = None,
    timeout: int = 30,
    extra_env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    try:
        env = dict(os.environ)
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            args,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
        )
        return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()
    except FileNotFoundError:
        return 127, "", f"Executable not found in PATH: {args[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s: {' '.join(args[:4])}"


def detect_cli_tools() -> dict[str, Any]:
    kubectl_path = shutil.which("kubectl") or ""
    vcf_path = shutil.which("vcf") or ""
    current_context = ""
    contexts: list[str] = []
    if kubectl_path:
        rc, out, _ = _run_cli([kubectl_path, "config", "current-context"], timeout=8)
        if rc == 0:
            current_context = out.strip()
        rc2, out2, _ = _run_cli([kubectl_path, "config", "get-contexts", "-o", "name"], timeout=8)
        if rc2 == 0 and out2:
            contexts = [line.strip() for line in out2.splitlines() if line.strip()]
    return {
        "kubectl_installed": bool(kubectl_path),
        "kubectl_path": kubectl_path,
        "vcf_installed": bool(vcf_path),
        "vcf_path": vcf_path,
        "current_context": current_context,
        "contexts": contexts,
    }


def discover_supervisor_vkr_and_class(context: str = "", namespace: str = "") -> dict[str, Any]:
    """Query the live VKS Supervisor for ready Kubernetes Releases (kr/tkr) and ClusterClasses."""
    cli = detect_cli_tools()
    if not cli["kubectl_installed"]:
        return {"versions": [], "cluster_classes": [], "selected_version": "", "selected_class": ""}
    effective_ctx = context.strip() or cli["current_context"]
    if not effective_ctx:
        return {"versions": [], "cluster_classes": [], "selected_version": "", "selected_class": ""}

    base = [cli["kubectl_path"], "--context", effective_ctx]
    versions: list[str] = []
    for res_name in ("kr", "tkr"):
        rc, out, _ = _run_cli(base + ["get", res_name, "-o", "json"], timeout=12)
        if rc != 0 or not out:
            continue
        try:
            items = (json.loads(out) or {}).get("items") or []
        except json.JSONDecodeError:
            items = []
        ready_vers: list[str] = []
        any_vers: list[str] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            spec = item.get("spec") or {}
            ver = str(spec.get("version") or (item.get("metadata") or {}).get("name") or "").strip()
            if not ver:
                continue
            conds = (item.get("status") or {}).get("conditions") or []
            is_ready = any(
                isinstance(c, dict)
                and str(c.get("type") or "").lower() in ("ready", "compatible")
                and str(c.get("status") or "").lower() == "true"
                for c in conds
            )
            if is_ready:
                ready_vers.append(ver)
            any_vers.append(ver)
        versions = sorted(set(ready_vers or any_vers), reverse=True)
        if versions:
            break

    cluster_classes: list[str] = []
    cc_cmd = base + ["get", "clusterclass", "-o", "json"]
    if namespace.strip():
        cc_cmd = base + ["get", "clusterclass", "-n", namespace.strip(), "-o", "json"]
    rc_cc, out_cc, _ = _run_cli(cc_cmd, timeout=12)
    if rc_cc == 0 and out_cc:
        try:
            cc_items = (json.loads(out_cc) or {}).get("items") or []
            cluster_classes = sorted(
                {str((x.get("metadata") or {}).get("name") or "").strip() for x in cc_items if isinstance(x, dict)},
                reverse=True,
            )
            cluster_classes = [c for c in cluster_classes if c]
        except json.JSONDecodeError:
            pass

    vm_classes: list[str] = []
    vmc_cmd = base + ["get", "virtualmachineclasses", "-o", "json"]
    if namespace.strip():
        vmc_cmd = base + ["get", "virtualmachineclasses", "-n", namespace.strip(), "-o", "json"]
    rc_vmc, out_vmc, _ = _run_cli(vmc_cmd, timeout=12)
    if rc_vmc == 0 and out_vmc:
        try:
            vmc_items = (json.loads(out_vmc) or {}).get("items") or []
            vm_classes = [str((x.get("metadata") or {}).get("name") or "").strip() for x in vmc_items if isinstance(x, dict)]
            vm_classes = [c for c in vm_classes if c]
        except json.JSONDecodeError:
            pass
    selected_vm_class = (
        "best-effort-medium"
        if "best-effort-medium" in vm_classes
        else (vm_classes[0] if vm_classes else "best-effort-medium")
    )

    return {
        "versions": versions,
        "cluster_classes": cluster_classes,
        "vm_classes": vm_classes,
        "selected_version": versions[0] if versions else "",
        "selected_class": cluster_classes[0] if cluster_classes else "",
        "selected_vm_class": selected_vm_class,
    }


def list_vks_clusters(vks_namespace: str, context: str = "") -> list[dict[str, Any]]:
    """Query live VKS workload Cluster resources from the Supervisor namespace."""
    cli = detect_cli_tools()
    if not cli["kubectl_installed"]:
        return []
    # Prefer supervisor namespace context if available, else current context
    candidate_ctx = context.strip()
    if not candidate_ctx:
        ns_ctx = next((c for c in cli["contexts"] if vks_namespace and vks_namespace in c), "")
        candidate_ctx = ns_ctx or cli["current_context"]
    if not candidate_ctx:
        return []
    cmd = [cli["kubectl_path"], "--context", candidate_ctx, "get", "cluster", "-n", vks_namespace, "-o", "json"]
    rc, out, _ = _run_cli(cmd, timeout=12)
    if rc != 0 or not out:
        return []
    try:
        items = (json.loads(out) or {}).get("items") or []
    except json.JSONDecodeError:
        return []
    out_list: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        st = item.get("status") or {}
        topo = spec.get("topology") or {}
        ep = (spec.get("controlPlaneEndpoint") or {}).get("host") or ""
        init_st = st.get("initialization") if isinstance(st.get("initialization"), dict) else {}
        cp_st = st.get("controlPlane") if isinstance(st.get("controlPlane"), dict) else {}
        cp_ready = bool(
            st.get("controlPlaneReady")
            or init_st.get("controlPlaneInitialized")
            or int(cp_st.get("availableReplicas") or 0) > 0
            or int(cp_st.get("readyReplicas") or 0) > 0
        )
        infra_ready = bool(
            st.get("infrastructureReady")
            or init_st.get("infrastructureProvisioned")
        )
        out_list.append(
            {
                "name": str(meta.get("name") or ""),
                "namespace": str(meta.get("namespace") or vks_namespace),
                "phase": str(st.get("phase") or "Pending"),
                "control_plane_ready": cp_ready,
                "infrastructure_ready": infra_ready,
                "endpoint": str(ep),
                "version": str(topo.get("version") or ""),
                "context_exists": str(meta.get("name") or "") in cli["contexts"],
            }
        )
    return out_list


def set_vks_cluster_power_state(vks_namespace: str, cluster_name: str, power_on: bool = False) -> dict[str, Any]:
    """Pause/unpause the Cluster API Cluster and set VM Operator VirtualMachine spec.powerState so Supervisor does not power VMs back on."""
    cli = detect_cli_tools()
    if not cli["kubectl_installed"]:
        return {"ok": False, "detail": "kubectl not installed", "patched_vms": []}
    ns_ctx = next((c for c in cli["contexts"] if vks_namespace and vks_namespace in c), "")
    candidate_ctx = ns_ctx or cli["current_context"]
    if not candidate_ctx:
        return {"ok": False, "detail": "No Supervisor kubectl context available", "patched_vms": []}

    kubectl = cli["kubectl_path"]
    desired_power = "PoweredOn" if power_on else "PoweredOff"
    paused_val = "false" if power_on else "true"
    notes: list[str] = []
    patched_vms: list[str] = []

    # 1. Patch Cluster spec.paused (pause BEFORE powering off; unpause AFTER powering on)
    def _patch_cluster() -> None:
        patch_json = f'{{"spec":{{"paused":{paused_val}}}}}'
        rc, _, err = _run_cli(
            [kubectl, "--context", candidate_ctx, "patch", "cluster", cluster_name, "-n", vks_namespace, "--type=merge", "-p", patch_json],
            timeout=15,
        )
        if rc == 0:
            notes.append(f"Cluster '{cluster_name}' spec.paused={paused_val}")
        else:
            notes.append(f"Cluster patch warning: {err.strip()}")

    if not power_on:
        _patch_cluster()

    # 2. Patch VM Operator VirtualMachine spec.powerState for all cluster VMs so VM Operator keeps them off (or powers them on)
    rc, out, _ = _run_cli(
        [kubectl, "--context", candidate_ctx, "get", "virtualmachines.vmoperator.vmware.com", "-n", vks_namespace, "-o", "json"],
        timeout=15,
    )
    if rc == 0 and out:
        try:
            vm_items = (json.loads(out) or {}).get("items") or []
        except json.JSONDecodeError:
            vm_items = []
        prefix = f"{cluster_name.lower()}-"
        for item in vm_items:
            vname = str((item.get("metadata") or {}).get("name") or "")
            if not vname or not vname.lower().startswith(prefix):
                continue
            p_rc, _, p_err = _run_cli(
                [
                    kubectl,
                    "--context",
                    candidate_ctx,
                    "patch",
                    "virtualmachines.vmoperator.vmware.com",
                    vname,
                    "-n",
                    vks_namespace,
                    "--type=merge",
                    "-p",
                    f'{{"spec":{{"powerState":"{desired_power}"}}}}',
                ],
                timeout=15,
            )
            if p_rc == 0:
                patched_vms.append(vname)
            else:
                notes.append(f"VM {vname} patch warning: {p_err.strip()}")

    if power_on:
        _patch_cluster()

    return {
        "ok": True,
        "context": candidate_ctx,
        "desired_power": desired_power,
        "patched_vms": patched_vms,
        "detail": "; ".join(notes) or f"Patched {len(patched_vms)} VM Operator VirtualMachine(s) to {desired_power}",
    }


def connect_vks_workload_cluster(
    supervisor_vip: str,
    cluster_name: str,
    namespace: str,
    username: str,
    password: str,
) -> dict[str, Any]:
    """Non-interactively create & activate a vcf CLI kubeconfig context for a Provisioned VKS workload cluster."""
    cli = detect_cli_tools()
    if not cli["vcf_installed"]:
        raise RuntimeError("vcf CLI is not in PATH. Ensure vcf.exe is installed first.")
    extra_env = {
        "VCF_CLI_VSPHERE_PASSWORD": password,
        "KUBECTL_VSPHERE_PASSWORD": password,
    }
    # Delete stale context with same name if present (ignore errors)
    _run_cli([cli["vcf_path"], "context", "delete", cluster_name, "--yes"], timeout=15, extra_env=extra_env)
    rc, out, err = _run_cli(
        [
            cli["vcf_path"],
            "context",
            "create",
            cluster_name,
            f"--endpoint={supervisor_vip}",
            f"--workload-cluster-name={cluster_name}",
            f"--workload-cluster-namespace={namespace}",
            f"--username={username}",
            "--insecure-skip-tls-verify",
        ],
        timeout=45,
        extra_env=extra_env,
    )
    if rc != 0:
        raise RuntimeError(f"vcf context create failed (exit {rc}): {err or out}")
    updated_cli = detect_cli_tools()
    # VCF 9.1.2 creates '<ctx>:<cluster>' for the workload cluster and '<ctx>' for the Supervisor
    wl_ctx = next(
        (c for c in updated_cli.get("contexts", []) if c == f"{cluster_name}:{cluster_name}"),
        "",
    ) or next(
        (c for c in updated_cli.get("contexts", []) if c.endswith(f":{cluster_name}")),
        "",
    ) or cluster_name
    _run_cli([cli["vcf_path"], "context", "use", wl_ctx], timeout=15, extra_env=extra_env)
    if updated_cli.get("kubectl_installed"):
        _run_cli([updated_cli["kubectl_path"], "config", "use-context", wl_ctx], timeout=10)
    final_cli = detect_cli_tools()
    return {
        "ok": True,
        "context": final_cli.get("current_context") or wl_ctx,
        "output": out or f"Connected to VKS workload cluster '{wl_ctx}'.",
    }


def collect_demo_k8s_status(app_namespace: str = DEMO_NAMESPACE, context: str = "") -> dict[str, Any]:
    cli = detect_cli_tools()
    if not cli["kubectl_installed"]:
        return {
            "ok": True,
            "connected": False,
            "cli": cli,
            "message": "kubectl not found in PATH. Download VCF CLI + kubectl from your Supervisor VIP to deploy directly from Network Manager.",
            "pods": [],
            "services": [],
            "pvcs": [],
            "external_url": "",
        }

    effective_ctx = context.strip() or cli["current_context"]
    if not effective_ctx:
        return {
            "ok": True,
            "connected": False,
            "cli": cli,
            "message": "kubectl is installed, but no VKS kubeconfig context is logged in yet. Run the 'vcf context create' command below, then click Refresh Live State.",
            "pods": [],
            "services": [],
            "pvcs": [],
            "external_url": "",
        }

    base_cmd = [cli["kubectl_path"]]
    if context.strip():
        base_cmd.extend(["--context", context.strip()])

    def _kget(resource: str) -> tuple[bool, list[dict[str, Any]], str]:
        rc, out, err = _run_cli(base_cmd + ["get", resource, "-n", app_namespace, "-o", "json"], timeout=15)
        if rc != 0:
            return False, [], err or out
        try:
            parsed = json.loads(out) if out else {}
            items = parsed.get("items") if isinstance(parsed.get("items"), list) else []
            return True, items, ""
        except json.JSONDecodeError as exc:
            return False, [], str(exc)

    ok_pods, raw_pods, err_pods = _kget("pods")
    if not ok_pods:
        not_found = "notfound" in err_pods.lower() or "not found" in err_pods.lower()
        return {
            "ok": True,
            "connected": not_found,
            "cli": cli,
            "message": (
                f"Connected to '{context or cli['current_context']}' — namespace '{app_namespace}' not deployed yet."
                if not_found
                else f"kubectl could not reach cluster ({context or cli['current_context'] or 'no context'}): {err_pods[:300]}"
            ),
            "pods": [],
            "services": [],
            "pvcs": [],
            "external_url": "",
        }

    _, raw_svcs, _ = _kget("services")
    _, raw_pvcs, _ = _kget("pvc")
    _, raw_deps, _ = _kget("deployments")

    deployments: dict[str, dict[str, int]] = {}
    for d in raw_deps:
        meta = d.get("metadata") or {}
        spec = d.get("spec") or {}
        st = d.get("status") or {}
        dname = str(meta.get("name") or "")
        if dname:
            deployments[dname] = {
                "desired": int(spec.get("replicas") if spec.get("replicas") is not None else 0),
                "ready": int(st.get("readyReplicas") or 0),
                "available": int(st.get("availableReplicas") or 0),
            }

    pods: list[dict[str, Any]] = []
    for p in raw_pods:
        meta = p.get("metadata") or {}
        st = p.get("status") or {}
        spec = p.get("spec") or {}
        cs = st.get("containerStatuses") or []
        ready_cnt = sum(1 for c in cs if c.get("ready"))
        pods.append(
            {
                "name": meta.get("name", ""),
                "tier": (meta.get("labels") or {}).get("tier", ""),
                "phase": st.get("phase", "Unknown"),
                "ready": f"{ready_cnt}/{len(cs) or 1}",
                "node": spec.get("nodeName", "—"),
                "pod_ip": st.get("podIP", "—"),
            }
        )

    services: list[dict[str, Any]] = []
    external_url = ""
    for s in raw_svcs:
        meta = s.get("metadata") or {}
        spec = s.get("spec") or {}
        st = s.get("status") or {}
        ing = ((st.get("loadBalancer") or {}).get("ingress") or [])
        ext_ips = [str(x.get("ip") or x.get("hostname") or "").strip() for x in ing if isinstance(x, dict)]
        ext_ips = [x for x in ext_ips if x]
        svc_type = str(spec.get("type") or "ClusterIP")
        if svc_type == "LoadBalancer" and ext_ips and not external_url:
            external_url = f"http://{ext_ips[0]}"
        ports = ", ".join(f"{pt.get('port')}/{pt.get('protocol', 'TCP')}" for pt in (spec.get("ports") or []))
        services.append(
            {
                "name": meta.get("name", ""),
                "tier": (meta.get("labels") or {}).get("tier", ""),
                "type": svc_type,
                "cluster_ip": spec.get("clusterIP", "—"),
                "external_ip": ", ".join(ext_ips) if ext_ips else ("Pending..." if svc_type == "LoadBalancer" else "Internal"),
                "ports": ports,
            }
        )

    pvcs: list[dict[str, Any]] = []
    for pvc in raw_pvcs:
        meta = pvc.get("metadata") or {}
        spec = pvc.get("spec") or {}
        st = pvc.get("status") or {}
        cap = (st.get("capacity") or {}).get("storage") or ((spec.get("resources") or {}).get("requests") or {}).get("storage", "")
        pvcs.append(
            {
                "name": meta.get("name", ""),
                "status": st.get("phase", "Pending"),
                "storage_class": spec.get("storageClassName", ""),
                "capacity": cap,
            }
        )

    return {
        "ok": True,
        "connected": True,
        "cli": cli,
        "message": f"Connected to '{context or cli['current_context']}' — {len(pods)} pod(s), {len(services)} service(s), {len(pvcs)} PVC(s).",
        "pods": pods,
        "services": services,
        "pvcs": pvcs,
        "deployments": deployments,
        "external_url": external_url,
    }


def save_demo_manifests(base_dir: Path, cluster_yaml: str, app_yaml: str, cluster_name: str = "vks-cl01") -> dict[str, str]:
    out_dir = base_dir / "demos" / "vks-fruit-inventory"
    out_dir.mkdir(parents=True, exist_ok=True)
    cl_file = out_dir / f"{cluster_name}.yaml"
    app_file = out_dir / "fruit-inventory-3tier.yaml"
    cl_file.write_text(cluster_yaml, encoding="utf-8")
    app_file.write_text(app_yaml, encoding="utf-8")
    return {"cluster_yaml_path": str(cl_file), "app_yaml_path": str(app_file)}


def apply_manifest_with_kubectl(
    yaml_text: str,
    context: str = "",
    delete: bool = False,
    manifest_path: str = "",
) -> dict[str, Any]:
    cli = detect_cli_tools()
    if not cli["kubectl_installed"]:
        raise RuntimeError(
            "kubectl is not installed or not in PATH on this machine. "
            "Download VCF CLI & kubectl from your Supervisor VIP, add them to PATH, log in with 'vcf context create', and click again."
        )
    cmd = [cli["kubectl_path"]]
    if context.strip():
        cmd.extend(["--context", context.strip()])
    if manifest_path and Path(manifest_path).is_file():
        cmd.extend(["delete" if delete else "apply", "-f", manifest_path])
        stdin_val: str | None = None
    else:
        cmd.extend(["delete" if delete else "apply", "-f", "-"])
        stdin_val = yaml_text
    if delete:
        cmd.append("--ignore-not-found=true")
    rc, out, err = _run_cli(cmd, stdin_text=stdin_val, timeout=60)
    if rc != 0:
        raise RuntimeError(f"kubectl {'delete' if delete else 'apply'} failed (exit {rc}): {err or out}")
    return {"ok": True, "output": out or "Applied successfully."}


def scale_demo_deployment(
    deployment: str,
    replicas: int,
    app_namespace: str = DEMO_NAMESPACE,
    context: str = "",
) -> dict[str, Any]:
    """Scale fruit-web or fruit-api (or both) in the Fruit Inventory demo namespace."""
    cli = detect_cli_tools()
    if not cli["kubectl_installed"]:
        raise RuntimeError("kubectl is not installed or not in PATH.")
    allowed = ("fruit-web", "fruit-api")
    if deployment not in allowed:
        raise RuntimeError(f"Unsupported deployment '{deployment}'. Allowed: {', '.join(allowed)}.")
    rep = int(replicas)
    if not 0 <= rep <= 12:
        raise RuntimeError("Replicas must be between 0 and 12.")
    cmd = [cli["kubectl_path"]]
    if context.strip():
        cmd.extend(["--context", context.strip()])
    cmd.extend(["scale", "deployment", deployment, f"--replicas={rep}", "-n", app_namespace])
    rc, out, err = _run_cli(cmd, timeout=30)
    if rc != 0:
        raise RuntimeError(f"kubectl scale failed (exit {rc}): {err or out}")
    return {"ok": True, "deployment": deployment, "replicas": rep, "output": out or f"Scaled {deployment} to {rep}."}


def kill_demo_pod(
    app_label: str,
    app_namespace: str = DEMO_NAMESPACE,
    context: str = "",
) -> dict[str, Any]:
    """Delete pod(s) matching app=<app_label> to demonstrate Kubernetes self-healing and PVC persistence."""
    cli = detect_cli_tools()
    if not cli["kubectl_installed"]:
        raise RuntimeError("kubectl is not installed or not in PATH.")
    if app_label not in ("fruit-db", "fruit-api", "fruit-web"):
        raise RuntimeError(f"Unsupported app label '{app_label}'.")
    cmd = [cli["kubectl_path"]]
    if context.strip():
        cmd.extend(["--context", context.strip()])
    cmd.extend(["delete", "pod", "-l", f"app={app_label}", "-n", app_namespace])
    rc, out, err = _run_cli(cmd, timeout=30)
    if rc != 0:
        raise RuntimeError(f"kubectl delete pod failed (exit {rc}): {err or out}")
    return {"ok": True, "app_label": app_label, "output": out or f"Deleted {app_label} pod(s)."}
