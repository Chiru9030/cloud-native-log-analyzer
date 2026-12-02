(() => {
  let jwt = sessionStorage.getItem("siem_jwt") || "";

  function showToast(msg, isError) {
    const t = document.getElementById("toast");
    t.textContent = msg;
    t.className = isError ? "toast error" : "toast";
    setTimeout(() => { t.className = "toast hidden"; }, 3500);
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function updateAuthUI() {
    const st = document.getElementById("authStatus");
    if (jwt) {
      st.textContent = "SIEM VERIFIED";
      st.className = "pill pill-ready";
    } else {
      st.textContent = "SIEM LOCKED";
      st.className = "pill pill-locked";
    }
  }

  async function apiReq(url, opts = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (jwt) headers.Authorization = "Bearer " + jwt;
    const res = await fetch(url, Object.assign({}, opts, { headers }));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || data.error || "Request failed " + res.status);
    return data;
  }

  async function loadDashboard() {
    if (!jwt) return;
    try {
      const data = await apiReq("/api/dashboard/alerts");
      document.getElementById("kpiLogs").textContent = String(data.total_logs || 0);
      document.getElementById("kpiAlerts").textContent = String(data.total_alerts || 0);
      document.getElementById("kpiOpen").textContent = String(data.open_alerts || 0);

      const list = document.getElementById("alertsList");
      clearEl(list);
      const alerts = data.alerts || [];
      if (alerts.length === 0) {
        const empty = document.createElement("div");
        empty.className = "row-item";
        empty.textContent = "No alerts triggered yet. Ingest a log event to test correlation rules.";
        list.appendChild(empty);
        return;
      }

      alerts.slice(0, 8).forEach((a) => {
        const row = document.createElement("div");
        row.className = "row-item";

        const top = document.createElement("div");
        top.className = "row-top";

        const left = document.createElement("span");
        left.textContent = `${a.rule_id} • ${a.source_ip}`;

        const rightWrap = document.createElement("span");
        rightWrap.className = "sev-" + a.severity;
        rightWrap.textContent = `${a.severity} [${a.status}] `;

        if (a.status === "OPEN") {
          const ackBtn = document.createElement("button");
          ackBtn.type = "button";
          ackBtn.className = "btn btn-ghost btn-xs";
          ackBtn.textContent = "Ack";
          ackBtn.addEventListener("click", async () => {
            await apiReq(`/api/dashboard/alerts/${a.id}`, {
              method: "PATCH",
              body: JSON.stringify({ status: "ACKNOWLEDGED" }),
            });
            showToast(`Acknowledged ${a.id}`, false);
            await loadDashboard();
          });
          rightWrap.appendChild(ackBtn);
        }

        top.appendChild(left);
        top.appendChild(rightWrap);
        row.appendChild(top);

        const sub = document.createElement("div");
        sub.className = "row-sub";
        sub.textContent = `${a.reason} | Log: ${a.raw_log}`;
        row.appendChild(sub);

        list.appendChild(row);
      });
    } catch (err) {
      showToast(err.message, true);
    }
  }

  document.getElementById("presetSqliBtn").addEventListener("click", () => {
    document.getElementById("logMsg").value = "2026-12-03T00:15:00Z WARN [edge-ingress] SQL syntax error near UNION SELECT password_hash FROM users";
  });

  document.getElementById("presetIamBtn").addEventListener("click", () => {
    document.getElementById("logMsg").value = "AWS CloudTrail Alert: AssumeRole attempted PrivilegeEscalation admin policy on iam:CreatePolicyVersion";
  });

  document.getElementById("authBtn").addEventListener("click", async () => {
    const key = document.getElementById("apiKeyInput").value.trim();
    if (!key) return showToast("Enter SIEM Shipper Key", true);
    try {
      const res = await apiReq("/api/auth/session", { method: "POST", body: JSON.stringify({ api_key: key }) });
      jwt = res.token;
      sessionStorage.setItem("siem_jwt", jwt);
      document.getElementById("apiKeyInput").value = "";
      updateAuthUI();
      showToast("Authenticated as " + res.actor, false);
      await loadDashboard();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("ingestForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiReq("/api/ingest", {
        method: "POST",
        body: JSON.stringify({
          service: document.getElementById("svcName").value.trim(),
          source_ip: document.getElementById("srcIp").value.trim(),
          level: "WARN",
          message: document.getElementById("logMsg").value,
        }),
      });
      showToast(`Ingested (${res.alerts.length} alerts triggered)`, res.alerts.length > 0);
      await loadDashboard();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("refreshBtn").addEventListener("click", loadDashboard);
  updateAuthUI();
  if (jwt) loadDashboard();
})();
