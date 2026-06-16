const state = {
  events: [],
  alerts: [],
  rules: [],
};

const severityOrder = {
  high: 3,
  medium: 2,
  low: 1,
};

function formatDate(value) {
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(new Date(value));
}

function setText(id, value) {
  document.getElementById(id).textContent = value;
}

function evidenceSummary(alert) {
  const evidence = alert.evidence || {};
  if (evidence.group_by) {
    return `${evidence.group_by}: ${evidence.group_value}, count: ${alert.matched_event_count}`;
  }
  return `src_ip: ${evidence.src_ip || "unknown"}, user: ${evidence.user || "unknown"}`;
}

function renderMetrics() {
  const highCount = state.alerts.filter((alert) => alert.severity === "high").length;
  setText("eventCount", state.events.length);
  setText("alertCount", state.alerts.length);
  setText("highCount", highCount);
  setText("ruleCount", state.rules.length);
}

function renderAlerts() {
  const table = document.getElementById("alertsTable");
  table.innerHTML = "";

  const sortedAlerts = [...state.alerts].sort((a, b) => {
    return (severityOrder[b.severity] || 0) - (severityOrder[a.severity] || 0);
  });

  for (const alert of sortedAlerts) {
    const row = document.createElement("tr");
    row.innerHTML = `
      <td><span class="severity ${alert.severity}">${alert.severity}</span></td>
      <td><strong>${alert.name}</strong><br><span>${alert.rule_id}</span></td>
      <td>${alert.source}</td>
      <td><code>${alert.mitre_attack.technique_id || "N/A"}</code><br>${alert.mitre_attack.technique || ""}</td>
      <td>${evidenceSummary(alert)}</td>
    `;
    table.appendChild(row);
  }
}

function renderTopIps() {
  const counts = new Map();
  for (const event of state.events) {
    if (!event.src_ip || event.src_ip === "unknown") {
      continue;
    }
    counts.set(event.src_ip, (counts.get(event.src_ip) || 0) + 1);
  }

  const list = document.getElementById("topIps");
  list.innerHTML = "";

  [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .forEach(([ip, count]) => {
      const item = document.createElement("li");
      item.innerHTML = `<strong>${ip}</strong><span>${count} events</span>`;
      list.appendChild(item);
    });
}

function renderRules() {
  const list = document.getElementById("rulesList");
  list.innerHTML = "";

  for (const rule of state.rules) {
    const item = document.createElement("li");
    item.innerHTML = `<strong>${rule.id}</strong><span>${rule.severity}</span>`;
    list.appendChild(item);
  }
}

function renderTimeline() {
  const timeline = document.getElementById("eventTimeline");
  timeline.innerHTML = "";

  state.events
    .slice()
    .reverse()
    .slice(0, 10)
    .forEach((event) => {
      const item = document.createElement("div");
      item.className = "timeline-item";
      item.innerHTML = `
        <span class="timeline-time">${formatDate(event.timestamp)}</span>
        <span class="timeline-source">${event.source}</span>
        <span>${event.event_type} from <code>${event.src_ip || "unknown"}</code></span>
      `;
      timeline.appendChild(item);
    });
}

async function loadDashboard() {
  const [eventsResponse, alertsResponse, rulesResponse, healthResponse] = await Promise.all([
    fetch("/api/events"),
    fetch("/api/alerts"),
    fetch("/api/rules"),
    fetch("/api/health"),
  ]);

  state.events = await eventsResponse.json();
  state.alerts = await alertsResponse.json();
  state.rules = await rulesResponse.json();

  const health = await healthResponse.json();
  document.getElementById("healthStatus").textContent = health.status === "ok" ? "API Online" : "API Issue";

  renderMetrics();
  renderAlerts();
  renderTopIps();
  renderRules();
  renderTimeline();
}

document.getElementById("downloadReport").addEventListener("click", () => {
  window.open("/api/report", "_blank", "noopener");
});

loadDashboard().catch((error) => {
  document.getElementById("healthStatus").textContent = "API Offline";
  console.error(error);
});

