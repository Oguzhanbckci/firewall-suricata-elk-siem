/* ============================================================================
 * Firewall + Suricata + ELK — İki Dilli (TR / EN) İnteraktif Paket Simülasyonu
 * Hazırlayan: Oğuzhan Bıçakcı (234410084) — Kastamonu Üniversitesi
 * ============================================================================ */

let currentLang = "tr";
let syntaxMode = "iptables";
let selectedPacketId = "normal_http";
let customPacketSpec = null;

let simTimer = null;
let isPlaying = false;
let currentStepIndex = -1;
let currentRunPlan = null;
let speedMultiplier = 1.0;
let autoTourActive = false;
let autoTourIdx = 0;

const metrics = {
  totalLogs: 0,
  fwBlocks: 0,
  suricataAlerts: 0,
  sshFailed: 0,
  attackZoneEvents: 0,
  currentEps: 0,
  peakEps: 0,
  bandwidthMbps: 24.1,
  lagMs: 463,
  ruleHits: {
    "NAT-1": 0,
    "NAT-2": 0,
    "A1": 0,
    "A2": 0,
    "A3": 0,
    "A4": 0,
    "D1": 0,
    "D2": 0,
    "L1": 0
  }
};

/* ----------------------------------------------------------------------------
 * 1. BILINGUAL UI DICTIONARY (TR & EN)
 * ---------------------------------------------------------------------------- */
const I18N = {
  tr: {
    title: "Firewall + Suricata + ELK Merkezi Log Analizi Simülasyonu",
    subtitle: "Paketleri sürükleyip bırakın veya seçip Play'e basın: ACL, DNAT, Suricata DPI ve SIEM korelasyonunu adım adım izleyin",
    authorLbl: "Geliştiren:",
    trayTitle: "1. Paket Seçin veya Sürükleyin",
    trayHint: "Sürükle & Bırak",
    trayDesc: "Normal, zararlı ve yüksek trafikli paketlerden birini sağdaki sahneye bırakın ya da tıklayıp <strong>Oynat</strong> tuşuna basın.",
    builderTitle: "Özel Paket Üretici",
    builderBadge: "Kendi Paketini Test Et",
    cpSrc: "Kaynak Bölge",
    cpDst: "Hedef Düğüm",
    cpProto: "Protokol",
    cpPort: "Hedef Port",
    cpPayload: "İçerik (Payload)",
    cpMode: "Boyut / Trafik",
    payClean: "Temiz / Normal Veri",
    paySqli: "SQLi / XSS Test İmzası",
    payEicar: "EICAR 68B Test Dizgesi",
    paySsh: "Hatalı SSH Parolası (x6)",
    modeSingle: "Standart (64–380 B)",
    modeJumbo: "Yüksek Boyut (1480 B)",
    modeBurst: "Yoğun Akış (750 EPS)",
    cpSend: "⚡ Özel Paketi Sahneye Gönder",
    dropLabel: "Seçili Paket (Buraya Sürükleyip Bırakabilirsiniz):",
    play: "Oynat",
    pause: "Duraklat",
    step: "Adım Adım",
    tour: "Otomatik Tur",
    tourStop: "Turu Durdur",
    reset: "Sıfırla",
    speed: "Hız:",
    steps: [
      "1. Paket Üretimi",
      "2. NAT & Firewall ACL",
      "3. Suricata DPI",
      "4. Hedef & Syslog",
      "5. ECS & Kibana SIEM"
    ],
    readyBadge: "HAZIR",
    readyHeadline: "Simülasyon Başlatılmaya Hazır",
    readyDetail: "Sol taraftaki listeden normal, zararlı veya yüksek trafikli bir paket seçip Oynat (Play) düğmesine basın ya da paketi üstteki kutuya sürükleyip bırakın.",
    topoTitle: "2. Canlı 4-Bölgeli Ağ Topolojisi ve Merkezi Log Akışı",
    topoSub: "Düz çizgiler ağ paket akışını, kesikli çizgiler ise UDP 5514/5515/5516 Syslog telemetrisini gösterir.",
    legAllow: "İzin Verilen Paket",
    legBlock: "ACL Engeli (DROP)",
    legDpi: "Suricata DPI Alarmı",
    legSyslog: "UDP Syslog Kaydı",
    svgAttack: "OPT1-ATTACK (İzole Ağ)",
    svgLanClient: "LAN YÖNETİM (Host-Only)",
    svgFw: "GÜVENLİK GEÇİDİ (fw01)",
    svgDmz: "DMZ HEDEF BÖLGESİ",
    svgSiem: "MERKEZİ ELK SIEM YIĞINI (siem01 — 192.168.10.10)",
    svgSiemSub: "Logstash ECS Normalizasyonu → Elasticsearch 8.17.2 → Kibana Tek Panel",
    svgKali: "kali01 (Saldırgan)",
    svgAdmin: "Yönetici İstemci",
    svgAcl: "1) Firewall ACL & DNAT",
    svgAclSub: "Default-Deny · 80 & 2222→22",
    svgSur: "2) Suricata 8.0.6 IDS (DPI)",
    svgSurMid: "Hyperscan · 34.189 Kural",
    svgWeb: "web01 (DMZ Hedef)",
    svgKbSub: "4 Pano · 3 Kural",
    aclTitle: "3. Güvenlik Duvarı (.conf) & IDS Eşleşmesi",
    thRuleId: "Kural",
    thRuleExpr: "Yapılandırma Satırı (.conf)",
    thRuleAct: "Karar",
    thRuleHits: "Sayaç",
    surHdr: "Suricata 8.0.6 Derin Paket İnceleme (DPI):",
    surIdle: "BEKLEMEDE",
    surClean: "TEMİZ (0 ALARM)",
    surSkipped: "ATLANDI (L3/L4 DROP)",
    surAlert: "ALARM ÜRETİLDİ",
    surDefaultMsg: "Henüz imza tetiklenmedi (Temiz trafik veya L3/L4 seviyesinde engellendi).",
    ecsTitle: "4. Ham Syslog → Logstash ECS Normalizasyonu",
    rawLbl: "Gelen Ham Syslog Satırı (CSV / EVE / sshd-session):",
    ecsArrow: "⬇ Logstash (security-logs.conf) ECS Alan Eşlemesi ⬇",
    jsonLbl: "Elasticsearch'e Yazılan Ortak ECS JSON Belgesi:",
    socTitle: "5. Kibana SOC Tek Panel & Eşik Uyarıları",
    socLive: "● CANLI TELEMETRİ",
    kpiTotal: "Toplam Log",
    kpiBlock: "FW Engellenen",
    kpiIds: "Suricata Alarm",
    kpiSsh: "Başarısız SSH",
    bwLbl: "iperf3 DMZ TCP Bant Genişliği:",
    bwNormal: "24.10 Mbps (Normal)",
    bwLoad: "9.11 Mbps (-%62,2 Yük Altında!)",
    rulesHdr: "Eşik Tabanlı Uyarı Kuralları (1 dk Penceresi):",
    r1Title: "Kural 1: Port Tarama Tespiti",
    r2Title: "Kural 2: SSH Kaba Kuvvet (Brute-Force)",
    r3Title: "Kural 3: Yoğun ATTACK Bölgesi Trafiği",
    stateWatch: "İZLENİYOR",
    stateFired: "ALARM AKTİF!",
    feedHdr: "Son Korelasyon Kayıtları (source.ip / event.dataset):",
    catLabels: { NORMAL: "NORMAL", MALICIOUS: "ZARARLI", HIGH: "YÜKSEK TRAFİK", CUSTOM: "ÖZEL PAKET" }
  },
  en: {
    title: "Firewall + Suricata + ELK Centralized Log Analysis Simulation",
    subtitle: "Drag & drop packets or press Play: watch ACLs, DNAT, Suricata DPI, and SIEM correlation step by step",
    authorLbl: "Author:",
    trayTitle: "1. Select or Drag a Packet",
    trayHint: "Drag & Drop",
    trayDesc: "Drop a normal, malicious, or high-traffic packet onto the stage, or click one and press <strong>Play</strong>.",
    builderTitle: "Custom Packet Builder",
    builderBadge: "Craft Your Own Packet",
    cpSrc: "Source Zone",
    cpDst: "Target Node",
    cpProto: "Protocol",
    cpPort: "Dest Port",
    cpPayload: "Payload Type",
    cpMode: "Size / Rate",
    payClean: "Clean / Benign Payload",
    paySqli: "SQLi / XSS Test Signature",
    payEicar: "EICAR 68B Test String",
    paySsh: "Failed SSH Password (x6)",
    modeSingle: "Standard (64–380 B)",
    modeJumbo: "Oversized (1480 B)",
    modeBurst: "High-Traffic Burst (750 EPS)",
    cpSend: "⚡ Launch Custom Packet",
    dropLabel: "Selected Packet (Drag & Drop Here):",
    play: "Play",
    pause: "Pause",
    step: "Step",
    tour: "Auto Tour",
    tourStop: "Stop Tour",
    reset: "Reset",
    speed: "Speed:",
    steps: [
      "1. Packet Emit",
      "2. NAT & Firewall ACL",
      "3. Suricata DPI",
      "4. Target & Syslog",
      "5. ECS & Kibana SIEM"
    ],
    readyBadge: "READY",
    readyHeadline: "Simulation Ready to Run",
    readyDetail: "Choose a normal, malicious, or high-traffic packet on the left and press Play (or drag & drop it onto the dropzone above) to trace how Firewall ACLs, Suricata IDS, and ELK SIEM work together.",
    topoTitle: "2. Live 4-Zone Network Topology & Centralized Telemetry Flow",
    topoSub: "Solid lines represent network packet hops; dashed lines show UDP 5514/5515/5516 Syslog streams.",
    legAllow: "Allowed Packet",
    legBlock: "ACL Blocked (DROP)",
    legDpi: "Suricata DPI Alert",
    legSyslog: "UDP Syslog Telemetry",
    svgAttack: "OPT1-ATTACK (Isolated)",
    svgLanClient: "LAN ADMIN (Host-Only)",
    svgFw: "SECURITY GATEWAY (fw01)",
    svgDmz: "DMZ SERVER ZONE",
    svgSiem: "CENTRAL ELK SIEM STACK (siem01 — 192.168.10.10)",
    svgSiemSub: "Logstash ECS Normalization → Elasticsearch 8.17.2 → Kibana SOC",
    svgKali: "kali01 (Attacker)",
    svgAdmin: "Admin Workstation",
    svgAcl: "1) Firewall ACL & DNAT",
    svgAclSub: "Default-Deny · 80 & 2222→22",
    svgSur: "2) Suricata 8.0.6 IDS (DPI)",
    svgSurMid: "Hyperscan · 34,189 Rules",
    svgWeb: "web01 (DMZ Target)",
    svgKbSub: "4 Dashboards · 3 Rules",
    aclTitle: "3. Firewall (.conf) & IDS Rule Matching",
    thRuleId: "Rule",
    thRuleExpr: "Configuration Line (.conf)",
    thRuleAct: "Action",
    thRuleHits: "Hits",
    surHdr: "Suricata 8.0.6 Deep Packet Inspection (DPI):",
    surIdle: "IDLE",
    surClean: "CLEAN (0 ALERTS)",
    surSkipped: "SKIPPED (L3/L4 DROP)",
    surAlert: "ALERT TRIGGERED",
    surDefaultMsg: "No signature triggered yet (Clean payload or dropped at L3/L4 firewall).",
    ecsTitle: "4. Raw Syslog → Logstash ECS Normalization",
    rawLbl: "Incoming Raw Syslog Line (CSV / EVE / sshd-session):",
    ecsArrow: "⬇ Logstash (security-logs.conf) ECS Field Mapping ⬇",
    jsonLbl: "Normalized ECS JSON Document Indexed in Elasticsearch:",
    socTitle: "5. Kibana SOC Single-Pane & Threshold Alerts",
    socLive: "● LIVE TELEMETRY",
    kpiTotal: "Total Logs",
    kpiBlock: "FW Blocked",
    kpiIds: "Suricata Alerts",
    kpiSsh: "Failed SSH",
    bwLbl: "iperf3 DMZ TCP Throughput:",
    bwNormal: "24.10 Mbps (Baseline)",
    bwLoad: "9.11 Mbps (-62.2% Under Load!)",
    rulesHdr: "Threshold Alert Rules (1-Min Window):",
    r1Title: "Rule 1: Port Scan Detection",
    r2Title: "Rule 2: SSH Brute-Force Attempt",
    r3Title: "Rule 3: High-Volume ATTACK Traffic",
    stateWatch: "WATCHING",
    stateFired: "ALERT ACTIVE!",
    feedHdr: "Recent Correlated Events (source.ip / event.dataset):",
    catLabels: { NORMAL: "NORMAL", MALICIOUS: "MALICIOUS", HIGH: "HIGH TRAFFIC", CUSTOM: "CUSTOM" }
  }
};

/* ----------------------------------------------------------------------------
 * 2. FIREWALL CONFIGURATION RULES (iptables.conf & OPNsense pf.conf)
 * ---------------------------------------------------------------------------- */
const FIREWALL_RULES = [
  {
    id: "NAT-1",
    action: "DNAT",
    iptables: "-t nat -A PREROUTING -i eth_attack -p tcp --dport 80 -j DNAT --to-destination 172.16.20.10:80",
    pf: "rdr log on em3 inet proto tcp from any to (em3) port = 80 -> 172.16.20.10 port 80"
  },
  {
    id: "NAT-2",
    action: "DNAT",
    iptables: "-t nat -A PREROUTING -i eth_attack -p tcp --dport 2222 -j DNAT --to-destination 172.16.20.10:22",
    pf: "rdr log on em3 inet proto tcp from any to (em3) port = 2222 -> 172.16.20.10 port 22"
  },
  {
    id: "A1",
    action: "PASS",
    iptables: "-A FORWARD -i eth_attack -o eth_dmz -p tcp -d 172.16.20.10 --dport 80 -j ACCEPT",
    pf: "pass in log quick on em3 inet proto tcp from (em3:network) to 172.16.20.10 port = 80 keep state"
  },
  {
    id: "A2",
    action: "PASS",
    iptables: "-A FORWARD -i eth_attack -o eth_dmz -p tcp -d 172.16.20.10 --dport 22 -j ACCEPT",
    pf: "pass in log quick on em3 inet proto tcp from (em3:network) to 172.16.20.10 port = 22 keep state"
  },
  {
    id: "A3",
    action: "BLOCK",
    iptables: "-A FORWARD -i eth_attack -d 192.168.10.0/24 -j LOG_AND_DROP --log-prefix 'FW-BLOCK-LAN '",
    pf: "block drop in log quick on em3 inet from (em3:network) to (em1:network)"
  },
  {
    id: "A4",
    action: "BLOCK",
    iptables: "-A FORWARD -i eth_attack -j LOG_AND_DROP --log-prefix 'FW-DEFAULT-DENY '",
    pf: "block drop in log quick on em3 inet from (em3:network) to any"
  },
  {
    id: "D1",
    action: "PASS",
    iptables: "-A FORWARD -i eth_dmz -p udp -s 172.16.20.10 -d 192.168.10.10 --dport 5516 -j ACCEPT",
    pf: "pass in log quick on em2 inet proto udp from 172.16.20.10 to 192.168.10.10 port = 5516"
  },
  {
    id: "D2",
    action: "BLOCK",
    iptables: "-A FORWARD -i eth_dmz -d 192.168.10.0/24 -j LOG_AND_DROP --log-prefix 'DMZ-BLOCK-LAN '",
    pf: "block drop in log quick on em2 inet from (em2:network) to (em1:network)"
  },
  {
    id: "L1",
    action: "PASS",
    iptables: "-A FORWARD -i eth_lan -s 192.168.10.0/24 -j ACCEPT",
    pf: "pass in quick on em1 inet from (em1:network) to any keep state"
  }
];

/* ----------------------------------------------------------------------------
 * 3. PACKET PRESETS (Normal, Malicious S1/S2/S3/S5/Lateral, High-Size/Burst S4)
 * ---------------------------------------------------------------------------- */
const PACKET_PRESETS = [
  {
    id: "normal_http",
    category: "NORMAL",
    meta: "TCP 203.0.113.50 → 203.0.113.1:80 (128 B)",
    tr: {
      name: "Normal Paket: HTTP Web İsteği",
      desc: "Standart GET /index.php isteği; DNAT ile DMZ'ye geçer, temiz döner."
    },
    en: {
      name: "Normal Packet: Benign HTTP Request",
      desc: "Standard GET /index.php; passes DNAT + ACL A1 and clean Suricata check."
    },
    spec: { src: "ATTACK", dst: "FW_VIP", proto: "TCP", port: 80, payload: "clean", mode: "single", bytes: 128 }
  },
  {
    id: "normal_lan",
    category: "NORMAL",
    meta: "TCP 192.168.10.2 → 192.168.10.10:5601 (96 B)",
    tr: {
      name: "Normal Paket: LAN Kibana Yönetimi",
      desc: "Güvenilir LAN yöneticisinin Kibana SOC panosuna erişimi (Kural L1)."
    },
    en: {
      name: "Normal Packet: LAN Admin to Kibana",
      desc: "Trusted LAN workstation accessing Kibana SOC dashboard (Rule L1)."
    },
    spec: { src: "LAN", dst: "LAN_SIEM", proto: "TCP", port: 5601, payload: "clean", mode: "single", bytes: 96 }
  },
  {
    id: "mal_portscan",
    category: "MALICIOUS",
    meta: "TCP SYN 203.0.113.50 → :21,23,445,3389 (x25)",
    tr: {
      name: "Zararlı (S1): Nmap Port Tarama",
      desc: "Kapalı portlara tarama; Kural A4'te engellenir ve Kural 1 alarmı üretir."
    },
    en: {
      name: "Malicious (S1): Nmap Port Scan",
      desc: "Probes closed ports; dropped at ACL A4 and triggers Alert Rule 1."
    },
    spec: { src: "ATTACK", dst: "FW_VIP", proto: "TCP", port: 445, payload: "portscan", mode: "scan25", bytes: 44 }
  },
  {
    id: "mal_lateral",
    category: "MALICIOUS",
    meta: "TCP 203.0.113.50 → 192.168.10.10:9200 (60 B)",
    tr: {
      name: "Zararlı: LAN / SIEM İzolasyon İhlali",
      desc: "Saldırgan doğrudan Elasticsearch'e erişmeye çalışır; Kural A3 anında düşürür."
    },
    en: {
      name: "Malicious: Lateral Pivot to LAN SIEM",
      desc: "Attacker probes internal LAN Elasticsearch; blocked immediately by ACL A3."
    },
    spec: { src: "ATTACK", dst: "LAN_SIEM", proto: "TCP", port: 9200, payload: "clean", mode: "single", bytes: 60 }
  },
  {
    id: "mal_ssh_bf",
    category: "MALICIOUS",
    meta: "TCP 203.0.113.50 → 203.0.113.1:2222 (x8 Auth)",
    tr: {
      name: "Zararlı (S2): SSH Kaba Kuvvet (Hydra)",
      desc: "2222→22 DNAT'tan geçer; web01 sshd-session reddeder, Kural 2 alarmı çalar."
    },
    en: {
      name: "Malicious (S2): SSH Brute-Force (Hydra)",
      desc: "Passes 2222→22 DNAT; rejected by web01 sshd-session, triggers Alert Rule 2."
    },
    spec: { src: "ATTACK", dst: "FW_VIP", proto: "TCP", port: 2222, payload: "ssh_fail", mode: "single", bytes: 96 }
  },
  {
    id: "mal_http_dpi",
    category: "MALICIOUS",
    meta: "TCP 203.0.113.50 → :80 [SQLi/XSS, 380 B]",
    tr: {
      name: "Zararlı (S3): Web SQLi / XSS Saldırısı",
      desc: "Port 80 açık olduğu için Firewall'dan geçer ama Suricata DPI imzayla yakalar!"
    },
    en: {
      name: "Malicious (S3): HTTP SQLi / XSS Payload",
      desc: "Passes L3/L4 Firewall (port 80 open), caught by Suricata Layer-7 DPI!"
    },
    spec: { src: "ATTACK", dst: "FW_VIP", proto: "TCP", port: 80, payload: "sqli", mode: "single", bytes: 380 }
  },
  {
    id: "mal_eicar",
    category: "MALICIOUS",
    meta: "TCP 203.0.113.50 → :80/eicar.com.txt (68 B)",
    tr: {
      name: "Zararlı (S5): EICAR Test Dosyası (68 B)",
      desc: "Standart 68B test dizgesi; Suricata sid:7999999 kuralıyla 2 arayüzde yakalar."
    },
    en: {
      name: "Malicious (S5): EICAR Test File (68 B)",
      desc: "Standard 68B anti-malware test file; triggers Suricata sid:7999999."
    },
    spec: { src: "ATTACK", dst: "FW_VIP", proto: "TCP", port: 80, payload: "eicar", mode: "single", bytes: 68 }
  },
  {
    id: "high_flood",
    category: "HIGH",
    meta: "1480 B · 750 EPS Burst (hping3 + iperf3)",
    tr: {
      name: "Yüksek Boyut / Yoğun Trafik (S4): 750 EPS Yük",
      desc: "Büyük/yoğun paket seli: bant genişliği 24.1→9.11 Mbps'ye düşer, Kural 3 tetiklenir!"
    },
    en: {
      name: "High-Size / Traffic Burst (S4): 750 EPS Flood",
      desc: "Oversized burst drops TCP throughput 24.1→9.11 Mbps and fires Alert Rule 3!"
    },
    spec: { src: "ATTACK", dst: "FW_VIP", proto: "TCP", port: 80, payload: "clean", mode: "burst", bytes: 1480 }
  }
];

/* ----------------------------------------------------------------------------
 * 4. DECISION ENGINE — Evaluates ANY Preset or Custom Packet Step-by-Step
 * ---------------------------------------------------------------------------- */
function evaluatePacketPlan(spec) {
  const srcIp = spec.src === "ATTACK" ? "203.0.113.50" : (spec.src === "DMZ" ? "172.16.20.10" : "192.168.10.2");
  const iface = spec.src === "ATTACK" ? "em3" : (spec.src === "DMZ" ? "em2" : "em1");
  let origDstIp = spec.dst === "FW_VIP" ? "203.0.113.1" : (spec.dst === "DMZ_WEB" ? "172.16.20.10" : "192.168.10.10");
  let finalDstIp = origDstIp;
  let finalPort = Number(spec.port);

  let matchedNat = null;
  let matchedAcl = null;
  let verdict = "BLOCK"; // PASS or BLOCK
  let suricataAlert = null;
  let targetReached = false;
  let syslogPorts = ["5514"];
  let logIncrements = { total: 1, blocks: 0, alerts: 0, ssh: 0, attackEvents: spec.src === "ATTACK" ? 1 : 0 };
  let isHighLoad = spec.mode === "burst" || spec.mode === "jumbo";
  let packetColor = "#10b981";

  // 1) DNAT Check on ATTACK -> FW_VIP
  if (spec.src === "ATTACK" && spec.dst === "FW_VIP" && spec.proto === "TCP") {
    if (finalPort === 80) {
      matchedNat = "NAT-1";
      finalDstIp = "172.16.20.10";
      finalPort = 80;
    } else if (finalPort === 2222) {
      matchedNat = "NAT-2";
      finalDstIp = "172.16.20.10";
      finalPort = 22;
    }
  }

  // 2) ACL Rule Matching (Exact Lab Logic)
  if (spec.src === "ATTACK") {
    if (finalDstIp === "172.16.20.10" && spec.proto === "TCP" && finalPort === 80) {
      matchedAcl = "A1";
      verdict = "PASS";
    } else if (finalDstIp === "172.16.20.10" && spec.proto === "TCP" && finalPort === 22 && matchedNat === "NAT-2") {
      matchedAcl = "A2";
      verdict = "PASS";
    } else if (finalDstIp.startsWith("192.168.10.")) {
      matchedAcl = "A3";
      verdict = "BLOCK";
    } else {
      matchedAcl = "A4";
      verdict = "BLOCK";
    }
  } else if (spec.src === "DMZ") {
    if (finalDstIp === "192.168.10.10" && spec.proto === "UDP" && finalPort === 5516) {
      matchedAcl = "D1";
      verdict = "PASS";
    } else if (finalDstIp.startsWith("192.168.10.")) {
      matchedAcl = "D2";
      verdict = "BLOCK";
    } else {
      matchedAcl = "A4";
      verdict = "BLOCK";
    }
  } else {
    // LAN trusted
    matchedAcl = "L1";
    verdict = "PASS";
  }

  // 3) Suricata DPI & Host Outcome
  if (verdict === "BLOCK") {
    packetColor = "#ef4444";
    if (spec.mode === "scan25") {
      logIncrements = { total: 25, blocks: 25, alerts: 0, ssh: 0, attackEvents: 25 };
    } else if (spec.mode === "burst") {
      logIncrements = { total: 220, blocks: 220, alerts: 0, ssh: 0, attackEvents: 220 };
    } else {
      logIncrements = { total: 1, blocks: 1, alerts: 0, ssh: 0, attackEvents: spec.src === "ATTACK" ? 1 : 0 };
    }
  } else {
    targetReached = true;
    if (spec.payload === "sqli" && finalPort === 80) {
      packetColor = "#f59e0b";
      suricataAlert = {
        sid: 2006446,
        sig: "ET WEB_SERVER Possible SQL Injection / XSS URI Inspection",
        cat: "Web Application Attack",
        sev: 1
      };
      syslogPorts = ["5514", "5515", "5516"];
      logIncrements = { total: 3, blocks: 0, alerts: 1, ssh: 0, attackEvents: spec.src === "ATTACK" ? 3 : 0 };
    } else if (spec.payload === "eicar" && finalPort === 80) {
      packetColor = "#f59e0b";
      suricataAlert = {
        sid: 7999999,
        sig: "OPNsense test eicar virus (68-byte standard test file)",
        cat: "Potentially Bad Traffic",
        sev: 1
      };
      syslogPorts = ["5514", "5515", "5516"];
      logIncrements = { total: 4, blocks: 0, alerts: 2, ssh: 0, attackEvents: spec.src === "ATTACK" ? 4 : 0 };
    } else if (spec.payload === "ssh_fail" && finalPort === 22) {
      packetColor = "#f59e0b";
      syslogPorts = ["5514", "5516"];
      logIncrements = { total: 9, blocks: 0, alerts: 0, ssh: 8, attackEvents: spec.src === "ATTACK" ? 9 : 0 };
    } else if (spec.mode === "burst") {
      packetColor = "#7c3aed";
      syslogPorts = finalDstIp === "172.16.20.10" ? ["5514", "5516"] : ["5514"];
      logIncrements = { total: 225, blocks: 0, alerts: 0, ssh: 0, attackEvents: spec.src === "ATTACK" ? 225 : 0 };
    } else {
      syslogPorts = finalDstIp === "172.16.20.10" ? ["5514", "5516"] : ["5514"];
      logIncrements = { total: syslogPorts.length, blocks: 0, alerts: 0, ssh: 0, attackEvents: spec.src === "ATTACK" ? syslogPorts.length : 0 };
    }
  }

  // Build Raw Syslog & ECS JSON sample
  const nowIso = new Date().toISOString();
  let rawSyslog = "";
  let ecsDoc = {};

  if (suricataAlert) {
    rawSyslog = `<173>1 ${nowIso} fw01.lab.local suricata - - {"timestamp":"${nowIso}","in_iface":"${iface}","event_type":"alert","src_ip":"${srcIp}","src_port":52410,"dest_ip":"${finalDstIp}","dest_port":${finalPort},"proto":"TCP","alert":{"action":"allowed","signature_id":${suricataAlert.sid},"signature":"${suricataAlert.sig}","category":"${suricataAlert.cat}","severity":${suricataAlert.sev}}}`;
    ecsDoc = {
      "@timestamp": nowIso,
      "event": { "module": "suricata", "dataset": "suricata.eve", "kind": "alert", "category": "intrusion_detection", "action": "allowed", "severity": suricataAlert.sev },
      "observer": { "name": "fw01", "type": "ids", "ingress": { "interface": { "name": iface } } },
      "network": { "zone": spec.src, "transport": "tcp" },
      "source": { "ip": srcIp, "port": 52410 },
      "destination": { "ip": finalDstIp, "port": finalPort },
      "rule": { "id": String(suricataAlert.sid), "name": suricataAlert.sig, "category": suricataAlert.cat },
      "metrics": { "ingest_lag_ms": isHighLoad ? 1041 : 463 }
    };
  } else if (spec.payload === "ssh_fail" && verdict === "PASS") {
    rawSyslog = `<38>Dec 22 18:20:11 web01 sshd-session[4192]: Failed password for invalid user admin from ${srcIp} port 53912 ssh2`;
    ecsDoc = {
      "@timestamp": nowIso,
      "event": { "module": "system", "dataset": "system.auth", "kind": "event", "category": "authentication", "action": "ssh_login_failed", "severity": 2 },
      "observer": { "name": "web01", "type": "host" },
      "network": { "zone": "DMZ", "transport": "tcp", "direction": "inbound" },
      "user": { "name": "admin" },
      "source": { "ip": srcIp, "port": 53912 },
      "destination": { "ip": "172.16.20.10", "port": 22 },
      "rule": { "name": "SSH Failed Login Attempt", "category": "Authentication Brute Force" },
      "metrics": { "ingest_lag_ms": 448 }
    };
  } else {
    const actStr = verdict === "PASS" ? "pass" : "block";
    rawSyslog = `<134>Dec 22 18:20:05 fw01.lab.local filterlog[18420]: 104,,,${matchedAcl},${iface},match,${actStr},in,4,0x0,,64,19421,0,DF,6,${spec.proto.toLowerCase()},${spec.bytes || 128},${srcIp},${finalDstIp},51844,${finalPort},0,S`;
    ecsDoc = {
      "@timestamp": nowIso,
      "event": { "module": "opnsense", "dataset": "opnsense.filterlog", "kind": "event", "category": "network", "action": actStr, "severity": verdict === "BLOCK" ? 3 : 4 },
      "observer": { "name": "fw01", "type": "firewall", "ingress": { "interface": { "name": iface } } },
      "network": { "zone": spec.src, "transport": spec.proto.toLowerCase(), "direction": "inbound" },
      "source": { "ip": srcIp, "port": 51844 },
      "destination": { "ip": finalDstIp, "port": finalPort },
      "rule": { "id": matchedAcl, "name": verdict === "BLOCK" ? "Firewall Blocked Traffic" : "Firewall Allowed Traffic", "category": "Firewall Policy" },
      "metrics": { "ingest_lag_ms": isHighLoad ? 1041 : 463 }
    };
  }

  // Build 5 Pedagogical Steps (Bilingual)
  const sizeNoteTr = spec.mode === "burst" ? "750 EPS yoğun paket seli (1480 B)" : `${spec.bytes || 128} Bayt ${spec.proto} paketi`;
  const sizeNoteEn = spec.mode === "burst" ? "750 EPS high-rate packet burst (1480 B)" : `${spec.bytes || 128}-byte ${spec.proto} packet`;

  const steps = [
    {
      idx: 0,
      badge: { tr: "ADIM 1/5", en: "STEP 1/5" },
      statusClass: isHighLoad ? "st-burst" : "st-pass",
      headline: {
        tr: `Paket Kaynaktan Çıktı (${srcIp} → ${origDstIp}:${spec.port})`,
        en: `Packet Emitted from Source (${srcIp} → ${origDstIp}:${spec.port})`
      },
      detail: {
        tr: `${spec.src} bölgesindeki düğüm ${sizeNoteTr} üretti ve güvenlik duvarı (${iface}) arayüzüne gönderdi.`,
        en: `Node in ${spec.src} zone transmitted a ${sizeNoteEn} toward firewall interface (${iface}).`
      },
      nodeHighlights: [spec.src === "LAN" ? "node-lan" : (spec.src === "DMZ" ? "node-web01" : "node-kali")],
      anim: { type: "hop", from: spec.src, to: "FW_ACL", color: packetColor, burst: spec.mode === "burst" || spec.mode === "scan25" }
    },
    {
      idx: 1,
      badge: { tr: verdict === "BLOCK" ? "ACL ENGELLEDİ!" : "ACL İZİN VERDİ", en: verdict === "BLOCK" ? "ACL DROPPED!" : "ACL ALLOWED" },
      statusClass: verdict === "BLOCK" ? "st-block" : "st-pass",
      headline: {
        tr: matchedNat
          ? `DNAT (${matchedNat}: Port ${spec.port}→${finalPort}) & Firewall Kuralı ${matchedAcl} → ${verdict}`
          : `Firewall ACL Kuralı ${matchedAcl} Eşleşti → Karar: ${verdict}`,
        en: matchedNat
          ? `DNAT (${matchedNat}: Port ${spec.port}→${finalPort}) & Firewall Rule ${matchedAcl} → ${verdict}`
          : `Firewall ACL Rule ${matchedAcl} Matched → Verdict: ${verdict}`
      },
      detail: {
        tr: verdict === "BLOCK"
          ? `Varsayılan-Reddet / İzolasyon politikası (${matchedAcl}) paketi katman-3/4'te düşürdü! Hedef sunucuya hiçbir paket ulaşmadı ve filterlog üretildi.`
          : `Paket güvenlik duvarı erişim listesi (${matchedAcl}) tarafından onaylandı ve derin paket inceleme katmanına aktarıldı.`,
        en: verdict === "BLOCK"
          ? `Default-Deny / Isolation policy (${matchedAcl}) dropped the packet at Layer-3/4! Target server remains untouched and filterlog recorded the drop.`
          : `Packet matched explicit allow rule (${matchedAcl}) and moved forward to Deep Packet Inspection.`
      },
      nodeHighlights: ["node-fw-acl"],
      applyRuleMatch: true,
      anim: verdict === "BLOCK"
        ? { type: "drop", at: "FW_ACL" }
        : { type: "hop", from: "FW_ACL", to: "SURICATA", color: packetColor, burst: spec.mode === "burst" }
    },
    {
      idx: 2,
      badge: {
        tr: verdict === "BLOCK" ? "DPI ATLANDI" : (suricataAlert ? "SURICATA ALARMI!" : "DPI TEMİZ"),
        en: verdict === "BLOCK" ? "DPI SKIPPED" : (suricataAlert ? "SURICATA ALERT!" : "DPI CLEAN")
      },
      statusClass: verdict === "BLOCK" ? "st-block" : (suricataAlert ? "st-alert" : "st-pass"),
      headline: {
        tr: verdict === "BLOCK"
          ? "Paket Firewall'da Düşürüldüğü İçin Suricata Katmanına Geçmedi"
          : (suricataAlert
              ? `Suricata 8.0.6 Zararlı Yükü Yakaladı! (sid:${suricataAlert.sid})`
              : "Suricata 8.0.6 Hyperscan DPI Kontrolü: Temiz"),
        en: verdict === "BLOCK"
          ? "Suricata DPI Skipped (Packet Already Dropped by Firewall)"
          : (suricataAlert
              ? `Suricata 8.0.6 Caught Malicious Payload! (sid:${suricataAlert.sid})`
              : "Suricata 8.0.6 Hyperscan DPI Check: Clean")
      },
      detail: {
        tr: verdict === "BLOCK"
          ? "Katman-3/4 engeli sayesinde uygulama katmanı işlem yükü oluşmadı."
          : (suricataAlert
              ? `Port ${finalPort} açık olduğu için paket firewall'dan geçti ancak Suricata uygulama verisi içinde '${suricataAlert.sig}' imzasını tespit edip EVE JSON alarmı üretti!`
              : "Paket yükünde bilinen bir saldırı imzası (SQLi, XSS, EICAR) bulunmadı."),
        en: verdict === "BLOCK"
          ? "Early L3/L4 drop prevented unnecessary application-layer inspection overhead."
          : (suricataAlert
              ? `Firewall allowed open port ${finalPort}, proving why Layer-7 IDS is essential: Suricata matched '${suricataAlert.sig}' and emitted an EVE JSON alert!`
              : "Payload inspected against 34,189 signatures; no malicious pattern found.")
      },
      nodeHighlights: verdict === "BLOCK" ? ["node-fw-acl"] : ["node-suricata"],
      applySuricata: true,
      anim: verdict === "BLOCK"
        ? null
        : { type: "hop", from: "SURICATA", to: finalDstIp === "192.168.10.10" ? "SIEM" : "DMZ", color: packetColor, burst: spec.mode === "burst" }
    },
    {
      idx: 3,
      badge: { tr: "SYSLOG UDP", en: "SYSLOG UDP" },
      statusClass: isHighLoad ? "st-burst" : (suricataAlert || spec.payload === "ssh_fail" ? "st-alert" : "st-pass"),
      headline: {
        tr: `Syslog Telemetrisi Gönderildi (UDP ${syslogPorts.join(", ")})`,
        en: `Syslog Telemetry Forwarded (UDP ${syslogPorts.join(", ")})`
      },
      detail: {
        tr: !targetReached
          ? "fw01 engelleme kaydını UDP 5514 üzerinden anında merkezi Logstash toplayıcısına iletti."
          : (spec.payload === "ssh_fail"
              ? "web01 üzerindeki OpenSSH (sshd-session) 8 hatalı parola girişini reddetti ve UDP 5516 portundan SIEM'e bildirdi!"
              : `Hedef sunucu isteği işledi; güvenlik katmanları logları ayrılmış UDP portlarından (${syslogPorts.join("/")}) sıfır kayıpla Logstash'e aktardı.`),
        en: !targetReached
          ? "fw01 streamed the filterlog drop record over UDP 5514 directly to Logstash."
          : (spec.payload === "ssh_fail"
              ? "OpenSSH (sshd-session) on web01 rejected 8 invalid login attempts and forwarded auth logs via UDP 5516!"
              : `Target processed the traffic; all active sensors streamed logs via dedicated UDP ports (${syslogPorts.join("/")}) with zero packet loss.`)
      },
      nodeHighlights: targetReached ? ["node-web01", "node-logstash"] : ["node-logstash"],
      anim: { type: "syslog", ports: syslogPorts }
    },
    {
      idx: 4,
      badge: { tr: "SIEM KORELASYON", en: "SIEM CORRELATION" },
      statusClass: verdict === "BLOCK" ? "st-block" : (suricataAlert || spec.payload === "ssh_fail" ? "st-alert" : (isHighLoad ? "st-burst" : "st-pass")),
      headline: {
        tr: isHighLoad
          ? "750 EPS İşlendi! Bant Genişliği 9.11 Mbps'ye Düştü & Eşik Uyarısı Tetiklendi"
          : "Logstash ECS Şemasına Dönüştürdü → Kibana Tek Panel Güncellendi",
        en: isHighLoad
          ? "750 EPS Indexed! Throughput Dropped to 9.11 Mbps & Threshold Alert Fired"
          : "Normalized to ECS Schema → Kibana Single-Pane Dashboard & Rules Updated"
      },
      detail: {
        tr: isHighLoad
          ? "Yoğun paket inceleme yükü altında DMZ TCP hızı 24.1→9.11 Mbps (-%62,2) olarak ölçüldü, gecikme P95 1041 ms'ye çıktı ancak syslog kaybı 0 kaldı ve Kural 3 alarm verdi!"
          : `Farklı formattaki kayıt ortak ECS alanlarına (source.ip=${srcIp}, event.dataset=${ecsDoc.event.dataset}) dönüştürüldü ve Kibana eşik kuralları kontrol edildi.`,
        en: isHighLoad
          ? "Under heavy inspection load, DMZ TCP throughput dropped 24.1→9.11 Mbps (-62.2%) and P95 lag reached 1041 ms with 0 dropped syslogs, firing Rule 3!"
          : `Heterogeneous raw telemetry was normalized into ECS fields (source.ip=${srcIp}, event.dataset=${ecsDoc.event.dataset}) and evaluated by Kibana threshold rules.`
      },
      nodeHighlights: ["node-logstash", "node-elastic", "node-kibana"],
      commitMetrics: true,
      anim: { type: "siem_pipeline" }
    }
  ];

  return {
    spec,
    srcIp,
    finalDstIp,
    finalPort,
    matchedNat,
    matchedAcl,
    verdict,
    suricataAlert,
    syslogPorts,
    logIncrements,
    isHighLoad,
    rawSyslog,
    ecsDoc,
    steps
  };
}

/* ----------------------------------------------------------------------------
 * 5. UI RENDERING & BILINGUAL UPDATES
 * ---------------------------------------------------------------------------- */
function setLanguage(lang) {
  currentLang = lang;
  document.documentElement.lang = lang;
  document.getElementById("btn-lang-tr").classList.toggle("active", lang === "tr");
  document.getElementById("btn-lang-en").classList.toggle("active", lang === "en");

  const t = I18N[lang];
  document.getElementById("ui-title").textContent = t.title;
  document.getElementById("ui-subtitle").textContent = t.subtitle;
  document.getElementById("ui-author-lbl").textContent = t.authorLbl;
  document.getElementById("ui-tray-title").textContent = t.trayTitle;
  document.getElementById("ui-tray-hint").textContent = t.trayHint;
  document.getElementById("ui-tray-desc").innerHTML = t.trayDesc;

  document.getElementById("ui-builder-title").textContent = t.builderTitle;
  document.getElementById("ui-builder-badge").textContent = t.builderBadge;
  document.getElementById("lbl-cp-src").textContent = t.cpSrc;
  document.getElementById("lbl-cp-dst").textContent = t.cpDst;
  document.getElementById("lbl-cp-proto").textContent = t.cpProto;
  document.getElementById("lbl-cp-port").textContent = t.cpPort;
  document.getElementById("lbl-cp-payload").textContent = t.cpPayload;
  document.getElementById("lbl-cp-mode").textContent = t.cpMode;
  document.getElementById("opt-pay-clean").textContent = t.payClean;
  document.getElementById("opt-pay-sqli").textContent = t.paySqli;
  document.getElementById("opt-pay-eicar").textContent = t.payEicar;
  document.getElementById("opt-pay-ssh").textContent = t.paySsh;
  document.getElementById("opt-mode-single").textContent = t.modeSingle;
  document.getElementById("opt-mode-jumbo").textContent = t.modeJumbo;
  document.getElementById("opt-mode-burst").textContent = t.modeBurst;
  document.getElementById("btn-cp-send").textContent = t.cpSend;

  document.getElementById("ui-drop-label").textContent = t.dropLabel;
  document.getElementById("lbl-play").textContent = t.play;
  document.getElementById("lbl-pause").textContent = t.pause;
  document.getElementById("lbl-step").textContent = t.step;
  document.getElementById("lbl-tour").textContent = autoTourActive ? t.tourStop : t.tour;
  document.getElementById("lbl-reset").textContent = t.reset;
  document.getElementById("lbl-speed").textContent = t.speed;

  for (let i = 0; i < 5; i++) {
    document.getElementById(`st-${i}`).textContent = t.steps[i];
  }

  document.getElementById("ui-topo-title").textContent = t.topoTitle;
  document.getElementById("ui-topo-sub").textContent = t.topoSub;
  document.getElementById("leg-allow").textContent = t.legAllow;
  document.getElementById("leg-block").textContent = t.legBlock;
  document.getElementById("leg-dpi").textContent = t.legDpi;
  document.getElementById("leg-syslog").textContent = t.legSyslog;

  document.getElementById("svg-z-attack").textContent = t.svgAttack;
  document.getElementById("svg-z-lanclient").textContent = t.svgLanClient;
  document.getElementById("svg-z-fw").textContent = t.svgFw;
  document.getElementById("svg-z-dmz").textContent = t.svgDmz;
  document.getElementById("svg-z-siem").textContent = t.svgSiem;
  document.getElementById("svg-z-siem-sub").textContent = t.svgSiemSub;
  document.getElementById("svg-n-kali").textContent = t.svgKali;
  document.getElementById("svg-n-admin").textContent = t.svgAdmin;
  document.getElementById("svg-n-acl").textContent = t.svgAcl;
  document.getElementById("svg-n-acl-sub").textContent = t.svgAclSub;
  document.getElementById("svg-n-sur").textContent = t.svgSur;
  document.getElementById("svg-n-sur-mid").textContent = t.svgSurMid;
  document.getElementById("svg-n-web").textContent = t.svgWeb;
  document.getElementById("svg-n-kb-sub").textContent = t.svgKbSub;

  document.getElementById("ui-acl-title").textContent = t.aclTitle;
  document.getElementById("th-rule-id").textContent = t.thRuleId;
  document.getElementById("th-rule-expr").textContent = t.thRuleExpr;
  document.getElementById("th-rule-act").textContent = t.thRuleAct;
  document.getElementById("th-rule-hits").textContent = t.thRuleHits;
  document.getElementById("ui-sur-hdr").textContent = t.surHdr;

  document.getElementById("ui-ecs-title").textContent = t.ecsTitle;
  document.getElementById("ui-raw-lbl").textContent = t.rawLbl;
  document.getElementById("ui-ecs-arrow").textContent = t.ecsArrow;
  document.getElementById("ui-json-lbl").textContent = t.jsonLbl;

  document.getElementById("ui-soc-title").textContent = t.socTitle;
  document.getElementById("ui-soc-live").textContent = t.socLive;
  document.getElementById("kpi-lbl-total").textContent = t.kpiTotal;
  document.getElementById("kpi-lbl-block").textContent = t.kpiBlock;
  document.getElementById("kpi-lbl-ids").textContent = t.kpiIds;
  document.getElementById("kpi-lbl-ssh").textContent = t.kpiSsh;
  document.getElementById("ui-bw-lbl").textContent = t.bwLbl;
  document.getElementById("ui-rules-hdr").textContent = t.rulesHdr;
  document.getElementById("r1-title").textContent = t.r1Title;
  document.getElementById("r2-title").textContent = t.r2Title;
  document.getElementById("r3-title").textContent = t.r3Title;
  document.getElementById("ui-feed-hdr").textContent = t.feedHdr;

  renderPacketList();
  updateDropzoneHeader();
  renderRuleTable(currentRunPlan && currentStepIndex >= 1 ? currentRunPlan : null);
  updateSocWidgets();

  if (currentRunPlan && currentStepIndex >= 0) {
    renderNarratorStep(currentRunPlan.steps[currentStepIndex]);
  } else {
    document.getElementById("narrator-badge").textContent = t.readyBadge;
    document.getElementById("narrator-headline").textContent = t.readyHeadline;
    document.getElementById("narrator-detail").textContent = t.readyDetail;
  }
}

function renderPacketList() {
  const container = document.getElementById("packet-list");
  const t = I18N[currentLang];
  container.innerHTML = "";

  PACKET_PRESETS.forEach((pkt) => {
    const div = document.createElement("div");
    div.className = "pkt-card" + (selectedPacketId === pkt.id ? " selected" : "");
    div.draggable = true;
    div.dataset.pktId = pkt.id;

    const catClass = pkt.category === "NORMAL" ? "cat-normal" : (pkt.category === "HIGH" ? "cat-high" : "cat-malicious");
    const catLabel = t.catLabels[pkt.category];

    div.innerHTML = `
      <div class="pkt-card-top">
        <span class="pkt-title">${pkt[currentLang].name}</span>
        <span class="pkt-cat-pill ${catClass}">${catLabel}</span>
      </div>
      <div class="pkt-meta">${pkt.meta}</div>
      <div class="pkt-desc">${pkt[currentLang].desc}</div>
    `;

    div.addEventListener("click", () => {
      selectPresetPacket(pkt.id, false);
    });

    div.addEventListener("dragstart", (e) => {
      e.dataTransfer.setData("text/plain", pkt.id);
    });

    container.appendChild(div);
  });
}

function updateDropzoneHeader() {
  const t = I18N[currentLang];
  const nameEl = document.getElementById("ui-active-packet-name");
  const tagEl = document.getElementById("ui-active-packet-tag");

  if (selectedPacketId === "custom" && customPacketSpec) {
    nameEl.textContent = `${customPacketSpec.src} → ${customPacketSpec.dst}:${customPacketSpec.port} (${customPacketSpec.proto})`;
    tagEl.className = "pkt-cat-pill cat-custom";
    tagEl.textContent = t.catLabels.CUSTOM;
    return;
  }

  const pkt = PACKET_PRESETS.find((p) => p.id === selectedPacketId) || PACKET_PRESETS[0];
  nameEl.textContent = pkt[currentLang].name;
  const catClass = pkt.category === "NORMAL" ? "cat-normal" : (pkt.category === "HIGH" ? "cat-high" : "cat-malicious");
  tagEl.className = `pkt-cat-pill ${catClass}`;
  tagEl.textContent = t.catLabels[pkt.category];
}

function renderRuleTable(activePlan = null) {
  const tbody = document.getElementById("acl-tbody");
  tbody.innerHTML = "";

  FIREWALL_RULES.forEach((r) => {
    const tr = document.createElement("tr");
    tr.className = "rule-row";

    if (activePlan) {
      if (activePlan.matchedNat === r.id) tr.classList.add("matched-dnat");
      if (activePlan.matchedAcl === r.id) {
        tr.classList.add(activePlan.verdict === "PASS" ? "matched-pass" : "matched-block");
      }
    }

    const actCls = r.action === "DNAT" ? "act-dnat" : (r.action === "PASS" ? "act-pass" : "act-block");
    const expr = syntaxMode === "iptables" ? r.iptables : r.pf;

    tr.innerHTML = `
      <td><strong>${r.id}</strong></td>
      <td class="rule-code">${expr}</td>
      <td><span class="act-badge ${actCls}">${r.action}</span></td>
      <td><strong>${metrics.ruleHits[r.id] || 0}</strong></td>
    `;
    tbody.appendChild(tr);
  });
}

function setSyntaxMode(mode) {
  syntaxMode = mode;
  document.getElementById("tab-iptables").classList.toggle("active", mode === "iptables");
  document.getElementById("tab-pf").classList.toggle("active", mode === "pf");
  renderRuleTable(currentRunPlan && currentStepIndex >= 1 ? currentRunPlan : null);
}

/* ----------------------------------------------------------------------------
 * 6. DRAG & DROP AND PLAYBACK ENGINE
 * ---------------------------------------------------------------------------- */
function handleDragOver(e) {
  e.preventDefault();
  document.getElementById("packet-dropzone").classList.add("drag-over");
}

function handleDragLeave() {
  document.getElementById("packet-dropzone").classList.remove("drag-over");
}

function handleDrop(e) {
  e.preventDefault();
  document.getElementById("packet-dropzone").classList.remove("drag-over");
  const pktId = e.dataTransfer.getData("text/plain");
  if (pktId) {
    selectPresetPacket(pktId, true);
  }
}

function selectPresetPacket(pktId, autoStart = false) {
  stopPlaybackTimer();
  selectedPacketId = pktId;
  customPacketSpec = null;
  currentStepIndex = -1;
  currentRunPlan = null;
  clearStageVisuals();
  renderPacketList();
  updateDropzoneHeader();

  if (autoStart) {
    playSimulation();
  }
}

function handleCustomLaunch(e) {
  e.preventDefault();
  stopPlaybackTimer();
  const mode = document.getElementById("cp-mode").value;
  customPacketSpec = {
    src: document.getElementById("cp-src").value,
    dst: document.getElementById("cp-dst").value,
    proto: document.getElementById("cp-proto").value,
    port: Number(document.getElementById("cp-port").value),
    payload: document.getElementById("cp-payload").value,
    mode: mode,
    bytes: mode === "jumbo" || mode === "burst" ? 1480 : 180
  };
  selectedPacketId = "custom";
  currentStepIndex = -1;
  currentRunPlan = null;
  renderPacketList();
  updateDropzoneHeader();
  playSimulation();
}

function getActiveSpec() {
  if (selectedPacketId === "custom" && customPacketSpec) {
    return customPacketSpec;
  }
  const preset = PACKET_PRESETS.find((p) => p.id === selectedPacketId) || PACKET_PRESETS[0];
  return preset.spec;
}

function changeSpeed(val) {
  speedMultiplier = parseFloat(val) || 1.0;
}

function playSimulation() {
  if (isPlaying) return;

  if (!currentRunPlan || currentStepIndex >= 4) {
    clearStageVisuals();
    currentRunPlan = evaluatePacketPlan(getActiveSpec());
    currentStepIndex = -1;
  }

  isPlaying = true;
  document.getElementById("btn-play").disabled = true;
  document.getElementById("btn-pause").disabled = false;

  advanceOneStep();
  scheduleNextTick();
}

function scheduleNextTick() {
  clearTimeout(simTimer);
  if (!isPlaying) return;
  const delay = Math.round(1350 / speedMultiplier);
  simTimer = setTimeout(() => {
    if (!isPlaying) return;
    if (currentStepIndex < 4) {
      advanceOneStep();
      scheduleNextTick();
    } else {
      stopPlaybackTimer();
      if (autoTourActive) {
        simTimer = setTimeout(() => {
          if (!autoTourActive) return;
          autoTourIdx = (autoTourIdx + 1) % PACKET_PRESETS.length;
          selectPresetPacket(PACKET_PRESETS[autoTourIdx].id, true);
        }, Math.round(1100 / speedMultiplier));
      }
    }
  }, delay);
}

function pauseSimulation() {
  stopPlaybackTimer();
}

function stopPlaybackTimer() {
  isPlaying = false;
  clearTimeout(simTimer);
  document.getElementById("btn-play").disabled = false;
  document.getElementById("btn-pause").disabled = true;
}

function stepSimulation() {
  stopPlaybackTimer();
  if (!currentRunPlan || currentStepIndex >= 4) {
    clearStageVisuals();
    currentRunPlan = evaluatePacketPlan(getActiveSpec());
    currentStepIndex = -1;
  }
  advanceOneStep();
}

function toggleAutoTour() {
  autoTourActive = !autoTourActive;
  const btn = document.getElementById("btn-tour");
  const t = I18N[currentLang];
  btn.classList.toggle("running", autoTourActive);
  document.getElementById("lbl-tour").textContent = autoTourActive ? t.tourStop : t.tour;

  if (autoTourActive) {
    autoTourIdx = 0;
    selectPresetPacket(PACKET_PRESETS[0].id, true);
  } else {
    stopPlaybackTimer();
  }
}

/* ----------------------------------------------------------------------------
 * 7. STEP EXECUTION & SVG PACKET ANIMATIONS
 * ---------------------------------------------------------------------------- */
function advanceOneStep() {
  currentStepIndex += 1;
  const step = currentRunPlan.steps[currentStepIndex];
  const t = I18N[currentLang];

  // Update step pills
  for (let i = 0; i < 5; i++) {
    const pill = document.getElementById(`st-${i}`);
    pill.className = "step-pill";
    if (i < currentStepIndex) {
      pill.classList.add(currentRunPlan.verdict === "BLOCK" && i >= 1 ? "blocked" : "done");
    } else if (i === currentStepIndex) {
      pill.classList.add("active");
    }
  }

  renderNarratorStep(step);

  // Highlight active topology nodes
  document.querySelectorAll(".topo-node").forEach((el) => el.classList.remove("highlight"));
  (step.nodeHighlights || []).forEach((nid) => {
    const n = document.getElementById(nid);
    if (n) n.classList.add("highlight");
  });

  // Step 2: Firewall ACL & Verdict Pill
  if (step.applyRuleMatch) {
    if (currentRunPlan.matchedNat) metrics.ruleHits[currentRunPlan.matchedNat] += 1;
    if (currentRunPlan.matchedAcl) {
      const addHits = currentRunPlan.spec.mode === "scan25" ? 25 : (currentRunPlan.spec.mode === "burst" ? 220 : 1);
      metrics.ruleHits[currentRunPlan.matchedAcl] += addHits;
    }
    renderRuleTable(currentRunPlan);
    showVerdictPill(currentRunPlan.verdict, currentRunPlan.matchedAcl);
  }

  // Step 3: Suricata Status
  if (step.applySuricata) {
    const surPill = document.getElementById("sur-pill");
    const surLine = document.getElementById("sur-sig-line");
    if (currentRunPlan.verdict === "BLOCK") {
      surPill.className = "mini-pill pill-idle";
      surPill.textContent = t.surSkipped;
      surLine.textContent = currentLang === "tr"
        ? `Kural ${currentRunPlan.matchedAcl} paketi düşürdüğü için DPI motoruna iletilmedi.`
        : `Dropped early by Rule ${currentRunPlan.matchedAcl}; DPI bypassed.`;
    } else if (currentRunPlan.suricataAlert) {
      surPill.className = "mini-pill pill-alert";
      surPill.textContent = t.surAlert;
      surLine.textContent = `[sid:${currentRunPlan.suricataAlert.sid}] ${currentRunPlan.suricataAlert.sig} (Severity ${currentRunPlan.suricataAlert.sev})`;
    } else {
      surPill.className = "mini-pill pill-clean";
      surPill.textContent = t.surClean;
      surLine.textContent = currentLang === "tr"
        ? "34.189 ET Open + EICAR imzası tarandı → Eşleşen tehdit yok."
        : "34,189 ET Open + EICAR signatures checked → Clean payload.";
    }
  }

  // Step 4: Raw Syslog
  if (currentStepIndex === 3) {
    document.getElementById("ecs-port-badge").textContent = "UDP " + currentRunPlan.syslogPorts.join(" / ");
    document.getElementById("raw-log-box").textContent = currentRunPlan.rawSyslog;
  }

  // Step 5: ECS JSON + Kibana Metrics & Threshold Alerts
  if (step.commitMetrics) {
    document.getElementById("ecs-json-box").textContent = JSON.stringify(currentRunPlan.ecsDoc, null, 2);
    applySocMetrics(currentRunPlan);
  }

  // Run SVG visual animation
  if (step.anim) {
    runSvgAnimation(step.anim);
  }
}

function renderNarratorStep(step) {
  const badge = document.getElementById("narrator-badge");
  badge.className = `narrator-status ${step.statusClass}`;
  badge.textContent = step.badge[currentLang];
  document.getElementById("narrator-headline").textContent = step.headline[currentLang];
  document.getElementById("narrator-detail").textContent = step.detail[currentLang];
}

function showVerdictPill(verdict, ruleId) {
  const g = document.getElementById("fw-verdict-pill");
  const bg = document.getElementById("fw-verdict-bg");
  const txt = document.getElementById("fw-verdict-txt");
  g.setAttribute("opacity", "1");
  if (verdict === "PASS") {
    bg.setAttribute("fill", "#10b981");
    txt.textContent = `ACL ${ruleId}: PASS`;
  } else {
    bg.setAttribute("fill", "#dc2626");
    txt.textContent = `ACL ${ruleId}: DROP`;
  }
}

const NODE_COORDS = {
  ATTACK: { x: 184, y: 104 },
  LAN: { x: 184, y: 268 },
  DMZ_SRC: { x: 552, y: 104 },
  FW_ACL: { x: 362, y: 104 },
  SURICATA: { x: 362, y: 220 },
  DMZ: { x: 552, y: 104 },
  SIEM: { x: 552, y: 272 },
  LOGSTASH: { x: 609, y: 272 },
  ELASTIC: { x: 758, y: 272 },
  KIBANA: { x: 901, y: 272 }
};

function runSvgAnimation(anim) {
  const layer = document.getElementById("anim-layer");
  layer.innerHTML = "";

  // Reset link active styles
  document.querySelectorAll(".net-link, .syslog-link").forEach((l) => {
    l.classList.remove("active-allow", "active-block", "active-alert", "active-syslog");
  });

  const durMs = Math.max(380, Math.round(900 / speedMultiplier));

  if (anim.type === "hop") {
    const startKey = anim.from === "DMZ" ? "DMZ_SRC" : anim.from;
    const p1 = NODE_COORDS[startKey] || NODE_COORDS.ATTACK;
    const p2 = NODE_COORDS[anim.to] || NODE_COORDS.FW_ACL;

    highlightLinkBetween(anim.from, anim.to, anim.color);
    const count = anim.burst ? 5 : 1;
    for (let i = 0; i < count; i++) {
      spawnMovingDot(layer, p1, p2, anim.color, anim.burst ? 7 : 9, durMs, i * 95);
    }
  } else if (anim.type === "drop") {
    const p = NODE_COORDS.FW_ACL;
    document.getElementById("link-attack-fw").classList.add("active-block");
    const shield = document.createElementNS("http://www.w3.org/2000/svg", "g");
    shield.innerHTML = `
      <circle cx="${p.x}" cy="${p.y}" r="24" fill="rgba(239,68,68,0.20)" stroke="#dc2626" stroke-width="2.5"/>
      <text x="${p.x}" y="${p.y + 5}" text-anchor="middle" fill="#b91c1c" font-size="15" font-weight="900">✖ DROP</text>
    `;
    layer.appendChild(shield);
  } else if (anim.type === "syslog") {
    anim.ports.forEach((port, idx) => {
      const linkEl = document.getElementById(`link-sys-${port}`);
      if (linkEl) linkEl.classList.add("active-syslog");
      const fromPt = port === "5514" ? NODE_COORDS.FW_ACL : (port === "5515" ? NODE_COORDS.SURICATA : { x: 624, y: 156 });
      spawnMovingDot(layer, fromPt, NODE_COORDS.LOGSTASH, "#4f46e5", 6.5, durMs, idx * 120);
    });
  } else if (anim.type === "siem_pipeline") {
    document.getElementById("link-ls-es").classList.add("active-allow");
    document.getElementById("link-es-kb").classList.add("active-allow");
    spawnMovingDot(layer, NODE_COORDS.LOGSTASH, NODE_COORDS.ELASTIC, "#7c3aed", 7, Math.round(durMs * 0.55), 0);
    spawnMovingDot(layer, NODE_COORDS.ELASTIC, NODE_COORDS.KIBANA, "#db2777", 7, Math.round(durMs * 0.55), Math.round(durMs * 0.45));
  }
}

function highlightLinkBetween(from, to, color) {
  const cls = color === "#ef4444" ? "active-block" : (color === "#f59e0b" ? "active-alert" : "active-allow");
  if (from === "ATTACK" && to === "FW_ACL") document.getElementById("link-attack-fw").classList.add(cls);
  if (from === "LAN" && to === "FW_ACL") document.getElementById("link-lan-fw").classList.add(cls);
  if (from === "FW_ACL" && to === "SURICATA") document.getElementById("link-fw-sur").classList.add(cls);
  if (from === "SURICATA" && to === "DMZ") document.getElementById("link-fw-dmz").classList.add(cls);
  if (from === "SURICATA" && to === "SIEM") document.getElementById("link-fw-siem").classList.add(cls);
}

function spawnMovingDot(layer, p1, p2, color, radius, duration, delay) {
  const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
  circle.setAttribute("cx", p1.x);
  circle.setAttribute("cy", p1.y);
  circle.setAttribute("r", radius);
  circle.setAttribute("fill", color);
  circle.setAttribute("stroke", "#ffffff");
  circle.setAttribute("stroke-width", "2");
  circle.setAttribute("opacity", "0");
  layer.appendChild(circle);

  const startTime = performance.now() + delay;

  function tick(now) {
    if (now < startTime) {
      requestAnimationFrame(tick);
      return;
    }
    const t = Math.min(1, (now - startTime) / duration);
    const ease = t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2;
    circle.setAttribute("opacity", "1");
    circle.setAttribute("cx", (p1.x + (p2.x - p1.x) * ease).toFixed(1));
    circle.setAttribute("cy", (p1.y + (p2.y - p1.y) * ease).toFixed(1));
    if (t < 1) {
      requestAnimationFrame(tick);
    }
  }
  requestAnimationFrame(tick);
}

/* ----------------------------------------------------------------------------
 * 8. KIBANA SOC METRICS, BANDWIDTH GAUGE & 3 THRESHOLD ALERTS
 * ---------------------------------------------------------------------------- */
function applySocMetrics(plan) {
  metrics.totalLogs += plan.logIncrements.total;
  metrics.fwBlocks += plan.logIncrements.blocks;
  metrics.suricataAlerts += plan.logIncrements.alerts;
  metrics.sshFailed += plan.logIncrements.ssh;
  metrics.attackZoneEvents += plan.logIncrements.attackEvents;

  if (plan.spec.mode === "burst") {
    metrics.currentEps = 750;
    metrics.peakEps = Math.max(metrics.peakEps, 750);
    metrics.bandwidthMbps = 9.11;
    metrics.lagMs = 1041;
  } else if (plan.spec.mode === "scan25") {
    metrics.currentEps = 145;
    metrics.peakEps = Math.max(metrics.peakEps, 145);
    metrics.bandwidthMbps = 21.8;
    metrics.lagMs = 512;
  } else {
    metrics.currentEps = Math.max(9, plan.logIncrements.total * 4);
    metrics.peakEps = Math.max(metrics.peakEps, metrics.currentEps);
    metrics.bandwidthMbps = 24.1;
    metrics.lagMs = 463;
  }

  updateSocWidgets();
  prependEventFeed(plan);
}

function updateSocWidgets() {
  const t = I18N[currentLang];
  document.getElementById("kpi-total").textContent = metrics.totalLogs;
  document.getElementById("kpi-blocks").textContent = metrics.fwBlocks;
  document.getElementById("kpi-alerts").textContent = metrics.suricataAlerts;
  document.getElementById("kpi-ssh").textContent = metrics.sshFailed;

  document.getElementById("perf-eps-val").textContent = metrics.currentEps;
  document.getElementById("perf-peak-eps").textContent = metrics.peakEps;
  document.getElementById("perf-lag-val").textContent = `${metrics.lagMs} ms`;

  const bwBar = document.getElementById("perf-bw-bar");
  const bwVal = document.getElementById("perf-bw-val");
  const pct = Math.round((metrics.bandwidthMbps / 24.1) * 100);
  bwBar.style.width = `${pct}%`;

  if (metrics.bandwidthMbps < 12) {
    bwBar.className = "meter-fill fill-crit";
    bwVal.textContent = t.bwLoad;
  } else {
    bwBar.className = "meter-fill fill-green";
    bwVal.textContent = `${metrics.bandwidthMbps.toFixed(2)} Mbps`;
  }

  // Evaluate 3 Threshold Alert Rules
  updateAlertRuleRow("rule-alert-1", "r1-state", metrics.fwBlocks, 20, t);
  updateAlertRuleRow("rule-alert-2", "r2-state", metrics.sshFailed, 5, t);
  updateAlertRuleRow("rule-alert-3", "r3-state", metrics.attackZoneEvents, 200, t);
}

function updateAlertRuleRow(rowId, stateId, val, threshold, t) {
  const row = document.getElementById(rowId);
  const st = document.getElementById(stateId);
  const fired = val >= threshold;
  row.classList.toggle("fired", fired);
  st.textContent = fired ? `${t.stateFired} (${val}/${threshold})` : `${t.stateWatch} (${val}/${threshold})`;
}

function prependEventFeed(plan) {
  const feed = document.getElementById("event-feed");
  const row = document.createElement("div");
  const cls = plan.verdict === "BLOCK" ? "f-block" : (plan.suricataAlert || plan.spec.payload === "ssh_fail" ? "f-alert" : "f-pass");
  row.className = `feed-row ${cls}`;

  const ds = plan.ecsDoc.event.dataset;
  const act = plan.ecsDoc.event.action;
  row.innerHTML = `
    <span><strong>${plan.srcIp}</strong> → ${plan.finalDstIp}:${plan.finalPort}</span>
    <span>[${ds}] <strong>${act}</strong> (+${plan.logIncrements.total})</span>
  `;
  feed.prepend(row);
  while (feed.children.length > 10) {
    feed.removeChild(feed.lastChild);
  }
}

function clearStageVisuals() {
  document.getElementById("anim-layer").innerHTML = "";
  document.getElementById("fw-verdict-pill").setAttribute("opacity", "0");
  document.querySelectorAll(".topo-node").forEach((el) => el.classList.remove("highlight"));
  document.querySelectorAll(".net-link, .syslog-link").forEach((l) => {
    l.classList.remove("active-allow", "active-block", "active-alert", "active-syslog");
  });
  for (let i = 0; i < 5; i++) {
    document.getElementById(`st-${i}`).className = "step-pill" + (i === 0 ? " active" : "");
  }
}

function resetAllMetrics() {
  autoTourActive = false;
  document.getElementById("btn-tour").classList.remove("running");
  stopPlaybackTimer();

  metrics.totalLogs = 0;
  metrics.fwBlocks = 0;
  metrics.suricataAlerts = 0;
  metrics.sshFailed = 0;
  metrics.attackZoneEvents = 0;
  metrics.currentEps = 0;
  metrics.peakEps = 0;
  metrics.bandwidthMbps = 24.1;
  metrics.lagMs = 463;
  Object.keys(metrics.ruleHits).forEach((k) => (metrics.ruleHits[k] = 0));

  currentRunPlan = null;
  currentStepIndex = -1;
  clearStageVisuals();

  const t = I18N[currentLang];
  document.getElementById("sur-pill").className = "mini-pill pill-idle";
  document.getElementById("sur-pill").textContent = t.surIdle;
  document.getElementById("sur-sig-line").textContent = t.surDefaultMsg;
  document.getElementById("event-feed").innerHTML = "";
  document.getElementById("narrator-badge").className = "narrator-status";

  setLanguage(currentLang);
}

// Initialize on load (supports optional ?lang=tr|en&preset=<id>&demo=showcase)
window.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const initLang = params.get("lang") === "en" ? "en" : "tr";
  setLanguage(initLang);

  const reqPreset = params.get("preset");
  if (reqPreset && PACKET_PRESETS.some((p) => p.id === reqPreset)) {
    selectPresetPacket(reqPreset, false);
  }

  if (params.get("demo") === "showcase") {
    const warmup = ["normal_http", "mal_portscan", "mal_ssh_bf", "high_flood"];
    warmup.forEach((pid) => {
      const p = PACKET_PRESETS.find((x) => x.id === pid);
      if (p) {
        const pl = evaluatePacketPlan(p.spec);
        if (pl.matchedNat) metrics.ruleHits[pl.matchedNat] += 1;
        if (pl.matchedAcl) {
          const addH = pl.spec.mode === "scan25" ? 25 : (pl.spec.mode === "burst" ? 220 : 1);
          metrics.ruleHits[pl.matchedAcl] += addH;
        }
        applySocMetrics(pl);
      }
    });
    const finalPreset = reqPreset && PACKET_PRESETS.some((p) => p.id === reqPreset) ? reqPreset : "mal_http_dpi";
    selectedPacketId = finalPreset;
    renderPacketList();
    updateDropzoneHeader();
    currentRunPlan = evaluatePacketPlan(getActiveSpec());
    currentStepIndex = -1;
    for (let s = 0; s < 5; s++) {
      advanceOneStep();
    }
  }
});
