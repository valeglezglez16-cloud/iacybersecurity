const pptxgen = require("pptxgenjs");

const pres = new pptxgen();
pres.layout = "LAYOUT_16x9";
pres.title = "CyberSec CMS Lab";
pres.author = "CyberSec CMS Lab";

// ─── Palette ───
const C = {
  bg:       "0d1117",
  bgCard:   "161b22",
  bgCard2:  "1c2128",
  border:   "30363d",
  accent:   "0ea5e9",
  accent2:  "38bdf8",
  accentDim:"0369a1",
  red:      "ef4444",
  green:    "22c55e",
  yellow:   "f59e0b",
  white:    "f0f6fc",
  muted:    "8b949e",
  mutedLt:  "c9d1d9",
};

// ─── Helpers ───
const makeShadow = () => ({
  type: "outer", blur: 12, offset: 4, angle: 135,
  color: "000000", opacity: 0.4,
});

// ════════════════════════════════════════════════════════════════
// SLIDE 1 — TITLE
// ════════════════════════════════════════════════════════════════
{
  const sl = pres.addSlide();
  sl.background = { color: C.bg };

  // Grid pattern overlay (subtle)
  for (let x = 0; x <= 10; x += 0.5) {
    sl.addShape(pres.shapes.LINE, {
      x, y: 0, w: 0, h: 5.625,
      line: { color: "21262d", width: 0.5 },
    });
  }
  for (let y = 0; y <= 5.625; y += 0.5) {
    sl.addShape(pres.shapes.LINE, {
      x: 0, y, w: 10, h: 0,
      line: { color: "21262d", width: 0.5 },
    });
  }

  // Glowing accent bar left
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 0, y: 0, w: 0.06, h: 5.625,
    fill: { color: C.accent },
    line: { color: C.accent, width: 0 },
  });

  // Top-right decorative bracket
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 8.7, y: 0.3, w: 1.0, h: 0.06,
    fill: { color: C.accentDim }, line: { color: C.accentDim, width: 0 },
  });
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 9.64, y: 0.3, w: 0.06, h: 0.7,
    fill: { color: C.accentDim }, line: { color: C.accentDim, width: 0 },
  });

  // Bottom-left bracket
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 0.3, y: 5.3, w: 1.0, h: 0.06,
    fill: { color: C.accentDim }, line: { color: C.accentDim, width: 0 },
  });
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 0.3, y: 4.66, w: 0.06, h: 0.7,
    fill: { color: C.accentDim }, line: { color: C.accentDim, width: 0 },
  });

  // Prompt-style label
  sl.addText("$ cybersec --lab --init", {
    x: 0.5, y: 0.4, w: 6, h: 0.35,
    fontSize: 10, fontFace: "Consolas",
    color: C.muted, align: "left", margin: 0,
  });

  // Main title
  sl.addText("CyberSec CMS Lab", {
    x: 0.5, y: 1.2, w: 9, h: 1.6,
    fontSize: 58, fontFace: "Arial Black",
    bold: true, color: C.white,
    align: "left", margin: 0,
  });

  // Accent line under title
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 0.5, y: 2.85, w: 4.6, h: 0.055,
    fill: { color: C.accent }, line: { color: C.accent, width: 0 },
  });

  // Subtitle
  sl.addText("Laboratorio de Seguridad Web\nOfensiva y Defensiva", {
    x: 0.5, y: 3.1, w: 7, h: 1.1,
    fontSize: 21, fontFace: "Calibri",
    color: C.mutedLt, align: "left", margin: 0,
  });

  // Tag badges
  const tags = ["OWASP Top 10", "12 Vulnerabilidades", "IA + Auto-Patch", "Entorno Educativo"];
  tags.forEach((t, i) => {
    const xPos = 0.5 + i * 2.28;
    sl.addShape(pres.shapes.RECTANGLE, {
      x: xPos, y: 4.6, w: 2.1, h: 0.38,
      fill: { color: C.bgCard2 },
      line: { color: C.border, width: 1 },
    });
    sl.addText(t, {
      x: xPos, y: 4.6, w: 2.1, h: 0.38,
      fontSize: 9, fontFace: "Consolas",
      color: C.accent2, align: "center", margin: 0, valign: "middle",
    });
  });

  // Version stamp
  sl.addText("v1.0  ·  2026", {
    x: 8.5, y: 5.2, w: 1.4, h: 0.3,
    fontSize: 9, fontFace: "Consolas", color: C.muted,
    align: "right", margin: 0,
  });
}

// ════════════════════════════════════════════════════════════════
// SLIDE 2 — EL PROBLEMA
// ════════════════════════════════════════════════════════════════
{
  const sl = pres.addSlide();
  sl.background = { color: C.bg };

  // Thin top accent
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 0, y: 0, w: 10, h: 0.04,
    fill: { color: C.red }, line: { color: C.red, width: 0 },
  });

  // Section label
  sl.addText("01  /  EL PROBLEMA", {
    x: 0.5, y: 0.2, w: 4, h: 0.3,
    fontSize: 10, fontFace: "Consolas",
    color: C.red, align: "left", margin: 0, charSpacing: 3,
  });

  // Title
  sl.addText("La brecha entre\ndesarrollo y seguridad", {
    x: 0.5, y: 0.55, w: 6, h: 1.4,
    fontSize: 34, fontFace: "Arial Black",
    bold: true, color: C.white, align: "left", margin: 0,
  });

  // Big stat — left
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 0.5, y: 2.15, w: 2.1, h: 1.6,
    fill: { color: C.bgCard },
    line: { color: C.red, width: 1 },
    shadow: makeShadow(),
  });
  sl.addText("94%", {
    x: 0.5, y: 2.25, w: 2.1, h: 0.85,
    fontSize: 44, fontFace: "Arial Black",
    bold: true, color: C.red, align: "center", margin: 0,
  });
  sl.addText("de apps web tienen\nvulnerabilidades críticas", {
    x: 0.5, y: 3.05, w: 2.1, h: 0.6,
    fontSize: 9.5, fontFace: "Calibri",
    color: C.mutedLt, align: "center", margin: 0,
  });

  // Big stat — center
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 2.8, y: 2.15, w: 2.1, h: 1.6,
    fill: { color: C.bgCard },
    line: { color: C.yellow, width: 1 },
    shadow: makeShadow(),
  });
  sl.addText("$4.5M", {
    x: 2.8, y: 2.25, w: 2.1, h: 0.85,
    fontSize: 40, fontFace: "Arial Black",
    bold: true, color: C.yellow, align: "center", margin: 0,
  });
  sl.addText("costo promedio por\nbrecha de seguridad", {
    x: 2.8, y: 3.05, w: 2.1, h: 0.6,
    fontSize: 9.5, fontFace: "Calibri",
    color: C.mutedLt, align: "center", margin: 0,
  });

  // Big stat — right-ish
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 5.1, y: 2.15, w: 2.1, h: 1.6,
    fill: { color: C.bgCard },
    line: { color: C.accent, width: 1 },
    shadow: makeShadow(),
  });
  sl.addText("10+", {
    x: 5.1, y: 2.25, w: 2.1, h: 0.85,
    fontSize: 44, fontFace: "Arial Black",
    bold: true, color: C.accent, align: "center", margin: 0,
  });
  sl.addText("OWASP Top 10 activos\nsin mitigación típica", {
    x: 5.1, y: 3.05, w: 2.1, h: 0.6,
    fontSize: 9.5, fontFace: "Calibri",
    color: C.mutedLt, align: "center", margin: 0,
  });

  // Problem list
  const problems = [
    "Los equipos de desarrollo carecen de entornos seguros para practicar ataques reales",
    "Las revisiones de código no detectan todas las vulnerabilidades funcionales",
    "Las herramientas de pentest comerciales son costosas y difíciles de configurar",
    "No existe un ciclo cerrado atacar → detectar → parchear → verificar accesible",
  ];
  problems.forEach((p, i) => {
    sl.addShape(pres.shapes.RECTANGLE, {
      x: 7.4, y: 0.55 + i * 1.1, w: 0.04, h: 0.65,
      fill: { color: i === 0 ? C.red : C.muted }, line: { color: C.muted, width: 0 },
    });
    sl.addText(p, {
      x: 7.6, y: 0.55 + i * 1.1, w: 2.1, h: 0.8,
      fontSize: 10, fontFace: "Calibri", color: C.mutedLt,
      align: "left", margin: 0,
    });
  });

  // Bottom bar
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 0, y: 5.4, w: 10, h: 0.225,
    fill: { color: C.bgCard }, line: { color: C.border, width: 0 },
  });
  sl.addText("Fuente: IBM Cost of a Data Breach Report 2024  ·  OWASP Testing Guide", {
    x: 0.5, y: 5.42, w: 9, h: 0.2,
    fontSize: 8.5, fontFace: "Calibri", color: C.muted, align: "left", margin: 0,
  });
}

// ════════════════════════════════════════════════════════════════
// SLIDE 3 — NUESTRA SOLUCIÓN
// ════════════════════════════════════════════════════════════════
{
  const sl = pres.addSlide();
  sl.background = { color: C.bg };

  sl.addShape(pres.shapes.RECTANGLE, {
    x: 0, y: 0, w: 10, h: 0.04,
    fill: { color: C.green }, line: { color: C.green, width: 0 },
  });

  sl.addText("02  /  LA SOLUCIÓN", {
    x: 0.5, y: 0.2, w: 4, h: 0.3,
    fontSize: 10, fontFace: "Consolas",
    color: C.green, align: "left", margin: 0, charSpacing: 3,
  });

  sl.addText("Un laboratorio controlado\nde ataque y reparación", {
    x: 0.5, y: 0.55, w: 7, h: 1.35,
    fontSize: 34, fontFace: "Arial Black",
    bold: true, color: C.white, align: "left", margin: 0,
  });

  // Description
  sl.addText("CyberSec CMS Lab proporciona un entorno aislado donde los equipos pueden\nexplotar vulnerabilidades OWASP reales y aplicar parches automáticos con IA.", {
    x: 0.5, y: 1.95, w: 8.5, h: 0.75,
    fontSize: 13.5, fontFace: "Calibri", color: C.mutedLt,
    align: "left", margin: 0,
  });

  // Solution cards
  const cards = [
    { icon: "⚔", label: "Ataque Real",    desc: "12 vectores OWASP ejecutados automáticamente sobre CMS vulnerable", col: C.red },
    { icon: "🔍", label: "Detección",      desc: "Scoring de postura, evidencias, recon y fuzzing DAST genérico",     col: C.yellow },
    { icon: "🔧", label: "Auto-Parche IA", desc: "GPT analiza el código, genera el fix y lo aplica con validación AST", col: C.accent },
    { icon: "✅", label: "Verificación",   desc: "Tests e2e confirman que el parche cierra el vector de ataque",       col: C.green },
  ];

  cards.forEach((c, i) => {
    const xPos = 0.5 + i * 2.32;
    sl.addShape(pres.shapes.RECTANGLE, {
      x: xPos, y: 2.9, w: 2.1, h: 2.3,
      fill: { color: C.bgCard }, line: { color: C.border, width: 1 },
      shadow: makeShadow(),
    });
    sl.addShape(pres.shapes.RECTANGLE, {
      x: xPos, y: 2.9, w: 2.1, h: 0.055,
      fill: { color: c.col }, line: { color: c.col, width: 0 },
    });
    sl.addText(c.icon, {
      x: xPos, y: 3.05, w: 2.1, h: 0.5,
      fontSize: 22, align: "center", margin: 0,
    });
    sl.addText(c.label, {
      x: xPos, y: 3.6, w: 2.1, h: 0.35,
      fontSize: 13, fontFace: "Arial Black",
      bold: true, color: C.white, align: "center", margin: 0,
    });
    sl.addText(c.desc, {
      x: xPos + 0.1, y: 4.0, w: 1.9, h: 1.0,
      fontSize: 9.5, fontFace: "Calibri", color: C.muted,
      align: "center", margin: 0,
    });

    // Arrow between cards
    if (i < 3) {
      sl.addShape(pres.shapes.LINE, {
        x: xPos + 2.15, y: 4.0, w: 0.12, h: 0,
        line: { color: C.border, width: 1.5, dashType: "dash" },
      });
    }
  });
}

// ════════════════════════════════════════════════════════════════
// SLIDE 4 — ARQUITECTURA
// ════════════════════════════════════════════════════════════════
{
  const sl = pres.addSlide();
  sl.background = { color: C.bg };

  sl.addShape(pres.shapes.RECTANGLE, {
    x: 0, y: 0, w: 10, h: 0.04,
    fill: { color: C.accent }, line: { color: C.accent, width: 0 },
  });

  sl.addText("03  /  ARQUITECTURA", {
    x: 0.5, y: 0.2, w: 5, h: 0.3,
    fontSize: 10, fontFace: "Consolas",
    color: C.accent, align: "left", margin: 0, charSpacing: 3,
  });

  sl.addText("Tres capas. Un ciclo.", {
    x: 0.5, y: 0.55, w: 9, h: 0.9,
    fontSize: 36, fontFace: "Arial Black",
    bold: true, color: C.white, align: "left", margin: 0,
  });

  // Layer 1: Targets
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 0.35, y: 1.6, w: 2.8, h: 3.5,
    fill: { color: C.bgCard }, line: { color: C.red, width: 1 },
    shadow: makeShadow(),
  });
  sl.addText("TARGETS", {
    x: 0.35, y: 1.7, w: 2.8, h: 0.35,
    fontSize: 11, fontFace: "Consolas", bold: true,
    color: C.red, align: "center", margin: 0, charSpacing: 4,
  });
  const targetItems = [
    ":5000  CMS Flask",
    ":8000  Tienda Kirby",
    "12 vulns OWASP",
    "Código fuente expuesto",
    "Pristines restaurables",
  ];
  targetItems.forEach((t, i) => {
    sl.addText("›  " + t, {
      x: 0.5, y: 2.15 + i * 0.54, w: 2.6, h: 0.4,
      fontSize: 10.5, fontFace: "Consolas", color: C.mutedLt,
      align: "left", margin: 0,
    });
  });

  // Arrow 1→2
  sl.addShape(pres.shapes.LINE, {
    x: 3.2, y: 3.3, w: 0.5, h: 0,
    line: { color: C.border, width: 2 },
  });

  // Layer 2: Attack Engine
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 3.75, y: 1.6, w: 2.8, h: 3.5,
    fill: { color: C.bgCard }, line: { color: C.yellow, width: 1 },
    shadow: makeShadow(),
  });
  sl.addText("ATTACK ENGINE", {
    x: 3.75, y: 1.7, w: 2.8, h: 0.35,
    fontSize: 11, fontFace: "Consolas", bold: true,
    color: C.yellow, align: "center", margin: 0, charSpacing: 4,
  });
  const attackItems = [
    "CMSAttacker (12 vectors)",
    "Recon + Fingerprint",
    "Fuzzer DAST",
    "Exploit Chains",
    "AttackResult + scoring",
  ];
  attackItems.forEach((t, i) => {
    sl.addText("›  " + t, {
      x: 3.9, y: 2.15 + i * 0.54, w: 2.6, h: 0.4,
      fontSize: 10.5, fontFace: "Consolas", color: C.mutedLt,
      align: "left", margin: 0,
    });
  });

  // Arrow 2→3
  sl.addShape(pres.shapes.LINE, {
    x: 6.6, y: 3.3, w: 0.5, h: 0,
    line: { color: C.border, width: 2 },
  });

  // Layer 3: Dashboard + IA
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 7.15, y: 1.6, w: 2.5, h: 3.5,
    fill: { color: C.bgCard }, line: { color: C.green, width: 1 },
    shadow: makeShadow(),
  });
  sl.addText("DASHBOARD + IA", {
    x: 7.15, y: 1.7, w: 2.5, h: 0.35,
    fontSize: 11, fontFace: "Consolas", bold: true,
    color: C.green, align: "center", margin: 0, charSpacing: 3,
  });
  const dashItems = [
    ":8501  Streamlit",
    "GPT Auto-Patcher",
    "Historial SQLite",
    "Export JSON/CSV/MD",
    "Validación AST",
  ];
  dashItems.forEach((t, i) => {
    sl.addText("›  " + t, {
      x: 7.3, y: 2.15 + i * 0.54, w: 2.3, h: 0.4,
      fontSize: 10.5, fontFace: "Consolas", color: C.mutedLt,
      align: "left", margin: 0,
    });
  });

  // Footer note
  sl.addText("Todos los servicios corren en localhost · Entorno 100% aislado", {
    x: 0.35, y: 5.25, w: 9.3, h: 0.25,
    fontSize: 9, fontFace: "Calibri", color: C.muted,
    align: "center", margin: 0,
  });
}

// ════════════════════════════════════════════════════════════════
// SLIDE 5 — 12 VULNERABILIDADES
// ════════════════════════════════════════════════════════════════
{
  const sl = pres.addSlide();
  sl.background = { color: C.bg };

  sl.addShape(pres.shapes.RECTANGLE, {
    x: 0, y: 0, w: 10, h: 0.04,
    fill: { color: C.red }, line: { color: C.red, width: 0 },
  });

  sl.addText("04  /  VECTORES DE ATAQUE", {
    x: 0.5, y: 0.2, w: 5, h: 0.3,
    fontSize: 10, fontFace: "Consolas",
    color: C.red, align: "left", margin: 0, charSpacing: 3,
  });

  sl.addText("12 vulnerabilidades OWASP Top 10", {
    x: 0.5, y: 0.52, w: 9, h: 0.75,
    fontSize: 32, fontFace: "Arial Black",
    bold: true, color: C.white, align: "left", margin: 0,
  });

  const vulns = [
    { key: "sql_injection",       label: "SQL Injection",         sev: "CRITICAL", owasp: "A03", col: C.red },
    { key: "xss",                 label: "Cross-Site Scripting",  sev: "HIGH",     owasp: "A03", col: C.red },
    { key: "ssti",                label: "SSTI",                  sev: "CRITICAL", owasp: "A03", col: C.red },
    { key: "cmd_injection",       label: "Command Injection",     sev: "CRITICAL", owasp: "A03", col: C.red },
    { key: "path_traversal",      label: "Path Traversal",        sev: "HIGH",     owasp: "A01", col: C.yellow },
    { key: "idor",                label: "IDOR",                  sev: "HIGH",     owasp: "A01", col: C.yellow },
    { key: "auth_bypass",         label: "Auth Bypass",           sev: "CRITICAL", owasp: "A07", col: C.red },
    { key: "broken_access",       label: "Broken Access Ctrl",    sev: "HIGH",     owasp: "A01", col: C.yellow },
    { key: "info_disclosure",     label: "Info Disclosure",       sev: "MEDIUM",   owasp: "A05", col: C.accent },
    { key: "insecure_deseria",    label: "Insecure Deserializ.",  sev: "HIGH",     owasp: "A08", col: C.yellow },
    { key: "debug_exposure",      label: "Debug Exposure",        sev: "HIGH",     owasp: "A05", col: C.yellow },
    { key: "open_redirect",       label: "Open Redirect",         sev: "MEDIUM",   owasp: "A01", col: C.accent },
  ];

  const cols = 4, rows = 3;
  const cardW = 2.2, cardH = 1.07;
  const startX = 0.35, startY = 1.45, gapX = 0.18, gapY = 0.16;

  vulns.forEach((v, i) => {
    const col = i % cols;
    const row = Math.floor(i / cols);
    const x = startX + col * (cardW + gapX);
    const y = startY + row * (cardH + gapY);

    sl.addShape(pres.shapes.RECTANGLE, {
      x, y, w: cardW, h: cardH,
      fill: { color: C.bgCard }, line: { color: C.border, width: 1 },
      shadow: makeShadow(),
    });
    sl.addShape(pres.shapes.RECTANGLE, {
      x, y, w: 0.055, h: cardH,
      fill: { color: v.col }, line: { color: v.col, width: 0 },
    });
    sl.addText(v.label, {
      x: x + 0.15, y: y + 0.1, w: cardW - 0.2, h: 0.38,
      fontSize: 11.5, fontFace: "Arial Black",
      bold: true, color: C.white, align: "left", margin: 0,
    });
    sl.addText(v.sev, {
      x: x + 0.15, y: y + 0.49, w: 0.85, h: 0.25,
      fontSize: 8, fontFace: "Consolas", bold: true,
      color: v.col, align: "left", margin: 0,
    });
    sl.addText(v.owasp, {
      x: x + 1.35, y: y + 0.49, w: 0.8, h: 0.25,
      fontSize: 8, fontFace: "Consolas",
      color: C.muted, align: "right", margin: 0,
    });
    sl.addShape(pres.shapes.LINE, {
      x: x + 0.15, y: y + 0.77, w: cardW - 0.3, h: 0,
      line: { color: C.border, width: 0.5 },
    });
    sl.addText("OWASP " + v.owasp + " · " + v.key, {
      x: x + 0.15, y: y + 0.8, w: cardW - 0.2, h: 0.22,
      fontSize: 7.5, fontFace: "Consolas",
      color: C.muted, align: "left", margin: 0,
    });
  });
}

// ════════════════════════════════════════════════════════════════
// SLIDE 6 — EL FLUJO
// ════════════════════════════════════════════════════════════════
{
  const sl = pres.addSlide();
  sl.background = { color: C.bg };

  sl.addShape(pres.shapes.RECTANGLE, {
    x: 0, y: 0, w: 10, h: 0.04,
    fill: { color: C.accent }, line: { color: C.accent, width: 0 },
  });

  sl.addText("05  /  EL FLUJO", {
    x: 0.5, y: 0.2, w: 4, h: 0.3,
    fontSize: 10, fontFace: "Consolas",
    color: C.accent, align: "left", margin: 0, charSpacing: 3,
  });

  sl.addText("Ciclo cerrado: de la vulnerabilidad al parche", {
    x: 0.5, y: 0.55, w: 9, h: 0.75,
    fontSize: 30, fontFace: "Arial Black",
    bold: true, color: C.white, align: "left", margin: 0,
  });

  const steps = [
    { num: "01", label: "ATACAR",    desc: "CMSAttacker ejecuta los 12 vectores sobre los targets", col: C.red,    x: 0.4 },
    { num: "02", label: "DETECTAR",  desc: "AttackResult captura evidencias, payload y CVSS score", col: C.yellow, x: 2.8 },
    { num: "03", label: "ANALIZAR",  desc: "GPT Security Analyzer revisa el código y genera el fix", col: C.accent, x: 5.2 },
    { num: "04", label: "PARCHEAR",  desc: "apply_patch valida AST e inyecta el fix en el archivo", col: C.green,  x: 7.6 },
  ];

  steps.forEach((s) => {
    // Circle
    sl.addShape(pres.shapes.OVAL, {
      x: s.x + 0.55, y: 1.6, w: 0.9, h: 0.9,
      fill: { color: s.col }, line: { color: s.col, width: 0 },
    });
    sl.addText(s.num, {
      x: s.x + 0.55, y: 1.6, w: 0.9, h: 0.9,
      fontSize: 16, fontFace: "Arial Black",
      bold: true, color: "000000", align: "center", valign: "middle", margin: 0,
    });

    // Card
    sl.addShape(pres.shapes.RECTANGLE, {
      x: s.x, y: 2.65, w: 2.1, h: 2.5,
      fill: { color: C.bgCard }, line: { color: s.col, width: 1 },
      shadow: makeShadow(),
    });
    sl.addText(s.label, {
      x: s.x + 0.1, y: 2.75, w: 1.9, h: 0.45,
      fontSize: 14, fontFace: "Consolas",
      bold: true, color: s.col, align: "center", margin: 0, charSpacing: 3,
    });
    sl.addShape(pres.shapes.LINE, {
      x: s.x + 0.2, y: 3.22, w: 1.7, h: 0,
      line: { color: C.border, width: 0.5 },
    });
    sl.addText(s.desc, {
      x: s.x + 0.1, y: 3.3, w: 1.9, h: 1.5,
      fontSize: 10.5, fontFace: "Calibri", color: C.mutedLt,
      align: "center", margin: 0,
    });

    // Connector line between steps
    if (s.x < 7.6) {
      sl.addShape(pres.shapes.LINE, {
        x: s.x + 2.15, y: 2.05, w: 0.6, h: 0,
        line: { color: C.border, width: 1.5, dashType: "dash" },
      });
    }
  });

  // Cycle arrow label
  sl.addText("↺  El ciclo se puede reiniciar con reset_lab() para restaurar el estado vulnerable", {
    x: 0.5, y: 5.3, w: 9, h: 0.22,
    fontSize: 9.5, fontFace: "Calibri", color: C.muted,
    align: "center", margin: 0,
  });
}

// ════════════════════════════════════════════════════════════════
// SLIDE 7 — TECNOLOGÍAS
// ════════════════════════════════════════════════════════════════
{
  const sl = pres.addSlide();
  sl.background = { color: C.bg };

  sl.addShape(pres.shapes.RECTANGLE, {
    x: 0, y: 0, w: 10, h: 0.04,
    fill: { color: C.accent }, line: { color: C.accent, width: 0 },
  });

  sl.addText("06  /  TECNOLOGÍAS", {
    x: 0.5, y: 0.2, w: 5, h: 0.3,
    fontSize: 10, fontFace: "Consolas",
    color: C.accent, align: "left", margin: 0, charSpacing: 3,
  });

  sl.addText("Stack tecnológico", {
    x: 0.5, y: 0.55, w: 9, h: 0.8,
    fontSize: 36, fontFace: "Arial Black",
    bold: true, color: C.white, align: "left", margin: 0,
  });

  const techs = [
    { name: "Python 3",    role: "Lenguaje base",         desc: "Attacker, patcher, tests, exporters",  col: C.accent },
    { name: "Flask",       role: "Backend CMS",           desc: "CMS vulnerable :5000 y Tienda :8000",  col: C.yellow },
    { name: "Streamlit",   role: "Dashboard UI",          desc: "Interface :8501 con tabs, cache, live", col: C.green },
    { name: "SQLite",      role: "Persistencia",          desc: "Historial de runs, patches, baselines", col: C.accent2 },
    { name: "OpenAI GPT",  role: "Análisis IA",           desc: "Análisis de vulnerabilidades y fixes",  col: C.red },
    { name: "pytest",      role: "Testing",               desc: "Tests unitarios + e2e de patches",      col: C.muted },
  ];

  const techCols = 3;
  const tW = 2.8, tH = 1.65, gX = 0.37, gY = 0.25, sX = 0.55, sY = 1.55;

  techs.forEach((t, i) => {
    const col = i % techCols;
    const row = Math.floor(i / techCols);
    const x = sX + col * (tW + gX);
    const y = sY + row * (tH + gY);

    sl.addShape(pres.shapes.RECTANGLE, {
      x, y, w: tW, h: tH,
      fill: { color: C.bgCard }, line: { color: C.border, width: 1 },
      shadow: makeShadow(),
    });
    sl.addShape(pres.shapes.RECTANGLE, {
      x, y, w: tW, h: 0.055,
      fill: { color: t.col }, line: { color: t.col, width: 0 },
    });
    sl.addText(t.name, {
      x: x + 0.15, y: y + 0.1, w: tW - 0.2, h: 0.48,
      fontSize: 18, fontFace: "Arial Black",
      bold: true, color: C.white, align: "left", margin: 0,
    });
    sl.addText(t.role.toUpperCase(), {
      x: x + 0.15, y: y + 0.62, w: tW - 0.2, h: 0.28,
      fontSize: 8.5, fontFace: "Consolas",
      color: t.col, align: "left", margin: 0, charSpacing: 2,
    });
    sl.addText(t.desc, {
      x: x + 0.15, y: y + 0.93, w: tW - 0.2, h: 0.55,
      fontSize: 10, fontFace: "Calibri",
      color: C.muted, align: "left", margin: 0,
    });
  });
}

// ════════════════════════════════════════════════════════════════
// SLIDE 8 — IMPACTO / CIERRE
// ════════════════════════════════════════════════════════════════
{
  const sl = pres.addSlide();
  sl.background = { color: C.bg };

  // Background grid (same as title)
  for (let x = 0; x <= 10; x += 0.5) {
    sl.addShape(pres.shapes.LINE, {
      x, y: 0, w: 0, h: 5.625,
      line: { color: "21262d", width: 0.5 },
    });
  }
  for (let y = 0; y <= 5.625; y += 0.5) {
    sl.addShape(pres.shapes.LINE, {
      x: 0, y, w: 10, h: 0,
      line: { color: "21262d", width: 0.5 },
    });
  }

  // Right accent bar
  sl.addShape(pres.shapes.RECTANGLE, {
    x: 9.94, y: 0, w: 0.06, h: 5.625,
    fill: { color: C.green }, line: { color: C.green, width: 0 },
  });

  sl.addText("07  /  IMPACTO", {
    x: 0.5, y: 0.3, w: 4, h: 0.3,
    fontSize: 10, fontFace: "Consolas",
    color: C.green, align: "left", margin: 0, charSpacing: 3,
  });

  sl.addText("Aprender haciendo.\nSeguridad responsable.", {
    x: 0.5, y: 0.7, w: 8.5, h: 1.7,
    fontSize: 40, fontFace: "Arial Black",
    bold: true, color: C.white, align: "left", margin: 0,
  });

  // Pillars
  const pillars = [
    { label: "Educación Ofensiva", desc: "Practica ataques reales OWASP en entorno seguro y controlado", col: C.red },
    { label: "Reparación con IA",  desc: "Genera y aplica fixes automáticos validados con análisis AST", col: C.accent },
    { label: "Ciclo Completo",     desc: "De la vulnerabilidad al parche verificado en minutos, no días", col: C.green },
  ];

  pillars.forEach((p, i) => {
    const x = 0.5 + i * 3.1;
    sl.addShape(pres.shapes.RECTANGLE, {
      x, y: 2.65, w: 2.85, h: 1.9,
      fill: { color: C.bgCard }, line: { color: p.col, width: 1 },
      shadow: makeShadow(),
    });
    sl.addShape(pres.shapes.RECTANGLE, {
      x, y: 2.65, w: 2.85, h: 0.055,
      fill: { color: p.col }, line: { color: p.col, width: 0 },
    });
    sl.addText(p.label, {
      x: x + 0.15, y: 2.75, w: 2.6, h: 0.5,
      fontSize: 14, fontFace: "Arial Black",
      bold: true, color: C.white, align: "left", margin: 0,
    });
    sl.addText(p.desc, {
      x: x + 0.15, y: 3.3, w: 2.6, h: 1.0,
      fontSize: 11, fontFace: "Calibri",
      color: C.muted, align: "left", margin: 0,
    });
  });

  // Tagline
  sl.addText("No es un CTF. No es un scanner. Es un laboratorio de formación de ingenieros de seguridad.", {
    x: 0.5, y: 4.75, w: 9, h: 0.5,
    fontSize: 12, fontFace: "Calibri",
    italic: true, color: C.mutedLt, align: "center", margin: 0,
  });

  // Command prompt closer
  sl.addText("$ lab --status  →  posture: HARDENED  ·  vulns_open: 0  ·  patches: 12/12", {
    x: 0.5, y: 5.25, w: 9, h: 0.27,
    fontSize: 10, fontFace: "Consolas",
    color: C.green, align: "left", margin: 0,
  });
}

// ─── Write file ───
pres.writeFile({ fileName: "CyberSec_CMS_Lab_Presentacion.pptx" })
  .then(() => console.log("✔  CyberSec_CMS_Lab_Presentacion.pptx generado"))
  .catch(e => { console.error(e); process.exit(1); });
