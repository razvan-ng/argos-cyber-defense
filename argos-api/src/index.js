/**
 * API d'Argos: intermediari perquè SentinelX faci servir Gemini i Shodan sense que l'usuari
 * hagi de posar cap clau. Les claus (GEMINI_API_KEY i SHODAN_API_KEY) són secrets de Cloudflare
 * i no surten mai d'aquí: SentinelX envia la petició, aquest Worker hi afegeix la clau, la fa al
 * servei i retorna la resposta tal qual.
 *
 * Rutes (totes en JSON):
 *   GET  /v1/estat    quins serveis estan configurats
 *   POST /v1/gemini   { model, systemInstruction, contents, generationConfig } -> resposta en format Gemini
 *                     Prova Gemini (i un model més lleuger si està saturat) i, si no està disponible, la
 *                     IA de Cloudflare (Workers AI, gratuïta amb quota diària). El camp «argos_proveidor»
 *                     de la resposta diu quina IA ha redactat el text.
 *   POST /v1/shodan   { accio: "host" | "search" | "count" | "info", ip, query, facets } -> resposta de Shodan
 *   POST /v1/telegram { accio: "bot" | "missatge", text, silent } o multipart amb «document» (PDF) -> envia
 *                     als xats de l'equip (secret TELEGRAM_CHATS, IDs separats per comes) amb el bot de
 *                     TELEGRAM_TOKEN. Els xats els decideix l'API, no SentinelX.
 *
 * Protecció: només s'admeten les accions de SentinelX, la mida de les peticions és
 * limitada i cada ordinador té un màxim de consultes per minut. No es desa cap dada de les peticions.
 */
const GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/";
// flash-lite respon en ~1 s i està molt menys saturat que flash, que queda de reserva
const DEFAULT_MODEL = "gemini-3.5-flash-lite";
const GEMINI_FALLBACK = "gemini-3.5-flash"; // si el primer està saturat (503) o al límit (429)
const GEMINI_TIMEOUTS = [30000, 20000, 45000]; // ms per intent (la resta del temps, per a la IA de Cloudflare)
const WORKERS_AI_MODELS = ["@cf/google/gemma-4-26b-a4b-it", "@cf/meta/llama-3.3-70b-instruct-fp8-fast"];
const MAX_OUTPUT_TOKENS = 8192;
const SHODAN_URL = "https://api.shodan.io";
const MAX_BODY = 200_000;
const IP_RE = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F:]{2,39})$/;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/v1/estat" && request.method === "GET") {
        return json(200, { ok: true, versio: 2, gemini: Boolean(env.GEMINI_API_KEY), ia_cloudflare: Boolean(env.AI),
                           shodan: Boolean(env.SHODAN_API_KEY), telegram: Boolean(env.TELEGRAM_TOKEN && env.TELEGRAM_CHATS) });
      }
      if (request.headers.get("X-Argos-Client") !== "sentinelx") {
        return argosError(403, "Aquesta API només la pot fer servir SentinelX.");
      }
      if (request.method !== "POST") return argosError(405, "Mètode no permès.");
      if (url.pathname === "/v1/gemini") return await gemini(request, env);
      if (url.pathname === "/v1/shodan") return await shodan(request, env);
      if (url.pathname === "/v1/telegram") return await telegram(request, env);
      return argosError(404, "Aquesta ruta no existeix.");
    } catch (error) {
      return argosError(500, "Error intern de l'API d'Argos. Torneu-ho a provar d'aquí a una estona.");
    }
  },
};

async function gemini(request, env) {
  if (!env.GEMINI_API_KEY && !env.AI) return argosError(503, "L'API d'Argos encara no té configurada la IA.");
  if (!(await allowed(env.LIMIT_IA, request))) {
    return argosError(429, "L'API d'Argos limita les consultes d'IA a 8 per minut i ordinador. Espereu un minut.");
  }
  const body = await readJson(request);
  if (!body || !Array.isArray(body.contents)) return argosError(400, "Petició d'IA no vàlida.");
  const generationConfig = { ...(body.generationConfig || {}) };
  generationConfig.maxOutputTokens = Math.min(Number(generationConfig.maxOutputTokens) || MAX_OUTPUT_TOKENS, MAX_OUTPUT_TOKENS);

  // Traduccions de SentinelX: primer la IA de Cloudflare (quota gratuïta, sense saturació); Gemini si falla
  // shortcut: es reconeixen pel text del prompt de core/ai_assistant.py; si canvia, tornen a anar primer a Gemini
  const prompt = (body.contents[0]?.parts || []).map((part) => part.text || "").join("");
  const expected = prompt.startsWith("Tradueix al català") ? Number(prompt.match(/exactament (\d+) textos/)?.[1]) : 0;
  if (expected && env.AI) {
    const cloudflare = await workersAI(env, body, generationConfig, [WORKERS_AI_MODELS[1]]);
    if (cloudflare && (await translationCount(cloudflare.clone())) === expected) return cloudflare;
    console.log("Traducció: Cloudflare no ha retornat el nombre de textos esperat, es prova Gemini");
  }

  let lastError = null;
  if (env.GEMINI_API_KEY) {
    // Sempre el mateix ordre, també per a les versions antigues de SentinelX que demanen flash
    // Els 503 («high demand») de Google solen durar uns segons: es torna a provar el primer model abans de canviar
    const models = [DEFAULT_MODEL, DEFAULT_MODEL, GEMINI_FALLBACK];
    for (const [index, model] of models.entries()) {
      if (index === 1 && lastError?.status !== 503) continue;
      if (index === 1) await new Promise((resolve) => setTimeout(resolve, 1500));
      // Temps màxim per intent: si Google es queda penjat es passa al model següent i a la IA de Cloudflare,
      // i SentinelX (que espera fins a 180 s) rep una resposta abans de rendir-se
      let upstream, text;
      try {
        upstream = await fetch(`${GEMINI_URL}${model}:generateContent`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "x-goog-api-key": env.GEMINI_API_KEY },
          body: JSON.stringify({ systemInstruction: body.systemInstruction, contents: body.contents, generationConfig }),
          signal: AbortSignal.timeout(GEMINI_TIMEOUTS[index] ?? GEMINI_TIMEOUTS.at(-1)),
        });
        text = await upstream.text();
      } catch (error) {
        console.log(`Gemini ${model}: sense resposta (${error.name})`);
        lastError = { status: 504, text: JSON.stringify({ error: { message: "Google Gemini no ha respost a temps." } }) };
        continue;
      }
      if (upstream.ok) return withProvider(text, `Google Gemini (${model})`);
      lastError = { status: upstream.status, text };
      // Només el codi i el missatge d'error de Google (cap dada de la petició), per diagnosticar amb «wrangler tail»
      console.log(`Gemini ${model}: HTTP ${upstream.status} ${text.slice(0, 200).replace(/\s+/g, " ")}`);
      if (![429, 500, 503].includes(upstream.status)) break; // clau sense permís, petició errònia...: no es reintenta
    }
  }
  if (env.AI && !expected) {
    const cloudflare = await workersAI(env, body, generationConfig);
    if (cloudflare) return cloudflare;
  }
  if (lastError) return new Response(lastError.text, { status: lastError.status, headers: JSON_HEADERS });
  return argosError(503, "Cap servei d'IA no està disponible ara mateix. Torneu-ho a provar d'aquí a una estona.");
}

async function workersAI(env, body, generationConfig, models = WORKERS_AI_MODELS) {
  // Converteix la petició de format Gemini a missatges de xat i la resposta, de nou, a format Gemini
  const textOf = (parts) => (parts || []).map((part) => part.text || "").join("\n");
  const messages = [];
  const system = textOf(body.systemInstruction?.parts);
  if (system) messages.push({ role: "system", content: `${system}\nRespon només amb el JSON, sense cap text abans ni després.` });
  for (const item of body.contents) {
    messages.push({ role: item.role === "model" ? "assistant" : "user", content: textOf(item.parts) });
  }
  for (const model of models) {
    try {
      const result = await env.AI.run(model, {
        messages,
        max_tokens: Math.min(generationConfig.maxOutputTokens, 4096),
        temperature: generationConfig.temperature ?? 0.3,
      });
      const text = typeof result?.response === "string" ? result.response
        : result?.response ? JSON.stringify(result.response) : result?.choices?.[0]?.message?.content || "";
      if (text) {
        const gemini = { candidates: [{ content: { role: "model", parts: [{ text }] } }] };
        return withProvider(JSON.stringify(gemini), `IA de Cloudflare (${model.split("/").pop()})`);
      }
    } catch (error) {
      // quota diària exhaurida o model no disponible: es prova el següent
    }
  }
  return null;
}

async function translationCount(response) {
  try {
    const data = await response.json();
    const text = data.candidates[0].content.parts[0].text.trim().replace(/^```(?:json)?\s*|\s*```$/g, "");
    const items = JSON.parse(text).traduccions;
    return Array.isArray(items) ? items.length : -1;
  } catch {
    return -1;
  }
}

function withProvider(text, provider) {
  const data = JSON.parse(text);
  data.argos_proveidor = provider;
  return new Response(JSON.stringify(data), { status: 200, headers: JSON_HEADERS });
}

async function shodan(request, env) {
  if (!env.SHODAN_API_KEY) return argosError(503, "L'API d'Argos encara no té configurat Shodan.");
  if (!(await allowed(env.LIMIT_SHODAN, request))) {
    return argosError(429, "L'API d'Argos limita les consultes de Shodan a 20 per minut i ordinador. Espereu un minut.");
  }
  const body = await readJson(request);
  if (!body) return argosError(400, "Petició de Shodan no vàlida.");
  const params = new URLSearchParams({ key: env.SHODAN_API_KEY });
  let path;
  if (body.accio === "host") {
    if (!IP_RE.test(String(body.ip || ""))) return argosError(400, "Adreça IP no vàlida.");
    path = `/shodan/host/${encodeURIComponent(body.ip)}`;
  } else if (body.accio === "search" || body.accio === "count") {
    const query = String(body.query || "").trim().slice(0, 200);
    if (!query) return argosError(400, "Falta el servei o producte a cercar.");
    params.set("query", query);
    if (body.facets) params.set("facets", String(body.facets).slice(0, 200));
    if (body.accio === "search") params.set("minify", "true");
    path = `/shodan/host/${body.accio}`;
  } else if (body.accio === "info") {
    path = "/api-info";
  } else {
    return argosError(400, "Acció de Shodan no permesa.");
  }
  const upstream = await fetch(`${SHODAN_URL}${path}?${params}`, { headers: { "User-Agent": "argos-api" } });
  return passThrough(upstream);
}

const TELEGRAM_MAX_DOC = 20_000_000;

async function telegram(request, env) {
  const chats = String(env.TELEGRAM_CHATS || "").split(/[,;]/).map((c) => c.trim()).filter(Boolean);
  if (!env.TELEGRAM_TOKEN || !chats.length) return argosError(503, "L'API d'Argos encara no té configurat Telegram.");
  if (!(await allowed(env.LIMIT_TELEGRAM, request))) {
    return argosError(429, "L'API d'Argos limita els enviaments a Telegram a 20 per minut i ordinador. Espereu un minut.");
  }
  const call = (method, body) => fetch(`https://api.telegram.org/bot${env.TELEGRAM_TOKEN}/${method}`, { method: "POST", body })
    .then((r) => r.json()).catch(() => ({ ok: false, description: "sense resposta" }));
  const isForm = (request.headers.get("Content-Type") || "").startsWith("multipart/form-data");
  const body = isForm ? null : await readJson(request);
  let send;
  if (isForm) {
    const form = await request.formData();
    const file = form.get("document");
    if (!file || typeof file === "string" || file.size > TELEGRAM_MAX_DOC) return argosError(400, "Document no vàlid o massa gran (màxim 20 MB).");
    send = (chat) => {
      const out = new FormData();
      out.set("chat_id", chat);
      out.set("document", file, file.name || "informe.pdf");
      out.set("caption", String(form.get("caption") || "").slice(0, 1024));
      out.set("parse_mode", "HTML");
      out.set("disable_notification", form.get("silent") === "true" ? "true" : "false");
      return call("sendDocument", out);
    };
  } else if (body && body.accio === "bot") {
    const info = await call("getMe");
    if (!info.ok) return argosError(502, "El token de Telegram de l'API d'Argos no és vàlid.");
    // Nom de cada destinatari (o l'error), per comprovar que els IDs són els dels treballadors
    const noms = await Promise.all(chats.map(async (chat) => {
      const form = new FormData();
      form.set("chat_id", chat);
      const r = await call("getChat", form);
      return r.ok ? (r.result.first_name || r.result.title || r.result.username || "?") : `error: ${r.description || "desconegut"}`;
    }));
    return json(200, { ...info.result, xats: chats.length, destinataris: noms });
  } else if (body && body.accio === "missatge") {
    const text = String(body.text || "").slice(0, 4096);
    if (!text) return argosError(400, "Falta el missatge.");
    send = (chat) => {
      const out = new FormData();
      for (const [k, v] of Object.entries({ chat_id: chat, text, parse_mode: "HTML", disable_web_page_preview: "true",
                                             disable_notification: body.silent ? "true" : "false" })) out.set(k, v);
      return call("sendMessage", out);
    };
  } else {
    return argosError(400, "Acció de Telegram no permesa.");
  }
  const results = await Promise.all(chats.map(send));
  const failed = results.filter((r) => !r.ok).map((r) => r.description || "error");
  if (failed.length) {
    return argosError(502, `No s'ha pogut enviar a ${failed.length} de ${chats.length} xat(s): ${failed.join(" | ")}`);
  }
  return json(200, { ok: true, xats: chats.length });
}

async function allowed(limiter, request) {
  if (!limiter) return true; // sense el límit configurat (p. ex. en proves locals), no es limita
  const key = request.headers.get("CF-Connecting-IP") || "local";
  const { success } = await limiter.limit({ key });
  return success;
}

async function readJson(request) {
  const text = await request.text();
  if (text.length > MAX_BODY) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

const JSON_HEADERS = { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" };

async function passThrough(upstream) {
  // La resposta del servei es retorna tal qual (sense capçaleres que puguin revelar res)
  return new Response(await upstream.text(), { status: upstream.status, headers: JSON_HEADERS });
}

function json(status, data) {
  return new Response(JSON.stringify(data), { status, headers: JSON_HEADERS });
}

function argosError(status, message) {
  // «argos: true» indica a SentinelX que el missatge és de l'API d'Argos i ja és en català
  return json(status, { error: { message, argos: true } });
}
