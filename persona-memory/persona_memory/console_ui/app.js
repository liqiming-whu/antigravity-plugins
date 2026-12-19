// Persona Memory Local Multi-Persona Web Console (Zero external dependencies, strict XSS-safe DOM)

const state = {
  csrfToken: "",
  profiles: [],
  activeProfileId: null,
  profileEpoch: 0,
  activeTab: "memories",
  profileAbort: null,
  memories: [],
  searchModeActive: false,
  selectedDetail: null,
  selectedProfileId: null,
  graphData: { nodes: [], links: [] },
  graphSim: null,
  hidePrivate: (() => {
    try { return localStorage.getItem("pm_hide_private") === "1"; } catch { return false; }
  })(),
  proactiveData: null,
  selectedProactiveMode: "off",
};

function syncPrivacyShieldUi() {
  const btn = $("btnPrivacyShield");
  if (!btn) return;
  btn.textContent = state.hidePrivate ? "🛡 私密已隐藏" : "🛡 私密可见";
  btn.classList.toggle("btn-shield-active", state.hidePrivate);
}

const $ = (id) => document.getElementById(id);

function showToast(msg, isError = false) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.toggle("error", Boolean(isError));
  el.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add("hidden"), 3800);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clearEl(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return "-";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatTime(iso) {
  if (!iso) return "-";
  return String(iso).replace("T", " ").replace("+00:00", " UTC");
}

async function apiFetch(url, { method = "GET", body = null, signal = null } = {}) {
  const headers = {};
  if (method !== "GET" && method !== "HEAD") {
    headers["X-CSRF-Token"] = state.csrfToken;
  }
  if (body !== null) {
    headers["Content-Type"] = "application/json";
  }
  const resp = await fetch(url, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : undefined,
    credentials: "same-origin",
    signal,
  });
  const data = await resp.json().catch(() => ({ ok: false, detail: `HTTP ${resp.status}` }));
  if (!resp.ok) {
    throw new Error(data.detail || data.message || `请求失败 (${resp.status})`);
  }
  return data;
}

function profileApiFor(profileId, suffix) {
  if (!profileId) throw new Error("尚未选择角色");
  return `/ai/${encodeURIComponent(profileId)}/api${suffix}`;
}

function profileApi(suffix) {
  return profileApiFor(state.activeProfileId, suffix);
}

// ── Profile Switching (Strict isolation: abort inflight & clear UI) ─────────

function renderProfilePills() {
  const container = $("profilePills");
  clearEl(container);
  if (!state.profiles.length) {
    container.appendChild(el("span", "muted", "尚未注册任何角色记忆库"));
    return;
  }
  for (const p of state.profiles) {
    const label = `${p.display_name || p.profile_id} (${p.active_concepts ?? p.total_concepts ?? 0})`;
    const btn = el("button", `profile-pill${p.profile_id === state.activeProfileId ? " active" : ""}`, label);
    btn.type = "button";
    btn.addEventListener("click", () => selectProfile(p.profile_id));
    container.appendChild(btn);
  }
}

function resetProfileViewState() {
  state.profileEpoch += 1;
  if (state.profileAbort) {
    state.profileAbort.abort();
  }
  state.profileAbort = new AbortController();
  state.memories = [];
  state.searchModeActive = false;
  state.selectedDetail = null;
  state.selectedProfileId = null;
  state.graphData = { nodes: [], links: [] };
  stopGraphLoop();

  $("searchInput").value = "";
  $("btnClearSearch").classList.add("hidden");
  $("searchBanner").classList.add("hidden");
  $("detailDrawer").classList.add("hidden");
  clearEl($("memoryList"));
  clearEl($("reviewList"));
  clearEl($("conflictList"));
  clearEl($("backupList"));
  $("hygieneSummary").classList.add("hidden");
}

async function selectProfile(profileId) {
  state.activeProfileId = profileId;
  renderProfilePills();
  resetProfileViewState();
  await reloadActiveProfile();
}

async function reloadActiveProfile() {
  if (!state.activeProfileId) return;
  const reqProfile = state.activeProfileId;
  const epoch = state.profileEpoch;
  const signal = state.profileAbort?.signal;
  try {
    const st = await apiFetch(profileApiFor(reqProfile, "/status"), { signal });
    if (epoch !== state.profileEpoch || reqProfile !== state.activeProfileId) return;
    renderStats(st);
    const pIdx = state.profiles.findIndex((p) => p.profile_id === st.profile_id);
    if (pIdx >= 0) {
      state.profiles[pIdx] = st;
      renderProfilePills();
    }
    await loadCurrentTab(signal, epoch);
    if (state.activeTab !== "settings") {
      refreshProactiveBadge(signal, epoch);
    }
  } catch (err) {
    if (err.name === "AbortError") return;
    showToast(err.message, true);
  }
}

function renderStats(st) {
  $("statActive").textContent = `${st.active_concepts ?? st.total_concepts ?? 0} 条（归档 ${st.archived_concepts ?? 0}）`;
  $("statBoot").textContent = `${st.boot_concepts ?? 0} 条`;
  const emb = st.semantic_enabled
    ? `${st.embedded_current_model ?? 0} / ${st.total_concepts ?? 0} (${st.embedding_model || "local"})`
    : "离线纯词法模式";
  $("statEmbedded").textContent = emb;
  const revCnt = st.pending_reviews ?? 0;
  $("statReviews").textContent = `${revCnt} 项`;
  const badge = $("badgeReviews");
  badge.textContent = String(revCnt);
  badge.classList.toggle("hidden", revCnt <= 0);
  $("statHealth").textContent = `${(st.journal_mode || "-").toUpperCase()} · ${st.integrity || "-"} · 备份 ${st.backups_count ?? 0}`;
}

async function loadCurrentTab(signal = state.profileAbort?.signal, epoch = state.profileEpoch) {
  if (!state.activeProfileId) return;
  if (state.activeTab === "memories") {
    if (state.searchModeActive && $("searchInput").value.trim()) {
      await runSearch(signal, epoch);
    } else {
      await loadMemories(signal, epoch);
    }
  } else if (state.activeTab === "graph") {
    await loadGraph(signal, epoch);
  } else if (state.activeTab === "reviews") {
    await loadReviews(signal, epoch);
  } else if (state.activeTab === "conflicts") {
    await loadConflicts(signal, epoch);
  } else if (state.activeTab === "backups") {
    await loadBackups(signal, epoch);
  } else if (state.activeTab === "settings") {
    await loadProactiveSettings(signal, epoch);
  }
}

async function refreshProactiveBadge(signal = state.profileAbort?.signal, epoch = state.profileEpoch) {
  const reqProfile = state.activeProfileId;
  if (!reqProfile) return;
  try {
    const data = await apiFetch(profileApiFor(reqProfile, "/proactive"), { signal });
    if (epoch !== state.profileEpoch || reqProfile !== state.activeProfileId) return;
    state.proactiveData = data;
    const mode = data?.config?.mode || "off";
    const badge = $("badgeProactiveMode");
    if (badge) {
      badge.textContent = mode.toUpperCase();
      badge.classList.toggle("hidden", mode === "off");
    }
  } catch {
    // ignore badge errors
  }
}

// ── Tab 1: Memories & Search ────────────────────────────────────────────────

function populateWorldFilter(worlds) {
  const sel = $("filterWorld");
  const cur = sel.value;
  clearEl(sel);
  sel.appendChild(el("option", "", "全部分区 (world)"));
  sel.firstChild.value = "";
  for (const [w, cnt] of Object.entries(worlds || {}).sort()) {
    const opt = el("option", "", `${w} (${cnt})`);
    opt.value = w;
    sel.appendChild(opt);
  }
  if ([...sel.options].some((o) => o.value === cur)) {
    sel.value = cur;
  }
}

async function loadMemories(signal = state.profileAbort?.signal, epoch = state.profileEpoch) {
  const reqProfile = state.activeProfileId;
  const params = new URLSearchParams();
  if ($("filterWorld").value) params.set("world", $("filterWorld").value);
  if ($("filterKind").value) params.set("kind", $("filterKind").value);
  if ($("filterArchived").checked) params.set("include_archived", "true");
  params.set("limit", "250");

  const data = await apiFetch(profileApiFor(reqProfile, `/memories?${params.toString()}`), { signal });
  if (epoch !== state.profileEpoch || reqProfile !== state.activeProfileId) return;
  populateWorldFilter(data.facets?.worlds);
  state.memories = data.items || [];
  $("searchBanner").classList.add("hidden");
  renderMemoryCards(state.memories, false);
}

async function runSearch(signal = state.profileAbort?.signal, epoch = state.profileEpoch) {
  const reqProfile = state.activeProfileId;
  const q = $("searchInput").value.trim();
  if (!q) {
    state.searchModeActive = false;
    $("btnClearSearch").classList.add("hidden");
    return loadMemories(signal, epoch);
  }
  state.searchModeActive = true;
  $("btnClearSearch").classList.remove("hidden");

  const params = new URLSearchParams({
    q,
    mode: $("searchMode").value,
    limit: "30",
  });
  if ($("filterWorld").value) params.set("world", $("filterWorld").value);
  if ($("filterKind").value) params.set("kind", $("filterKind").value);
  if ($("filterArchived").checked) params.set("include_archived", "true");

  const data = await apiFetch(profileApiFor(reqProfile, `/search?${params.toString()}`), { signal });
  if (epoch !== state.profileEpoch || reqProfile !== state.activeProfileId) return;
  const banner = $("searchBanner");
  banner.textContent = `检索「${data.query}」· 模式：${data.mode}（语义引擎：${data.used_semantic ? "已启用" : "未启用"}）· 命中 ${(data.results || []).length} 条`;
  banner.classList.remove("hidden");
  renderMemoryCards(data.results || [], true);
}

function worldChipClass(world) {
  if (world === "work") return "tag-chip chip-work";
  if (String(world || "").startsWith("novel:")) return "tag-chip chip-novel";
  return "tag-chip";
}

function renderMemoryCards(items, isSearch) {
  const list = $("memoryList");
  clearEl(list);
  const visibleItems = state.hidePrivate
    ? items.filter((it) => (it.meta?.kind || it.kind) !== "private")
    : items;
  if (!visibleItems.length) {
    list.appendChild(
      el(
        "div",
        "empty-state",
        state.hidePrivate && items.length
          ? "当前结果均为 private 私密记忆，已由顶栏防窥护盾隐藏。"
          : isSearch
            ? "没有命中相关记忆，试试换个大白话说法或清空筛选。"
            : "这个角色目前还没有记录记忆。",
      ),
    );
    return;
  }
  const selectedId = state.selectedDetail?.focal?.id;
  for (const item of visibleItems) {
    const meta = item.meta || {};
    const card = el(
      "article",
      `memory-card${meta.archived ? " archived" : ""}${item.id === selectedId ? " selected" : ""}`
    );
    const head = el("div", "card-head");
    head.appendChild(el("h3", "card-title", `#${item.id} ${item.name}`));
    if (isSearch && item.score !== undefined) {
      const scoreText = item.semantic_similarity !== null && item.semantic_similarity !== undefined
        ? `总分 ${item.score} · 语义 ${item.semantic_similarity}`
        : `总分 ${item.score}`;
      head.appendChild(el("span", "tag-chip chip-good", scoreText));
    }
    card.appendChild(head);

    if (item.when_to_read) {
      card.appendChild(el("div", "card-cue", item.when_to_read));
    }
    card.appendChild(el("p", "card-snippet", item.snippet || ""));

    const chips = el("div", "meta-chips");
    chips.appendChild(el("span", worldChipClass(meta.world), meta.world || "daily"));
    chips.appendChild(el("span", "tag-chip", meta.kind || "episode"));
    chips.appendChild(el("span", "tag-chip", `重要度:${meta.importance || "medium"}`));
    if ((item.tags || []).includes("boot") || item.is_boot) {
      chips.appendChild(el("span", "tag-chip chip-boot", "boot"));
    }
    if (meta.archived) {
      chips.appendChild(el("span", "tag-chip chip-danger", "已归档"));
    }
    if (item.pending_review) {
      chips.appendChild(el("span", "tag-chip chip-danger", "待审核"));
    }
    for (const t of item.tags || []) {
      if (t !== "boot") chips.appendChild(el("span", "tag-chip", `#${t}`));
    }
    card.appendChild(chips);

    card.addEventListener("click", () => openDetail(item.id));
    list.appendChild(card);
  }
}

// ── Right Detail Drawer (Edit + Relations + Hard Purge) ─────────────────────

async function openDetail(conceptId) {
  const reqProfile = state.activeProfileId;
  const epoch = state.profileEpoch;
  const signal = state.profileAbort?.signal;
  try {
    const data = await apiFetch(profileApiFor(reqProfile, `/memories/${conceptId}`), { signal });
    if (epoch !== state.profileEpoch || reqProfile !== state.activeProfileId) return;
    state.selectedDetail = data;
    state.selectedProfileId = reqProfile;
    renderDetailDrawer(data);
  } catch (err) {
    if (err.name === "AbortError") return;
    showToast(err.message, true);
  }
}

function renderDetailDrawer(data) {
  const f = data.focal;
  const meta = f.meta || {};
  $("detailDrawer").classList.remove("hidden");
  $("detailIdBadge").textContent = `#${f.id} · rev ${meta.revision ?? 1}`;
  $("detailTitle").textContent = f.name;

  const metaRow = $("detailMetaRow");
  clearEl(metaRow);
  metaRow.appendChild(el("span", worldChipClass(meta.world), meta.world || "daily"));
  metaRow.appendChild(el("span", "tag-chip", `source:${meta.source || "conversation"}`));
  metaRow.appendChild(el("span", "tag-chip", `host:${meta.host || "-"}`));
  if (f.pending_review) metaRow.appendChild(el("span", "tag-chip chip-danger", "存在待审核快照"));

  $("editName").value = f.name || "";
  $("editWorld").value = meta.world || "daily";
  $("editKind").value = meta.kind || "episode";
  $("editImportance").value = meta.importance || "medium";
  $("editConfidence").value = meta.confidence || "confirmed";
  $("editBoot").checked = (f.tags || []).includes("boot");
  $("editArchived").checked = Boolean(meta.archived);
  $("editCue").value = f.when_to_read || "";
  $("editContent").value = f.content || "";
  $("purgeConfirmInput").value = "";

  const relBox = $("detailRelations");
  clearEl(relBox);
  const addRelGroup = (title, list, suffixFn) => {
    if (!list || !list.length) return;
    for (const item of list) {
      const chip = el("button", "tag-chip chip-btn", `${title}: #${item.id} ${item.name}${suffixFn(item)}`);
      chip.type = "button";
      chip.addEventListener("click", () => openDetail(item.id));
      relBox.appendChild(chip);
    }
  };
  addRelGroup("语义近邻", data.semantic_neighbors, (x) => ` (${x.similarity})`);
  addRelGroup("共读出边", data.outgoing, (x) => ` (w=${x.weight})`);
  addRelGroup("共读进边", data.incoming, (x) => ` (w=${x.weight})`);
  if (!relBox.childNodes.length) {
    relBox.appendChild(el("span", "muted", "暂无关联或语义近邻节点"));
  }
}

async function handleSaveEdit(evt) {
  evt.preventDefault();
  if (!state.selectedDetail?.focal) return;
  const boundProfile = state.selectedProfileId;
  if (!boundProfile || boundProfile !== state.activeProfileId) {
    showToast("当前角色已切换，请重新打开记忆详情后再保存", true);
    return;
  }
  const f = state.selectedDetail.focal;
  const meta = f.meta || {};
  const payload = {
    expected_revision: meta.revision ?? 1,
    new_name: $("editName").value.trim(),
    world: $("editWorld").value.trim(),
    kind: $("editKind").value,
    importance: $("editImportance").value,
    confidence: $("editConfidence").value,
    boot: $("editBoot").checked,
    archived: $("editArchived").checked,
    new_when_to_read: $("editCue").value.trim(),
    new_content: $("editContent").value.trim(),
  };
  try {
    await apiFetch(profileApiFor(boundProfile, `/memories/${f.id}`), { method: "PATCH", body: payload });
    showToast("记忆已保存修订");
    await reloadActiveProfile();
    await openDetail(f.id);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function handlePurgeMemory() {
  if (!state.selectedDetail?.focal) return;
  const boundProfile = state.selectedProfileId;
  if (!boundProfile || boundProfile !== state.activeProfileId) {
    showToast("当前角色已切换，已阻止跨角色清除操作", true);
    return;
  }
  const f = state.selectedDetail.focal;
  const confirmName = $("purgeConfirmInput").value.trim();
  if (confirmName !== f.name) {
    showToast(`请输入完整标题「${f.name}」以确认彻底遗忘`, true);
    return;
  }
  try {
    const res = await apiFetch(profileApiFor(boundProfile, `/memories/${f.id}/purge`), {
      method: "POST",
      body: { confirm_name: confirmName, expected_revision: f.meta?.revision ?? 1 },
    });
    showToast(`已彻底清除「${res.purged_name}」${res.backup_notice ? `（${res.backup_notice}）` : ""}`);
    state.selectedDetail = null;
    state.selectedProfileId = null;
    $("detailDrawer").classList.add("hidden");
    await reloadActiveProfile();
  } catch (err) {
    showToast(err.message, true);
  }
}

// ── Create Memory Modal ─────────────────────────────────────────────────────

function splitComma(str) {
  return String(str || "")
    .split(/[,，]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

async function handleCreateMemory(evt) {
  evt.preventDefault();
  const payload = {
    name: $("newName").value.trim(),
    world: $("newWorld").value.trim() || "daily",
    kind: $("newKind").value,
    importance: $("newImportance").value,
    confidence: $("newConfidence").value,
    when_to_read: $("newCue").value.trim() || null,
    tags: splitComma($("newTags").value),
    aliases: splitComma($("newAliases").value),
    boot: $("newBoot").checked,
    content: $("newContent").value.trim(),
    source: "manual",
  };
  const boundProfile = state.activeProfileId;
  try {
    const res = await apiFetch(profileApiFor(boundProfile, "/memories"), { method: "POST", body: payload });
    if (res.action === "duplicate_suspected") {
      // Preserve form draft when suspected duplicate is returned so the user never loses edits
      const cands = (res.candidates || []).map((c) => `#${c.id} ${c.name}`).join("、");
      showToast(`检测到高度相似记忆（${cands || res.reason}），已保留草稿供继续修改或直接修订原条目`, true);
      return;
    }
    $("createDialog").close();
    $("createMemoryForm").reset();
    $("newWorld").value = "daily";
    showToast(res.action === "created" ? `已写入新记忆 #${res.id}` : `检测到完全重复记忆（${res.action}）`);
    await reloadActiveProfile();
    if (res.id) await openDetail(res.id);
  } catch (err) {
    showToast(err.message, true);
  }
}

// ── Tab 2: Interactive Force-Directed Galaxy Canvas ─────────────────────────

function stopGraphLoop() {
  if (state.graphSim?.raf) {
    cancelAnimationFrame(state.graphSim.raf);
    state.graphSim.raf = null;
  }
}

async function loadGraph(signal = state.profileAbort?.signal, epoch = state.profileEpoch) {
  const reqProfile = state.activeProfileId;
  const inc = $("graphArchived").checked ? "true" : "false";
  const data = await apiFetch(profileApiFor(reqProfile, `/graph?include_archived=${inc}`), { signal });
  if (epoch !== state.profileEpoch || reqProfile !== state.activeProfileId) return;
  state.graphData = data;
  initGraphCanvas(data);
}

function nodeColor(n) {
  if (n.world === "work") return "#64a5ff";
  if (String(n.world || "").startsWith("novel:")) return "#b28dff";
  if (n.world === "daily") return "#e8a848";
  return "#43c59e";
}

function initGraphCanvas(data) {
  stopGraphLoop();
  const canvas = $("graphCanvas");
  const emptyEl = $("graphEmpty");
  const nodesAll = data.nodes || [];
  const nodesRaw = state.hidePrivate ? nodesAll.filter((n) => n.kind !== "private") : nodesAll;
  const visibleSet = new Set(nodesRaw.map((n) => n.id));
  const linksRaw = (data.links || []).filter((l) => visibleSet.has(l.source) && visibleSet.has(l.target));

  if (!nodesRaw.length) {
    emptyEl.classList.remove("hidden");
    const ctx = canvas.getContext("2d");
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    return;
  }
  emptyEl.classList.add("hidden");

  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  const width = Math.max(300, rect.width || 800);
  const height = Math.max(300, rect.height || 580);
  canvas.width = width * dpr;
  canvas.height = height * dpr;

  const nodes = nodesRaw.map((n, idx) => {
    const angle = (idx / Math.max(1, nodesRaw.length)) * Math.PI * 2;
    const radius = Math.min(width, height) * 0.28 + (idx % 3) * 28;
    return {
      ...n,
      x: width / 2 + Math.cos(angle) * radius,
      y: height / 2 + Math.sin(angle) * radius,
      vx: 0,
      vy: 0,
      r: n.is_boot ? 13 : Math.min(14, 7 + Math.sqrt(Math.max(1, n.degree || 1)) * 2),
    };
  });
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const links = linksRaw
    .map((l) => ({ ...l, s: byId.get(l.source), t: byId.get(l.target) }))
    .filter((l) => l.s && l.t);

  const sim = {
    nodes,
    links,
    width,
    height,
    dpr,
    scale: 1,
    offsetX: 0,
    offsetY: 0,
    dragging: null,
    panning: false,
    panStart: { x: 0, y: 0 },
    hovered: null,
    raf: null,
    ticks: 0,
  };
  state.graphSim = sim;

  const toWorld = (clientX, clientY) => {
    const r = canvas.getBoundingClientRect();
    return {
      x: (clientX - r.left - sim.offsetX) / sim.scale,
      y: (clientY - r.top - sim.offsetY) / sim.scale,
    };
  };

  const hitNode = (wx, wy) => {
    for (let i = nodes.length - 1; i >= 0; i--) {
      const n = nodes[i];
      const dx = wx - n.x;
      const dy = wy - n.y;
      if (dx * dx + dy * dy <= (n.r + 5) * (n.r + 5)) return n;
    }
    return null;
  };

  canvas.onpointerdown = (e) => {
    const pt = toWorld(e.clientX, e.clientY);
    const hit = hitNode(pt.x, pt.y);
    if (hit) {
      sim.dragging = hit;
      sim.dragMoved = false;
      sim.dragOrigin = { x: e.clientX, y: e.clientY };
    } else {
      sim.panning = true;
      sim.panStart = { x: e.clientX - sim.offsetX, y: e.clientY - sim.offsetY };
    }
  };
  canvas.onpointermove = (e) => {
    const pt = toWorld(e.clientX, e.clientY);
    if (sim.dragging) {
      if (Math.hypot(e.clientX - sim.dragOrigin.x, e.clientY - sim.dragOrigin.y) > 4) {
        sim.dragMoved = true;
      }
      sim.dragging.x = pt.x;
      sim.dragging.y = pt.y;
      sim.dragging.vx = 0;
      sim.dragging.vy = 0;
    } else if (sim.panning) {
      sim.offsetX = e.clientX - sim.panStart.x;
      sim.offsetY = e.clientY - sim.panStart.y;
    } else {
      sim.hovered = hitNode(pt.x, pt.y);
    }
  };
  canvas.onpointerup = () => {
    if (sim.dragging && !sim.dragMoved) {
      openDetail(sim.dragging.id);
    }
    sim.dragging = null;
    sim.panning = false;
  };
  canvas.onwheel = (e) => {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.1 : 0.9;
    sim.scale = Math.max(0.35, Math.min(2.8, sim.scale * factor));
  };

  const ctx = canvas.getContext("2d");

  const step = () => {
    if (state.activeTab !== "graph" || state.graphSim !== sim) {
      sim.raf = null;
      return;
    }
    // Gentle force simulation for first 220 ticks
    if (sim.ticks < 220) {
      sim.ticks++;
      const cx = width / 2;
      const cy = height / 2;
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        a.vx += (cx - a.x) * 0.0025;
        a.vy += (cy - a.y) * 0.0025;
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const d2 = Math.max(120, dx * dx + dy * dy);
          const f = 1400 / d2;
          const d = Math.sqrt(d2);
          a.vx += (dx / d) * f;
          a.vy += (dy / d) * f;
          b.vx -= (dx / d) * f;
          b.vy -= (dy / d) * f;
        }
      }
      for (const l of links) {
        const dx = l.t.x - l.s.x;
        const dy = l.t.y - l.s.y;
        const dist = Math.max(1, Math.hypot(dx, dy));
        const targetDist = 110;
        const k = (dist - targetDist) * 0.012;
        l.s.vx += (dx / dist) * k;
        l.s.vy += (dy / dist) * k;
        l.t.vx -= (dx / dist) * k;
        l.t.vy -= (dy / dist) * k;
      }
      for (const n of nodes) {
        if (n === sim.dragging) continue;
        n.vx *= 0.84;
        n.vy *= 0.84;
        n.x += n.vx;
        n.y += n.vy;
      }
    }

    const isLight = document.documentElement.dataset.theme === "light";
    ctx.save();
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    ctx.translate(sim.offsetX, sim.offsetY);
    ctx.scale(sim.scale, sim.scale);

    for (const l of links) {
      ctx.beginPath();
      ctx.moveTo(l.s.x, l.s.y);
      ctx.lineTo(l.t.x, l.t.y);
      const activeEdge = sim.hovered && (l.s === sim.hovered || l.t === sim.hovered);
      ctx.strokeStyle = activeEdge
        ? (isLight ? "rgba(49, 100, 216, 0.78)" : "rgba(122, 162, 255, 0.85)")
        : (isLight ? "rgba(60, 70, 90, 0.22)" : "rgba(147, 158, 181, 0.28)");
      ctx.lineWidth = activeEdge ? 2.2 : Math.min(2.5, 1 + (l.weight || 1) * 0.25);
      ctx.stroke();
    }

    for (const n of nodes) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = nodeColor(n);
      ctx.globalAlpha = n.archived ? 0.42 : 1;
      ctx.fill();
      ctx.globalAlpha = 1;

      if (n.is_boot) {
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r + 3.5, 0, Math.PI * 2);
        ctx.strokeStyle = "#f0b44c";
        ctx.lineWidth = 1.8;
        ctx.stroke();
      }
      if (n.pending_review) {
        ctx.beginPath();
        ctx.arc(n.x + n.r * 0.75, n.y - n.r * 0.75, 3.6, 0, Math.PI * 2);
        ctx.fillStyle = "#e46373";
        ctx.fill();
      }

      ctx.font = "12px -apple-system, BlinkMacSystemFont, 'Microsoft YaHei', sans-serif";
      ctx.fillStyle = isLight ? "#1f2430" : "#e8ecf4";
      ctx.textAlign = "center";
      const label = n.name.length > 14 ? `${n.name.slice(0, 13)}…` : n.name;
      ctx.fillText(label, n.x, n.y + n.r + 14);
    }

    ctx.restore();
    sim.raf = requestAnimationFrame(step);
  };
  sim.raf = requestAnimationFrame(step);
}

// ── Tab 3: Reviews ──────────────────────────────────────────────────────────

async function loadReviews(signal = state.profileAbort?.signal, epoch = state.profileEpoch) {
  const reqProfile = state.activeProfileId;
  const data = await apiFetch(profileApiFor(reqProfile, "/reviews"), { signal });
  if (epoch !== state.profileEpoch || reqProfile !== state.activeProfileId) return;
  const ownerProfile = data.profile_id || reqProfile;
  if (ownerProfile !== state.activeProfileId) return;
  const container = $("reviewList");
  clearEl(container);
  const items = data.items || [];
  if (!items.length) {
    container.appendChild(el("div", "empty-state", "当前角色没有待审核的记忆修改快照。"));
    return;
  }
  for (const item of items) {
    const card = el("article", "info-card");
    const head = el("div", "card-head");
    const titleWrap = el("div");
    titleWrap.appendChild(el("h3", "card-title", `#${item.concept_id} ${item.concept_name}`));
    titleWrap.appendChild(
      el(
        "p",
        "muted",
        `${item.is_creation ? "新建记忆（回滚将删除整条记忆）" : "修订记忆"} · rev ${item.revision} · ${item.world || "daily"} · ${formatTime(item.created_at)}`
      )
    );
    head.appendChild(titleWrap);

    const actions = el("div", "filters");
    const btnApprove = el("button", "btn btn-good btn-sm", "批准修改");
    btnApprove.type = "button";
    btnApprove.addEventListener("click", async () => {
      if (ownerProfile !== state.activeProfileId) {
        showToast("角色已切换，已阻止跨角色审批操作", true);
        return;
      }
      try {
        await apiFetch(profileApiFor(ownerProfile, `/reviews/${item.concept_id}/approve`), {
          method: "POST",
          body: { expected_revision: item.revision },
        });
        showToast(`已批准 #${item.concept_id}`);
        await reloadActiveProfile();
      } catch (err) {
        showToast(err.message, true);
      }
    });
    const btnRollback = el(
      "button",
      "btn btn-danger btn-sm",
      item.is_creation ? "回滚(删除新建)" : "回滚快照"
    );
    btnRollback.type = "button";
    btnRollback.addEventListener("click", async () => {
      if (ownerProfile !== state.activeProfileId) {
        showToast("角色已切换，已阻止跨角色回滚操作", true);
        return;
      }
      if (
        item.is_creation &&
        !window.confirm(`确认回滚新建记忆 #${item.concept_id}「${item.concept_name}」？这会删除整条新建记忆。`)
      ) {
        return;
      }
      try {
        await apiFetch(profileApiFor(ownerProfile, `/reviews/${item.concept_id}/rollback`), {
          method: "POST",
          body: { expected_revision: item.revision },
        });
        showToast(`已回滚 #${item.concept_id}`);
        await reloadActiveProfile();
      } catch (err) {
        showToast(err.message, true);
      }
    });
    actions.append(btnApprove, btnRollback);
    head.appendChild(actions);
    card.appendChild(head);

    for (const ch of item.changes || []) {
      card.appendChild(el("p", "muted", `字段：${ch.field}`));
      const grid = el("div", "diff-grid");
      const orig = el("div", "diff-box", `【修改前】\n${ch.original_value ?? "(新建前为空)"}`);
      const curr = el("div", "diff-box", `【当前值】\n${ch.current_value ?? "(已删除)"}`);
      grid.append(orig, curr);
      card.appendChild(grid);
    }
    container.appendChild(card);
  }
}

// ── Tab 4: Conflicts & Hygiene ──────────────────────────────────────────────

const CONFLICT_LABELS = {
  potential_contradiction: "潜在矛盾",
  near_duplicate: "高度重复",
  name_alias_collision: "标题/别名撞车",
};

async function loadConflicts(signal = state.profileAbort?.signal, epoch = state.profileEpoch) {
  const reqProfile = state.activeProfileId;
  const threshold = Number($("conflictThreshold").value) || 0.82;
  const data = await apiFetch(profileApiFor(reqProfile, `/conflicts?sim_threshold=${threshold}`), { signal });
  if (epoch !== state.profileEpoch || reqProfile !== state.activeProfileId) return;

  const hyg = data.hygiene || {};
  const hygBox = $("hygieneSummary");
  clearEl(hygBox);
  hygBox.classList.remove("hidden");
  hygBox.appendChild(
    el(
      "div",
      "",
      `已扫描 ${data.scanned_memories} 条活跃记忆 · 发现 ${data.conflict_count} 组疑似冲突 · 缺失向量 ${hyg.missing_embeddings_count ?? 0} 条 · 缺少触发书腰 ${hyg.missing_cues_count ?? 0} 条`
    )
  );

  const list = $("conflictList");
  clearEl(list);
  const conflicts = data.conflicts || [];
  if (!conflicts.length) {
    list.appendChild(el("div", "empty-state", "未检测到重复、别名撞车或偏好矛盾，当前记忆库很干净。"));
    return;
  }

  for (const c of conflicts) {
    const card = el("article", "info-card");
    const head = el("div", "card-head");
    const chips = el("div", "meta-chips");
    chips.appendChild(
      el(
        "span",
        `tag-chip ${c.severity === "high" ? "chip-danger" : "chip-boot"}`,
        `${CONFLICT_LABELS[c.type] || c.type} (${c.severity})`
      )
    );
    chips.appendChild(el("span", "tag-chip", `相似度 ${c.similarity}`));
    head.appendChild(chips);
    card.appendChild(head);
    card.appendChild(el("p", "muted", c.reason));

    const grid = el("div", "conflict-grid");
    for (const side of [c.a, c.b]) {
      const box = el("div", "conflict-side");
      box.appendChild(el("strong", "", `#${side.id} ${side.name}`));
      box.appendChild(el("p", "muted", `${side.world} · ${side.kind} · rev ${side.revision}`));
      box.appendChild(el("p", "card-snippet", side.snippet || ""));
      box.addEventListener("click", () => openDetail(side.id));
      grid.appendChild(box);
    }
    card.appendChild(grid);
    const ownerProfile = data.profile_id || state.activeProfileId;
    const actRow = el("div", "conflict-actions");
    const makeSupBtn = (keepSide, dropSide) => {
      const btn = el("button", "btn btn-ghost btn-sm", `保留 #${keepSide.id} · 将 #${dropSide.id} 标为已被替代`);
      btn.type = "button";
      btn.addEventListener("click", async () => {
        if (ownerProfile !== state.activeProfileId) {
          showToast("角色已切换，已阻止跨角色裁决操作", true);
          return;
        }
        try {
          await apiFetch(profileApiFor(ownerProfile, `/memories/${dropSide.id}`), {
            method: "PATCH",
            body: { expected_revision: dropSide.revision, status: "superseded" },
          });
          showToast(`已将 #${dropSide.id} 标记为 superseded`);
          await loadConflicts(state.profileAbort?.signal, state.profileEpoch);
        } catch (err) {
          showToast(err.message, true);
        }
      });
      return btn;
    };
    actRow.append(makeSupBtn(c.a, c.b), makeSupBtn(c.b, c.a));
    card.appendChild(actRow);
    list.appendChild(card);
  }
}

async function handleReindex() {
  try {
    showToast("正在本地 CPU 重建缺失向量…");
    const res = await apiFetch(profileApi("/reindex"), { method: "POST" });
    showToast(`向量重建完成：更新 ${res.reindexed} 条（${res.elapsed_ms ?? 0} ms）`);
    await reloadActiveProfile();
  } catch (err) {
    showToast(err.message, true);
  }
}

// ── Tab 5: Backups & Restore ────────────────────────────────────────────────

async function loadBackups(signal = state.profileAbort?.signal, epoch = state.profileEpoch) {
  const reqProfile = state.activeProfileId;
  const data = await apiFetch(profileApiFor(reqProfile, "/backups"), { signal });
  if (epoch !== state.profileEpoch || reqProfile !== state.activeProfileId) return;
  const ownerProfile = data.profile_id || reqProfile;
  const list = $("backupList");
  clearEl(list);
  const items = data.backups || [];
  if (!items.length) {
    list.appendChild(el("div", "empty-state", "当前角色尚无备份文件，可点击右上角一键在线备份。"));
    return;
  }
  for (const b of items) {
    const card = el("article", "info-card");
    const head = el("div", "card-head");
    const info = el("div");
    info.appendChild(el("strong", "", b.filename));
    info.appendChild(el("p", "muted", `${formatBytes(b.size_bytes)} · ${formatTime(b.modified_at)}`));
    head.appendChild(info);

    const btnRestore = el("button", "btn btn-ghost btn-sm", "验证并恢复此备份");
    btnRestore.type = "button";
    btnRestore.addEventListener("click", async () => {
      if (ownerProfile !== state.activeProfileId) {
        showToast("角色已切换，已阻止跨角色恢复操作", true);
        return;
      }
      if (!window.confirm(`确认将当前角色库恢复为 ${b.filename}？恢复前会自动创建一份 pre-restore 安全备份。`)) {
        return;
      }
      try {
        await apiFetch(profileApiFor(ownerProfile, "/backups/restore"), {
          method: "POST",
          body: { filename: b.filename },
        });
        showToast(`已成功恢复自 ${b.filename}`);
        await reloadActiveProfile();
      } catch (err) {
        showToast(err.message, true);
      }
    });
    head.appendChild(btnRestore);
    card.appendChild(head);
    list.appendChild(card);
  }
}

async function handleCreateBackup() {
  try {
    const res = await apiFetch(profileApi("/backups"), { method: "POST" });
    showToast(`备份完成（${formatBytes(res.size_bytes)}）`);
    await reloadActiveProfile();
  } catch (err) {
    showToast(err.message, true);
  }
}

// ── Tab 6: Proactive Cue-Card & Shadow Mode Settings ────────────────────────

function highlightModeButtons(mode) {
  state.selectedProactiveMode = mode;
  const map = { off: "modeBtnOff", shadow: "modeBtnShadow", inject: "modeBtnInject" };
  for (const [m, id] of Object.entries(map)) {
    const btn = $(id);
    if (!btn) continue;
    btn.classList.remove("active", "active-shadow", "active-inject");
    if (m === mode) {
      btn.classList.add(m === "shadow" ? "active-shadow" : m === "inject" ? "active-inject" : "active");
    }
  }
}

function renderProactiveSettings(data) {
  const cfg = data?.config || {};
  const ipc = data?.ipc || {};
  const st = data?.shadow_stats || {};
  const mode = cfg.mode || "off";
  highlightModeButtons(mode);
  const badge = $("badgeProactiveMode");
  if (badge) {
    badge.textContent = mode.toUpperCase();
    badge.classList.toggle("hidden", mode === "off");
  }
  $("proMinScore").value = cfg.min_score ?? 0.48;
  $("proMinSemantic").value = cfg.min_semantic ?? 0.43;
  $("proMaxCards").value = String(cfg.max_cards ?? 2);
  $("proBudgetMs").value = cfg.budget_ms ?? 120;
  $("proHardTimeoutMs").value = cfg.hard_timeout_ms ?? 200;
  $("proDefaultWorld").value = cfg.default_world || "";
  $("proAllowPrivate").checked = Boolean(cfg.allow_private);

  const ipcBadge = $("ipcStatusBadge");
  ipcBadge.className = `tag-chip ${ipc.active ? "chip-good" : "chip-boot"}`;
  ipcBadge.textContent = ipc.active
    ? `IPC 在线 · ${ipc.transport || "local"} (PID ${ipc.pid})`
    : "IPC 未连接（待角色 MCP 启动后自动就绪）";

  const grid = $("shadowMetricsGrid");
  clearEl(grid);
  const addM = (label, val) => {
    const box = el("div", "shadow-metric");
    box.append(el("span", "", label), el("strong", "", val));
    grid.appendChild(box);
  };
  const rate = st.total_turns > 0 ? `${Math.round((st.would_inject_turns / st.total_turns) * 100)}%` : "-";
  addM("评估轮次", String(st.total_turns ?? 0));
  addM("IPC 请求", String(st.ipc_attempted ?? 0));
  addM("命中轮次 / 占比", `${st.would_inject_turns ?? 0} (${rate})`);
  addM("实际注入轮次", String(st.injected_turns ?? 0));
  addM("延迟 P50", st.latency_p50_ms != null ? `${st.latency_p50_ms} ms` : "-");
  addM("延迟 P95", st.latency_p95_ms != null ? `${st.latency_p95_ms} ms` : "-");

  const skipBox = $("shadowSkipReasons");
  clearEl(skipBox);
  for (const [k, v] of Object.entries(st.skip_reasons || {}).sort((a, b) => b[1] - a[1])) {
    skipBox.appendChild(el("span", "tag-chip", `跳过:${k} ×${v}`));
  }

  const recentBox = $("shadowRecentList");
  clearEl(recentBox);
  const events = st.recent_events || [];
  if (!events.length) {
    recentBox.appendChild(el("div", "empty-state", "暂无影子观测记录。切换到「影子观测 (shadow)」后对话几轮即可查看统计。"));
    return;
  }
  for (const ev of [...events].reverse().slice(0, 8)) {
    const card = el("div", "info-card");
    const idsTxt = (ev.card_ids || []).length
      ? `命中 #${ev.card_ids.join(", #")}（分: ${(ev.scores || []).join("/")}）`
      : `未命中 (${ev.skip_reason || "none"})`;
    card.appendChild(
      el(
        "div",
        "muted",
        `${formatTime(ev.ts)} · [${ev.mode || "-"}] · ${idsTxt}${ev.latency_ms != null ? ` · ${ev.latency_ms} ms` : ""}${ev.cache_hit ? " · 矩阵缓存命中" : ""}`,
      ),
    );
    recentBox.appendChild(card);
  }
}

async function loadProactiveSettings(signal = state.profileAbort?.signal, epoch = state.profileEpoch) {
  const reqProfile = state.activeProfileId;
  const data = await apiFetch(profileApiFor(reqProfile, "/proactive"), { signal });
  if (epoch !== state.profileEpoch || reqProfile !== state.activeProfileId) return;
  state.proactiveData = data;
  renderProactiveSettings(data);
}

async function handleSaveProactiveSettings(evt) {
  evt.preventDefault();
  const ownerProfile = state.activeProfileId;
  try {
    const data = await apiFetch(profileApiFor(ownerProfile, "/proactive"), {
      method: "PATCH",
      body: {
        mode: state.selectedProactiveMode,
        min_score: Number($("proMinScore").value) || 0.48,
        min_semantic: Number($("proMinSemantic").value) || 0.43,
        max_cards: Number($("proMaxCards").value) || 2,
        budget_ms: Number($("proBudgetMs").value) || 120,
        hard_timeout_ms: Number($("proHardTimeoutMs").value) || 200,
        default_world: $("proDefaultWorld").value.trim(),
        allow_private: $("proAllowPrivate").checked,
      },
    });
    if (ownerProfile !== state.activeProfileId) return;
    state.proactiveData = data;
    renderProactiveSettings(data);
    showToast(`已保存主动召回配置：模式 ${data?.config?.mode || state.selectedProactiveMode}`);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function handleResetShadowStats() {
  const ownerProfile = state.activeProfileId;
  try {
    const data = await apiFetch(profileApiFor(ownerProfile, "/proactive/reset-stats"), { method: "POST" });
    if (ownerProfile !== state.activeProfileId) return;
    state.proactiveData = data;
    renderProactiveSettings(data);
    showToast("已重置影子观测统计");
  } catch (err) {
    showToast(err.message, true);
  }
}

// ── Tabs, Theme & Bootstrap ─────────────────────────────────────────────────

function switchTab(tabName) {
  state.activeTab = tabName;
  if (tabName !== "graph") stopGraphLoop();
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabName}`);
  });
  loadCurrentTab();
}

function toggleTheme() {
  const html = document.documentElement;
  const next = html.dataset.theme === "dark" ? "light" : "dark";
  html.dataset.theme = next;
  $("btnTheme").textContent = next === "dark" ? "浅色" : "深色";
}

function wireEvents() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
  $("btnTheme").addEventListener("click", toggleTheme);
  $("btnRefresh").addEventListener("click", () => reloadActiveProfile());
  $("btnNewMemory").addEventListener("click", () => $("createDialog").showModal());
  $("btnCloseCreate").addEventListener("click", () => $("createDialog").close());
  $("createMemoryForm").addEventListener("submit", handleCreateMemory);

  $("searchForm").addEventListener("submit", (e) => {
    e.preventDefault();
    runSearch();
  });
  $("btnClearSearch").addEventListener("click", () => {
    $("searchInput").value = "";
    state.searchModeActive = false;
    $("btnClearSearch").classList.add("hidden");
    loadMemories();
  });
  $("filterWorld").addEventListener("change", () => loadCurrentTab());
  $("filterKind").addEventListener("change", () => loadCurrentTab());
  $("filterArchived").addEventListener("change", () => loadCurrentTab());
  $("graphArchived").addEventListener("change", () => loadGraph());
  $("btnResetGraph").addEventListener("click", () => initGraphCanvas(state.graphData));

  $("btnCloseDrawer").addEventListener("click", () => {
    $("detailDrawer").classList.add("hidden");
    state.selectedDetail = null;
  });
  $("editMemoryForm").addEventListener("submit", handleSaveEdit);
  $("btnPurgeMemory").addEventListener("click", handlePurgeMemory);

  $("btnReloadReviews").addEventListener("click", () => loadReviews(state.profileAbort?.signal, state.profileEpoch));
  $("btnRunConflictScan").addEventListener("click", () => loadConflicts(state.profileAbort?.signal, state.profileEpoch));
  $("btnReindex").addEventListener("click", handleReindex);
  $("btnCreateBackup").addEventListener("click", handleCreateBackup);

  syncPrivacyShieldUi();
  $("btnPrivacyShield").addEventListener("click", () => {
    state.hidePrivate = !state.hidePrivate;
    try { localStorage.setItem("pm_hide_private", state.hidePrivate ? "1" : "0"); } catch {}
    syncPrivacyShieldUi();
    if (state.activeTab === "memories") {
      if (state.searchModeActive && $("searchInput").value.trim()) runSearch();
      else renderMemoryCards(state.memories, false);
    } else if (state.activeTab === "graph") {
      initGraphCanvas(state.graphData);
    }
  });

  for (const id of ["modeBtnOff", "modeBtnShadow", "modeBtnInject"]) {
    $(id).addEventListener("click", () => highlightModeButtons($(id).dataset.mode));
  }
  $("proactiveSettingsForm").addEventListener("submit", handleSaveProactiveSettings);
  $("btnReloadSettings").addEventListener("click", () => loadProactiveSettings(state.profileAbort?.signal, state.profileEpoch));
  $("btnResetShadowStats").addEventListener("click", handleResetShadowStats);
}

async function bootstrap() {
  wireEvents();
  try {
    const sess = await apiFetch("/api/session");
    state.csrfToken = sess.csrf_token || "";
    const profRes = await apiFetch("/api/profiles");
    state.profiles = profRes.profiles || [];
    renderProfilePills();
    if (state.profiles.length > 0) {
      await selectProfile(state.profiles[0].profile_id);
    }
  } catch (err) {
    showToast(err.message, true);
  }
}

bootstrap();
