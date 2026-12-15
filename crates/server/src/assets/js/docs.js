// MCP Studio Control Plane UI — Documentation Blog Renderer & i18n Engine (Zero CDN, Zero innerHTML, CSP-safe).

let docsLang = "en";
let docsSelectedSlug = "getting-started";
let docsSelectedCategory = "";
let docsSearchQuery = "";

function getDocsBundle(lang = docsLang) {
  const store = window.MCP_STUDIO_DOCS_I18N || {};
  return store[lang] || store.en || { ui: {}, articles: [] };
}

function buildDocsHash(slug = docsSelectedSlug, lang = docsLang) {
  const safeSlug = encodeURIComponent(slug || "getting-started");
  return lang === "id" ? `#docs/${safeSlug}?lang=id` : `#docs/${safeSlug}`;
}

function parseDocsHash(hashStr) {
  const raw = String(hashStr || "");
  if (!raw.startsWith("#docs")) return null;
  const withoutPrefix = raw.slice("#docs".length);
  const secHashIdx = withoutPrefix.indexOf("#");
  const beforeSecHash = secHashIdx >= 0 ? withoutPrefix.slice(0, secHashIdx) : withoutPrefix;
  const hashSection = secHashIdx >= 0 ? decodeURIComponent(withoutPrefix.slice(secHashIdx + 1)).trim() : "";
  const qIdx = beforeSecHash.indexOf("?");
  const pathPart = qIdx >= 0 ? beforeSecHash.slice(0, qIdx) : beforeSecHash;
  const queryPart = qIdx >= 0 ? beforeSecHash.slice(qIdx + 1) : "";
  const slug = pathPart.startsWith("/") ? decodeURIComponent(pathPart.slice(1)).trim() : "";
  const params = new URLSearchParams(queryPart);
  const langParam = params.get("lang");
  const lang = langParam === "id" ? "id" : (langParam === "en" ? "en" : null);
  const section = (params.get("section") || hashSection || "").trim();
  return { slug, lang, section };
}

function appendDocInline(parent, text) {
  const src = String(text || "");
  const pattern = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*|\[[^\]]+\]\([^)]+\))/g;
  let last = 0;
  let m;
  while ((m = pattern.exec(src)) !== null) {
    if (m.index > last) {
      parent.appendChild(document.createTextNode(src.slice(last, m.index)));
    }
    const tok = m[0];
    if (tok.startsWith("`") && tok.endsWith("`")) {
      const code = document.createElement("code");
      code.textContent = tok.slice(1, -1);
      parent.appendChild(code);
    } else if (tok.startsWith("**") && tok.endsWith("**")) {
      const strong = document.createElement("strong");
      strong.textContent = tok.slice(2, -2);
      parent.appendChild(strong);
    } else if (tok.startsWith("*") && tok.endsWith("*")) {
      const em = document.createElement("em");
      em.textContent = tok.slice(1, -1);
      parent.appendChild(em);
    } else if (tok.startsWith("[")) {
      const split = tok.indexOf("](");
      const label = tok.slice(1, split);
      const href = tok.slice(split + 2, -1).trim();
      if (href.startsWith("#docs")) {
        const a = document.createElement("a");
        a.href = href;
        a.textContent = label;
        a.addEventListener("click", (ev) => {
          ev.preventDefault();
          openDocsRoute(href, true);
        });
        parent.appendChild(a);
      } else {
        parent.appendChild(document.createTextNode(label));
      }
    } else {
      parent.appendChild(document.createTextNode(tok));
    }
    last = m.index + tok.length;
  }
  if (last < src.length) {
    parent.appendChild(document.createTextNode(src.slice(last)));
  }
}

function renderDocBlock(block, ui) {
  if (!block || !block.type) return null;

  if (block.type === "p") {
    const p = document.createElement("p");
    appendDocInline(p, block.text || "");
    return p;
  }

  if (block.type === "ul" || block.type === "ol") {
    const list = document.createElement(block.type);
    for (const item of block.items || []) {
      const li = document.createElement("li");
      appendDocInline(li, item);
      list.appendChild(li);
    }
    return list;
  }

  if (block.type === "code") {
    const wrap = document.createElement("div");
    wrap.className = "docs-code-block";

    const head = document.createElement("div");
    head.className = "docs-code-head";
    const langTag = document.createElement("span");
    langTag.className = "docs-code-lang";
    langTag.textContent = block.lang || "text";

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-ghost btn-xs";
    copyBtn.appendChild(makeIcon("copy"));
    const copyLbl = document.createElement("span");
    copyLbl.textContent = ui.copyCode || "Copy";
    copyBtn.appendChild(copyLbl);
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(block.code || "");
        copyLbl.textContent = ui.copiedCode || "Copied";
        toast(ui.copiedCode || "Copied", true);
        setTimeout(() => {
          copyLbl.textContent = ui.copyCode || "Copy";
        }, 1800);
      } catch {
        toast("Clipboard unavailable", false);
      }
    });

    head.append(langTag, copyBtn);

    const pre = document.createElement("pre");
    const code = document.createElement("code");
    code.textContent = block.code || "";
    pre.appendChild(code);

    wrap.append(head, pre);
    return wrap;
  }

  if (block.type === "table") {
    const wrap = document.createElement("div");
    wrap.className = "docs-table-wrap";
    const table = document.createElement("table");
    const thead = document.createElement("thead");
    const trHead = document.createElement("tr");
    for (const h of block.headers || []) {
      const th = document.createElement("th");
      appendDocInline(th, h);
      trHead.appendChild(th);
    }
    thead.appendChild(trHead);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    for (const row of block.rows || []) {
      const tr = document.createElement("tr");
      for (const cell of row || []) {
        const td = document.createElement("td");
        appendDocInline(td, cell);
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }

  if (block.type === "callout") {
    const variant = ["note", "tip", "warning"].includes(block.variant) ? block.variant : "note";
    const box = document.createElement("div");
    box.className = `docs-callout docs-callout-${variant}`;

    const head = document.createElement("div");
    head.className = "docs-callout-head";
    const iconName = variant === "warning" ? "shield" : (variant === "tip" ? "check" : "book-open");
    head.appendChild(makeIcon(iconName));
    const title = document.createElement("strong");
    const labels = ui.calloutLabels || {};
    title.textContent = labels[variant] || variant.toUpperCase();
    head.appendChild(title);

    const body = document.createElement("p");
    appendDocInline(body, block.text || "");

    box.append(head, body);
    return box;
  }

  if (block.type === "recommendations") {
    const grid = document.createElement("div");
    grid.className = "docs-recs-grid";
    for (const item of block.items || []) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "docs-pager-card docs-rec-card";
      btn.addEventListener("click", () => {
        openDocsRoute(item.href || "#docs", true);
      });

      const lbl = document.createElement("span");
      lbl.className = "docs-pager-label";
      lbl.textContent = item.badge || ui.nextRecommendationLabel || "Next Topic →";

      const title = document.createElement("strong");
      title.textContent = item.title || "";

      btn.append(lbl, title);

      if (item.description) {
        const desc = document.createElement("span");
        desc.className = "docs-rec-desc";
        desc.textContent = item.description;
        btn.appendChild(desc);
      }

      grid.appendChild(btn);
    }
    return grid;
  }

  return null;
}

function articleMatchesDocsQuery(article, queryLower) {
  if (!queryLower) return true;
  if ((article.title || "").toLowerCase().includes(queryLower)) return true;
  if ((article.lead || "").toLowerCase().includes(queryLower)) return true;
  if ((article.category || "").toLowerCase().includes(queryLower)) return true;
  for (const tag of article.tags || []) {
    if (String(tag).toLowerCase().includes(queryLower)) return true;
  }
  for (const sec of article.sections || []) {
    if ((sec.heading || "").toLowerCase().includes(queryLower)) return true;
    for (const b of sec.blocks || []) {
      if ((b.text || "").toLowerCase().includes(queryLower)) return true;
      if ((b.code || "").toLowerCase().includes(queryLower)) return true;
      for (const item of b.items || []) {
        if (String(item).toLowerCase().includes(queryLower)) return true;
      }
    }
  }
  return false;
}

function renderDocumentationPage(updateHash = true) {
  const bundle = getDocsBundle(docsLang);
  const ui = bundle.ui || {};
  const articles = bundle.articles || [];

  const titleEl = $("docs-page-title");
  const subEl = $("docs-page-subtitle");
  const searchInput = $("docs-search");
  const langLabelEl = $("docs-lang-label");
  const tocTitleEl = $("docs-toc-title");
  if (titleEl) titleEl.textContent = ui.pageTitle || "Documentation";
  if (subEl) subEl.textContent = ui.pageSubtitle || "";
  if (searchInput) {
    searchInput.placeholder = ui.searchPlaceholder || "Search articles...";
    if (searchInput.value !== docsSearchQuery) searchInput.value = docsSearchQuery;
  }
  if (langLabelEl) langLabelEl.textContent = ui.languageLabel || "Language";
  if (tocTitleEl) tocTitleEl.textContent = ui.onThisPage || "On this page";

  for (const btn of document.querySelectorAll("[data-docs-lang]")) {
    const l = btn.getAttribute("data-docs-lang");
    const active = l === docsLang;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-pressed", String(active));
  }

  // Category filter pills
  const catHost = $("docs-categories");
  if (catHost) {
    catHost.replaceChildren();
    const categories = [];
    for (const art of articles) {
      if (art.category && !categories.includes(art.category)) {
        categories.push(art.category);
      }
    }
    if (docsSelectedCategory && !categories.includes(docsSelectedCategory)) {
      docsSelectedCategory = "";
    }

    const allBtn = document.createElement("button");
    allBtn.type = "button";
    allBtn.className = docsSelectedCategory === "" ? "docs-cat-pill is-active" : "docs-cat-pill";
    allBtn.textContent = `${ui.allCategories || "All Topics"} (${articles.length})`;
    allBtn.addEventListener("click", () => {
      docsSelectedCategory = "";
      renderDocumentationPage(false);
    });
    catHost.appendChild(allBtn);

    for (const cat of categories) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = docsSelectedCategory === cat ? "docs-cat-pill is-active" : "docs-cat-pill";
      btn.textContent = cat;
      btn.addEventListener("click", () => {
        docsSelectedCategory = docsSelectedCategory === cat ? "" : cat;
        renderDocumentationPage(false);
      });
      catHost.appendChild(btn);
    }
  }

  // Filter articles
  const qLower = docsSearchQuery.trim().toLowerCase();
  const filtered = articles.filter((art) => {
    if (docsSelectedCategory && art.category !== docsSelectedCategory) return false;
    return articleMatchesDocsQuery(art, qLower);
  });

  // Left navigation list
  const navList = $("docs-nav-list");
  if (navList) {
    navList.replaceChildren();
    const groups = new Map();
    for (const art of filtered) {
      const cat = art.category || "Guides";
      if (!groups.has(cat)) groups.set(cat, []);
      groups.get(cat).push(art);
    }

    for (const [cat, items] of groups.entries()) {
      const grp = document.createElement("div");
      grp.className = "docs-nav-group";

      const grpTitle = document.createElement("div");
      grpTitle.className = "docs-nav-group-title";
      grpTitle.textContent = cat;
      grp.appendChild(grpTitle);

      for (const art of items) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = art.slug === docsSelectedSlug ? "docs-nav-item is-active" : "docs-nav-item";
        btn.addEventListener("click", () => {
          docsSelectedSlug = art.slug;
          renderDocumentationPage(true);
          const col = $("docs-article-col");
          if (col) col.scrollTop = 0;
        });

        const tSpan = document.createElement("span");
        tSpan.className = "docs-nav-item-title";
        tSpan.textContent = art.title;

        const mSpan = document.createElement("span");
        mSpan.className = "docs-nav-item-meta";
        mSpan.textContent = `${art.readTime || 5} ${ui.readTimeSuffix || "min read"}`;

        btn.append(tSpan, mSpan);
        grp.appendChild(btn);
      }
      navList.appendChild(grp);
    }
  }

  // Active article resolution
  const activeArticle =
    filtered.find((a) => a.slug === docsSelectedSlug) ||
    filtered[0] ||
    articles.find((a) => a.slug === docsSelectedSlug) ||
    articles[0] ||
    null;

  if (activeArticle) {
    docsSelectedSlug = activeArticle.slug;
  }

  const emptyEl = $("docs-empty");
  const articleCard = $("docs-article-card");
  const tocList = $("docs-toc-list");
  const prevNextHost = $("docs-prev-next");

  if (filtered.length === 0 || !activeArticle) {
    if (emptyEl) {
      emptyEl.hidden = false;
      const h3 = $("docs-empty-title");
      const p = $("docs-empty-desc");
      const btn = $("btn-docs-reset-filters");
      if (h3) h3.textContent = ui.emptyTitle || "No matching articles";
      if (p) p.textContent = ui.emptyDesc || "";
      if (btn) btn.textContent = ui.resetFilters || "Reset Filters";
    }
    if (articleCard) articleCard.hidden = true;
    if (tocList) tocList.replaceChildren();
    return;
  }

  if (emptyEl) emptyEl.hidden = true;
  if (articleCard) articleCard.hidden = false;

  // Render active blog article
  const catBadge = $("docs-art-category");
  const readBadge = $("docs-art-readtime");
  const updBadge = $("docs-art-updated");
  const artTitle = $("docs-art-title");
  const artLead = $("docs-art-lead");
  const tagsHost = $("docs-art-tags");
  const bodyHost = $("docs-article-body");

  if (catBadge) catBadge.textContent = activeArticle.category || "";
  if (readBadge) readBadge.textContent = `${activeArticle.readTime || 5} ${ui.readTimeSuffix || "min read"}`;
  if (updBadge) updBadge.textContent = `${ui.updatedLabel || "Updated"} ${activeArticle.updated || ""}`;
  if (artTitle) artTitle.textContent = activeArticle.title || "";
  if (artLead) artLead.textContent = activeArticle.lead || "";

  if (tagsHost) {
    tagsHost.replaceChildren();
    for (const tag of activeArticle.tags || []) {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "docs-tag-chip";
      chip.textContent = `#${tag}`;
      chip.addEventListener("click", () => {
        docsSearchQuery = tag;
        renderDocumentationPage(false);
      });
      tagsHost.appendChild(chip);
    }
  }

  if (bodyHost) {
    bodyHost.replaceChildren();
    for (const sec of activeArticle.sections || []) {
      const secEl = document.createElement("section");
      secEl.className = "docs-section";
      secEl.id = `doc-sec-${sec.id}`;

      const h2 = document.createElement("h2");
      h2.textContent = sec.heading || "";
      const anchor = document.createElement("a");
      anchor.className = "docs-heading-anchor";
      anchor.href = buildDocsHash(activeArticle.slug, docsLang);
      anchor.textContent = "#";
      anchor.setAttribute("aria-label", sec.heading || "Section");
      anchor.addEventListener("click", (ev) => {
        ev.preventDefault();
        secEl.scrollIntoView({ behavior: "smooth", block: "start" });
      });
      h2.appendChild(anchor);
      secEl.appendChild(h2);

      for (const block of sec.blocks || []) {
        const rendered = renderDocBlock(block, ui);
        if (rendered) secEl.appendChild(rendered);
      }
      bodyHost.appendChild(secEl);
    }
  }

  // Right TOC ("On this page")
  if (tocList) {
    tocList.replaceChildren();
    const sections = activeArticle.sections || [];
    if (sections.length === 0) {
      const li = document.createElement("li");
      li.className = "muted xs";
      li.textContent = ui.tocEmpty || "";
      tocList.appendChild(li);
    } else {
      for (const sec of sections) {
        const li = document.createElement("li");
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "docs-toc-btn";
        btn.textContent = sec.heading || "";
        btn.addEventListener("click", () => {
          const target = $(`doc-sec-${sec.id}`);
          if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
        });
        li.appendChild(btn);
        tocList.appendChild(li);
      }
    }
  }

  // Sequential Prev / Next blog navigation across full ordered articles list
  if (prevNextHost) {
    prevNextHost.replaceChildren();
    const idx = articles.findIndex((a) => a.slug === activeArticle.slug);
    const prevArt = idx > 0 ? articles[idx - 1] : null;
    const nextArt = idx >= 0 && idx + 1 < articles.length ? articles[idx + 1] : null;

    if (prevArt) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "docs-pager-card docs-pager-prev";
      btn.addEventListener("click", () => {
        docsSelectedSlug = prevArt.slug;
        renderDocumentationPage(true);
      });
      const lbl = document.createElement("span");
      lbl.className = "docs-pager-label";
      lbl.textContent = `← ${ui.prevArticle || "Previous"}`;
      const tit = document.createElement("strong");
      tit.textContent = prevArt.title;
      btn.append(lbl, tit);
      prevNextHost.appendChild(btn);
    } else {
      const spacer = document.createElement("div");
      prevNextHost.appendChild(spacer);
    }

    if (nextArt) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "docs-pager-card docs-pager-next";
      btn.addEventListener("click", () => {
        docsSelectedSlug = nextArt.slug;
        renderDocumentationPage(true);
      });
      const lbl = document.createElement("span");
      lbl.className = "docs-pager-label";
      lbl.textContent = `${ui.nextArticle || "Next"} →`;
      const tit = document.createElement("strong");
      tit.textContent = nextArt.title;
      btn.append(lbl, tit);
      prevNextHost.appendChild(btn);
    }
  }

  if (updateHash && currentPage === "docs") {
    setHash(buildDocsHash(activeArticle.slug, docsLang));
  }
}

function setDocsLanguage(lang, updateHash = true) {
  docsLang = lang === "id" ? "id" : "en";
  renderDocumentationPage(updateHash);
}

function openDocsRoute(hashStr = "#docs", updateHash = true) {
  const parsed = parseDocsHash(hashStr);
  let targetSection = "";
  if (parsed) {
    if (parsed.lang) docsLang = parsed.lang;
    if (parsed.slug) {
      if (parsed.slug !== docsSelectedSlug) {
        docsSelectedCategory = "";
        docsSearchQuery = "";
      }
      docsSelectedSlug = parsed.slug;
    }
    if (parsed.section) {
      targetSection = parsed.section;
    }
  }
  navigate("docs", false);
  renderDocumentationPage(updateHash);
  if (targetSection) {
    const secEl = $(`doc-sec-${targetSection}`);
    if (secEl) {
      secEl.scrollIntoView({ behavior: "smooth", block: "start" });
      return;
    }
  }
  const col = $("docs-article-col");
  if (col) col.scrollTop = 0;
  window.scrollTo({ top: 0, behavior: "smooth" });
}
