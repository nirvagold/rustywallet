// rustywallet Interactive Bitcoin Developer Workbench
// 100% client-side Rust/WebAssembly — zero external network requests.

const SAMPLES = {
  // secp256k1 generator G and standard deterministic test pubkeys
  vaultInheritance: {
    network: "mainnet",
    owner_key: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    heir_key: "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
    csv_blocks: 52560,
  },
  vaultSocialRecovery: {
    network: "mainnet",
    owner_key: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    guardians: [
      "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
      "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
      "02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13",
    ],
    threshold: 2,
    csv_blocks: 4320,
  },
  vaultHtlc: {
    network: "signet",
    internal_key: "",
    receiver_key: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    refund_key: "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
    payment_hash: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
    csv_blocks: 144,
  },
  // Official BIP86 P2TR address (BIP86 test vector m/86'/0'/0'/0/0)
  bip86Address: "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
  // Official BIP32 test vector 1 mainnet xpub wrapped in BIP86 tr(...)
  bip86Descriptor:
    "tr(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/*)",
  // Real consensus-serialized SegWit v1 Taproot transaction with RBF and OP_RETURN
  segwitTxHex:
    "0200000000010133333333333333333333333333333333333333333333333333333333333333330100000000fdffffff02a08601000000000022512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179800000000000000000d6a0b727573747977616c6c65740140abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab00000000",
  // Real BIP174 PSBT v0 (1 witness UTXO 51,500 sats -> 50,000 sats P2WPKH + OP_RETURN, 1,500 sat fee)
  psbtBase64:
    "cHNidP8BAGgCAAAAARERERERERERERERERERERERERERERERERERERERERERAAAAAAD9////AlDDAAAAAAAAFgAUdR526BmRltRUlBxF0bOjI/FDO9YAAAAAAAAAAA1qC3J1c3R5d2FsbGV0AAAAAAABAR8syQAAAAAAABYAFCIiIiIiIiIiIiIiIiIiIiIiIiIiAAAA",
  // Official BOLT11 specification vector 1
  bolt11Invoice:
    "lnbc1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq8rkx3yf5tcsyz3d73gafnh3cax9rn449d9p5uxz9ezhhypd0elx87sjle52x86fux2ypatgddc6k63n7erqz25le42c4u4ecky03ylcqca784w",
  // Real BIP-329 wallet label JSON sample
  bip329Json: JSON.stringify(
    {
      type: "addr",
      ref: "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
      label: "Taproot cold storage vault",
      spendable: true,
    },
    null,
    2
  ),
  bbqrText:
    "rustywallet-airgap BBQr animated QR demo — scannable by Coldcard Q, SeedSigner, and Sparrow Wallet.",
};

const TAB_META = {
  vault: {
    title: "Taproot Vault Builder",
    subtitle: "BIP341/BIP342 MAST compiler and ControlBlock verifier",
  },
  inspector: {
    title: "Universal Inspector",
    subtitle: "Decode addresses, BIP380 descriptors, raw TXs, PSBTs, and BOLT11/12",
  },
  bbqr: {
    title: "Coldcard BBQr Animated QR Studio",
    subtitle: "ISO/IEC 18004 SVG QR playback for air-gapped signing devices",
  },
  wallet: {
    title: "BIP84/86 Wallet & Descriptor Explorer",
    subtitle: "Ephemeral key generation and watch-only derivation in WebAssembly",
  },
  mcp: {
    title: "CLI & MCP Quick-Config Generator",
    subtitle: "SpendingPolicy guardrails for Claude Code, Cursor, and Antigravity",
  },
};

const state = {
  wasm: null,
  activeTab: "vault",
  vaultType: "inheritance",
  lastVaultResult: null,
  lastInspectJson: null,
  bbqrFrames: [],
  bbqrIndex: 0,
  bbqrPlaying: false,
  bbqrTimer: null,
  bbqrFps: 4,
  walletMode: "ephemeral",
  walletAccount: "segwit",
  walletRevealed: false,
  lastWallet: null,
  mcpClient: "claude",
};

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function truncHex(hex, head = 10, tail = 8) {
  if (!hex || hex.length <= head + tail + 3) return hex || "";
  return `${hex.slice(0, head)}...${hex.slice(-tail)}`;
}

function formatNumber(n) {
  if (n === null || n === undefined) return "—";
  return Number(n).toLocaleString("en-US");
}

function formatCsvEstimate(blocks) {
  const b = Number(blocks);
  if (!Number.isFinite(b) || b < 1 || b > 65535) {
    return "Must be 1..65535 blocks";
  }
  const mins = b * 10;
  if (mins < 120) return `Approx. ${mins} minutes`;
  const hours = mins / 60;
  if (hours < 48) return `Approx. ${hours.toFixed(1)} hours`;
  const days = hours / 24;
  return `Approx. ${days.toFixed(1)} days`;
}

let toastTimer = null;
function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.add("is-visible");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("is-visible"), 2000);
}

async function copyText(text, label = "Copied to clipboard") {
  try {
    await navigator.clipboard.writeText(text);
    showToast(label);
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
    showToast(label);
  }
}

function mountSafeSvg(container, svgString) {
  container.textContent = "";
  const parser = new DOMParser();
  const doc = parser.parseFromString(svgString, "image/svg+xml");
  const svg = doc.documentElement;
  if (svg && svg.nodeName.toLowerCase() === "svg") {
    container.appendChild(document.importNode(svg, true));
    return true;
  }
  return false;
}

function showError(boxId, message) {
  const box = $(boxId);
  if (!message) {
    box.classList.add("is-hidden");
    box.textContent = "";
    return;
  }
  box.textContent = String(message);
  box.classList.remove("is-hidden");
}

function requireWasm(errorBoxId) {
  if (state.wasm) return true;
  showError(
    errorBoxId,
    "WASM bundle is not loaded. Build crates/rustywallet-wasm with wasm-pack into playground/pkg/ or visit the hosted GitHub Pages deployment."
  );
  return false;
}

function renderKvItems(container, items) {
  container.textContent = "";
  for (const item of items) {
    if (item.value === undefined || item.value === null || item.value === "") continue;
    const cell = document.createElement("div");
    cell.className = `kv-item${item.wide ? " is-wide" : ""}`;

    const labelRow = document.createElement("div");
    labelRow.className = "kv-label";
    const lbl = document.createElement("span");
    lbl.textContent = item.label;
    labelRow.appendChild(lbl);

    if (item.copyable) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "copy-mini";
      btn.textContent = "Copy";
      btn.addEventListener("click", () => copyText(String(item.value), `${item.label} copied`));
      labelRow.appendChild(btn);
    }

    const val = document.createElement("div");
    val.className = `kv-val${item.tone ? ` is-${item.tone}` : ""}`;
    val.textContent = String(item.value);

    cell.appendChild(labelRow);
    cell.appendChild(val);
    container.appendChild(cell);
  }
}

// =========================================================================
// Navigation & Global Shortcuts
// =========================================================================

function switchTab(tabId) {
  if (!TAB_META[tabId]) return;
  state.activeTab = tabId;

  document.querySelectorAll(".nav-item").forEach((btn) => {
    const active = btn.dataset.tab === tabId;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });

  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("is-active", panel.id === `panel-${tabId}`);
  });

  $("page-title").textContent = TAB_META[tabId].title;
  $("page-subtitle").textContent = TAB_META[tabId].subtitle;

  if (tabId !== "bbqr" && state.bbqrPlaying) {
    stopBbqrPlayback();
  }
}

function initNavigation() {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = $(btn.dataset.copyTarget);
      if (target) copyText(target.textContent || "");
    });
  });

  window.addEventListener("keydown", (e) => {
    const tag = (e.target && e.target.tagName || "").toLowerCase();
    const editing = tag === "input" || tag === "textarea" || tag === "select" || e.target?.isContentEditable;
    if (editing || e.metaKey || e.ctrlKey || e.altKey) return;

    const tabOrder = ["vault", "inspector", "bbqr", "wallet", "mcp"];
    if (e.key >= "1" && e.key <= "5") {
      switchTab(tabOrder[Number(e.key) - 1]);
      return;
    }

    if (state.activeTab === "bbqr" && state.bbqrFrames.length > 0) {
      if (e.code === "Space") {
        e.preventDefault();
        toggleBbqrPlayback();
      } else if (e.key === "ArrowLeft") {
        e.preventDefault();
        stepBbqrFrame(-1);
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        stepBbqrFrame(1);
      }
    }
  });
}

// =========================================================================
// TAB 1: Taproot Vault Builder
// =========================================================================

function setVaultType(type) {
  state.vaultType = type;
  document.querySelectorAll("[data-vault-type]").forEach((btn) => {
    btn.classList.toggle("is-active", btn.dataset.vaultType === type);
  });

  ["inheritance", "social_recovery", "htlc"].forEach((t) => {
    $(`vault-fields-${t}`).classList.toggle("is-hidden", t !== type);
  });

  const meta = {
    inheritance: "Key-path + CSV leaf",
    social_recovery: "Key-path + OP_CHECKSIGADD leaf",
    htlc: "2-leaf MAST (Hashlock + CSV)",
  };
  $("vault-mode-meta").textContent = meta[type] || "";
}

function loadVaultSample(type = state.vaultType) {
  setVaultType(type);
  showError("vault-error", "");

  if (type === "inheritance") {
    const s = SAMPLES.vaultInheritance;
    $("vault-network").value = s.network;
    $("vault-csv").value = s.csv_blocks;
    $("vault-inh-owner").value = s.owner_key;
    $("vault-inh-heir").value = s.heir_key;
  } else if (type === "social_recovery") {
    const s = SAMPLES.vaultSocialRecovery;
    $("vault-network").value = s.network;
    $("vault-csv").value = s.csv_blocks;
    $("vault-sr-owner").value = s.owner_key;
    $("vault-sr-threshold").value = s.threshold;
    $("vault-sr-guardians").value = s.guardians.join("\n");
  } else {
    const s = SAMPLES.vaultHtlc;
    $("vault-network").value = s.network;
    $("vault-csv").value = s.csv_blocks;
    $("vault-htlc-internal").value = s.internal_key;
    $("vault-htlc-receiver").value = s.receiver_key;
    $("vault-htlc-refund").value = s.refund_key;
    $("vault-htlc-hash").value = s.payment_hash;
  }
  $("vault-csv-estimate").textContent = formatCsvEstimate($("vault-csv").value);

  if (state.wasm) {
    compileVault();
  }
}

function buildTapTreeSvg(res) {
  const leaves = res.leaves || [];
  const twoLeaf = leaves.length >= 2;
  const width = 680;
  const height = twoLeaf ? 290 : 254;
  const keyPathLabel = res.internal_key_is_nums ? "Internal Key P (BIP341 NUMS H)" : "Key-Path Internal Key P";
  const keyPathSub = res.internal_key_is_nums
    ? "Provably unspendable key-path"
    : truncHex(res.internal_key, 12, 8);
  const keyPathStroke = res.internal_key_is_nums ? "#475569" : "#4CC38A";

  const leafNodesSvg = twoLeaf
    ? leaves
        .slice(0, 2)
        .map((leaf, idx) => {
          const x = idx === 0 ? 276 : 484;
          const cx = x + 90;
          return `
            <path d="M 470 156 C 470 182, ${cx} 174, ${cx} 200" fill="none" stroke="#F7931A" stroke-width="1.5" stroke-opacity="0.75"/>
            <rect x="${x}" y="200" width="180" height="72" rx="8" fill="#111622" stroke="#F7931A" stroke-opacity="0.45" stroke-width="1.2"/>
            <text x="${x + 12}" y="222" fill="#F7931A" font-family="ui-monospace, monospace" font-size="11.5" font-weight="500">${escapeHtml(leaf.name)}</text>
            <text x="${x + 12}" y="241" fill="#EEF0F5" font-family="ui-monospace, monospace" font-size="10.5">${escapeHtml(truncHex(leaf.leaf_hash, 8, 6))}</text>
            <text x="${x + 12}" y="259" fill="#7A8296" font-family="ui-monospace, monospace" font-size="10">depth ${leaf.depth} · ${leaf.script_bytes} B · cb ${leaf.control_block_bytes} B</text>
          `;
        })
        .join("")
    : (() => {
        const leaf = leaves[0];
        if (!leaf) return "";
        return `
          <line x1="470" y1="156" x2="470" y2="176" stroke="#F7931A" stroke-width="1.5" stroke-opacity="0.8"/>
          <rect x="330" y="176" width="280" height="64" rx="8" fill="#111622" stroke="#F7931A" stroke-opacity="0.45" stroke-width="1.2"/>
          <text x="344" y="198" fill="#F7931A" font-family="ui-monospace, monospace" font-size="12" font-weight="500">TapLeaf: ${escapeHtml(leaf.name)}</text>
          <text x="344" y="216" fill="#EEF0F5" font-family="ui-monospace, monospace" font-size="11">${escapeHtml(truncHex(leaf.leaf_hash, 12, 10))}</text>
          <text x="344" y="231" fill="#7A8296" font-family="ui-monospace, monospace" font-size="10">ver ${escapeHtml(leaf.leaf_version)} · ${leaf.script_bytes} B script · ${leaf.control_block_bytes} B ControlBlock</text>
        `;
      })();

  return `<svg class="taptree-svg" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="BIP341 Taproot MAST tree schematic">
    <!-- Edges from Output Key Q to Internal Key P and Merkle Root -->
    <path d="M 340 68 C 340 88, 170 80, 170 100" fill="none" stroke="${keyPathStroke}" stroke-width="1.5" stroke-opacity="0.75"/>
    <path d="M 340 68 C 340 88, 470 80, 470 100" fill="none" stroke="#F7931A" stroke-width="1.5" stroke-opacity="0.85"/>

    <!-- Root: Tweaked P2TR Output Key Q -->
    <rect x="170" y="12" width="340" height="56" rx="8" fill="#181F2E" stroke="#F7931A" stroke-width="1.4"/>
    <text x="184" y="33" fill="#F7931A" font-family="ui-monospace, monospace" font-size="11.5" font-weight="500">BIP341 P2TR Output Key Q (${escapeHtml(res.output_key_parity)} Y)</text>
    <text x="184" y="53" fill="#EEF0F5" font-family="ui-monospace, monospace" font-size="11.5">${escapeHtml(truncHex(res.output_key, 16, 12))}</text>

    <!-- Left branch: Internal Key P -->
    <rect x="30" y="100" width="280" height="56" rx="8" fill="#111622" stroke="${keyPathStroke}" stroke-opacity="0.6" stroke-width="1.2"/>
    <text x="44" y="121" fill="${res.internal_key_is_nums ? "#A3A9B8" : "#4CC38A"}" font-family="ui-monospace, monospace" font-size="11.5" font-weight="500">${escapeHtml(keyPathLabel)}</text>
    <text x="44" y="141" fill="#A3A9B8" font-family="ui-monospace, monospace" font-size="11">${escapeHtml(keyPathSub)}</text>

    <!-- Right branch: MAST Merkle Root -->
    <rect x="330" y="100" width="280" height="56" rx="8" fill="#111622" stroke="#F7931A" stroke-opacity="0.65" stroke-width="1.2"/>
    <text x="344" y="121" fill="#EEF0F5" font-family="ui-monospace, monospace" font-size="11.5" font-weight="500">MAST TapTree Merkle Root</text>
    <text x="344" y="141" fill="#A3A9B8" font-family="ui-monospace, monospace" font-size="11">${escapeHtml(truncHex(res.merkle_root, 12, 10))}</text>

    ${leafNodesSvg}
  </svg>`;
}

function compileVault() {
  if (!requireWasm("vault-error")) return;
  showError("vault-error", "");

  const network = $("vault-network").value;
  const csvBlocks = Number($("vault-csv").value);
  let payload;

  if (state.vaultType === "inheritance") {
    payload = {
      type: "inheritance",
      network,
      owner_key: $("vault-inh-owner").value.trim(),
      heir_key: $("vault-inh-heir").value.trim(),
      csv_blocks: csvBlocks,
    };
  } else if (state.vaultType === "social_recovery") {
    const guardians = $("vault-sr-guardians")
      .value.split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    payload = {
      type: "social_recovery",
      network,
      owner_key: $("vault-sr-owner").value.trim(),
      guardians,
      threshold: Number($("vault-sr-threshold").value),
      csv_blocks: csvBlocks,
    };
  } else {
    const internal = $("vault-htlc-internal").value.trim();
    payload = {
      type: "htlc",
      network,
      internal_key: internal || null,
      receiver_key: $("vault-htlc-receiver").value.trim(),
      refund_key: $("vault-htlc-refund").value.trim(),
      payment_hash: $("vault-htlc-hash").value.trim(),
      csv_blocks: csvBlocks,
    };
  }

  try {
    const raw = state.wasm.compile_vault_policy(JSON.stringify(payload));
    const res = JSON.parse(raw);
    state.lastVaultResult = res;
    renderVaultResult(res);
  } catch (err) {
    showError("vault-error", err);
  }
}

function renderVaultResult(res) {
  const statusEl = $("vault-verify-status");
  statusEl.textContent = res.control_blocks_verified
    ? "ControlBlocks verified (BIP341)"
    : "ControlBlock verification failed";
  statusEl.style.color = res.control_blocks_verified ? "var(--positive)" : "var(--negative)";

  mountSafeSvg($("vault-taptree-diagram"), buildTapTreeSvg(res));

  $("vault-result-card").classList.remove("is-hidden");
  renderKvItems($("vault-kv-grid"), [
    { label: "P2TR address (Bech32m)", value: res.address, wide: true, tone: "accent", copyable: true },
    { label: "scriptPubKey (34 bytes)", value: res.script_pubkey_hex, wide: true, copyable: true },
    { label: "Electrum scripthash", value: res.electrum_scripthash, wide: true, copyable: true },
    { label: "Internal key P", value: res.internal_key_is_nums ? `${res.internal_key} (NUMS H)` : res.internal_key, copyable: true },
    { label: "Tweaked output key Q", value: `${res.output_key} (${res.output_key_parity})`, copyable: true },
    { label: "MAST merkle root", value: res.merkle_root, wide: true, copyable: true },
  ]);

  const leaves = res.leaves || [];
  $("vault-leaf-count").textContent = `${leaves.length} ${leaves.length === 1 ? "leaf" : "leaves"}`;

  const list = $("vault-leaf-list");
  list.textContent = "";
  for (const leaf of leaves) {
    const card = document.createElement("div");
    card.className = "leaf-card";

    const head = document.createElement("div");
    head.className = "leaf-head";

    const name = document.createElement("span");
    name.className = "leaf-name";
    name.textContent = leaf.name;

    const meta = document.createElement("span");
    meta.className = "leaf-meta";
    meta.textContent = `version ${leaf.leaf_version} · depth ${leaf.depth} · ${leaf.script_bytes} B script · ${leaf.control_block_bytes} B ControlBlock`;

    head.appendChild(name);
    head.appendChild(meta);
    card.appendChild(head);

    const asm = document.createElement("pre");
    asm.className = "asm-block";
    asm.textContent = leaf.script_asm;
    card.appendChild(asm);

    const leafKv = document.createElement("div");
    leafKv.className = "kv-grid";
    renderKvItems(leafKv, [
      { label: "TapLeaf hash", value: leaf.leaf_hash, copyable: true },
      { label: "ControlBlock hex", value: leaf.control_block_hex, copyable: true },
      { label: "Tapscript hex", value: leaf.script_hex, wide: true, copyable: true },
    ]);
    card.appendChild(leafKv);

    list.appendChild(card);
  }
}

function initVaultTab() {
  document.querySelectorAll("[data-vault-type]").forEach((btn) => {
    btn.addEventListener("click", () => loadVaultSample(btn.dataset.vaultType));
  });

  $("vault-csv").addEventListener("input", () => {
    $("vault-csv-estimate").textContent = formatCsvEstimate($("vault-csv").value);
  });

  $("vault-load-sample").addEventListener("click", () => loadVaultSample(state.vaultType));
  $("vault-compile-btn").addEventListener("click", compileVault);

  $("vault-copy-addr").addEventListener("click", () => {
    if (state.lastVaultResult?.address) {
      copyText(state.lastVaultResult.address, "P2TR address copied");
    }
  });

  $("vault-send-bbqr").addEventListener("click", () => {
    if (!state.lastVaultResult?.address) return;
    $("bbqr-file-type").value = "U";
    $("bbqr-encoding").value = "2";
    $("bbqr-max-ver").value = "5";
    $("bbqr-data").value = state.lastVaultResult.address;
    switchTab("bbqr");
    encodeBbqr();
  });

  // Populate initial inheritance fields before WASM resolves
  loadVaultSample("inheritance");
}

// =========================================================================
// TAB 2: Universal Inspector
// =========================================================================

function detectInputKind(raw) {
  const s = raw.trim();
  const compact = s.replace(/\s+/g, "");
  const lower = s.toLowerCase();

  if (
    lower.startsWith("lightning:") ||
    lower.startsWith("lnbc") ||
    lower.startsWith("lntb") ||
    lower.startsWith("lntbs") ||
    lower.startsWith("lno1")
  ) {
    return "lightning";
  }
  if (/^(w?pkh|w?sh|tr|pk|multi|sortedmulti|addr|raw)\(/i.test(s)) {
    return "descriptor";
  }
  if (compact.startsWith("cHNidP") || /^70736274ff/i.test(compact)) {
    return "psbt";
  }
  const strippedHex = compact.replace(/^0x/i, "");
  if (
    strippedHex.length >= 20 &&
    strippedHex.length % 2 === 0 &&
    /^[0-9a-f]+$/i.test(strippedHex) &&
    !(lower.startsWith("0x") && strippedHex.length === 40)
  ) {
    return "tx";
  }
  return "address";
}

function runInspector() {
  if (!requireWasm("inspect-error")) return;
  showError("inspect-error", "");

  const input = $("inspect-input").value.trim();
  if (!input) {
    showError("inspect-error", "Enter a Bitcoin or Ethereum address, descriptor, raw TX hex, PSBT, or Lightning invoice.");
    return;
  }

  const kind = detectInputKind(input);
  const net = $("inspect-network").value;
  const labels = {
    address: "Detected: Address",
    descriptor: "Detected: BIP380 Descriptor",
    tx: "Detected: Raw Bitcoin Transaction",
    psbt: "Detected: BIP174/BIP370 PSBT",
    lightning: "Detected: Lightning BOLT11 / BOLT12",
  };
  $("inspect-detected-kind").textContent = labels[kind];

  try {
    let rawJson;
    if (kind === "address") {
      rawJson = state.wasm.inspect_address(input);
    } else if (kind === "descriptor") {
      rawJson = state.wasm.inspect_descriptor(input, 5, net);
    } else if (kind === "psbt") {
      rawJson = state.wasm.inspect_psbt(input);
    } else if (kind === "tx") {
      rawJson = state.wasm.inspect_tx(input);
    } else {
      rawJson = state.wasm.decode_lightning(input);
    }

    const parsed = JSON.parse(rawJson);
    state.lastInspectJson = JSON.stringify(parsed, null, 2);
    renderInspection(kind, parsed);
  } catch (err) {
    $("inspect-output-card").classList.add("is-hidden");
    showError("inspect-error", err);
  }
}

function renderInspection(kind, data) {
  const card = $("inspect-output-card");
  const body = $("inspect-output-body");
  card.classList.remove("is-hidden");
  body.textContent = "";

  if (kind === "address") {
    $("inspect-output-title").textContent = "Address breakdown";
    $("inspect-output-badge").textContent = data.valid
      ? `${data.chain} · ${data.address_type}`
      : "Invalid address";

    const kv = document.createElement("div");
    kv.className = "kv-grid";
    if (!data.valid) {
      renderKvItems(kv, [
        { label: "Status", value: "Invalid", tone: "negative" },
        { label: "Reason", value: data.error, wide: true },
      ]);
    } else {
      renderKvItems(kv, [
        { label: "Status", value: "Valid checksum", tone: "positive" },
        { label: "Chain & network", value: `${data.chain} (${data.network})` },
        { label: "Address type", value: data.address_type, tone: "accent" },
        {
          label: "Witness version",
          value: data.witness_version !== undefined && data.witness_version !== null ? `v${data.witness_version}` : "None (Legacy)",
        },
        { label: "Canonical", value: data.canonical, wide: true, copyable: true },
        { label: "Payload hex", value: data.payload_hex, wide: true, copyable: true },
        { label: "scriptPubKey hex", value: data.script_pubkey_hex, wide: true, copyable: true },
        { label: "Electrum scripthash", value: data.electrum_scripthash, wide: true, copyable: true },
        {
          label: "EIP-55 checksum",
          value: data.checksum_valid !== undefined ? (data.checksum_valid ? "Valid" : "Mismatch") : null,
        },
      ]);
    }
    body.appendChild(kv);
    return;
  }

  if (kind === "descriptor") {
    $("inspect-output-title").textContent = "BIP380 output descriptor";
    $("inspect-output-badge").textContent = `${data.descriptor_type}() · ${data.network}`;

    const kv = document.createElement("div");
    kv.className = "kv-grid";
    renderKvItems(kv, [
      { label: "Descriptor type", value: data.descriptor_type, tone: "accent" },
      {
        label: "BIP380 checksum",
        value: data.has_checksum
          ? `${data.checksum} (${data.checksum_valid ? "verified" : "invalid"})`
          : `${data.checksum} (computed)`,
        tone: data.checksum_valid === false ? "negative" : "positive",
      },
      { label: "SegWit / Taproot", value: `SegWit: ${data.is_segwit} · Taproot: ${data.is_taproot}` },
      { label: "Wildcard ranged", value: data.has_wildcard ? "Yes (*)" : "Single key" },
      { label: "Canonical descriptor", value: data.canonical, wide: true, copyable: true },
    ]);
    body.appendChild(kv);

    body.appendChild(
      buildTable(
        ["Index", "Derived address", "scriptPubKey", "Electrum scripthash"],
        (data.addresses || []).map((a) => [
          String(a.index),
          a.address,
          a.script_pubkey_hex,
          truncHex(a.electrum_scripthash, 10, 8),
        ])
      )
    );
    return;
  }

  if (kind === "tx") {
    $("inspect-output-title").textContent = "Raw Bitcoin transaction";
    $("inspect-output-badge").textContent = `v${data.version} · ${data.vsize} vB · ${data.segwit ? "SegWit" : "Legacy"}`;

    const kv = document.createElement("div");
    kv.className = "kv-grid";
    renderKvItems(kv, [
      { label: "TXID", value: data.txid, wide: true, tone: "accent", copyable: true },
      { label: "WTXID", value: data.wtxid, wide: true, copyable: true },
      { label: "Size / Weight / vSize", value: `${data.size_bytes} B · ${data.weight_wu} WU · ${data.vsize} vB` },
      { label: "Total output", value: `${formatNumber(data.total_output_sats)} sats (${data.total_output_btc} BTC)` },
      { label: "BIP125 RBF signaling", value: data.rbf_enabled ? "Enabled" : "Disabled", tone: data.rbf_enabled ? "accent" : "" },
      { label: "Locktime", value: String(data.locktime) },
    ]);
    body.appendChild(kv);

    body.appendChild(
      buildTable(
        ["Input", "Outpoint (txid:vout)", "Sequence / RBF", "Witness items"],
        (data.inputs || []).map((i) => [
          `#${i.index}`,
          i.is_coinbase ? "COINBASE" : `${truncHex(i.txid, 12, 8)}:${i.vout}`,
          `0x${i.sequence.toString(16).padStart(8, "0")} (${i.rbf ? "RBF" : "Final"})`,
          String(i.witness_items),
        ])
      )
    );

    body.appendChild(
      buildTable(
        ["Output", "Amount", "Script type", "Destination / payload"],
        (data.outputs || []).map((o) => [
          `#${o.index}`,
          `${formatNumber(o.value_sats)} sats`,
          o.script_type,
          o.address_mainnet || o.op_return_utf8 || o.script_pubkey_hex,
        ])
      )
    );
    return;
  }

  if (kind === "psbt") {
    $("inspect-output-title").textContent = `PSBT v${data.version} (${data.is_v2 ? "BIP370" : "BIP174"})`;
    $("inspect-output-badge").textContent = `${data.input_count} in · ${data.output_count} out · ${data.is_finalized ? "Finalized" : "Unfinalized"}`;

    const kv = document.createElement("div");
    kv.className = "kv-grid";
    renderKvItems(kv, [
      { label: "Unsigned TXID", value: data.unsigned_txid, wide: true, tone: "accent", copyable: true },
      { label: "Total input", value: data.total_input_sats != null ? `${formatNumber(data.total_input_sats)} sats` : "Missing UTXO" },
      { label: "Total output", value: data.total_output_sats != null ? `${formatNumber(data.total_output_sats)} sats` : "Unknown" },
      {
        label: "Fee",
        value: data.fee_sats != null ? `${formatNumber(data.fee_sats)} sats (${data.fee_rate_sat_vb} sat/vB est.)` : "Cannot compute without UTXOs",
        tone: data.fee_sats != null ? "positive" : "",
      },
      { label: "Estimated signed vsize", value: `${data.estimated_vsize} vB` },
      { label: "Global xpubs", value: String(data.xpub_count) },
    ]);
    body.appendChild(kv);

    body.appendChild(
      buildTable(
        ["Input", "Witness status", "UTXO value", "UTXO script", "Signatures"],
        (data.inputs || []).map((i) => [
          `#${i.index}`,
          i.witness_status,
          i.utxo_value_sats != null ? `${formatNumber(i.utxo_value_sats)} sats` : "Missing",
          i.utxo_script_type || "—",
          `ECDSA: ${i.partial_sig_count}, TapKey: ${i.has_tap_key_sig ? 1 : 0}, TapScript: ${i.tap_script_sig_count}`,
        ])
      )
    );

    body.appendChild(
      buildTable(
        ["Output", "Amount", "Script type", "Mainnet address / scriptPubKey"],
        (data.outputs || []).map((o) => [
          `#${o.index}`,
          o.amount_sats != null ? `${formatNumber(o.amount_sats)} sats` : "—",
          o.script_type || "—",
          o.address_mainnet || o.script_pubkey_hex || "—",
        ])
      )
    );
    return;
  }

  // Lightning (BOLT11 or BOLT12)
  const isB11 = data.kind === "bolt11";
  $("inspect-output-title").textContent = isB11 ? "BOLT11 Lightning invoice" : "BOLT12 Lightning offer";
  $("inspect-output-badge").textContent = isB11
    ? `${data.network} · sig ${data.signature_valid ? "valid" : "unverified"}`
    : `Mainnet: ${data.supports_mainnet ? "yes" : "no"}`;

  const kv = document.createElement("div");
  kv.className = "kv-grid";
  if (isB11) {
    renderKvItems(kv, [
      { label: "Network", value: data.network, tone: "accent" },
      {
        label: "Amount",
        value: data.amount_msat != null ? `${formatNumber(data.amount_msat)} msat (${data.amount_sats} sats)` : "Any amount (amountless)",
      },
      { label: "Signature", value: data.signature_valid ? "Valid ECDSA recovery" : "Invalid", tone: data.signature_valid ? "positive" : "negative" },
      { label: "Expiry status", value: data.is_expired ? `Expired (${data.expiry_secs}s window)` : `Active (${data.expiry_secs}s window)` },
      { label: "Description", value: data.description, wide: true },
      { label: "Payment hash", value: data.payment_hash, wide: true, copyable: true },
      { label: "Payee node pubkey", value: data.payee_pubkey, wide: true, copyable: true },
      { label: "Min final CLTV delta", value: String(data.min_final_cltv_expiry) },
      { label: "Route hints", value: String(data.route_hint_count) },
    ]);
  } else {
    renderKvItems(kv, [
      { label: "Offer ID", value: data.offer_id, wide: true, tone: "accent", copyable: true },
      { label: "Description", value: data.description, wide: true },
      {
        label: "Amount",
        value: data.amount_msat != null ? `${formatNumber(data.amount_msat)} msat (${data.amount_sats} sats)` : "Variable",
      },
      { label: "Issuer", value: data.issuer || "None" },
      { label: "Node ID", value: data.node_id, wide: true, copyable: true },
      { label: "Blinded paths", value: String(data.blinded_paths) },
      { label: "Schnorr signature", value: data.signature_valid ? "Valid BIP340" : "Unsigned / unverified" },
    ]);
  }
  body.appendChild(kv);
}

function buildTable(headers, rows) {
  const wrap = document.createElement("div");
  wrap.className = "table-wrap";
  const table = document.createElement("table");
  table.className = "data-table";

  const thead = document.createElement("thead");
  const trHead = document.createElement("tr");
  for (const h of headers) {
    const th = document.createElement("th");
    th.textContent = h;
    trHead.appendChild(th);
  }
  thead.appendChild(trHead);
  table.appendChild(thead);

  const tbody = document.createElement("tbody");
  for (const row of rows) {
    const tr = document.createElement("tr");
    for (const cellText of row) {
      const td = document.createElement("td");
      td.className = "mono";
      td.textContent = cellText;
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
  return wrap;
}

function initInspectorTab() {
  const sampleMap = {
    bip86: SAMPLES.bip86Address,
    descriptor: SAMPLES.bip86Descriptor,
    tx: SAMPLES.segwitTxHex,
    psbt: SAMPLES.psbtBase64,
    bolt11: SAMPLES.bolt11Invoice,
  };

  document.querySelectorAll("[data-inspect-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("inspect-input").value = sampleMap[btn.dataset.inspectSample] || "";
      runInspector();
    });
  });

  $("inspect-run-btn").addEventListener("click", runInspector);
  $("inspect-copy-json").addEventListener("click", () => {
    if (state.lastInspectJson) copyText(state.lastInspectJson, "Decoded JSON copied");
  });
}

// =========================================================================
// TAB 3: Coldcard BBQr Animated QR Studio
// =========================================================================

function stopBbqrPlayback() {
  state.bbqrPlaying = false;
  clearInterval(state.bbqrTimer);
  state.bbqrTimer = null;
  updateBbqrPlayButton();
}

function startBbqrPlayback() {
  if (state.bbqrFrames.length <= 1) return;
  stopBbqrPlayback();
  state.bbqrPlaying = true;
  const intervalMs = Math.max(80, Math.round(1000 / state.bbqrFps));
  state.bbqrTimer = setInterval(() => {
    state.bbqrIndex = (state.bbqrIndex + 1) % state.bbqrFrames.length;
    renderActiveBbqrFrame();
  }, intervalMs);
  updateBbqrPlayButton();
}

function toggleBbqrPlayback() {
  if (state.bbqrPlaying) {
    stopBbqrPlayback();
  } else {
    startBbqrPlayback();
  }
}

function updateBbqrPlayButton() {
  const btn = $("bbqr-play-btn");
  btn.textContent = "";
  btn.appendChild(document.createTextNode(state.bbqrPlaying ? "Pause " : "Play "));
  const kbd = document.createElement("kbd");
  kbd.className = "keycap";
  kbd.textContent = "Space";
  btn.appendChild(kbd);
}

function stepBbqrFrame(delta) {
  if (state.bbqrFrames.length === 0) return;
  stopBbqrPlayback();
  const len = state.bbqrFrames.length;
  state.bbqrIndex = (state.bbqrIndex + delta + len) % len;
  renderActiveBbqrFrame();
}

function renderActiveBbqrFrame() {
  const frames = state.bbqrFrames;
  const stage = $("bbqr-svg-stage");
  if (!frames.length) {
    stage.classList.remove("has-svg");
    stage.textContent = "";
    const empty = document.createElement("div");
    empty.className = "empty-state qr-empty";
    empty.textContent = "Encode a payload to render ISO/IEC 18004 SVG QR frames";
    stage.appendChild(empty);
    return;
  }

  const frame = frames[state.bbqrIndex];
  stage.classList.add("has-svg");
  mountSafeSvg(stage, frame.svg);

  const label = `${state.bbqrIndex + 1} / ${frames.length}`;
  $("bbqr-frame-counter").textContent = `Frame ${label} · ${frame.header}`;
  $("bbqr-scrubber-label").textContent = label;
  $("bbqr-scrubber").value = String(state.bbqrIndex);
  $("bbqr-stat-matrix").textContent = `v${frame.qr_version} (${frame.qr_modules}x${frame.qr_modules})`;
  $("bbqr-current-frame-text").value = frame.text;
}

function encodeBbqr() {
  if (!requireWasm("bbqr-error")) return;
  showError("bbqr-error", "");
  stopBbqrPlayback();

  const data = $("bbqr-data").value.trim();
  const fileType = $("bbqr-file-type").value;
  const encoding = $("bbqr-encoding").value;
  const maxVersion = Number($("bbqr-max-ver").value);

  try {
    const raw = state.wasm.encode_bbqr_qr(data, fileType, encoding, maxVersion);
    const res = JSON.parse(raw);
    state.bbqrFrames = res.frames || [];
    state.bbqrIndex = 0;

    $("bbqr-telemetry").classList.remove("is-hidden");
    $("bbqr-frame-text-wrap").classList.remove("is-hidden");
    $("bbqr-stat-bytes").textContent = formatNumber(res.input_bytes);
    $("bbqr-stat-frames").textContent = String(res.frame_count);

    const scrubber = $("bbqr-scrubber");
    scrubber.min = "0";
    scrubber.max = String(Math.max(0, state.bbqrFrames.length - 1));
    scrubber.value = "0";
    scrubber.disabled = state.bbqrFrames.length <= 1;

    renderActiveBbqrFrame();
    if (state.bbqrFrames.length > 1) {
      startBbqrPlayback();
    }
  } catch (err) {
    showError("bbqr-error", err);
  }
}

function initBbqrTab() {
  const presets = {
    psbt: { fileType: "P", encoding: "2", maxVer: "5", data: SAMPLES.psbtBase64 },
    tx: { fileType: "T", encoding: "2", maxVer: "5", data: SAMPLES.segwitTxHex },
    bip329: { fileType: "J", encoding: "2", maxVer: "5", data: SAMPLES.bip329Json },
    text: { fileType: "U", encoding: "2", maxVer: "4", data: SAMPLES.bbqrText },
  };

  document.querySelectorAll("[data-bbqr-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const p = presets[btn.dataset.bbqrSample];
      if (!p) return;
      $("bbqr-file-type").value = p.fileType;
      $("bbqr-encoding").value = p.encoding;
      $("bbqr-max-ver").value = p.maxVer;
      $("bbqr-data").value = p.data;
      encodeBbqr();
    });
  });

  $("bbqr-encode-btn").addEventListener("click", encodeBbqr);
  $("bbqr-play-btn").addEventListener("click", toggleBbqrPlayback);
  $("bbqr-prev-btn").addEventListener("click", () => stepBbqrFrame(-1));
  $("bbqr-next-btn").addEventListener("click", () => stepBbqrFrame(1));

  $("bbqr-scrubber").addEventListener("input", (e) => {
    stopBbqrPlayback();
    state.bbqrIndex = Number(e.target.value);
    renderActiveBbqrFrame();
  });

  $("bbqr-fps").addEventListener("input", (e) => {
    state.bbqrFps = Number(e.target.value);
    $("bbqr-fps-label").textContent = `${state.bbqrFps} fps`;
    if (state.bbqrPlaying) startBbqrPlayback();
  });

  $("bbqr-copy-frame").addEventListener("click", () => {
    const f = state.bbqrFrames[state.bbqrIndex];
    if (f) copyText(f.text, `Frame ${state.bbqrIndex + 1} copied`);
  });

  $("bbqr-download-svg").addEventListener("click", () => {
    const f = state.bbqrFrames[state.bbqrIndex];
    if (!f) return;
    const blob = new Blob([f.svg], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `rustywallet-bbqr-frame-${String(state.bbqrIndex + 1).padStart(2, "0")}.svg`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  });

  // Preload PSBT sample text
  $("bbqr-data").value = SAMPLES.psbtBase64;
}

// =========================================================================
// TAB 4: BIP84/86 Wallet & Descriptor Explorer
// =========================================================================

function setWalletMode(mode) {
  state.walletMode = mode;
  document.querySelectorAll("[data-wallet-mode]").forEach((btn) => {
    btn.classList.toggle("is-active", btn.dataset.walletMode === mode);
  });
  $("wallet-ephemeral-pane").classList.toggle("is-hidden", mode !== "ephemeral");
  $("wallet-watchonly-pane").classList.toggle("is-hidden", mode !== "watchonly");
}

function generateWalletUi() {
  if (!requireWasm("wallet-error")) return;
  showError("wallet-error", "");

  const words = Number($("wallet-words").value);
  const network = $("wallet-network").value;
  try {
    const raw = state.wasm.generate_wallet(words, network);
    state.lastWallet = JSON.parse(raw);
    state.walletRevealed = false;
    renderGeneratedWallet();
  } catch (err) {
    showError("wallet-error", err);
  }
}

function renderGeneratedWallet() {
  const w = state.lastWallet;
  if (!w) return;
  $("wallet-generated-view").classList.remove("is-hidden");
  $("wallet-fp-badge").textContent = `fingerprint ${w.fingerprint} · ${w.network}`;

  const wordsBox = $("wallet-mnemonic-words");
  wordsBox.textContent = "";
  wordsBox.classList.toggle("is-masked", !state.walletRevealed);
  $("wallet-toggle-mnemonic").textContent = state.walletRevealed ? "Hide" : "Reveal";

  w.mnemonic.split(/\s+/).forEach((word, idx) => {
    const cell = document.createElement("div");
    cell.className = "word-cell";
    const num = document.createElement("span");
    num.className = "word-idx";
    num.textContent = String(idx + 1).padStart(2, "0");
    const txt = document.createElement("span");
    txt.className = "word-text";
    txt.textContent = word;
    cell.appendChild(num);
    cell.appendChild(txt);
    wordsBox.appendChild(cell);
  });

  renderWalletAccountTab();
}

function renderWalletAccountTab() {
  const w = state.lastWallet;
  if (!w) return;
  const acct = w[state.walletAccount];
  if (!acct) return;

  document.querySelectorAll("[data-wallet-account]").forEach((btn) => {
    btn.classList.toggle("is-active", btn.dataset.walletAccount === state.walletAccount);
  });

  $("wallet-account-path").textContent = `${acct.standard} · ${acct.address_type} · ${acct.account_path}`;
  renderKvItems($("wallet-account-kv"), [
    { label: "Account xpub", value: acct.xpub, wide: true, copyable: true },
    { label: "BIP380 receive descriptor", value: acct.descriptor, wide: true, tone: "accent", copyable: true },
  ]);

  const tbody = $("wallet-address-tbody");
  tbody.textContent = "";
  for (const entry of acct.addresses || []) {
    const tr = document.createElement("tr");
    [String(entry.index), entry.path, entry.address, truncHex(entry.public_key, 12, 10)].forEach(
      (text, idx) => {
        const td = document.createElement("td");
        td.className = "mono";
        td.textContent = text;
        if (idx === 2) {
          td.style.cursor = "pointer";
          td.title = "Click to copy address";
          td.addEventListener("click", () => copyText(entry.address, "Address copied"));
        }
        tr.appendChild(td);
      }
    );
    tbody.appendChild(tr);
  }
}

function deriveWatchOnlyUi() {
  if (!requireWasm("watch-error")) return;
  showError("watch-error", "");

  const input = $("watch-input").value.trim();
  const count = Number($("watch-count").value);
  const addrType = $("watch-type").value;
  const net = $("watch-network").value;

  if (!input) {
    showError("watch-error", "Paste an xpub/tpub or BIP380 descriptor.");
    return;
  }

  try {
    const isDescriptor = input.includes("(");
    const raw = isDescriptor
      ? state.wasm.inspect_descriptor(input, count, net)
      : state.wasm.derive_xpub(input, addrType, count);
    const res = JSON.parse(raw);

    $("watch-result").classList.remove("is-hidden");
    if (isDescriptor) {
      renderKvItems($("watch-kv"), [
        { label: "Type", value: `${res.descriptor_type}() · ${res.network}`, tone: "accent" },
        { label: "BIP380 checksum", value: res.checksum, tone: "positive" },
        { label: "Canonical descriptor", value: res.canonical, wide: true, copyable: true },
      ]);
    } else {
      renderKvItems($("watch-kv"), [
        { label: "Network & type", value: `${res.network} · ${res.address_type}`, tone: "accent" },
        { label: "Fingerprint", value: res.fingerprint },
        { label: "Constructed descriptor", value: res.descriptor, wide: true, copyable: true },
      ]);
    }

    const tbody = $("watch-tbody");
    tbody.textContent = "";
    for (const entry of res.addresses || []) {
      const tr = document.createElement("tr");
      const third = entry.script_pubkey_hex || entry.public_key || "—";
      [String(entry.index), entry.address, third].forEach((txt, idx) => {
        const td = document.createElement("td");
        td.className = "mono";
        td.textContent = txt;
        if (idx === 1) {
          td.style.cursor = "pointer";
          td.title = "Click to copy address";
          td.addEventListener("click", () => copyText(entry.address, "Address copied"));
        }
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    }
  } catch (err) {
    showError("watch-error", err);
  }
}

function initWalletTab() {
  document.querySelectorAll("[data-wallet-mode]").forEach((btn) => {
    btn.addEventListener("click", () => setWalletMode(btn.dataset.walletMode));
  });

  document.querySelectorAll("[data-wallet-account]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.walletAccount = btn.dataset.walletAccount;
      renderWalletAccountTab();
    });
  });

  $("wallet-generate-btn").addEventListener("click", generateWalletUi);
  $("wallet-toggle-mnemonic").addEventListener("click", () => {
    state.walletRevealed = !state.walletRevealed;
    renderGeneratedWallet();
  });
  $("wallet-copy-mnemonic").addEventListener("click", () => {
    if (state.lastWallet?.mnemonic) copyText(state.lastWallet.mnemonic, "Mnemonic phrase copied");
  });

  $("watch-derive-btn").addEventListener("click", deriveWatchOnlyUi);
  $("wallet-load-sample").addEventListener("click", () => {
    setWalletMode("watchonly");
    $("watch-input").value = SAMPLES.bip86Descriptor;
    $("watch-network").value = "mainnet";
    $("watch-count").value = "10";
    deriveWatchOnlyUi();
  });
}

// =========================================================================
// TAB 5: CLI & MCP Quick-Config Generator (runs 100% natively in JS too)
// =========================================================================

function readMcpPolicy() {
  const approvalRaw = $("mcp-approval").value.trim();
  const destinations = $("mcp-destinations")
    .value.split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  return {
    allow_mainnet: $("mcp-allow-mainnet").checked,
    max_sats_per_tx: Math.max(0, Number($("mcp-max-tx").value) || 0),
    daily_limit_sats: Math.max(0, Number($("mcp-daily").value) || 0),
    require_allowlist: $("mcp-require-allowlist").checked,
    allowed_destinations: destinations,
    require_human_approval_above_sats: approvalRaw === "" ? null : Math.max(0, Number(approvalRaw) || 0),
    max_fee_rate_sat_vb: Math.max(1, Number($("mcp-max-feerate").value) || 100),
    max_fee_sats: Math.max(1, Number($("mcp-max-fee").value) || 50000),
  };
}

function renderMcpConfigs() {
  const policy = readMcpPolicy();
  const policyPath = $("mcp-policy-path").value.trim() || "/path/to/spending-policy.json";

  const args = ["mcp", "--policy", policyPath];
  if (policy.allow_mainnet) args.push("--allow-mainnet");
  args.push("--max-tx-sats", String(policy.max_sats_per_tx));
  args.push("--daily-limit-sats", String(policy.daily_limit_sats));

  const cliCommand = `rustywallet ${args.join(" ")}`;
  $("mcp-policy-output").textContent = JSON.stringify(policy, null, 2);
  $("mcp-cli-output").textContent = cliCommand;

  const headingMap = {
    claude: "Claude Code MCP configuration (~/.claude.json or .mcp.json)",
    cursor: "Cursor MCP configuration (.cursor/mcp.json)",
    antigravity: "Antigravity MCP server configuration (mcp_config.json)",
    cli: "Direct CLI flags & installation",
  };
  $("mcp-client-heading").textContent = headingMap[state.mcpClient];

  if (state.mcpClient === "cli") {
    $("mcp-client-output").textContent = [
      "# Install rustywallet-cli with MCP server support",
      "cargo install rustywallet-cli",
      "",
      "# Launch non-custodial Bitcoin MCP stdio server",
      cliCommand,
    ].join("\n");
  } else {
    const configObj = {
      mcpServers: {
        rustywallet: {
          command: "rustywallet",
          args,
        },
      },
    };
    $("mcp-client-output").textContent = JSON.stringify(configObj, null, 2);
  }
}

function initMcpTab() {
  document.querySelectorAll("[data-mcp-client]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.mcpClient = btn.dataset.mcpClient;
      document.querySelectorAll("[data-mcp-client]").forEach((b) => {
        b.classList.toggle("is-active", b.dataset.mcpClient === state.mcpClient);
      });
      renderMcpConfigs();
    });
  });

  [
    "mcp-allow-mainnet",
    "mcp-max-tx",
    "mcp-daily",
    "mcp-approval",
    "mcp-policy-path",
    "mcp-max-feerate",
    "mcp-max-fee",
    "mcp-require-allowlist",
    "mcp-destinations",
  ].forEach((id) => {
    $(id).addEventListener("input", renderMcpConfigs);
    $(id).addEventListener("change", renderMcpConfigs);
  });

  $("mcp-preset-safe").addEventListener("click", () => {
    $("mcp-allow-mainnet").checked = false;
    $("mcp-max-tx").value = "100000";
    $("mcp-daily").value = "500000";
    $("mcp-approval").value = "50000";
    $("mcp-max-feerate").value = "100";
    $("mcp-max-fee").value = "50000";
    $("mcp-require-allowlist").checked = false;
    $("mcp-destinations").value = "";
    renderMcpConfigs();
  });

  $("mcp-preset-treasury").addEventListener("click", () => {
    $("mcp-allow-mainnet").checked = true;
    $("mcp-max-tx").value = "250000";
    $("mcp-daily").value = "1000000";
    $("mcp-approval").value = "100000";
    $("mcp-max-feerate").value = "40";
    $("mcp-max-fee").value = "15000";
    $("mcp-require-allowlist").checked = true;
    $("mcp-destinations").value = [
      "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
      "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    ].join("\n");
    renderMcpConfigs();
  });

  renderMcpConfigs();
}

// =========================================================================
// WASM Bootstrapping
// =========================================================================

async function bootWasm() {
  const dot = $("wasm-status-dot");
  const txt = $("wasm-status-text");

  try {
    const mod = await import("./pkg/rustywallet_wasm.js");
    await mod.default();
    state.wasm = mod;

    dot.className = "status-dot is-ready";
    txt.textContent = "Rust/WASM ready";
    $("wasm-fallback-banner").classList.add("is-hidden");

    // Compile initial Taproot Inheritance vault immediately so visitors see live output
    compileVault();
  } catch (err) {
    dot.className = "status-dot is-offline";
    txt.textContent = "WASM pkg missing (local mode)";
    $("wasm-fallback-banner").classList.remove("is-hidden");
    console.info("rustywallet-wasm bundle not loaded from ./pkg/rustywallet_wasm.js:", err);
  }
}

initNavigation();
initVaultTab();
initInspectorTab();
initBbqrTab();
initWalletTab();
initMcpTab();
bootWasm();
