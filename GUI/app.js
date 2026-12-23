(function () {
  "use strict";

  /* -----------------------------------------------------------------------
     Application State
     ----------------------------------------------------------------------- */
  const state = {
    status: "idle", // "idle" | "connecting" | "active"
    mode: "auto",   // "auto" | "manual"
    adapters: [],
    autoAdapter: null,
    lastAdapterError: null,
    selectedAdapterId: "",
    savedAdapterId: "",
    adaptersSeq: 0,
    configLoaded: false,
    saveConfigTimer: null,
    timerInterval: null,
    statusPollInterval: null,
    startedAt: null,
    passwordVisible: false,
    fullErrorText: "",
    shareMode: "ics",
    blockQuic: false,
    targetMtu: 0,
    enableWindivertDns: false,
    dnsPolicy: "full_auto",
    dnsMode: "none",
    cancelling: false,
    conflictingServices: [],
    showNcpaHelper: false,
    ncpaPollTimer: null,
    lastWarningKey: "",
    warningDismissed: false,
  };

  /* -----------------------------------------------------------------------
     DOM References
     ----------------------------------------------------------------------- */
  const dom = {
    appShell: document.getElementById("appShell"),
    trayBtn: document.getElementById("trayBtn"),
    minimizeBtn: document.getElementById("minimizeBtn"),
    closeBtn: document.getElementById("closeBtn"),

    statusPillText: document.getElementById("statusPillText"),
    powerBtn: document.getElementById("powerBtn"),
    heroTitle: document.getElementById("heroTitle"),
    heroSub: document.getElementById("heroSub"),

    ssidInput: document.getElementById("ssidInput"),
    ssidHint: document.getElementById("ssidHint"),
    passwordInput: document.getElementById("passwordInput"),
    passwordHint: document.getElementById("passwordHint"),
    togglePasswordBtn: document.getElementById("togglePasswordBtn"),
    eyeIconShow: document.getElementById("eyeIconShow"),
    eyeIconHide: document.getElementById("eyeIconHide"),

    modeSwitch: document.getElementById("modeSwitch"),
    modeAutoBtn: document.getElementById("modeAutoBtn"),
    modeManualBtn: document.getElementById("modeManualBtn"),
    autoAdapterChip: document.getElementById("autoAdapterChip"),
    detectedAdapterLabel: document.getElementById("detectedAdapterLabel"),
    refreshAdaptersBtn: document.getElementById("refreshAdaptersBtn"),
    manualAdapterWrap: document.getElementById("manualAdapterWrap"),
    adapterSelect: document.getElementById("adapterSelect"),

    dnsAutoLabel: document.getElementById("dnsAutoLabel"),
    shareModeSelect: document.getElementById("shareModeSelect"),
    blockQuicCheck: document.getElementById("blockQuicCheck"),
    mtuSelect: document.getElementById("mtuSelect"),
    dnsPolicySelect: document.getElementById("dnsPolicySelect"),
    windivertDnsCheck: document.getElementById("windivertDnsCheck"),

    warningBanner: document.getElementById("warningBanner"),
    warningBannerText: document.getElementById("warningBannerText"),
    dismissWarningBtn: document.getElementById("dismissWarningBtn"),

    errorBanner: document.getElementById("errorBanner"),
    errorBannerText: document.getElementById("errorBannerText"),
    exportDiagBtn: document.getElementById("exportDiagBtn"),
    openNcpaBtn: document.getElementById("openNcpaBtn"),
    pauseVpnsBtn: document.getElementById("pauseVpnsBtn"),
    dismissErrorBtn: document.getElementById("dismissErrorBtn"),
    leakStatusText: document.getElementById("leakStatusText"),
    footerMessage: document.getElementById("footerMessage"),
  };

  /* -----------------------------------------------------------------------
     Mock pywebview API Fallback (standalone browser preview)
     ----------------------------------------------------------------------- */
  const mockState = {
    active: false,
    adapterName: "",
    clientCount: 0,
    config: {
      ssid: "Drac-VPN",
      password: "",
      mode: "auto",
      last_adapter_id: "",
      share_mode: "ics",
      block_quic: false,
      target_mtu: 0,
      enable_windivert_dns: false,
      dns_policy: "full_auto",
      has_saved_config: false,
    },
  };

  const mockPywebviewApi = {
    async get_config() {
      return { ok: true, config: { ...mockState.config }, error: null };
    },
    async save_config(data) {
      mockState.config = { ...mockState.config, ...data, has_saved_config: true };
      return { ok: true, config: { ...mockState.config }, error: null };
    },
    async get_preflight() {
      return { ok: true, warnings: [], dirty_snapshot: false };
    },
    async export_diagnostics() {
      return { ok: true, path: "diagnostics/preview_mock.json", error: null };
    },
    async pause_vpn_services(names) {
      return { ok: true, paused: Array.isArray(names) ? names : [], errors: [] };
    },
    async get_adapters() {
      await delay(200);
      const adapters = [
        { id: "wg-pc-01", name: "Tunnel (WireGuard Tunnel)", description: "WireGuard Tunnel", is_vpn: true, is_auto: true },
        { id: "eth-02", name: "Ethernet", description: "Ethernet Controller", is_vpn: false, is_auto: false },
      ];
      return { ok: true, auto_adapter: adapters[0], adapters, error: null };
    },
    async start_hotspot(ssid, password, adapterId, mode, caller, options) {
      await delay(600);
      if (!ssid || ssid.trim().length < 1) {
        return { ok: false, status: "Stopped", error: "Network name is required.", failing_stage: "credentials" };
      }
      if (!password || password.length < 8) {
        return { ok: false, status: "Stopped", error: "Password must be 8+ characters.", failing_stage: "credentials" };
      }
      mockState.active = true;
      mockState.adapterName = adapterId;
      return { ok: true, status: "Active", adapter_name: adapterId, warnings: [], error: null };
    },
    async stop_hotspot() {
      await delay(300);
      mockState.active = false;
      return { ok: true, status: "Stopped" };
    },
    async get_status() {
      return {
        state: mockState.active ? "active" : "idle",
        adapter_name: mockState.adapterName || null,
        leak_protection: mockState.active,
        client_count: mockState.clientCount,
        last_error: null,
        warnings: [],
      };
    },
    async window_minimize() { return { ok: true }; },
    async window_hide_to_tray() { return { ok: true }; },
    async window_close() { return { ok: true }; },
  };

  function hasLiveBridge() {
    return Boolean(window.pywebview && window.pywebview.api);
  }

  function isHostedInPywebview() {
    return Boolean(hasLiveBridge() || (window.chrome && window.chrome.webview));
  }

  function getApi() {
    return hasLiveBridge() ? window.pywebview.api : mockPywebviewApi;
  }

  function delay(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  /* -----------------------------------------------------------------------
     UI Helpers & Formatting
     ----------------------------------------------------------------------- */
  function hideErrorBanner() {
    dom.errorBanner.classList.add("hidden");
    if (dom.pauseVpnsBtn) dom.pauseVpnsBtn.classList.add("hidden");
    if (dom.openNcpaBtn) dom.openNcpaBtn.classList.add("hidden");
  }

  function showErrorBanner(text) {
    if (!text) return;
    dom.errorBannerText.textContent = text;
    if (dom.pauseVpnsBtn) {
      dom.pauseVpnsBtn.classList.toggle("hidden", state.conflictingServices.length === 0);
    }
    if (dom.openNcpaBtn) {
      dom.openNcpaBtn.classList.toggle("hidden", !state.showNcpaHelper);
    }
    dom.errorBanner.classList.remove("hidden");
  }

  function updateWarnings(warnings) {
    const list = Array.isArray(warnings) ? warnings.filter(Boolean) : [];
    if (list.length === 0) {
      dom.warningBanner.classList.add("hidden");
      state.lastWarningKey = "";
      state.warningDismissed = false;
      return;
    }
    const joined = list.join(" • ");
    if (joined !== state.lastWarningKey) {
      state.lastWarningKey = joined;
      state.warningDismissed = false;
    }
    if (!state.warningDismissed) {
      dom.warningBannerText.textContent = list[0];
      dom.warningBannerText.title = joined;
      dom.warningBanner.classList.remove("hidden");
    }
  }

  function setFooterMessage(text, type = "neutral", shortFooterText = null) {
    dom.footerMessage.classList.remove("is-error", "is-success");

    if (type === "error") {
      state.fullErrorText = text;
      dom.footerMessage.textContent = shortFooterText || "Error";
      dom.footerMessage.title = text;
      dom.footerMessage.classList.add("is-error");
      showErrorBanner(text);
    } else {
      state.fullErrorText = "";
      hideErrorBanner();
      dom.footerMessage.textContent = text;
      dom.footerMessage.title = text;
      if (type === "success") {
        dom.footerMessage.classList.add("is-success");
      }
    }
  }

  function formatClientCount(count) {
    const n = Number.isFinite(Number(count)) ? Math.max(0, Number(count)) : 0;
    return `${n} ${n === 1 ? "device" : "devices"} connected`;
  }

  function formatDuration(ms) {
    const totalSec = Math.max(0, Math.floor(ms / 1000));
    const hrs = String(Math.floor(totalSec / 3600)).padStart(2, "0");
    const mins = String(Math.floor((totalSec % 3600) / 60)).padStart(2, "0");
    const secs = String(totalSec % 60).padStart(2, "0");
    return `${hrs}:${mins}:${secs}`;
  }

  function startSessionTimer() {
    stopSessionTimer();
    state.startedAt = Date.now();
    const updateTimer = () => {
      const ssid = dom.ssidInput.value.trim() || "Hotspot";
      dom.heroSub.textContent = `${ssid} • ${formatDuration(Date.now() - state.startedAt)}`;
    };
    updateTimer();
    state.timerInterval = setInterval(updateTimer, 1000);
  }

  function stopSessionTimer() {
    if (state.timerInterval) {
      clearInterval(state.timerInterval);
      state.timerInterval = null;
    }
    state.startedAt = null;
  }

  function startStatusPolling() {
    stopStatusPolling();
    pollStatus();
    state.statusPollInterval = setInterval(pollStatus, 2000);
  }

  function stopStatusPolling() {
    if (state.statusPollInterval) {
      clearInterval(state.statusPollInterval);
      state.statusPollInterval = null;
    }
  }

  async function pollStatus() {
    if (state.status !== "active") return;
    try {
      const api = getApi();
      if (typeof api.get_status !== "function") return;
      const res = await api.get_status();
      if (!res || state.status !== "active") return;

      if (Array.isArray(res.warnings)) {
        updateWarnings(res.warnings);
      }

      const remoteState = String(res.state || "").toLowerCase();
      if (remoteState === "idle" || remoteState === "stopped" || remoteState === "off") {
        stopStatusPolling();
        state.status = "idle";
        renderState();
        dom.leakStatusText.textContent = res.leak_protection
          ? "Leak Protection: On"
          : "Leak Protection: Off";
        if (res.last_error) {
          setFooterMessage(res.last_error, "error", "Hotspot stopped");
        } else {
          setFooterMessage("Hotspot stopped");
        }
        loadAdapters(false);
        return;
      }

      dom.leakStatusText.textContent = res.leak_protection
        ? "Leak Protection: On"
        : "Leak Protection: Off";
      updateDnsBadge(res.dns_mode, res.dns_servers);
      setFooterMessage(formatClientCount(res.client_count), "success");
    } catch (err) {
      console.error("get_status poll error:", err);
    }
  }

  /* -----------------------------------------------------------------------
     Input Validation
     ----------------------------------------------------------------------- */
  function validateInputs(showErrors = false) {
    const ssid = dom.ssidInput.value.trim();
    const password = dom.passwordInput.value;
    let isValid = true;

    if (ssid.length === 0) {
      isValid = false;
      if (showErrors) {
        dom.ssidInput.classList.add("input-error");
        dom.ssidHint.textContent = "Required";
        dom.ssidHint.className = "validation-hint invalid";
      }
    } else {
      dom.ssidInput.classList.remove("input-error");
      dom.ssidHint.textContent = "";
      dom.ssidHint.className = "validation-hint";
    }

    if (password.length >= 8) {
      dom.passwordInput.classList.remove("input-error");
      dom.passwordHint.textContent = "✓ 8+ chars";
      dom.passwordHint.className = "validation-hint valid";
    } else {
      isValid = false;
      dom.passwordHint.textContent = `${password.length}/8 chars min`;
      dom.passwordHint.className =
        showErrors || password.length > 0 ? "validation-hint invalid" : "validation-hint";
      if (showErrors) dom.passwordInput.classList.add("input-error");
      else dom.passwordInput.classList.remove("input-error");
    }

    return isValid;
  }

  /* -----------------------------------------------------------------------
     Persistent Config Load & Debounced Save
     ----------------------------------------------------------------------- */
  async function loadConfig() {
    try {
      const api = getApi();
      if (typeof api.get_config !== "function") return;
      const res = await api.get_config();
      if (!res || !res.ok || !res.config) return;

      const cfg = res.config;
      if (cfg.has_saved_config) {
        if (cfg.ssid) dom.ssidInput.value = cfg.ssid;
        if (typeof cfg.password === "string") dom.passwordInput.value = cfg.password;
        if (cfg.mode === "manual" || cfg.mode === "auto") state.mode = cfg.mode;
        if (cfg.last_adapter_id) {
          state.savedAdapterId = cfg.last_adapter_id;
          state.selectedAdapterId = cfg.last_adapter_id;
        }
        state.shareMode = ["ics", "nat", "ics_only"].includes(cfg.share_mode) ? cfg.share_mode : "ics";
        state.blockQuic = Boolean(cfg.block_quic);
        const rawMtu = Number(cfg.target_mtu);
        state.targetMtu = Number.isFinite(rawMtu) && rawMtu > 0 ? rawMtu : 0;
        state.enableWindivertDns = Boolean(cfg.enable_windivert_dns);
        const rawDp = String(cfg.dns_policy || "full_auto").toLowerCase();
        state.dnsPolicy = ["full_auto", "auto", "none"].includes(rawDp) ? rawDp : "full_auto";
      }

      if (dom.shareModeSelect) dom.shareModeSelect.value = state.shareMode;
      if (dom.blockQuicCheck) dom.blockQuicCheck.checked = state.blockQuic;
      if (dom.mtuSelect) dom.mtuSelect.value = String(state.targetMtu);
      if (dom.dnsPolicySelect) dom.dnsPolicySelect.value = state.dnsPolicy;
      if (dom.windivertDnsCheck) dom.windivertDnsCheck.checked = state.enableWindivertDns;

      if (hasLiveBridge()) state.configLoaded = true;

      validateInputs(false);
      renderAdapterMode();
      if (state.adapters.length > 0) renderAdapters();
    } catch (err) {
      console.error("loadConfig error:", err);
    }
  }

  function buildConfigPayload() {
    const ssid = dom.ssidInput.value.trim();
    const payload = {
      password: dom.passwordInput.value,
      mode: state.mode,
      share_mode: state.shareMode || "ics",
      block_quic: state.blockQuic,
      target_mtu: state.targetMtu,
      enable_windivert_dns: state.enableWindivertDns,
      dns_policy: state.dnsPolicy || "full_auto",
    };
    if (ssid.length > 0) payload.ssid = ssid;
    if (state.mode === "manual") {
      const chosen = dom.adapterSelect.value || state.selectedAdapterId || "";
      if (chosen) payload.last_adapter_id = chosen;
    }
    return payload;
  }

  function scheduleConfigSave() {
    if (!hasLiveBridge() || !state.configLoaded) return;
    if (state.saveConfigTimer) clearTimeout(state.saveConfigTimer);
    state.saveConfigTimer = setTimeout(async () => {
      state.saveConfigTimer = null;
      try {
        const api = getApi();
        if (typeof api.save_config === "function") {
          await api.save_config(buildConfigPayload());
        }
      } catch (err) {
        console.error("save_config error:", err);
      }
    }, 350);
  }

  async function loadPreflightWarnings() {
    try {
      const api = getApi();
      if (typeof api.get_preflight !== "function") return;
      const rep = await api.get_preflight();
      if (rep && Array.isArray(rep.warnings) && rep.warnings.length > 0) {
        updateWarnings(rep.warnings);
      }
    } catch (err) {
      console.debug("get_preflight warning check skipped:", err);
    }
  }

  /* -----------------------------------------------------------------------
     UI State Rendering
     ----------------------------------------------------------------------- */
  function updateDnsBadge(dnsMode, dnsServers) {
    if (!dom.dnsAutoLabel) return;
    const count = Array.isArray(dnsServers) ? dnsServers.length : 0;
    const srv = count > 0 ? dnsServers[0] : "1.1.1.1";
    const srvLabel = count > 1 ? `${srv} +${count - 1}` : srv;
    const labels = {
      upstream_fix: `${srvLabel} (Upstream)`,
      windivert_redirect: `${srvLabel} (WinDivert)`,
      windivert_l3_nat: `${srvLabel} (L3 NAT)`,
      local_forwarder: `${srvLabel} (Relay)`,
      shared_access_relay: "OS Relay",
      none_bypass: "Bypassed (No DNS)",
      none_fallback: "No-DNS Fallback",
    };
    const idleDefault =
      state.dnsPolicy === "none"
        ? "Bypassed (No DNS)"
        : state.dnsPolicy === "auto"
          ? (state.enableWindivertDns ? "Multi-DNS (WinDivert Ready)" : "Multi-DNS")
          : "Full Auto";
    const text = labels[dnsMode] || idleDefault;
    dom.dnsAutoLabel.innerHTML = `Transparent DNS: <strong>${escapeHtml(text)}</strong>`;
  }

  function renderState() {
    const isLocked = state.status === "connecting" || state.status === "active";

    dom.appShell.setAttribute("data-state", state.status);

    dom.ssidInput.disabled = isLocked;
    dom.passwordInput.disabled = isLocked;
    dom.modeAutoBtn.disabled = isLocked;
    dom.modeManualBtn.disabled = isLocked;
    dom.adapterSelect.disabled = isLocked;
    dom.refreshAdaptersBtn.disabled = isLocked;
    if (dom.shareModeSelect) dom.shareModeSelect.disabled = isLocked;
    if (dom.blockQuicCheck) dom.blockQuicCheck.disabled = isLocked;
    if (dom.mtuSelect) dom.mtuSelect.disabled = isLocked;
    if (dom.dnsPolicySelect) dom.dnsPolicySelect.disabled = isLocked;
    if (dom.windivertDnsCheck) dom.windivertDnsCheck.disabled = isLocked;

    if (state.status === "idle") {
      stopStatusPolling();
      stopSessionTimer();
      dom.statusPillText.textContent = "Stopped";
      dom.powerBtn.disabled = false;
      dom.powerBtn.setAttribute("aria-pressed", "false");
      dom.powerBtn.setAttribute("aria-label", "Start VPN Hotspot");
      dom.powerBtn.removeAttribute("title");
      dom.heroTitle.textContent = "Tap to Share VPN";
      dom.heroSub.textContent = "Ready to broadcast securely";
      dom.leakStatusText.textContent = "Leak Protection: Off";
      state.dnsMode = "none";
      updateDnsBadge("none", []);
    } else if (state.status === "connecting") {
      stopStatusPolling();
      dom.statusPillText.textContent = state.cancelling ? "Cancelling..." : "Connecting...";
      dom.powerBtn.disabled = Boolean(state.cancelling);
      dom.powerBtn.setAttribute("aria-pressed", "false");
      dom.powerBtn.setAttribute("aria-label", state.cancelling ? "Cancelling hotspot" : "Cancel connecting hotspot");
      dom.powerBtn.title = state.cancelling ? "Cancelling..." : "Tap to cancel";
      dom.heroTitle.textContent = state.cancelling ? "Cancelling..." : "Starting Hotspot...";
      dom.heroSub.textContent = state.cancelling ? "Reverting changes safely" : "Tap button to cancel";
      dom.leakStatusText.textContent = "Leak Protection: Arming";
    } else if (state.status === "active") {
      dom.statusPillText.textContent = "Active";
      dom.powerBtn.disabled = false;
      dom.powerBtn.setAttribute("aria-pressed", "true");
      dom.powerBtn.setAttribute("aria-label", "Stop VPN Hotspot");
      dom.powerBtn.removeAttribute("title");
      dom.heroTitle.textContent = "Protected & Sharing";
      dom.leakStatusText.textContent = "Leak Protection: On";
      startSessionTimer();
      startStatusPolling();
    }
  }

  function renderAdapterMode() {
    dom.modeSwitch.setAttribute("data-mode", state.mode);
    const isAuto = state.mode === "auto";
    dom.modeAutoBtn.setAttribute("aria-pressed", String(isAuto));
    dom.modeManualBtn.setAttribute("aria-pressed", String(!isAuto));
    dom.autoAdapterChip.classList.toggle("hidden", !isAuto);
    dom.manualAdapterWrap.classList.toggle("hidden", isAuto);
  }

  function renderAdapters() {
    if (state.autoAdapter) {
      dom.detectedAdapterLabel.innerHTML =
        `Detected: <strong>${escapeHtml(state.autoAdapter.name)}</strong>`;
      dom.detectedAdapterLabel.title = `Detected: ${state.autoAdapter.name}`;
    } else {
      dom.detectedAdapterLabel.innerHTML = `Detected: <strong>None found</strong>`;
      dom.detectedAdapterLabel.title =
        state.lastAdapterError || "No active VPN tunnel adapter detected";
    }

    dom.adapterSelect.innerHTML = "";
    if (state.adapters.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "No network adapters available";
      dom.adapterSelect.appendChild(opt);
      state.selectedAdapterId = "";
      return;
    }

    state.adapters.forEach((adapter) => {
      const opt = document.createElement("option");
      opt.value = adapter.id;
      opt.textContent = adapter.is_auto ? `${adapter.name} (Recommended)` : adapter.name;
      dom.adapterSelect.appendChild(opt);
    });

    const preferredId = state.selectedAdapterId || state.savedAdapterId;
    const exists = preferredId && state.adapters.some((a) => a.id === preferredId);
    state.selectedAdapterId = exists
      ? preferredId
      : (state.autoAdapter ? state.autoAdapter.id : state.adapters[0].id);
    dom.adapterSelect.value = state.selectedAdapterId;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  /* -----------------------------------------------------------------------
     API Actions
     ----------------------------------------------------------------------- */
  async function loadAdapters(showToast = false) {
    const seq = ++state.adaptersSeq;
    const usedLiveBridge = hasLiveBridge();
    dom.refreshAdaptersBtn.classList.add("spinning");
    try {
      const api = getApi();
      const res = await api.get_adapters();
      if (seq !== state.adaptersSeq || (!usedLiveBridge && hasLiveBridge())) return;

      if (Array.isArray(res)) {
        state.adapters = res;
        state.autoAdapter = state.adapters.find((a) => a.is_auto) || null;
        state.lastAdapterError = null;
      } else if (res && typeof res === "object") {
        state.adapters = Array.isArray(res.adapters) ? res.adapters : [];
        state.autoAdapter = res.auto_adapter || state.adapters.find((a) => a.is_auto) || null;
        state.lastAdapterError = res.error || null;
      } else {
        state.adapters = [];
        state.autoAdapter = null;
        state.lastAdapterError = "Invalid adapter response";
      }

      renderAdapters();

      if (state.status === "idle") {
        if (!state.autoAdapter && state.mode === "auto") {
          const msg = state.lastAdapterError || "No active VPN tunnel detected";
          if (showToast) setFooterMessage(msg, "error", "No VPN tunnel");
          else {
            hideErrorBanner();
            setFooterMessage("Ready");
          }
        } else if (showToast) {
          setFooterMessage("Adapters refreshed");
        } else if (res && res.ok) {
          setFooterMessage("Ready");
        }
      }
    } catch (err) {
      console.error("Failed to fetch adapters:", err);
      state.adapters = [];
      state.autoAdapter = null;
      state.lastAdapterError = "Could not load adapters";
      renderAdapters();
      setFooterMessage("Could not load adapters", "error", "Adapter error");
    } finally {
      dom.refreshAdaptersBtn.classList.remove("spinning");
    }
  }

  async function handlePowerToggle() {
    const api = getApi();
    if (state.status === "connecting") {
      if (state.cancelling) return;
      state.cancelling = true;
      renderState();
      setFooterMessage("Cancelling connection...");
      try {
        await api.stop_hotspot("ui_cancel");
      } catch (err) {
        console.error("cancel hotspot error:", err);
      } finally {
        if (state.status !== "active") {
          state.cancelling = false;
          state.status = "idle";
          renderState();
          hideErrorBanner();
          setFooterMessage("Connection cancelled");
        }
      }
      return;
    }

    if (state.status === "active") {
      stopStatusPolling();
      dom.powerBtn.disabled = true;
      setFooterMessage("Stopping hotspot...");
      try {
        const res = await api.stop_hotspot();
        if (res && res.ok) {
          state.status = "idle";
          renderState();
          setFooterMessage("Hotspot stopped");
        } else {
          dom.powerBtn.disabled = false;
          startStatusPolling();
          setFooterMessage(res?.error || "Failed to stop hotspot", "error", "Stop failed");
        }
      } catch (err) {
        console.error("stop_hotspot error:", err);
        dom.powerBtn.disabled = false;
        startStatusPolling();
        setFooterMessage("Error stopping hotspot", "error", "Stop failed");
      }
      return;
    }

    if (!validateInputs(true)) {
      setFooterMessage("Enter a network name and an 8+ character password.", "error", "Invalid input");
      return;
    }

    const ssid = dom.ssidInput.value.trim();
    const password = dom.passwordInput.value;
    const adapterId =
      state.mode === "auto" ? state.autoAdapter?.id || "" : dom.adapterSelect.value;

    if (!adapterId) {
      setFooterMessage(
        state.mode === "auto"
          ? state.lastAdapterError || "No active VPN tunnel detected."
          : "No network adapter selected.",
        "error",
        "No adapter"
      );
      return;
    }

    state.status = "connecting";
    state.cancelling = false;
    state.conflictingServices = [];
    state.showNcpaHelper = false;
    stopNcpaPoll();
    renderState();
    setFooterMessage("Configuring ICS & health gate...");

    try {
      const options = {
        share_mode: state.shareMode || "ics",
        block_quic: state.blockQuic,
        target_mtu: state.targetMtu,
        enable_windivert_dns: state.enableWindivertDns,
        dns_policy: state.dnsPolicy || "full_auto",
      };
      const res = await api.start_hotspot(ssid, password, adapterId, state.mode, "ui", options);
      if (state.cancelling || (res && (res.cancelled || res.failing_stage === "cancelled"))) {
        state.cancelling = false;
        state.conflictingServices = [];
        state.showNcpaHelper = false;
        state.status = "idle";
        renderState();
        hideErrorBanner();
        setFooterMessage("Connection cancelled");
        return;
      }
      if (res && Array.isArray(res.warnings)) {
        updateWarnings(res.warnings);
      }
      if (res && res.ok) {
        state.conflictingServices = [];
        state.showNcpaHelper = false;
        state.dnsMode = res.dns_mode || "upstream_fix";
        state.status = "active";
        renderState();
        updateDnsBadge(state.dnsMode, res.dns_servers);
        setFooterMessage(formatClientCount(0), "success");
      } else {
        state.conflictingServices = Array.isArray(res?.conflicting_services)
          ? res.conflicting_services
          : [];
        const stg = String(res?.failing_stage || "");
        state.showNcpaHelper = stg.startsWith("ics:");
        state.status = "idle";
        renderState();
        const stageTag = res?.failing_stage ? `[${res.failing_stage}] ` : "";
        setFooterMessage(
          `${stageTag}${res?.error || "Unable to start hotspot."}`,
          "error",
          "Error"
        );
      }
    } catch (err) {
      console.error("start_hotspot error:", err);
      const wasCancelled = state.cancelling;
      state.cancelling = false;
      state.status = "idle";
      renderState();
      if (wasCancelled) {
        hideErrorBanner();
        setFooterMessage("Connection cancelled");
      } else {
        setFooterMessage("Backend connection error while starting hotspot.", "error", "Error");
      }
    }
  }

  async function handleExportDiagnostics() {
    const api = getApi();
    if (typeof api.export_diagnostics !== "function") return;
    dom.exportDiagBtn.disabled = true;
    dom.exportDiagBtn.textContent = "Exporting...";
    try {
      const res = await api.export_diagnostics();
      if (res && res.ok && res.path) {
        dom.exportDiagBtn.textContent = "Exported!";
        dom.footerMessage.title = `Saved diagnostics to: ${res.path}`;
      } else {
        dom.exportDiagBtn.textContent = "Export Failed";
      }
    } catch (err) {
      console.error("export_diagnostics error:", err);
      dom.exportDiagBtn.textContent = "Export Failed";
    } finally {
      setTimeout(() => {
        dom.exportDiagBtn.disabled = false;
        dom.exportDiagBtn.textContent = "Export Diagnostics";
      }, 2200);
    }
  }

  function stopNcpaPoll() {
    if (state.ncpaPollTimer) {
      clearInterval(state.ncpaPollTimer);
      state.ncpaPollTimer = null;
    }
  }

  async function handleOpenNcpaHelper() {
    const api = getApi();
    if (typeof api.open_network_connections_helper !== "function") return;
    dom.openNcpaBtn.disabled = true;
    try {
      const res = await api.open_network_connections_helper();
      if (!res || !res.ok) {
        setFooterMessage(res?.error || "Could not open Network Connections.", "error", "Error");
        return;
      }
      dom.errorBannerText.textContent = res.message || "Waiting for sharing in Network Connections...";
      setFooterMessage("Waiting for ncpa.cpl...");
      stopNcpaPoll();
      state.ncpaPollTimer = setInterval(async () => {
        try {
          const st = await api.get_status();
          if (!st) return;
          if (st.state === "active") {
            stopNcpaPoll();
            state.showNcpaHelper = false;
            state.dnsMode = st.dns_mode || "upstream_fix";
            state.status = "active";
            hideErrorBanner();
            renderState();
            updateDnsBadge(state.dnsMode, st.dns_servers);
            setFooterMessage(formatClientCount(st.client_count || 0), "success");
          } else if (!st.waiting_external_ics && st.state === "idle") {
            stopNcpaPoll();
            if (st.last_error) setFooterMessage(st.last_error, "error", "Error");
          }
        } catch (e) {
          console.debug("ncpa poll error:", e);
        }
      }, 1000);
    } catch (err) {
      console.error("open_network_connections_helper error:", err);
    } finally {
      dom.openNcpaBtn.disabled = false;
    }
  }

  async function handlePauseVpnsAndRetry() {
    const names = state.conflictingServices.slice();
    if (names.length === 0) return;
    const confirmed = window.confirm(
      `Temporarily pause these third-party VPN service(s) for this hotspot session?\n\n${names.join(", ")}\n\nDrac will restart them automatically when you stop the hotspot or close the app.`
    );
    if (!confirmed) return;

    const api = getApi();
    if (typeof api.pause_vpn_services !== "function") return;
    dom.pauseVpnsBtn.disabled = true;
    dom.pauseVpnsBtn.textContent = "Pausing...";
    try {
      const res = await api.pause_vpn_services(names);
      if (res && Array.isArray(res.paused) && res.paused.length > 0) {
        dom.pauseVpnsBtn.disabled = false;
        dom.pauseVpnsBtn.textContent = "Pause VPNs & Retry";
        await handlePowerToggle();
        return;
      }
      const errMsg = (res && Array.isArray(res.errors) && res.errors.join("; ")) || "Could not pause VPN services.";
      setFooterMessage(errMsg, "error", "Pause failed");
    } catch (err) {
      console.error("pause_vpn_services error:", err);
      setFooterMessage("Error pausing conflicting VPN services.", "error", "Pause failed");
    } finally {
      dom.pauseVpnsBtn.disabled = false;
      dom.pauseVpnsBtn.textContent = "Pause VPNs & Retry";
    }
  }

  async function callWindowControl(methodName) {
    const api = getApi();
    if (typeof api[methodName] !== "function") return;
    try {
      await api[methodName]();
    } catch (err) {
      console.error(`${methodName} error:`, err);
    }
  }

  /* -----------------------------------------------------------------------
     Event Listeners
     ----------------------------------------------------------------------- */
  function bindEvents() {
    [dom.trayBtn, dom.minimizeBtn, dom.closeBtn].forEach((btn) => {
      if (btn) btn.addEventListener("mousedown", (e) => e.stopPropagation());
    });
    if (dom.trayBtn) dom.trayBtn.addEventListener("click", () => callWindowControl("window_hide_to_tray"));
    if (dom.minimizeBtn) dom.minimizeBtn.addEventListener("click", () => callWindowControl("window_minimize"));
    if (dom.closeBtn) dom.closeBtn.addEventListener("click", () => callWindowControl("window_close"));

    dom.footerMessage.addEventListener("click", () => {
      if (!dom.footerMessage.classList.contains("is-error") || !state.fullErrorText) return;
      if (dom.errorBanner.classList.contains("hidden")) showErrorBanner(state.fullErrorText);
      else hideErrorBanner();
    });

    dom.dismissErrorBtn.addEventListener("click", hideErrorBanner);
    dom.dismissWarningBtn.addEventListener("click", () => {
      state.warningDismissed = true;
      dom.warningBanner.classList.add("hidden");
    });
    if (dom.exportDiagBtn) {
      dom.exportDiagBtn.addEventListener("click", handleExportDiagnostics);
    }
    if (dom.openNcpaBtn) {
      dom.openNcpaBtn.addEventListener("click", handleOpenNcpaHelper);
    }
    if (dom.pauseVpnsBtn) {
      dom.pauseVpnsBtn.addEventListener("click", handlePauseVpnsAndRetry);
    }

    dom.powerBtn.addEventListener("click", handlePowerToggle);

    dom.ssidInput.addEventListener("input", () => {
      validateInputs(false);
      scheduleConfigSave();
    });
    dom.passwordInput.addEventListener("input", () => {
      validateInputs(false);
      scheduleConfigSave();
    });

    dom.togglePasswordBtn.addEventListener("click", () => {
      state.passwordVisible = !state.passwordVisible;
      dom.passwordInput.type = state.passwordVisible ? "text" : "password";
      dom.eyeIconShow.classList.toggle("hidden", state.passwordVisible);
      dom.eyeIconHide.classList.toggle("hidden", !state.passwordVisible);
      const label = state.passwordVisible ? "Hide password" : "Show password";
      dom.togglePasswordBtn.setAttribute("aria-label", label);
      dom.togglePasswordBtn.setAttribute("title", label);
    });

    dom.modeAutoBtn.addEventListener("click", () => {
      if (state.mode === "auto") return;
      state.mode = "auto";
      renderAdapterMode();
      scheduleConfigSave();
    });

    dom.modeManualBtn.addEventListener("click", () => {
      if (state.mode === "manual") return;
      state.mode = "manual";
      renderAdapterMode();
      scheduleConfigSave();
    });

    dom.adapterSelect.addEventListener("change", (e) => {
      state.selectedAdapterId = e.target.value;
      state.savedAdapterId = e.target.value;
      scheduleConfigSave();
    });

    if (dom.shareModeSelect) {
      dom.shareModeSelect.addEventListener("change", (e) => {
        state.shareMode = e.target.value || "ics";
        scheduleConfigSave();
      });
    }
    if (dom.blockQuicCheck) {
      dom.blockQuicCheck.addEventListener("change", (e) => {
        state.blockQuic = e.target.checked;
        scheduleConfigSave();
      });
    }
    if (dom.mtuSelect) {
      dom.mtuSelect.addEventListener("change", (e) => {
        const val = Number(e.target.value);
        state.targetMtu = Number.isFinite(val) && val > 0 ? val : 0;
        scheduleConfigSave();
      });
    }
    if (dom.dnsPolicySelect) {
      dom.dnsPolicySelect.addEventListener("change", (e) => {
        state.dnsPolicy = ["full_auto", "auto", "none"].includes(e.target.value) ? e.target.value : "full_auto";
        updateDnsBadge("none", []);
        scheduleConfigSave();
      });
    }
    if (dom.windivertDnsCheck) {
      dom.windivertDnsCheck.addEventListener("change", (e) => {
        state.enableWindivertDns = e.target.checked;
        updateDnsBadge("none", []);
        scheduleConfigSave();
      });
    }

    dom.refreshAdaptersBtn.addEventListener("click", () => loadAdapters(true));
    window.addEventListener("focus", () => {
      if (state.status === "active") pollStatus();
    });
  }

  /* -----------------------------------------------------------------------
     Initialization
     ----------------------------------------------------------------------- */
  let initialized = false;

  async function init() {
    if (initialized) return;
    initialized = true;
    bindEvents();
    validateInputs(false);
    renderAdapterMode();
    renderState();

    if (isHostedInPywebview() && !hasLiveBridge()) return;

    await Promise.all([loadConfig(), loadAdapters(false), loadPreflightWarnings()]);
  }

  window.addEventListener("pywebviewready", async () => {
    if (!initialized) {
      await init();
    } else {
      await Promise.all([loadConfig(), loadAdapters(false), loadPreflightWarnings()]);
    }
  });

  window.addEventListener("DOMContentLoaded", () => {
    init();
  });
})();
