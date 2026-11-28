/* Zan-hole: A black hole for Internet advertisements
 *  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
 *  Network-wide ad blocking via your own hardware.
 *
 *  This file is copyright under the latest version of the EUPL.
 *  Please see LICENSE file for your rights under this license. */

/* global utils:false, moment:false, ZANHOLE_THEME:false */

"use strict";

// login.js runs before this file on the login page and marks it. Only default
// the flag here: overwriting it made the login page start the info pollers,
// receive 401s and reload itself in a loop.
globalThis._isLoginPage ??= false;

// The sidebar collapse state is remembered for this browser. footer.js is
// loaded at the end of every page, before the first paint, so the class is set
// here instead of on DOMContentLoaded to avoid a flash of the expanded menu.
const SIDEBAR_STATE_KEY = "zanhole-sidebar-collapsed";

function desktopSidebar() {
  return matchMedia("(min-width: 768px)").matches;
}

function restoreSidebarState() {
  // The mobile sidebar is a transient slide-over that always starts closed, so
  // only the desktop mini sidebar is restored.
  if (!desktopSidebar()) return;
  let stored = null;
  try {
    stored = localStorage.getItem(SIDEBAR_STATE_KEY);
  } catch (error) {
    // Storage may be unavailable (private mode, disabled cookies)
    return;
  }
  if (stored !== "true" && stored !== "false") return;
  document.body.classList.toggle("sidebar-collapse", stored === "true");
}

function rememberSidebarState() {
  let collapsed = document.body.classList.contains("sidebar-collapse");
  new MutationObserver(() => {
    if (!desktopSidebar()) return;
    const next = document.body.classList.contains("sidebar-collapse");
    if (next === collapsed) return;
    collapsed = next;
    try {
      localStorage.setItem(SIDEBAR_STATE_KEY, String(next));
    } catch (error) {
      // Without storage the toggle still works for the current page
    }
  }).observe(document.body, { attributes: true, attributeFilter: ["class"] });

  // Coming back to a desktop width should not forget the remembered state
  matchMedia("(min-width: 768px)").addEventListener("change", event => {
    if (event.matches) restoreSidebarState();
  });
}

restoreSidebarState();
rememberSidebarState();

// On phones the sidebar is a slide-over drawer. Tapping the page behind it, or
// pressing Escape, closes it the same way the menu button does.
const mobileSidebar = matchMedia("(max-width: 767px)");

function closeMobileSidebar() {
  if (!mobileSidebar.matches) return;
  document.body.classList.remove("sidebar-open");
}

document.addEventListener("click", event => {
  if (!(event.target instanceof Element)) return;
  if (!event.target.closest(".content-wrapper, .main-footer")) return;
  closeMobileSidebar();
});

document.addEventListener("keydown", event => {
  if (event.key === "Escape") closeMobileSidebar();
});

// The vendored Font Awesome build converts icons that are added to the page but
// not the ones already in the markup, which leaves the menu button and the
// sidebar without any icon. Ask it to scan the document once at load; icons
// added later are still picked up by its own observer.
function renderIcons() {
  globalThis.FontAwesome?.dom?.i2svg?.();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", renderIcons);
} else {
  renderIcons();
}

const REFRESH_INTERVAL = {
  logs: 500, // 0.5 sec (logs page)
  summary: 1000, // 1 sec (dashboard)
  query_log: 2000, // 2 sec (Query Log)
  blocking: 1_000, // 1 sec (all pages, sidebar status)
  metrics: 10_000, // 10 sec (settings page)
  system: 20_000, // 20 sec (all pages, sidebar)
  query_types: 60_000, // 1 min (dashboard)
  upstreams: 60_000, // 1 min (dashboard)
  top_lists: 60_000, // 1 min (dashboard)
  messages: 60_000, // 1 min (all pages)
  version: 120_000, // 2 min (all pages, footer)
  ftl: 120_000, // 2 min (all pages, sidebar)
  lists: 10_000, // 10 sec (lists page, list health status)
  hosts: 120_000, // 2 min (settings page)
  history: 600_000, // 10 min (dashboard)
  clients: 600_000, // 10 min (dashboard)
};

// Open admin tabs share the blocking state, so a change made in one is
// reflected in the others immediately instead of waiting for their next poll.
const blockingChannel =
  "BroadcastChannel" in globalThis ? new BroadcastChannel("zanhole-blocking") : null;
let knownBlockingState = null;

function broadcastBlocking(blocking, timer) {
  if (!blockingChannel) return;
  blockingChannel.postMessage({ blocking, timer });
}

if (blockingChannel) {
  blockingChannel.onmessage = event => {
    const data = event.data;
    if (!data || typeof data.blocking !== "string") return;
    // The login page has no status widgets to update
    if (globalThis._isLoginPage) return;
    knownBlockingState = data.blocking;
    zanholeChanged(data.blocking, data.timer);
  };
}

function secondsTimeSpanToHMS(seconds) {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  return `${h}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function zanholeChanged(blocking, timer = null) {
  const status = $("#status");
  const ena = $("#zanhole-enable");
  const dis = $("#zanhole-disable");
  const enaT = $("#enableTimer");

  if (timer !== null && Number.parseFloat(timer) > 0) {
    enaT.text(Date.now() + Number.parseFloat(timer) * 1000);
    setTimeout(countDown, 100);
  }

  switch (blocking) {
    case "enabled": {
      status.html("<i class='fa fa-circle fa-fw text-green-light'></i>&nbsp;&nbsp;Active");
      ena.hide();
      dis.show();
      dis.removeClass("active");

      break;
    }

    case "disabled": {
      status.html("<i class='fa fa-circle fa-fw text-red'></i>&nbsp;&nbsp;Blocking disabled");
      ena.show();
      dis.hide();

      break;
    }

    case "failure": {
      status.html(
        "<i class='fa-solid fa-triangle-exclamation fa-fw text-red'></i>&nbsp;&nbsp;<span class='text-red'>DNS server failure</span>"
      );
      ena.hide();
      dis.hide();

      break;
    }

    default: {
      status.html("<i class='fa fa-circle fa-fw text-red'></i>&nbsp;&nbsp;Status unknown");
      ena.hide();
      dis.hide();
    }
  }
}

function countDown() {
  const ena = $("#enableLabel");
  const enaT = $("#enableTimer");
  const target = new Date(Number.parseInt(enaT.text(), 10));
  const seconds = Math.round((target.getTime() - Date.now()) / 1000);

  //Stop and remove timer when user enabled early
  if ($("#zanhole-enable").is(":hidden")) {
    ena.text("Enable Blocking");
    return;
  }

  if (seconds > 0) {
    setTimeout(countDown, 1000);
    ena.text("Enable Blocking (" + secondsTimeSpanToHMS(seconds) + ")");
  } else {
    ena.text("Enable Blocking");
    zanholeChanged("enabled", null);
    if (localStorage) {
      localStorage.removeItem("countDownTarget");
    }
  }
}

let blockingStream = null;
let blockingTimer = null;

// The server pushes the blocking state over /api/dns/blocking/stream (server-
// sent events), so the sidebar no longer polls it. EventSource reconnects on
// its own if the connection drops.
function startBlockingStream() {
  if (blockingStream) return;
  if (typeof EventSource !== "function") {
    // Very old browsers: keep the one-second poll as a fallback.
    checkBlocking();
    return;
  }
  blockingStream = new EventSource(document.body.dataset.apiurl + "/dns/blocking/stream");
  blockingStream.onmessage = event => {
    let data;
    try {
      data = JSON.parse(event.data);
    } catch (error) {
      return;
    }
    if (!data || typeof data.blocking !== "string") return;
    const timer = typeof data.timer === "number" ? data.timer : null;
    // One snapshot arrives every second. The blocking parts only touch the DOM
    // when they actually changed, but the query rate and the system values are
    // updated from every snapshot so the whole sidebar stays live.
    if (data.blocking !== knownBlockingState || timer !== blockingTimer) {
      knownBlockingState = data.blocking;
      blockingTimer = timer;
      zanholeChanged(data.blocking, timer);
    }
    if (data.queries && typeof data.queries.frequency === "number") {
      updateQueryFrequency(new Intl.NumberFormat(), data.queries.frequency);
    }
    renderSidebarSystem(data.system);
  };
  blockingStream.onerror = () => {
    // EventSource retries by itself. If it has closed for good (for example a
    // session expired), fall back to polling so the sidebar does not freeze.
    if (blockingStream && blockingStream.readyState === EventSource.CLOSED) {
      blockingStream.close();
      blockingStream = null;
      utils.setTimer(checkBlocking, 3 * REFRESH_INTERVAL.blocking);
    }
  };
}

// Fallback only: used when EventSource is unavailable or the stream gave up.
function checkBlocking() {
  $.ajax({
    url: document.body.dataset.apiurl + "/dns/blocking",
    method: "GET",
  })
    .done(data => {
      // Tell the other open tabs when the state changed behind their back
      const changed = knownBlockingState !== null && knownBlockingState !== data.blocking;
      knownBlockingState = data.blocking;
      if (changed) broadcastBlocking(data.blocking, data.timer);
      zanholeChanged(data.blocking, data.timer);
      utils.setTimer(checkBlocking, REFRESH_INTERVAL.blocking);
    })
    .fail(data => {
      apiFailure(data);
      utils.setTimer(checkBlocking, 3 * REFRESH_INTERVAL.blocking);
    });
}

function zanholeChange(action, duration) {
  let btnStatus = null;

  switch (action) {
    case "enable":
      btnStatus = $("#flip-status-enable");
      break;
    case "disable":
      btnStatus = $("#flip-status-disable");
      break;
    default: // Do nothing
      break;
  }

  btnStatus.html("<i class='fa fa-spinner fa-spin'> </i>");
  $.ajax({
    url: document.body.dataset.apiurl + "/dns/blocking",
    method: "POST",
    dataType: "json",
    processData: false,
    contentType: "application/json; charset=utf-8",
    data: JSON.stringify({
      blocking: action === "enable",
      timer: Number.parseInt(duration, 10) > 0 ? Number.parseInt(duration, 10) : null,
    }),
  })
    .done(data => {
      if (data.blocking === action + "d") {
        btnStatus.html("");
        knownBlockingState = data.blocking;
        broadcastBlocking(data.blocking, data.timer);
        zanholeChanged(data.blocking, data.timer);
      }
    })
    .fail(data => {
      apiFailure(data);
    });
}

function testCookies() {
  if (navigator.cookieEnabled) {
    return true;
  }

  // set and read cookie
  document.cookie = "cookietest=1";
  const ret = document.cookie.includes("cookietest=");

  // delete cookie
  document.cookie = "cookietest=1; expires=Thu, 01-Jan-1970 00:00:01 GMT";

  return ret;
}

function applyCheckboxRadioStyle() {
  // Get all radio/checkboxes for theming, with the exception of:
  // - the two radio buttons on the custom disable timer,
  // - radio/checkboxes elements with class "no-icheck",
  // - every element with an id that starts with "status_"
  const sel = $("input[type='radio'],input[type='checkbox']")
    .not("#selSec")
    .not("#selMin")
    .not("#expert-settings")
    .not("#only-changed")
    .not(".no-icheck")
    .not("[id^=status_]");
  sel.parent().removeClass();
  sel.parent().addClass("icheck-primary");
}

// The light/dark toggle is injected here instead of being copied into every
// page. theme.js has already applied the remembered palette in <head>; this
// only adds the control for the default themes that have both variants.
function addThemeToggle() {
  if (!globalThis.ZANHOLE_THEME || !globalThis.ZANHOLE_THEME.supported()) return;
  const menu = document.querySelector(".navbar-custom-menu ul.nav");
  if (!menu || document.getElementById("theme-toggle")) return;

  const item = document.createElement("li");
  item.className = "theme-toggle";
  const button = document.createElement("a");
  button.href = "#";
  button.id = "theme-toggle";
  button.setAttribute("role", "button");
  const icon = document.createElement("i");
  icon.setAttribute("aria-hidden", "true");
  button.append(icon);
  item.append(button);
  menu.insertBefore(item, menu.firstChild);

  const APPEARANCE_ICONS = {
    light: "fa-sun",
    dark: "fa-moon",
    auto: "fa-circle-half-stroke",
  };

  // The icon shows the current appearance; the tooltip names the one the next
  // click switches to (light -> dark -> follow the system).
  function updateControl() {
    const appearance = globalThis.ZANHOLE_THEME.state();
    const next = globalThis.ZANHOLE_THEME.nextState();
    icon.className = "fa fa-fw " + APPEARANCE_ICONS[appearance];
    button.title =
      "Appearance: " +
      (appearance === "auto" ? "follows the system" : appearance) +
      " (click for " +
      (next === "auto" ? "follows the system" : next) +
      ")";
    button.setAttribute("aria-label", button.title);
    button.setAttribute("data-appearance", appearance);
  }

  updateControl();
  button.addEventListener("click", event => {
    event.preventDefault();
    globalThis.ZANHOLE_THEME.toggle();
    updateControl();
  });
}

// Adds one sidebar entry to a list, optionally in front of an existing row.
// The entry is marked active on its own page, and the enclosing menu opened,
// so it is visible without expanding anything first.
function addMenuEntry(parent, entry, path, before) {
  if (parent.querySelector('a[href="' + entry.href + '"]')) return;

  const item = document.createElement("li");
  const link = document.createElement("a");
  link.href = entry.href;
  link.innerHTML =
    '<i class="fa fa-fw menu-icon ' + entry.icon + '"></i> <span>' + entry.label + "</span>";
  item.append(link);
  if (before) parent.insertBefore(item, before);
  else parent.append(item);

  if (path === entry.href) {
    item.classList.add("active");
    const menu = parent.closest("li.treeview");
    if (menu) menu.classList.add("active", "menu-open");
  }
}

// The categories in the sidebar are plain header rows, so an entry appended to
// one goes in front of the next header.
function addCategoryEntry(label, entry, path) {
  for (const header of document.querySelectorAll(".sidebar-menu > li.header")) {
    if (header.textContent.trim().toLowerCase() !== label.toLowerCase()) continue;
    let next = header.nextElementSibling;
    while (next && !next.classList.contains("header")) next = next.nextElementSibling;
    if (next) addMenuEntry(next.parentElement, entry, path, next);
    return;
  }
}

// The network tools and help pages are linked from the sidebar. Injected here
// instead of being added to the sidebar markup of every page.
function addToolLinks() {
  const path = globalThis.location.pathname.replace(/\/+$/u, "");
  const diagnosis = document.querySelector('.sidebar a[href="/admin/messages"]');
  const menu = diagnosis && diagnosis.closest("ul.treeview-menu");
  if (menu) {
    addMenuEntry(
      menu,
      { href: "/admin/tools", icon: "fa-network-wired", label: "Network tools" },
      path
    );
  }
  addCategoryEntry(
    "Main",
    { href: "/admin/help", icon: "fa-circle-question", label: "Help" },
    path
  );
  addCategoryEntry(
    "System",
    { href: "/admin/admin", icon: "fa-user-shield", label: "Admin" },
    path
  );
}

let systemTimer;
let versionTimer;
function updateInfo() {
  updateSystemInfo();
  updateVersionInfo();
  updateFtlInfo();
  startBlockingStream();
}

function updateQueryFrequency(intl, frequency) {
  let freq = Number.parseFloat(frequency) * 60;
  let unit = "q/min";
  let title = "Queries per minute";
  if (freq > 100) {
    freq /= 60;
    unit = "q/s";
    title = "Queries per second";
  }

  // Determine number of fraction digits based on the frequency
  // - 0 fraction digits for frequencies > 10
  // - 1 fraction digit for frequencies between 1 and 10
  // - 2 fraction digits for frequencies < 1
  const fractionDigits = freq > 10 ? 0 : freq < 1 ? 2 : 1;
  const userLocale = navigator.language || "en-US";
  const freqFormatted = new Intl.NumberFormat(userLocale, {
    minimumFractionDigits: fractionDigits,
    maximumFractionDigits: fractionDigits,
  }).format(freq);

  $("#query_frequency")
    .html(
      '<i class="fa fa-fw fa-gauge-high text-green-light"></i>&nbsp;&nbsp;' +
        freqFormatted +
        "&thinsp;" +
        unit
    )
    .attr("title", title);
}

let ftlinfoTimer = null;
function updateFtlInfo() {
  $.ajax({
    url: document.body.dataset.apiurl + "/info/ftl",
  })
    .done(data => {
      const ftl = data.ftl;
      const database = ftl.database;
      const intl = new Intl.NumberFormat();
      $("#num_groups").text(intl.format(database.groups));
      $("#num_clients").text(intl.format(database.clients));
      $("#num_lists").text(intl.format(database.lists));
      $("#num_gravity").text(intl.format(database.gravity));
      $("#num_allowed")
        .text(intl.format(database.domains.allowed.enabled + database.regex.allowed.enabled))
        .attr(
          "title",
          "Allowed: " +
            intl.format(database.domains.allowed.enabled) +
            " exact domains and " +
            intl.format(database.regex.allowed.enabled) +
            " regex filters are enabled"
        );
      $("#num_denied")
        .text(intl.format(database.domains.denied.enabled + database.regex.denied.enabled))
        .attr(
          "title",
          "Denied: " +
            intl.format(database.domains.denied.enabled) +
            " exact domains and " +
            intl.format(database.regex.denied.enabled) +
            " regex filters are enabled"
        );
      updateQueryFrequency(intl, ftl.query_frequency);
      $("#sysinfo-pid-ftl").text(ftl.pid);
      const startdate = moment()
        .subtract(ftl.uptime, "milliseconds")
        .format("dddd, MMMM Do YYYY, HH:mm:ss");
      $("#sysinfo-uptime-ftl").text(startdate);

      $(".destructive_action").prop("disabled", !ftl.allow_destructive);
      $(".destructive_action").prop(
        "title",
        ftl.allow_destructive ? "" : "Destructive actions are disabled by a config setting"
      );

      clearTimeout(ftlinfoTimer);
      ftlinfoTimer = utils.setTimer(updateFtlInfo, REFRESH_INTERVAL.ftl);
    })
    .fail(data => {
      apiFailure(data);
    });
}

// Renders the memory and load figures in the sidebar status block. Called by
// the slower /info/system poll and by the once-a-second status stream, so the
// values stay live on every page.
function renderSidebarSystem(system) {
  if (!system || !system.memory || !system.cpu || !system.memory.ram) return;

  const percentRAM = system.memory.ram["%used"];
  let totalRAM = system.memory.ram.total / 1024;
  let totalRAMUnit = "MB";
  if (totalRAM > 1024) {
    totalRAM /= 1024;
    totalRAMUnit = "GB";
  }

  let totalSwap = system.memory.swap.total / 1024;
  let totalSwapUnit = "MB";
  if (totalSwap > 1024) {
    totalSwap /= 1024;
    totalSwapUnit = "GB";
  }

  const swap =
    system.memory.swap.total > 0
      ? ((1e2 * system.memory.swap.used) / system.memory.swap.total).toFixed(1) + " %"
      : "N/A";
  let color = percentRAM > 75 ? "text-red" : "text-green-light";
  $("#memory").html(
    '<i class="fa fa-fw fa-memory ' +
      color +
      '\"></i>&nbsp;&nbsp;Memory usage:&nbsp;' +
      percentRAM.toFixed(1) +
      "&thinsp;%"
  );
  $("#memory").prop(
    "title",
    "Total memory: " + totalRAM.toFixed(1) + " " + totalRAMUnit + ", Swap usage: " + swap
  );

  color = system.cpu.load.raw[0] > system.cpu.nprocs ? "text-red" : "text-green-light";
  $("#cpu").html(
    '<i class="fa fa-fw fa-microchip ' +
      color +
      '\"></i>&nbsp;&nbsp;Load:&nbsp;' +
      system.cpu.load.raw[0].toFixed(2) +
      "&nbsp;/&nbsp;" +
      system.cpu.load.raw[1].toFixed(2) +
      "&nbsp;/&nbsp;" +
      system.cpu.load.raw[2].toFixed(2)
  );
  $("#cpu").prop(
    "title",
    "CPU usage: " +
      system.cpu["%cpu"].toFixed(1) +
      "%\nLoad averages for the past 1, 5, and 15 minutes\non a system with " +
      system.cpu.nprocs +
      " core" +
      (system.cpu.nprocs > 1 ? "s" : "") +
      " running " +
      system.procs +
      " processes" +
      (system.cpu.load.raw[0] > system.cpu.nprocs
        ? "\n(load is higher than the number of cores)"
        : "")
  );
}

function updateSystemInfo() {
  $.ajax({
    url: document.body.dataset.apiurl + "/info/system",
  })
    .done(data => {
      const system = data.system;
      const percentRAM = system.memory.ram["%used"];
      const percentSwap = system.memory.swap["%used"];
      let totalRAM = system.memory.ram.total / 1024;
      let totalRAMUnit = "MB";
      if (totalRAM > 1024) {
        totalRAM /= 1024;
        totalRAMUnit = "GB";
      }

      let totalSwap = system.memory.swap.total / 1024;
      let totalSwapUnit = "MB";
      if (totalSwap > 1024) {
        totalSwap /= 1024;
        totalSwapUnit = "GB";
      }

      const swap =
        system.memory.swap.total > 0
          ? ((1e2 * system.memory.swap.used) / system.memory.swap.total).toFixed(1) + " %"
          : "N/A";
      renderSidebarSystem(system);
      $("#sysinfo-memory-ram").text(
        percentRAM.toFixed(1) + "% of " + totalRAM.toFixed(1) + " " + totalRAMUnit + " is used"
      );
      if (system.memory.swap.total > 0) {
        $("#sysinfo-memory-swap").text(
          percentSwap.toFixed(1) + "% of " + totalSwap.toFixed(1) + " " + totalSwapUnit + " is used"
        );
      } else {
        $("#sysinfo-memory-swap").text("No swap space available");
      }

      $("#sysinfo-cpu").text(
        system.cpu["%cpu"].toFixed(1) +
          "% on " +
          system.cpu.nprocs +
          " core" +
          (system.cpu.nprocs > 1 ? "s" : "") +
          " running " +
          system.procs +
          " processes"
      );

      $("#sysinfo-cpu-ftl").text("(" + system.ftl["%cpu"].toFixed(1) + "% used by FTL)");
      $("#sysinfo-ram-ftl").text("(" + system.ftl["%mem"].toFixed(1) + "% used by FTL)");

      const startdate = moment()
        .subtract(system.uptime, "seconds")
        .format("dddd, MMMM Do YYYY, HH:mm:ss");
      $("#status").prop(
        "title",
        "System uptime: " +
          moment.duration(1000 * system.uptime).humanize() +
          " (running since " +
          startdate +
          ")"
      );
      $("#sysinfo-uptime").text(
        moment.duration(1000 * system.uptime).humanize() + " (running since " + startdate + ")"
      );
      $("#sysinfo-system-overlay").hide();

      clearTimeout(systemTimer);
      systemTimer = utils.setTimer(updateSystemInfo, REFRESH_INTERVAL.system);
    })
    .fail(data => {
      apiFailure(data);
    });
}

// A session that expires behind an open tab used to reload every page into
// the login page, which threw away the dashboard and its charts. The page now
// stays as it is: the dashboard keeps its counters live from the public
// status feed and this one-time notice offers a deliberate sign-in.
function showSessionExpiredNotice() {
  if (document.getElementById("session-expired-notice")) return;
  const content = document.querySelector(".content-wrapper .content") || document.body;
  const notice = document.createElement("div");
  notice.id = "session-expired-notice";
  notice.className = "callout callout-warning";
  notice.innerHTML =
    '<h4><i class="fa fa-fw fa-lock"></i> Session expired</h4>' +
    "<p>The page keeps the data it already loaded and the dashboard counters " +
    "continue from the public status feed. " +
    '<a href="#" id="session-expired-signin">Sign in again</a> for the full interface.</p>';
  content.prepend(notice);
  document.getElementById("session-expired-signin").addEventListener("click", event => {
    event.preventDefault();
    globalThis.location.href = document.body.dataset.webhome + "login";
  });
}

function apiFailure(data) {
  if (data.status === 401) {
    // The login page has no session yet, so a reload would only flicker (and
    // with several parallel requests, loop). It handles 401 on its own.
    if (globalThis._isLoginPage) return;
    showSessionExpiredNotice();
  }
}

// Method to compare two versions. Returns 1 if v2 is smaller, -1 if v1 is
// smaller, 0 if equal
// Credits: https://www.geeksforgeeks.org/compare-two-version-numbers/
function versionCompare(v1, v2) {
  // vnum stores each numeric part of version
  let vnum1 = 0;
  let vnum2 = 0;

  // Remove possible leading "v" in v1 and v2
  if (v1[0] === "v") {
    v1 = v1.substring(1);
  }

  if (v2[0] === "v") {
    v2 = v2.substring(1);
  }

  // loop until both string are processed
  for (let i = 0, j = 0; i < v1.length || j < v2.length; ) {
    // storing numeric part of version 1 in vnum1
    while (i < v1.length && v1[i] !== ".") {
      vnum1 = vnum1 * 10 + (v1[i] - "0");
      i++;
    }

    // storing numeric part of version 2 in vnum2
    while (j < v2.length && v2[j] !== ".") {
      vnum2 = vnum2 * 10 + (v2[j] - "0");
      j++;
    }

    if (vnum1 > vnum2) return 1;
    if (vnum2 > vnum1) return -1;

    // if equal, reset variables and go for next numeric part
    vnum1 = 0;
    vnum2 = 0;
    i++;
    j++;
  }

  return 0;
}

function updateVersionInfo() {
  $.ajax({
    url: document.body.dataset.apiurl + "/info/version",
  }).done(data => {
    const version = data.version;
    let updateAvailable = false;
    let dockerUpdate = false;
    let isDocker = false;
    let versionWarning = false;
    $("#versions").empty();
    $("#update-hint").empty();

    const versions = [
      {
        name: "Docker Tag",
        local: version.docker.local,
        remote: version.docker.remote,
        branch: null,
        hash: null,
        url: "https://github.com/pi-hole/docker-pi-hole/releases",
      },
      {
        name: "Core",
        local: version.core.local.version || "N/A",
        remote: version.core.remote.version,
        branch: version.core.local.branch,
        hash: version.core.local.hash,
        hash_remote: version.core.remote.hash,
        url: "https://github.com/pi-hole/pi-hole/releases",
      },
      {
        name: "FTL",
        local: version.ftl.local.version || "N/A",
        remote: version.ftl.remote.version,
        branch: version.ftl.local.branch,
        hash: version.ftl.local.hash,
        hash_remote: version.ftl.remote.hash,
        url: "https://github.com/pi-hole/FTL/releases",
      },
      {
        name: "Web interface",
        local: version.web.local.version || "N/A",
        remote: version.web.remote.version,
        branch: version.web.local.branch,
        hash: version.web.local.hash,
        hash_remote: version.web.remote.hash,
        url: "https://github.com/pi-hole/web/releases",
      },
    ];

    // Check if we are running in a Docker container
    if (version.docker.local !== null) {
      isDocker = true;
    }

    for (const v of versions) {
      if (v.local !== null) {
        // reset update status for each component
        let updateComponentAvailable = false;
        let localVersion = v.local;
        if (v.branch !== null && v.hash !== null) {
          if (v.branch === "master") {
            localVersion = v.local.split("-")[0];
            localVersion =
              '<a href="' +
              v.url +
              "/" +
              localVersion +
              '" rel="noopener noreferrer" target="_blank">' +
              localVersion +
              "</a>";
            if (v.remote === null) {
              // No remote version available, we cannot determine if an update is available
              versionWarning = true;
            } else if (versionCompare(v.local, v.remote) === -1) {
              // Update available
              updateComponentAvailable = true;
            }
          } else {
            // non-master branch
            localVersion = "vDev (" + v.branch + ", " + v.hash + ")";
            if (v.hash_remote && v.hash !== v.hash_remote) {
              // hash differ > Update available
              updateComponentAvailable = true;
              // link to the commit history instead of release page
              v.url = v.url.replace("releases", "commits/" + v.branch);
            }
          }
        }

        if (v.name === "Docker Tag") {
          if (v.remote === null) {
            // No remote version available, we cannot determine if an update is available
            versionWarning = true;
          } else if (versionCompare(v.local, v.remote) === -1) {
            // Display update information for the docker tag
            updateComponentAvailable = true;
            dockerUpdate = true;
          } else if (/^\d{4}\.\d{2}\.\d+/u.test(v.local)) {
            // Display the link if the current tag is a normal date-based tag
            localVersion =
              '<a href="' +
              v.url +
              "/" +
              localVersion +
              '" rel="noopener noreferrer" target="_blank">' +
              localVersion +
              "</a>";
          }
        }

        // Display update information of individual components only if we are not running in a Docker container
        if ((!isDocker || v.name === "Docker Tag") && updateComponentAvailable) {
          $("#versions").append(
            "<li><strong>" +
              v.name +
              "</strong> " +
              localVersion +
              '&nbsp;&middot; <a class="lookatme" data-lookatme-text="Update available!" href="' +
              v.url +
              '" rel="noopener noreferrer" target="_blank">Update available!</a></li>'
          );
          // if at least one component can be updated, display the update-hint footer
          updateAvailable = true;
        } else {
          $("#versions").append("<li><strong>" + v.name + "</strong> " + localVersion + "</li>");
        }
      }
    }

    // Display message asking to run updatechecker, to populate versions file
    if (versionWarning) {
      $("#versions").append(
        "<p><small>The <code>versions</code> file is incomplete. Please execute <code>sudo zanhole updatechecker</code> on the command line.</small></p>"
      );
    }

    if (dockerUpdate)
      $("#update-hint").html(
        'To install updates, <a href="https://github.com/pi-hole/docker-pi-hole#upgrading-persistence-and-customizations" rel="noopener noreferrer" target="_blank">replace this old container with a fresh upgraded image</a>.'
      );
    else if (updateAvailable)
      $("#update-hint").html(
        'To install updates, run <code><a href="https://www.chware.org/zhole/" rel="noopener noreferrer" target="_blank">zanhole -up</a></code>.'
      );

    clearTimeout(versionTimer);
    versionTimer = utils.setTimer(updateVersionInfo, REFRESH_INTERVAL.version);
  });
}

$(() => {
  if (!globalThis._isLoginPage) {
    addThemeToggle();
    addToolLinks();
    updateInfo();
  }
  const enaT = $("#enableTimer");
  const target = new Date(Number.parseInt(enaT.text(), 10));
  const seconds = Math.round((target.getTime() - Date.now()) / 1000);
  if (seconds > 0) {
    setTimeout(countDown, 100);
  }

  if (!testCookies() && $("#cookieInfo").length > 0) {
    $("#cookieInfo").show();
  }

  // Apply icheckbox/iradio style
  applyCheckboxRadioStyle();

  if (!globalThis._isLoginPage) {
    // Run check immediately after page loading ...
    utils.checkMessages();
    // ... and then periodically
    utils.setInter(utils.checkMessages, REFRESH_INTERVAL.messages);
  }
});

// Handle Enable/Disable
$("#zanhole-enable").on("click", e => {
  e.preventDefault();
  localStorage.removeItem("countDownTarget");
  zanholeChange("enable", "");
});
$("#zanhole-disable-indefinitely").on("click", e => {
  e.preventDefault();
  zanholeChange("disable", "0");
});
$("#zanhole-disable-10s").on("click", e => {
  e.preventDefault();
  zanholeChange("disable", "10");
});
$("#zanhole-disable-30s").on("click", e => {
  e.preventDefault();
  zanholeChange("disable", "30");
});
$("#zanhole-disable-5m").on("click", e => {
  e.preventDefault();
  zanholeChange("disable", "300");
});
$("#zanhole-disable-custom").on("click", e => {
  e.preventDefault();
  let custVal = $("#customTimeout").val();
  custVal = $("#btnMins").hasClass("active") ? custVal * 60 : custVal;
  zanholeChange("disable", custVal);
});

function initSettingsLevel() {
  // Apply expert settings level
  applyExpertSettings();

  const expertSettingsElement = document.getElementById("expert-settings");

  // Skip init if element is not present (e.g. on login page)
  if (!expertSettingsElement) return;

  // Restore settings level from local storage (if available) or default to "false"
  const storedExpertSettings = localStorage.getItem("expert_settings");
  if (storedExpertSettings === null) {
    localStorage.setItem("expert_settings", "false");
  }

  expertSettingsElement.checked = storedExpertSettings === "true";

  // Init the settings level toggle
  $(expertSettingsElement).bootstrapToggle({
    on: "Expert",
    off: "Basic",
    size: "small",
    offstyle: "success",
    onstyle: "danger",
    width: "80px",
  });

  // Add handler for settings level toggle
  $(expertSettingsElement).on("change", event => {
    localStorage.setItem("expert_settings", event.currentTarget.checked ? "true" : "false");
    applyExpertSettings();
  });
}

// Apply expert settings level, this will hide/show elements with the class
// "settings-level-expert" depending on the current settings level
// If "expert_settings" is not set, we default to !"true"
function applyExpertSettings() {
  const expertSettingsNodes = document.querySelectorAll(".settings-level-expert");
  if (expertSettingsNodes.length === 0) return;

  if (localStorage.getItem("expert_settings") === "true") {
    for (const element of expertSettingsNodes) element.classList.remove("d-none");
  } else {
    for (const element of expertSettingsNodes) element.classList.toggle("d-none", true);

    // If we left with an empty page (no visible boxes) after switching from
    // Expert to Basic settings, redirect to admin/settings/system instead
    //  - class settings-selector is present (this class is present in every
    //    settings pages, but not in other pages - it is there on the "all"
    //    settings page as well, even when the button has "only modified"
    //    functionality there), and
    //  - there are no visible boxes (the page is empty)
    if (document.querySelector(".settings-selector") && $(".box:visible").length === 0) {
      globalThis.location.href = `${document.body.dataset.webhome}settings/system`;
    }
  }
}

function addAdvancedInfo() {
  const advancedInfoSource = $("#advanced-info-data");
  const advancedInfoTarget = $("#advanced-info");
  const isTLS = location.protocol === "https:";
  const clientIP = advancedInfoSource.data("client-ip");
  const xffData = advancedInfoSource.data("xff") || "";
  const XForwardedFor = xffData ? utils.base64ToString(xffData) : null;
  const starttime = Number.parseFloat(advancedInfoSource.data("starttime"));
  const endtime = Number.parseFloat(advancedInfoSource.data("endtime"));
  const totaltime = 1e3 * (endtime - starttime);

  // Show advanced info
  advancedInfoTarget.empty();

  // Add TLS and client IP info
  advancedInfoTarget.append(
    'Client: <i class="fa-solid fa-fw fa-lock' +
      (isTLS ? " text-green" : "-open") +
      '" title="Your connection is ' +
      (isTLS ? "" : "NOT ") +
      'end-to-end encrypted (TLS/SSL)"></i>&nbsp;<span id="client-id"></span><br>'
  );

  // Add client IP info
  $("#client-id").text(XForwardedFor ?? clientIP);
  if (XForwardedFor) {
    // If X-Forwarded-For is set, show the X-Forwarded-For in italics and add
    // the real client IP as tooltip
    $("#client-id").css("font-style", "italic");
    $("#client-id").prop("title", "Original remote address: " + clientIP);
  }

  // Add render time info
  advancedInfoTarget.append(
    "Render time: " + (totaltime > 0.5 ? totaltime.toFixed(1) : totaltime.toFixed(3)) + " ms"
  );
}

$(() => {
  initSettingsLevel();
  addAdvancedInfo();
});

// Install custom AJAX error handler for DataTables
// if $.fn.dataTable is available
if ($.fn.dataTable) {
  $.fn.dataTable.ext.errMode = function (settings, helpPage, message) {
    // eslint-disable-next-line no-console
    console.log("DataTables warning: " + message);
  };
}
