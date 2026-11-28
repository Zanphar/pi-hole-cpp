/* Zan-hole: A black hole for Internet advertisements
 *  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
 *  Network-wide ad blocking via your own hardware.
 *
 *  This file is copyright under the latest version of the EUPL.
 *  Please see LICENSE file for your rights under this license.  */

/* global utils:false, apiFailure:false */

"use strict";

let tableApi;

// How many IPs do we show at most per device?
const MAXIPDISPLAY = 3;
const DAY_IN_SECONDS = 24 * 60 * 60;

function handleAjaxError(xhr, textStatus) {
  if (textStatus === "timeout") {
    alert("The server took too long to send the data.");
  } else if (!xhr.responseText.includes("Connection refused")) {
    alert("An unknown error occurred while loading the data.\n" + xhr.responseText);
  } else {
    alert("An error occurred while loading the data: Connection refused. Is FTL running?");
  }

  $("#network-entries_processing").hide();
  tableApi.clear();
  tableApi.draw();
}

function getTimestamp() {
  return Math.floor(Date.now() / 1000);
}

function valueToHex(c) {
  const hex = Math.round(c).toString(16);
  return hex.length === 1 ? "0" + hex : hex;
}

function rgbToHex(values) {
  return "#" + valueToHex(values[0]) + valueToHex(values[1]) + valueToHex(values[2]);
}

function mixColors(ratio, rgb1, rgb2) {
  return [
    (1 - ratio) * rgb1[0] + ratio * rgb2[0],
    (1 - ratio) * rgb1[1] + ratio * rgb2[1],
    (1 - ratio) * rgb1[2] + ratio * rgb2[2],
  ];
}

function parseColor(input) {
  const match = input.match(/^rgb\s*\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)$/iu);

  if (match) {
    return [match[1], match[2], match[3]];
  }
}

function deleteNetworkEntry() {
  const tr = $(this).closest("tr");
  const id = tr.attr("data-id");
  const hwaddr = tr.attr("data-hwaddr");

  utils.disableAll();
  utils.showAlert("info", "", "Deleting network table entry...");
  $.ajax({
    url: document.body.dataset.apiurl + "/network/devices/" + id,
    method: "DELETE",
    success() {
      utils.enableAll();
      utils.showAlert(
        "success",
        "far fa-trash-alt",
        "Successfully deleted network table entry",
        hwaddr
      );
      tableApi.row(tr).remove().draw(false).ajax.reload(null, false);
    },
    error(data, exception) {
      apiFailure(data);
      utils.enableAll();
      utils.showAlert(
        "error",
        "",
        "Error while deleting network table entry with ID " + id,
        data.responseText
      );
      console.log(exception); // eslint-disable-line no-console
    },
  });
}

// Interface counters shared with the Interfaces overview page. Rows are built
// once and then refreshed in place so the table does not flicker on every
// poll.
const interfaceRows = new Map();

// Throughput history per interface for the sparkline. At the 2 s poll rate
// this covers the last two minutes.
const SPARKLINE_SAMPLES = 60;
const interfaceHistory = new Map();

// Sort order of the interface table, remembered in local storage like the
// other table settings on this page.
const INTERFACE_SORT_STORAGE = "interface_sort";
const INTERFACE_SORT_COLUMNS = ["name", "rx_rate", "tx_rate"];
let interfaceSort = { column: "name", direction: "asc" };
const interfaceRates = new Map();

function formatInterfaceUnit(entry) {
  if (entry === undefined || entry === null) return "n/a";
  const value = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(entry.value);
  return `${value} ${entry.unit}`;
}

function formatInterfaceCount(value) {
  return new Intl.NumberFormat().format(value ?? 0);
}

// Rates are sent as scaled values (1 KB/s, 2.5 MB/s, ...), so convert them
// back to bytes per second to plot RX and TX on one common scale.
function rateToBytesPerSecond(entry) {
  if (entry === undefined || entry === null) return 0;
  const factors = { "B/s": 1, "KB/s": 1024, "MB/s": 1048576, "GB/s": 1073741824, "TB/s": 1099511627776 };
  return (entry.value ?? 0) * (factors[entry.unit] ?? 1);
}

function sparklinePoints(values, max) {
  if (values.length < 2) return "";

  const width = 100;
  const height = 24;
  // Space samples as if the buffer were full and grow the line from the right,
  // so the newest sample always ends at the right edge.
  const step = width / (SPARKLINE_SAMPLES - 1);
  let x = width - (values.length - 1) * step;
  const points = [];

  for (const value of values) {
    const y = height - Math.min(1, value / max) * height;
    points.push(`${x.toFixed(1)},${y.toFixed(1)}`);
    x += step;
  }

  return points.join(" ");
}

function updateSparkline(td, iface, history) {
  const stats = iface.stats ?? {};
  history.rx.push(rateToBytesPerSecond(stats.rx_rate));
  history.tx.push(rateToBytesPerSecond(stats.tx_rate));
  if (history.rx.length > SPARKLINE_SAMPLES) {
    history.rx.shift();
    history.tx.shift();
  }

  if (td.querySelector("svg") === null) {
    td.innerHTML =
      '<svg class="iface-sparkline" viewBox="0 0 100 24" preserveAspectRatio="none" aria-hidden="true">' +
      '<polyline class="iface-sparkline-rx text-green"></polyline>' +
      '<polyline class="iface-sparkline-tx text-blue"></polyline>' +
      "</svg>";
  }

  // Keep both series on one scale so their heights are comparable.
  const max = Math.max(1, ...history.rx, ...history.tx);
  td.querySelector(".iface-sparkline-rx").setAttribute("points", sparklinePoints(history.rx, max));
  td.querySelector(".iface-sparkline-tx").setAttribute("points", sparklinePoints(history.tx, max));
  td.title = `RX ${formatInterfaceUnit(stats.rx_rate)} \u00b7 TX ${formatInterfaceUnit(stats.tx_rate)}`;
}

function populateInterfaceRow(tr, iface, history) {
  const stats = iface.stats ?? {};
  const speed = iface.speed
    ? `${new Intl.NumberFormat().format(iface.speed)} Mbit/s`
    : "n/a";
  // The throughput column holds the sparkline, so it carries no text value.
  const values = [
    iface.name,
    (iface.state ?? "unknown").toUpperCase(),
    speed,
    formatInterfaceUnit(stats.rx_rate),
    formatInterfaceUnit(stats.tx_rate),
    null,
    formatInterfaceUnit(stats.rx_bytes),
    formatInterfaceUnit(stats.tx_bytes),
    formatInterfaceCount(stats.rx_packets),
    formatInterfaceCount(stats.tx_packets),
    formatInterfaceCount(stats.rx_errors),
    formatInterfaceCount(stats.tx_errors),
  ];

  for (let index = 0; index < values.length; index += 1) {
    if (values[index] !== null) tr.children[index].textContent = values[index];
  }

  updateSparkline(tr.children[5], iface, history);
}

// The sorting state has its own shape, so it is stored directly instead of
// through utils.stateSaveCallback(), which expects DataTables state.
function loadInterfaceSort() {
  let stored = null;
  try {
    stored = JSON.parse(globalThis.localStorage?.getItem(INTERFACE_SORT_STORAGE) ?? "null");
  } catch {
    stored = null;
  }

  if (
    stored === null ||
    stored === undefined ||
    !INTERFACE_SORT_COLUMNS.includes(stored.column) ||
    (stored.direction !== "asc" && stored.direction !== "desc")
  ) {
    return { column: "name", direction: "asc" };
  }

  return { column: stored.column, direction: stored.direction };
}

function saveInterfaceSort() {
  try {
    globalThis.localStorage?.setItem(INTERFACE_SORT_STORAGE, JSON.stringify(interfaceSort));
  } catch {
    // Without storage the order still applies to the current page
  }
}

function compareInterfaceNames(left, right) {
  return String(left).localeCompare(String(right), undefined, {
    numeric: true,
    sensitivity: "base",
  });
}

function interfaceSortValue(tr) {
  if (interfaceSort.column === "name") return tr.dataset.interface;

  const rates = interfaceRates.get(tr.dataset.interface);
  if (rates === undefined) return 0;

  return interfaceSort.column === "rx_rate" ? rates.rx : rates.tx;
}

function sortInterfaceRows() {
  const body = document.getElementById("interface-entries-body");
  if (!body) return;

  const rows = Array.from(body.children);
  const direction = interfaceSort.direction === "asc" ? 1 : -1;

  rows.sort((a, b) => {
    const left = interfaceSortValue(a);
    const right = interfaceSortValue(b);
    const primary =
      typeof left === "number" && typeof right === "number"
        ? left - right
        : compareInterfaceNames(left, right);

    if (primary !== 0) return primary * direction;

    // Equal rates keep their name order so rows do not shuffle on every poll.
    return compareInterfaceNames(a.dataset.interface, b.dataset.interface);
  });

  // Only move rows when the order actually changed.
  if (rows.every((tr, index) => tr === body.children[index])) return;
  for (const tr of rows) body.appendChild(tr);
}

function updateInterfaceSortHeaders() {
  for (const th of document.querySelectorAll("#interface-entries th[data-sort]")) {
    const active = th.dataset.sort === interfaceSort.column;
    th.classList.toggle("sort-asc", active && interfaceSort.direction === "asc");
    th.classList.toggle("sort-desc", active && interfaceSort.direction === "desc");
    th.setAttribute(
      "aria-sort",
      active ? (interfaceSort.direction === "asc" ? "ascending" : "descending") : "none"
    );
  }
}

function setInterfaceSort(column) {
  if (interfaceSort.column === column) {
    interfaceSort.direction = interfaceSort.direction === "asc" ? "desc" : "asc";
  } else {
    interfaceSort.column = column;
    // Rates are most useful highest first, names A to Z.
    interfaceSort.direction = column === "name" ? "asc" : "desc";
  }

  saveInterfaceSort();
  updateInterfaceSortHeaders();
  sortInterfaceRows();
}

function initInterfaceSort() {
  interfaceSort = loadInterfaceSort();
  updateInterfaceSortHeaders();

  for (const th of document.querySelectorAll("#interface-entries th[data-sort]")) {
    th.addEventListener("click", () => setInterfaceSort(th.dataset.sort));
    th.addEventListener("keydown", event => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      setInterfaceSort(th.dataset.sort);
    });
  }
}

function refreshInterfaceCounters() {
  if (document.hidden) return;

  const csrfToken = document.querySelector('meta[name="csrf-token"]').getAttribute("content");
  fetch(`${document.body.dataset.apiurl}/network/interfaces`, {
    method: "GET",
    headers: {
      "X-CSRF-TOKEN": csrfToken,
    },
  })
    .then(response => (response.ok ? response.json() : null))
    .then(data => {
      if (!data || !Array.isArray(data.interfaces)) return;

      const body = document.getElementById("interface-entries-body");
      if (!body) return;

      const seen = new Set();
      for (const iface of data.interfaces) {
        seen.add(iface.name);

        let tr = interfaceRows.get(iface.name);
        if (tr === undefined) {
          tr = document.createElement("tr");
          tr.dataset.interface = iface.name;
          for (let index = 0; index < 12; index += 1) tr.appendChild(document.createElement("td"));
          interfaceRows.set(iface.name, tr);
          body.appendChild(tr);
        }

        let history = interfaceHistory.get(iface.name);
        if (history === undefined) {
          history = { rx: [], tx: [] };
          interfaceHistory.set(iface.name, history);
        }

        populateInterfaceRow(tr, iface, history);

        interfaceRates.set(iface.name, {
          rx: rateToBytesPerSecond(iface.stats?.rx_rate),
          tx: rateToBytesPerSecond(iface.stats?.tx_rate),
        });
      }

      // Drop adapters that disappeared since the previous poll.
      for (const [name, tr] of interfaceRows) {
        if (!seen.has(name)) {
          tr.remove();
          interfaceRows.delete(name);
          interfaceHistory.delete(name);
          interfaceRates.delete(name);
        }
      }

      sortInterfaceRows();
    })
    .catch(() => {});
}

$(() => {
  initInterfaceSort();
  refreshInterfaceCounters();
  setInterval(refreshInterfaceCounters, 2000);
});

$(() => {
  tableApi = $("#network-entries").DataTable({
    rowCallback(row, data) {
      let color;
      let iconClasses;
      const lastQuery = Number.parseInt(data.lastQuery, 10);
      const diff = getTimestamp() - lastQuery;
      const networkRecent = $(".network-recent").css("background-color");
      const networkOld = $(".network-old").css("background-color");
      const networkOlder = $(".network-older").css("background-color");
      const networkNever = $(".network-never").css("background-color");

      if (lastQuery > 0) {
        if (diff <= DAY_IN_SECONDS) {
          // Last query came in within the last 24 hours
          // Color: light-green to light-yellow
          const ratio = Number(diff) / DAY_IN_SECONDS;
          color = rgbToHex(mixColors(ratio, parseColor(networkRecent), parseColor(networkOld)));
          iconClasses = "fas fa-check";
        } else {
          // Last query was longer than 24 hours ago
          // Color: light-orange
          color = networkOlder;
          iconClasses = "fas fa-question";
        }
      } else {
        // This client has never sent a query to Zan-hole, color light-red
        color = networkNever;
        iconClasses = "fas fa-times";
      }

      // Set determined background color
      $(row).css("background-color", color);
      $("td:eq(6)", row).html('<i class="' + iconClasses + '"></i>');

      // Insert "Never" into Last Query field when we have
      // never seen a query from this device
      if (data.lastQuery === 0) {
        $("td:eq(4)", row).text("Never");
      }

      // Set number of queries to localized string (add thousand separators)
      $("td:eq(5)", row).text(data.numQueries.toLocaleString());

      const ips = [];
      const iptitles = [];

      // Sort IPs, IPv4 before IPv6, then alphabetically
      data.ips.sort((a, b) => {
        if (a.ip.includes(":") && !b.ip.includes(":")) {
          return 1;
        }

        if (!a.ip.includes(":") && b.ip.includes(":")) {
          return -1;
        }

        return a.ip.localeCompare(b.ip);
      });

      for (const { ip, name } of data.ips) {
        let iptext = ip;

        if (name !== null && name.length > 0) {
          iptext = `${iptext} (${name})`;
        }

        iptitles.push(iptext);

        // Only add IPs to the table if we have not reached the maximum
        if (ips.length < MAXIPDISPLAY) {
          ips.push(
            `<a href="queries?client_ip=${encodeURIComponent(ip)}">${utils.escapeHtml(iptext)}</a>`
          );
        }
      }

      if (data.ips.length > MAXIPDISPLAY) {
        // We hit the maximum above, add "..." to symbolize we would
        // have more to show here
        ips.push("...");
        // Show the IPs on the title when there are more than MAXIPDISPLAY items
        $("td:eq(0)", row).attr("title", iptitles.join("\n"));
      }

      // Show the IPs in the first column
      $("td:eq(0)", row).html(ips.join("<br>"));

      // MAC + Vendor field if available
      if (data.macVendor && data.macVendor.length > 0) {
        $("td:eq(1)", row).html(
          utils.escapeHtml(data.hwaddr) + "<br>" + utils.escapeHtml(data.macVendor)
        );
      }

      // Make mock MAC addresses italics and add title
      if (data.hwaddr.startsWith("ip-")) {
        $("td:eq(1)", row).css("font-style", "italic");
        $("td:eq(1)", row).attr("title", "Mock MAC address");
      }

      // Add delete button
      $(row).attr("data-id", data.id);
      $(row).attr("data-hwaddr", data.hwaddr);
      const button =
        '<button type="button" class="btn btn-danger btn-xs" id="deleteNetworkEntry_' +
        data.id +
        '">' +
        '<span class="far fa-trash-alt"></span>' +
        "</button>";
      $("td:eq(7)", row).html(button);
    },
    dom:
      "<'row'<'col-sm-12'f>>" +
      "<'row'<'col-sm-4'l><'col-sm-8'p>>" +
      "<'row'<'col-sm-12'<'table-responsive'tr>>>" +
      "<'row'<'col-sm-5'i><'col-sm-7'p>>",
    ajax: {
      url: document.body.dataset.apiurl + "/network/devices",
      type: "GET",
      dataType: "json",
      data: {
        max_devices: 999,
        max_addresses: 25,
      },
      error: handleAjaxError,
      dataSrc: "devices",
    },
    autoWidth: false,
    processing: true,
    order: [[6, "desc"]],
    columns: [
      { data: "id", visible: false },
      { data: "ips[].ip", type: "ip-address", width: "25%" },
      { data: "hwaddr", width: "10%" },
      { data: "interface", width: "4%" },
      {
        data: "firstSeen",
        width: "8%",
        render(data, type) {
          if (type === "display") {
            return utils.datetime(data);
          }

          return data;
        },
      },
      {
        data: "lastQuery",
        width: "8%",
        render(data, type) {
          if (type === "display") {
            return utils.datetime(data);
          }

          return data;
        },
      },
      { data: "numQueries", width: "9%", render: $.fn.dataTable.render.text() },
      { data: null, width: "6%", orderable: false },
      { data: null, width: "6%", orderable: false },
      { data: "ips[].name", visible: false, class: "hide" },
    ],

    drawCallback() {
      $('button[id^="deleteNetworkEntry_"]').on("click", deleteNetworkEntry);
      // Remove visible dropdown to prevent orphaning
      $("body > .bootstrap-select.dropdown").remove();
    },
    lengthMenu: [
      [10, 25, 50, 100, -1],
      [10, 25, 50, 100, "All"],
    ],
    stateSave: true,
    stateDuration: 0,
    stateSaveCallback(settings, data) {
      utils.stateSaveCallback("network_table", data);
    },
    stateLoadCallback() {
      return utils.stateLoadCallback("network_table");
    },
    columnDefs: [
      {
        targets: [-1, -2],
        data: null,
        defaultContent: "",
      },
      {
        targets: "_all",
        render: $.fn.dataTable.render.text(),
      },
    ],
  });
  // Disable autocorrect in the search box
  const input = document.querySelector("input[type=search]");
  input.setAttribute("autocomplete", "off");
  input.setAttribute("autocorrect", "off");
  input.setAttribute("autocapitalize", "off");
  input.setAttribute("spellcheck", false);
});
