/* Zan-hole: A black hole for Internet advertisements
 *  (c) 2024 Pi-hole, LLC (https://pi-hole.net)
 *  Network-wide ad blocking via your own hardware.
 *
 *  This file is copyright under the latest version of the EUPL.
 *  Please see LICENSE file for your rights under this license. */

/* global utils:false, apiFailure:false */

"use strict";

function buildTree(data) {
  const intl = new Intl.NumberFormat();
  const gateways = extractGateways(data.gateway ?? []);
  const gatewayDetails = groupGatewayDetails(data.gateway ?? []);
  const { interfaces, masterInterfaces } = processInterfaces(
    data.interfaces ?? [],
    gateways,
    gatewayDetails,
    intl
  );
  const masterInterfacesSorted = sortInterfaces(interfaces, masterInterfaces);
  return masterInterfacesSorted.map(iface => interfaces[iface]);
}

// Only hardware and connection details take part: packet counters change on
// every poll and must not trigger a tree rebuild.
function liveSignature(data) {
  const interfaces = (data.interfaces ?? []).map(iface => [
    iface.name,
    iface.index,
    iface.state,
    iface.carrier,
    iface.speed,
    iface.type,
    iface.address,
    iface.flags,
    (iface.addresses ?? []).map(addr => [addr.family, addr.address, addr.prefixlen]),
  ]);
  return JSON.stringify([interfaces, data.gateway ?? []]);
}

document.addEventListener("DOMContentLoaded", () => {
  const csrfToken = document.querySelector('meta[name="csrf-token"]').getAttribute("content");
  const url = `${document.body.dataset.apiurl}/network/gateway?detailed=true`;

  fetch(url, {
    method: "GET",
    headers: {
      "X-CSRF-TOKEN": csrfToken,
    },
  })
    .then(response => (response.ok ? response.json() : apiFailure(response)))
    .then(data => {
      renderTreeView(buildTree(data));
      startLiveUpdates(document.body.dataset.apiurl, csrfToken, liveSignature(data));
    });
});

function extractGateways(gateway) {
  // Get all objects in gateway that has family == "inet"
  const inet = gateway.find(obj => obj.family === "inet");
  // Get first object in gateway that has family == "inet6"
  const inet6 = gateway.find(obj => obj.family === "inet6");
  // Create a set of the gateways when they are found
  const gateways = new Set();

  if (inet !== undefined) {
    gateways.add(inet.gateway);
  }

  if (inet6 !== undefined) {
    gateways.add(inet6.gateway);
  }

  return gateways;
}

// Group the default gateway entries by interface so each interface can show
// its gateway address and the local addresses that reach it.
function groupGatewayDetails(gateway) {
  const details = {};
  for (const entry of gateway ?? []) {
    if (entry.interface === undefined) continue;
    if (details[entry.interface] === undefined) details[entry.interface] = [];
    details[entry.interface].push(entry);
  }
  return details;
}

function processInterfaces(interfacesData, gateways, gatewayDetails, intl) {
  const interfaces = {};
  const masterInterfaces = {};

  // For each interface in data.interface, create a new object and push it to json
  for (const iface of interfacesData) {
    const obj = createInterfaceObject({
      iface,
      gateways,
      gatewayDetails,
      intl,
      masterInterfaces,
      interfacesData,
    });
    interfaces[iface.name] = obj;
  }

  return { interfaces, masterInterfaces };
}

function createInterfaceObject({
  iface,
  gateways,
  gatewayDetails,
  intl,
  masterInterfaces,
  interfacesData,
}) {
  const carrierColor = iface.carrier ? "text-green" : "text-red";
  const stateText = determineStateText(iface);
  const status = `<span class="${carrierColor}">${stateText}</span>`;
  const master = findMasterInterface({
    iface,
    masterInterfaces,
    interfacesData,
  });
  // Show an icon for indenting slave interfaces
  const icon = master === null ? "" : '<span class="child-interface-icon">&nbsp;&rdca;</span> ';
  const obj = {
    text: `${icon + iface.name} - ${status}`,
    class: gateways.has(iface.name) ? "text-bold" : null,
    icon: master === null ? "fa fa-network-wired fa-fw" : "",
    nodes: [],
  };

  addMasterDetails(obj, master);
  addSpeedDetails(obj, iface, intl);
  addTypeDetails(obj, iface);
  addFlagsDetails(obj, iface);
  addHardwareAddressDetails(obj, iface);
  addAddressDetails(obj, iface, intl);
  addGatewayDetails(obj, iface, gatewayDetails);
  addStatisticsDetails(obj, iface, intl);
  addFurtherDetails(obj, iface, intl);

  return obj;
}

function determineStateText(iface) {
  let stateText = iface.state.toUpperCase();

  if (stateText === "UNKNOWN" && iface.flags !== undefined && iface.flags.length > 0) {
    // WireGuards, etc. -> the typo is intentional
    if (iface.flags.includes("pointopoint")) {
      stateText = "P2P";
      // Loopback interfaces
    } else if (iface.flags.includes("loopback")) {
      stateText = "LOOPBACK";
    }
  }

  return stateText;
}

function findMasterInterface({ iface, masterInterfaces, interfacesData }) {
  if (iface.master === undefined) return null;

  const masterObj = interfacesData.find(obj => obj.index === iface.master);
  if (!masterObj) return null;

  const masterName = masterObj.name;
  if (masterName in masterInterfaces) {
    masterInterfaces[masterName].push(iface.name);
  } else {
    masterInterfaces[masterName] = [iface.name];
  }

  return masterName;
}

function addMasterDetails(obj, master) {
  if (master !== null) {
    obj.nodes.push({
      text: `Master interface: <code>${utils.escapeHtml(master)}</code>`,
      icon: "fa fa-network-wired fa-fw",
    });
  }
}

function addSpeedDetails(obj, iface, intl) {
  if (iface.speed) {
    obj.nodes.push({
      text: `Speed: ${intl.format(iface.speed)} Mbit/s`,
      icon: "fa fa-tachometer-alt fa-fw",
    });
  }
}

function addTypeDetails(obj, iface) {
  if (iface.type !== undefined) {
    obj.nodes.push({
      text: `Type: ${utils.escapeHtml(iface.type)}`,
      icon: "fa fa-network-wired fa-fw",
    });
  }
}

function addFlagsDetails(obj, iface) {
  if (iface.flags !== undefined && iface.flags.length > 0) {
    obj.nodes.push({
      text: `Flags: ${utils.escapeHtml(iface.flags.join(", "))}`,
      icon: "fa fa-flag fa-fw",
    });
  }
}

function addHardwareAddressDetails(obj, iface) {
  if (iface.address === undefined) return;

  const extra =
    iface.perm_address !== undefined && iface.perm_address !== iface.address
      ? ` (permanent: <code>${utils.escapeHtml(iface.perm_address)}</code>)`
      : "";

  obj.nodes.push({
    text: `Hardware address: <code>${utils.escapeHtml(iface.address)}</code>${extra}`,
    icon: "fa fa-map-marker-alt fa-fw",
  });
}

function addAddressDetails(obj, iface, intl) {
  if (iface.addresses === undefined) return;

  const count = iface.addresses.length;
  const label = count === 1 ? " address" : " addresses";
  const text = `${count + label} connected to interface`;

  const addresses = {
    text,
    icon: "fa fa-map-marker-alt fa-fw",
    nodes: [],
  };

  for (const addr of iface.addresses) {
    const jaddr = createAddressNode(addr, intl);
    addresses.nodes.push(jaddr);
  }

  obj.nodes.push(addresses);
}

function addGatewayDetails(obj, iface, gatewayDetails) {
  const entries = gatewayDetails[iface.name];
  if (entries === undefined || entries.length === 0) return;

  const node = {
    text: "Gateway",
    icon: "fa fa-route fa-fw",
    expanded: true,
    nodes: [],
  };

  for (const entry of entries) {
    if (entry.address === undefined || entry.address === "") continue;

    const family = entry.family === "inet6" ? "IPv6" : "IPv4";
    const gateway = {
      text: `${family} gateway: <code>${utils.escapeHtml(entry.address)}</code>`,
      icon: "fa fa-route fa-fw",
      nodes: [],
    };

    for (const local of entry.local ?? []) {
      gateway.nodes.push({
        text: `Local address: <code>${utils.escapeHtml(local)}</code>`,
        icon: "fa fa-map-marker-alt fa-fw",
      });
    }

    node.nodes.push(gateway);
  }

  if (node.nodes.length > 0) obj.nodes.push(node);
}

function createAddressNode(addr, intl) {
  let extraAddr = addr.prefixlen !== undefined ? ` / <code>${addr.prefixlen}</code>` : "";

  if (addr.address_type !== undefined) {
    let familyextra = "";
    if (addr.family === "inet") {
      familyextra = "IPv4 ";
    } else if (addr.family === "inet6") {
      familyextra = "IPv6 ";
    }

    extraAddr += ` (${familyextra}${utils.escapeHtml(addr.address_type)})`;
  }

  const family = addr.family !== undefined ? `${addr.family}</code> <code>` : "";

  const jaddr = {
    text: `Address: <code>${family}${utils.escapeHtml(addr.address)}</code>${extraAddr}`,
    icon: "fa fa-map-marker-alt fa-fw",
    nodes: [],
  };

  if (addr.local !== undefined) {
    jaddr.nodes.push({
      text: `Local: <code>${utils.escapeHtml(addr.local)}</code>`,
      icon: "fa fa-map-marker-alt fa-fw",
    });
  }

  if (addr.broadcast !== undefined) {
    jaddr.nodes.push({
      text: `Broadcast: <code>${utils.escapeHtml(addr.broadcast)}</code>`,
      icon: "fa fa-map-marker-alt fa-fw",
    });
  }

  if (addr.scope !== undefined) {
    jaddr.nodes.push({
      text: `Scope: ${utils.escapeHtml(addr.scope)}`,
      icon: "fa fa-map-marker-alt fa-fw",
    });
  }

  if (addr.flags !== undefined && addr.flags.length > 0) {
    jaddr.nodes.push({
      text: `Flags: ${utils.escapeHtml(addr.flags.join(", "))}`,
      icon: "fa fa-map-marker-alt fa-fw",
    });
  }

  if (addr.prefered !== undefined) {
    const pref = addr.prefered === 4_294_967_295 ? "forever" : `${intl.format(addr.prefered)} s`;
    jaddr.nodes.push({
      text: `Preferred lifetime: ${pref}`,
      icon: "fa fa-clock fa-fw",
    });
  }

  if (addr.valid !== undefined) {
    const valid = addr.valid === 4_294_967_295 ? "forever" : `${intl.format(addr.valid)} s`;
    jaddr.nodes.push({
      text: `Valid lifetime: ${valid}`,
      icon: "fa fa-clock fa-fw",
    });
  }

  if (addr.cstamp !== undefined || addr.tstamp !== undefined) {
    const formatter = new Intl.DateTimeFormat(undefined, {
      dateStyle: "short",
      timeStyle: "short",
    });

    if (addr.cstamp !== undefined) {
      jaddr.nodes.push({
        text: `Created: ${formatter.format(new Date(addr.cstamp * 1000))}`,
        icon: "fa fa-clock fa-fw",
      });
    }

    if (addr.tstamp !== undefined) {
      jaddr.nodes.push({
        text: `Last updated: ${formatter.format(new Date(addr.tstamp * 1000))}`,
        icon: "fa fa-clock fa-fw",
      });
    }
  }

  return jaddr;
}

function formatRate(rate) {
  if (rate === undefined || rate === null) return "n/a";
  const value = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(rate.value);
  return `${value} ${rate.unit}`;
}

// Refresh the throughput values in place, and rebuild the tree when an
// adapter appears, disappears or changes its state, addresses, speed or
// gateway.
function updateRateValues(interfaces) {
  const known = new Map();
  for (const iface of interfaces) {
    if (iface.stats !== undefined) known.set(iface.name, iface.stats);
  }

  for (const node of document.querySelectorAll(".iface-rate")) {
    const stats = known.get(node.dataset.interface);
    if (stats === undefined) continue;
    node.textContent = formatRate(stats[`${node.dataset.direction}_rate`]);
  }
}

function startLiveUpdates(apiUrl, csrfToken, initialSignature) {
  let signature = initialSignature;
  let busy = false;

  const refresh = () => {
    if (document.hidden || busy) return;
    busy = true;

    fetch(`${apiUrl}/network/gateway?detailed=true`, {
      method: "GET",
      headers: {
        "X-CSRF-TOKEN": csrfToken,
      },
    })
      .then(response => (response.ok ? response.json() : null))
      .then(data => {
        busy = false;
        if (!data || !Array.isArray(data.interfaces)) return;

        updateRateValues(data.interfaces);

        const next = liveSignature(data);
        if (next === signature) return;
        signature = next;

        const scroll = window.scrollY;
        renderTreeView(buildTree(data));
        window.scrollTo(0, scroll);
      })
      .catch(() => {
        busy = false;
      });
  };

  setInterval(refresh, 2000);
}

function addStatisticsDetails(obj, iface, intl) {
  if (iface.stats === undefined) return;

  const stats = {
    text: "Statistics",
    icon: "fa fa-chart-line fa-fw",
    expanded: true,
    nodes: [],
  };

  const rateNode = (direction, label, icon, rate) => ({
    text: `${label}: <span class="iface-rate" data-interface="${utils.escapeHtml(iface.name)}" data-direction="${direction}">${formatRate(rate)}</span>`,
    icon,
  });

  if (iface.stats.rx_rate !== undefined) {
    stats.nodes.push(rateNode("rx", "RX rate", "fa fa-download fa-fw", iface.stats.rx_rate));
  }

  if (iface.stats.tx_rate !== undefined) {
    stats.nodes.push(rateNode("tx", "TX rate", "fa fa-upload fa-fw", iface.stats.tx_rate));
  }

  if (iface.stats.rx_bytes !== undefined) {
    stats.nodes.push({
      text: `RX bytes: ${intl.format(iface.stats.rx_bytes.value)} ${iface.stats.rx_bytes.unit}`,
      icon: "fa fa-download fa-fw",
    });
  }

  if (iface.stats.tx_bytes !== undefined) {
    stats.nodes.push({
      text: `TX bytes: ${intl.format(iface.stats.tx_bytes.value)} ${iface.stats.tx_bytes.unit}`,
      icon: "fa fa-upload fa-fw",
    });
  }

  if (iface.stats.rx_packets !== undefined) {
    stats.nodes.push({
      text: `RX packets: ${intl.format(iface.stats.rx_packets)}`,
      icon: "fa fa-download fa-fw",
    });
  }

  if (iface.stats.rx_errors !== undefined && iface.stats.rx_packets) {
    const rxErrorPercentage = ((iface.stats.rx_errors / iface.stats.rx_packets) * 100).toFixed(1);
    stats.nodes.push({
      text: `RX errors: ${intl.format(iface.stats.rx_errors)} (${rxErrorPercentage}%)`,
      icon: "fa fa-download fa-fw",
    });
  }

  if (iface.stats.rx_dropped !== undefined && iface.stats.rx_packets) {
    const rxDropped = iface.stats.rx_dropped;
    const rxPackets = iface.stats.rx_packets;
    const rxDroppedPercentage = ((rxDropped / rxPackets) * 100).toFixed(1);
    stats.nodes.push({
      text: `RX dropped: ${intl.format(rxDropped)} (${rxDroppedPercentage}%)`,
      icon: "fa fa-download fa-fw",
    });
  }

  if (iface.stats.tx_packets !== undefined) {
    stats.nodes.push({
      text: `TX packets: ${intl.format(iface.stats.tx_packets)}`,
      icon: "fa fa-upload fa-fw",
    });
  }

  if (iface.stats.tx_errors !== undefined && iface.stats.tx_packets) {
    const txErrorPercentage = ((iface.stats.tx_errors / iface.stats.tx_packets) * 100).toFixed(1);
    stats.nodes.push({
      text: `TX errors: ${intl.format(iface.stats.tx_errors)} (${txErrorPercentage}%)`,
      icon: "fa fa-upload fa-fw",
    });
  }

  if (iface.stats.tx_dropped !== undefined && iface.stats.tx_packets) {
    const txDropped = iface.stats.tx_dropped;
    const txPackets = iface.stats.tx_packets;
    const txDroppedPercentage = ((txDropped / txPackets) * 100).toFixed(1);
    stats.nodes.push({
      text: `TX dropped: ${intl.format(txDropped)} (${txDroppedPercentage}%)`,
      icon: "fa fa-upload fa-fw",
    });
  }

  if (iface.stats.multicast !== undefined) {
    stats.nodes.push({
      text: `Multicast: ${intl.format(iface.stats.multicast)}`,
      icon: "fa fa-broadcast-tower fa-fw",
    });
  }

  if (iface.stats.collisions !== undefined) {
    stats.nodes.push({
      text: `Collisions: ${intl.format(iface.stats.collisions)}`,
      icon: "fa fa-exchange-alt fa-fw",
    });
  }

  obj.nodes.push(stats);
}

function addFurtherDetails(obj, iface, intl) {
  const furtherDetails = {
    text: "Further details",
    icon: "fa fa-info-circle fa-fw",
    expanded: false,
    nodes: [],
  };

  const carrierStatus = iface.carrier
    ? '<span class="text-green">Connected</span>'
    : '<span class="text-red">Disconnected</span>';

  furtherDetails.nodes.push(
    {
      text: `Carrier: ${carrierStatus}`,
      icon: "fa fa-link fa-fw",
    },
    {
      text: `State: ${utils.escapeHtml(iface.state.toUpperCase())}`,
      icon: "fa fa-server fa-fw",
    }
  );

  if (iface.parent_dev_name !== undefined) {
    const extra =
      iface.parent_dev_bus_name !== undefined
        ? ` @ ${utils.escapeHtml(iface.parent_dev_bus_name)}`
        : "";

    furtherDetails.nodes.push({
      text: `Parent device: <code>${utils.escapeHtml(iface.parent_dev_name)}${extra}</code>`,
      icon: "fa fa-network-wired fa-fw",
    });
  }

  if (iface.carrier_changes !== undefined) {
    furtherDetails.nodes.push({
      text: `Carrier changes: ${intl.format(iface.carrier_changes)}`,
      icon: "fa fa-exchange-alt fa-fw",
    });
  }

  if (iface.broadcast) {
    furtherDetails.nodes.push({
      text: `Broadcast: <code>${utils.escapeHtml(iface.broadcast)}</code>`,
      icon: "fa fa-broadcast-tower fa-fw",
    });
  }

  if (iface.mtu) {
    let extra = "";
    if (iface.min_mtu !== undefined && iface.max_mtu !== undefined) {
      const minMtu = intl.format(iface.min_mtu);
      const maxMtu = intl.format(iface.max_mtu);
      extra += ` (min: ${minMtu} bytes, max: ${maxMtu} bytes)`;
    }

    furtherDetails.nodes.push({
      text: `MTU: ${intl.format(iface.mtu)} bytes${extra}`,
      icon: "fa fa-arrows-alt-h fa-fw",
    });
  }

  if (iface.txqlen) {
    furtherDetails.nodes.push({
      text: `TX queue length: ${intl.format(iface.txqlen)}`,
      icon: "fa fa-file-upload fa-fw",
    });
  }

  if (iface.promiscuity !== undefined) {
    furtherDetails.nodes.push({
      text: `Promiscuity mode: ${iface.promiscuity ? "Yes" : "No"}`,
      icon: "fa fa-eye fa-fw",
    });
  }

  if (iface.qdisc !== undefined) {
    furtherDetails.nodes.push({
      text: `Scheduler: ${utils.escapeHtml(iface.qdisc)}`,
      icon: "fa fa-network-wired fa-fw",
    });
  }

  if (furtherDetails.nodes.length > 0) {
    obj.nodes.push(furtherDetails);
  }
}

function sortInterfaces(interfaces, masterInterfaces) {
  // Sort interfaces based on masterInterfaces. If an item is found in
  // masterInterfaces, it should be placed after the master interface
  const ifaces = Object.keys(interfaces);
  const interfaceList = Object.keys(masterInterfaces);

  // Add slave interfaces next to master interfaces
  for (const master of interfaceList) {
    if (master in masterInterfaces) {
      for (const slave of masterInterfaces[master]) {
        ifaces.splice(ifaces.indexOf(slave), 1);
        interfaceList.splice(interfaceList.indexOf(master) + 1, 0, slave);
      }
    }
  }

  // Add interfaces that are not slaves at the top of the list (in reverse order)
  for (const iface of ifaces.toReversed()) {
    if (!interfaceList.includes(iface)) {
      interfaceList.unshift(iface);
    }
  }

  return interfaceList;
}

function hideSpinner() {
  const spinner = document.getElementById("spinner");
  if (!spinner) return;

  spinner.classList.add("d-none");
  spinner.style.display = "none";
  // Font Awesome replaces the <i> with an <svg>, which can drop the class
  // again; hiding the wrapper keeps the spinner gone.
  if (spinner.parentElement !== null) spinner.parentElement.style.display = "none";
}

function renderTreeView(json) {
  // bstreeview does not replace an existing tree, so rebuild the container
  // before initialising it again.
  const current = document.getElementById("tree");
  if (current !== null) {
    const fresh = document.createElement("div");
    fresh.id = "tree";
    current.replaceWith(fresh);
  }

  $("#tree").bstreeview({
    data: json,
    expandIcon: "fa fa-angle-down fa-fw",
    collapseIcon: "fa fa-angle-right fa-fw",
    parentsMarginLeft: "0",
    indent: 2.5,
  });
  hideSpinner();
}
