/* Zan-hole: A black hole for Internet advertisements
 *  (c) 2026 Pi-hole, LLC (https://pi-hole.net)
 *  Network-wide ad blocking via your own hardware.
 *
 *  This file is copyright under the latest version of the EUPL.
 *  Please see LICENSE file for your rights under this license. */

"use strict";

// The adapters of this computer have to ask Zan-hole, otherwise queries from
// here never reach the blocklists. This lists the adapters that do not and
// offers the same fix as `zanhole dns --fix` for the ones Windows lets us
// change. The server decides both: a page cannot name a command to run.
//
// The panel appears on the dashboard and under Settings -> DNS, so both pages
// carry the same element ids and include this file.

function renderDnsCheck(data) {
  const adapters = data && Array.isArray(data.adapters) ? data.adapters : [];
  const problems = adapters.filter(entry => entry.problem && entry.problem !== "");
  // The panel exists to report adapters that need attention, so a computer
  // with none gets no box at all. It starts hidden in the page and appears
  // here only when the check found something.
  $("#dns-check").toggle(problems.length > 0);
  // The DNS servers belong to Windows, so a Zan-hole that does not run as
  // Administrator cannot change them. Say that before offering a button, not
  // only when the fix comes back refused.
  const elevated = !data || data.elevated !== false;
  const list = $("#dns-check-problems").empty();

  for (const entry of problems) {
    const servers = Array.isArray(entry.servers) ? entry.servers : [];
    const item = $("<li></li>").addClass("dns-check-problem");
    item.append(
      $("<span></span>").text(
        `${entry.name}: ${servers.length > 0 ? servers.join(", ") : "no DNS server"}`
      )
    );
    item.append($("<span></span>").addClass("text-muted").text(` - ${entry.problem}`));
    if (entry.fixable === true && elevated) {
      item.append(
        $("<span></span>")
          .addClass("dns-check-action")
          .append(
            $('<button type="button" class="btn btn-xs btn-primary"></button>')
              .addClass("dns-check-fix")
              .attr("data-adapter", entry.name)
              .text("Fix")
          )
      );
    }

    list.append(item);
  }

  // Adapters without any resolver are not a problem (DHCP, the router or
  // another adapter decides), but they should not look like a Zan-hole client.
  const noDns = adapters.filter(entry => entry.status === "NO DNS").map(entry => entry.name);
  $("#dns-check-no-dns").text(
    noDns.length > 0 ? `Adapters without a DNS server of their own: ${noDns.join(", ")}.` : ""
  );

  const fixable = Number(data && data.fixable) || 0;
  // Fix All is only worth a button when there is something it can change: an
  // elevated Zan-hole and at least one adapter Windows lets us correct.
  $("#dns-check-fix-all").toggle(elevated && fixable > 0);
  if (problems.length === 0) {
    $("#dns-check-summary").text("No adapter sends its queries past Zan-hole.");
  } else if (!elevated) {
    $("#dns-check-summary").text(
      `${problems.length} adapter${problems.length === 1 ? "" : "s"} need attention, ` +
        "and fixing them needs an elevated Zan-hole."
    );
  } else {
    $("#dns-check-summary").text(
      `${problems.length} adapter${problems.length === 1 ? "" : "s"} need attention` +
        (fixable > 0 ? `, ${fixable} can be fixed here.` : ", none of them can be fixed here.")
    );
  }

  setDnsCheckNotice(
    !elevated && problems.length > 0
      ? "Changing an adapter's DNS servers needs an elevated Zan-hole. Restart Zan-hole " +
          "as Administrator to change these here."
      : ""
  );
}

// The panel's outcome line. It is separate from the summary because the
// summary describes the adapters as they are now, while this says what the
// last fix did, and a colour is easier to read than either alone.
function setDnsCheckResult(message, isError) {
  $("#dns-check-result")
    .toggleClass("text-success", isError !== true)
    .toggleClass("text-danger", isError === true)
    .text(message || "");
}

// A state of this Zan-hole, not the outcome of an action, so it is shown before
// anything is clicked and uses the warning colour instead of the error one.
function setDnsCheckNotice(message) {
  $("#dns-check-result")
    .removeClass("text-success text-danger")
    .toggleClass("text-warning", Boolean(message))
    .text(message || "");
}

function loadDnsCheck() {
  setDnsCheckResult("");
  $.getJSON(document.body.dataset.apiurl + "/dns/check")
    .done(renderDnsCheck)
    .fail(() => $("#dns-check-summary").text("The DNS check could not be run."));
}

function runDnsFix(adapter, button) {
  button.prop("disabled", true).text("Fixing...");
  setDnsCheckResult("");
  $.ajax({
    url: document.body.dataset.apiurl + "/dns/fix",
    type: "POST",
    contentType: "application/json",
    data: JSON.stringify({ adapter }),
  })
    .done(data => {
      // The response carries a fresh check, so the list shows what is left
      // instead of assuming the command worked.
      renderDnsCheck(data && data.check ? data.check : {});
      const applied = data && Array.isArray(data.applied) ? data.applied : [];
      const failed = applied.find(entry => entry.ok !== true);
      if (failed && failed.error) {
        setDnsCheckResult(`The fix failed: ${failed.error}`, true);
        return;
      }

      // A refreshed list cannot say whether the fix worked: an adapter that was
      // never a problem looks just like one this click just resolved. The
      // server names the adapter it changed and whether it still bypasses
      // Zan-hole, so confirm that outright instead of inferring it.
      const name = data && typeof data.adapter === "string" ? data.adapter : "";
      if (name !== "" && data.resolved === true && Number(data.failures) === 0) {
        setDnsCheckResult(`Fixed: ${name} now sends its DNS queries to Zan-hole.`);
      }
    })
    .fail(xhr => {
      button.prop("disabled", false).text("Fix");
      const error = xhr.responseJSON && xhr.responseJSON.error ? xhr.responseJSON.error : null;
      $("#dns-check-summary").text(
        error && error.message ? error.message : "The fix could not be applied."
      );
    });
}

// The same fix for every adapter that needs one, in the order the check listed
// them. One request, so the page never ends up with some adapters changed and
// no record of which.
function runDnsFixAll(button) {
  button.prop("disabled", true).text("Fixing...");
  setDnsCheckResult("");
  $.ajax({
    url: document.body.dataset.apiurl + "/dns/fix",
    type: "POST",
    contentType: "application/json",
    data: JSON.stringify({ all: true }),
  })
    .done(data => {
      renderDnsCheck(data && data.check ? data.check : {});
      const applied = data && Array.isArray(data.applied) ? data.applied : [];
      const failed = applied.find(entry => entry.ok !== true);
      if (failed && failed.error) {
        setDnsCheckResult(`The fix failed: ${failed.error}`, true);
        return;
      }

      // As with a single fix, the server names what it changed instead of the
      // page guessing from a list that no longer shows the repair.
      const names = data && Array.isArray(data.adapters) ? data.adapters : [];
      if (names.length > 0) {
        setDnsCheckResult(
          `Fixed: ${names.join(", ")} now ${
            names.length === 1 ? "sends its DNS queries" : "send their DNS queries"
          } to Zan-hole.`
        );
      } else {
        setDnsCheckResult("No adapter needed a change.");
      }
    })
    .fail(xhr => {
      const error = xhr.responseJSON && xhr.responseJSON.error ? xhr.responseJSON.error : null;
      setDnsCheckResult(
        error && error.message ? error.message : "The fix could not be applied.",
        true
      );
    })
    .always(() => button.prop("disabled", false).text("Fix All"));
}

// Wires a page's copy of the panel: the dashboard and Settings -> DNS both
// have one, and a page without it costs nothing.
// eslint-disable-next-line no-unused-vars -- called by index.js and settings-dns.js
function initDnsCheck() {
  if ($("#dns-check-problems").length === 0) return;

  $("#dns-check-refresh").on("click", loadDnsCheck);
  $("#dns-check-fix-all").on("click", function () {
    runDnsFixAll($(this));
  });
  $("#dns-check-problems").on("click", ".dns-check-fix", function () {
    runDnsFix($(this).attr("data-adapter"), $(this));
  });
  loadDnsCheck();
}
