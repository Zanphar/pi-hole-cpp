// The Hotspot area (zanhole-hotspot.exe): the card saves the settings that
// component reads, applies them in the signed-in user's session, and reports
// what Windows is doing. A new password is encrypted by the service; a blank
// field keeps the saved one, and the saved password is never sent back.
function hotspotStateLabel(data) {
  if (!data.supported) {
    return '<span class="label label-default">Not available here</span>';
  }
  if (!data.installed) {
    return '<span class="label label-default">Not installed</span>';
  }
  switch (data.state) {
    case "on":
      return '<span class="label label-success">Running</span>';
    case "starting":
      return '<span class="label label-warning">Starting</span>';
    case "off":
      return '<span class="label label-default">Stopped</span>';
    default:
      return '<span class="label label-default">Unknown</span>';
  }
}

// What the card should add when the state alone would be misleading: a
// component that is missing, a password this account cannot read, or a hotspot
// that Windows is not broadcasting although it is set to run.
function hotspotNote(data) {
  if (!data.supported) return "The hotspot is part of the Windows build of Zan-hole.";
  if (!data.installed) {
    return "zanhole-hotspot.exe is not installed beside Zan-hole; reinstall to add the component.";
  }
  // A component that could not be asked says more than a missing setting does.
  if (data.error) return data.error;
  if (!data.configured) {
    return "Enter a network name and password here to set up the hotspot.";
  }
  if (!data.password_set) {
    return "The saved password cannot be read on this machine; enter a new one here.";
  }
  if (data.no_network) return "Windows has no connection it could share right now.";
  if (data.requested === "on" && data.state !== "on") {
    return "The hotspot is set to run, but Windows is not broadcasting it.";
  }
  return "";
}

// The share source and adapter choices come from Windows.  Keep a saved value
// visible even when that connection is currently away, so Apply does not
// silently change the choice.
function fillHotspotSelect(selector, items, selected, placeholder, currentSuffix) {
  const $select = $(selector);
  $select.empty().append($("<option>").val("").text(placeholder));
  let found = false;
  (items || []).forEach(function (item) {
    if (!item || !item.id) return;
    let label = item.name || item.id;
    if (currentSuffix && item.current) label += currentSuffix;
    $select.append($("<option>").val(item.id).text(label));
    if (item.id === selected) found = true;
  });
  if (selected && !found) {
    $select.append($("<option>").val(selected).text("Unavailable (" + selected + ")"));
  }
  $select.val(selected || "");
}

function updateHotspot() {
  return $.ajax({ url: "/api/diagnostics/hotspot", method: "GET", dataType: "json" })
    .done(function (data) {
      $("#hotspot-state").html(hotspotStateLabel(data));
      $("#hotspot-ssid").val(data.ssid || "");
      $("#hotspot-security").val(data.security || "wpa2");
      $("#hotspot-band").val(data.band || "auto");
      $("#hotspot-autostart").prop("checked", !!data.autostart);
      // The stored password is never returned, so the field always starts blank.
      $("#hotspot-password")
        .val("")
        .attr(
          "placeholder",
          data.password_set ? "Leave blank to keep the saved password" : "Enter a password"
        );
      const editable = !!data.installed;
      fillHotspotSelect(
        "#hotspot-source",
        data.sources,
        data.source,
        "Automatic (Windows default)",
        " (current)"
      );
      fillHotspotSelect(
        "#hotspot-adapter",
        data.adapters,
        data.adapter,
        "Automatic"
      );
      $("#hotspot-auto-off").val(data.auto_off || "keep");
      $("#hotspot-performance").val(data.performance || "default");
      $(
        "#hotspot-ssid, #hotspot-password, #hotspot-security, #hotspot-band, #hotspot-autostart, " +
          "#hotspot-source, #hotspot-adapter, #hotspot-auto-off, #hotspot-performance"
      ).prop("disabled", !editable);
      $("#hotspot-save, #hotspot-apply, #hotspot-start, #hotspot-stop, #hotspot-restart")
        .prop("disabled", !editable);

      const live = [];
      if (data.live_ssid) live.push("name " + data.live_ssid);
      if (data.live_band) live.push("band " + data.live_band + " GHz");
      if (data.live_auth) live.push(data.live_auth.toUpperCase());
      if (data.source_name) live.push("sharing " + data.source_name);
      if (data.adapter_name) live.push("adapter " + data.adapter_name);
      $("#hotspot-live").text(live.length ? live.join(" · ") : "-");

      let devices = "";
      if (data.state === "on") {
        devices =
          data.max_clients > 0
            ? data.clients + " of " + data.max_clients + " devices connected"
            : data.clients + " devices connected";
      }
      if (data.client_list && data.client_list.length) {
        const details = data.client_list.map(function (client) {
          const hosts =
            client.hosts && client.hosts.length ? " (" + client.hosts.join(", ") + ")" : "";
          return client.mac + hosts;
        });
        devices += (devices ? ": " : "") + details.join("; ");
      }
      $("#hotspot-clients").text(devices || "-");
      $("#hotspot-note").text(hotspotNote(data));
    })
    .fail(function (data) {
      apiFailure(data);
    });
}

$(function () {
  // Apply sends the same values with apply:true, so the field edits are saved
  // first and the service then restarts the hotspot in the signed-in user's
  // session.
  const saveHotspot = function (apply) {
    const button = apply ? $("#hotspot-apply") : $("#hotspot-save");
    if (button.prop("disabled")) return;
    const password = $("#hotspot-password").val();
    if (password && (password.length < 8 || password.length > 63)) {
      $("#hotspot-saved")
        .removeClass("text-success")
        .addClass("text-danger")
        .text("The password must be between 8 and 63 characters.");
      return;
    }
    $(
      "#hotspot-save, #hotspot-apply, #hotspot-start, #hotspot-stop, #hotspot-restart"
    ).prop("disabled", true);
    button.find("i, svg").addClass("fa-spin");
    $("#hotspot-saved")
      .removeClass("text-danger text-success")
      .text(apply ? "Applying the settings…" : "");
    const payload = {
      ssid: $("#hotspot-ssid").val(),
      security: $("#hotspot-security").val(),
      band: $("#hotspot-band").val(),
      autostart: $("#hotspot-autostart").prop("checked"),
      source: $("#hotspot-source").val(),
      adapter: $("#hotspot-adapter").val(),
      auto_off: $("#hotspot-auto-off").val(),
      performance: $("#hotspot-performance").val(),
      apply: apply,
    };
    // An empty field means "keep the saved password"; do not send it at all.
    if (password) payload.password = password;
    $.ajax({
      url: "/api/hotspot/config",
      method: "POST",
      contentType: "application/json",
      dataType: "json",
      data: JSON.stringify(payload),
    })
      .done(function (data) {
        const message = data.message || (apply ? "Applied." : "Saved.");
        // A successful apply can still carry a warning, such as Windows
        // refusing to store its own copy of the settings.
        const note = data.apply_warning ? " " + data.apply_warning + "." : "";
        $("#hotspot-saved")
          .text(message + note)
          .toggleClass("text-danger", !!data.apply_error)
          .toggleClass("text-success", apply && !data.apply_error);
      })
      .fail(function (data) {
        const message =
          data.responseJSON && data.responseJSON.error && data.responseJSON.error.message;
        $("#hotspot-saved")
          .addClass("text-danger")
          .text(message || "The hotspot settings could not be saved.");
        apiFailure(data);
      })
      .always(function () {
        button.find("i, svg").removeClass("fa-spin");
        // Read the report again so the state and the settings come from one
        // answer instead of from what was typed. It also re-enables the
        // buttons once the component reports that it is installed.
        updateHotspot();
      });
  };
  $("#hotspot-save").on("click", function () {
    saveHotspot(false);
  });
  $("#hotspot-apply").on("click", function () {
    saveHotspot(true);
  });

  // Start, Stop and Restart act on the saved settings.  Start is a no-op when
  // the hotspot is already running; Restart is the explicit stop-and-start.
  const controlHotspot = function (action, button) {
    if (button.prop("disabled")) return;
    $(
      "#hotspot-save, #hotspot-apply, #hotspot-start, #hotspot-stop, #hotspot-restart"
    ).prop("disabled", true);
    button.find("i, svg").addClass("fa-spin");
    $("#hotspot-saved")
      .removeClass("text-danger text-success")
      .text(action === "stop" ? "Stopping…" : action === "restart" ? "Restarting…" : "Starting…");
    $.ajax({
      url: "/api/hotspot/control",
      method: "POST",
      contentType: "application/json",
      dataType: "json",
      data: JSON.stringify({ action: action }),
    })
      .done(function (data) {
        const note = data.apply_warning ? " " + data.apply_warning + "." : "";
        $("#hotspot-saved").removeClass("text-danger").addClass("text-success");
        $("#hotspot-saved").text((data.message || "Done.") + note);
      })
      .fail(function (data) {
        const message =
          data.responseJSON && data.responseJSON.error && data.responseJSON.error.message;
        $("#hotspot-saved")
          .removeClass("text-success")
          .addClass("text-danger")
          .text(message || "The hotspot did not answer.");
        apiFailure(data);
      })
      .always(function () {
        button.find("i, svg").removeClass("fa-spin");
        updateHotspot();
      });
  };
  $("#hotspot-start").on("click", function () {
    controlHotspot("start", $(this));
  });
  $("#hotspot-stop").on("click", function () {
    controlHotspot("stop", $(this));
  });
  $("#hotspot-restart").on("click", function () {
    controlHotspot("restart", $(this));
  });

  $("#hotspot-refresh").on("click", function () {
    const button = $(this);
    if (button.prop("disabled")) return;
    button.prop("disabled", true).find("i, svg").addClass("fa-spin");
    updateHotspot().always(function () {
      button.prop("disabled", false).find("i, svg").removeClass("fa-spin");
    });
  });

  updateHotspot();
});
