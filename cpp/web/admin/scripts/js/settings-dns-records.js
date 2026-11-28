/* Zan-hole: A black hole for Internet advertisements
 *  (c) 2023 Pi-hole, LLC (https://pi-hole.net)
 *  Network-wide ad blocking via your own hardware.
 *
 *  This file is copyright under the latest version of the EUPL.
 *  Precord see LICENSE file for your rights under this license. */

/* global utils: false, apiFailure:false, setConfigValues: false */

"use strict";

function hostsDomain(data) {
  // Split record in format IP NAME1 [NAME2 [NAME3 [NAME...]]]
  // We split both on spaces and tabs to support both formats
  // Also, we remove any comments after the name(s)
  const name = data
    .split(/[\t ]+/u)
    .slice(1)
    .join(" ")
    .split("#")[0]
    .trim();
  return utils.escapeHtml(name);
}

function hostsIP(data) {
  // Split record in format IP NAME1 [NAME2 [NAME3 [NAME...]]]
  // We split both on spaces and tabs to support both formats
  const ip = data.split(/[\t ]+/u)[0].trim();
  return utils.escapeHtml(ip);
}

function CNAMEdomain(data) {
  // Split record in format <cname>,<target>[,<TTL>]
  const CNAMEarr = data.split(",");
  return utils.escapeHtml(CNAMEarr[0].trim());
}

function CNAMEtarget(data) {
  // Split record in format <cname>,<target>[,<TTL>]
  const CNAMEarr = data.split(",");
  return utils.escapeHtml(CNAMEarr[1].trim());
}

function CNAMEttl(data) {
  // Split record in format <cname>,<target>[,<TTL>]
  const CNAMEarr = data.split(",");
  return CNAMEarr.length > 2 ? utils.escapeHtml(CNAMEarr[2]) : "-";
}

// A local DNS record only answers when its first field is an IP address, so a
// mistyped address is caught here instead of being stored as a record that is
// listed in the table but can never resolve.
function isHostAddress(value) {
  const parts = value.split(".");
  if (parts.length === 4) {
    return parts.every(part => /^\d{1,3}$/u.test(part) && Number(part) <= 255);
  }
  return value.includes(":") && /^[\dA-Fa-f:.]+$/u.test(value);
}

function populateDataTable(endpoint) {
  let columns = "";
  if (endpoint === "hosts") {
    columns = [
      { data: null, render: hostsDomain },
      { data: null, type: "ip-address", render: hostsIP },
      { data: null, width: "22px", orderable: false },
    ];
  } else {
    columns = [
      { data: null, render: CNAMEdomain },
      { data: null, render: CNAMEtarget },
      { data: null, width: "40px", render: CNAMEttl },
      { data: null, width: "22px", orderable: false },
    ];
  }

  const setByEnv = false;
  $.ajax({
    url: document.body.dataset.apiurl + "/config/dns/" + endpoint + "?detailed=true",
  }).done(data => {
    // Set the title icons if needed
    setConfigValues("dns", "dns", data.config.dns);

    // disable input fields if set by env var
    if (data.config.dns[endpoint].flags.env_var) {
      $(`.${endpoint}`).prop("disabled", true);
    }
  });

  $(`#${endpoint}-Table`).DataTable({
    ajax: {
      url: document.body.dataset.apiurl + "/config/dns/" + endpoint,
      type: "GET",
      dataSrc: `config.dns.${endpoint}`,
    },
    autoWidth: false,
    columns,
    columnDefs: [
      {
        targets: "_all",
        render: $.fn.dataTable.render.text(),
      },
    ],
    drawCallback() {
      $(`button[id^="delete${endpoint}"]`).on("click", deleteRecord);
      $(`button[id^="edit${endpoint}"]`).on("click", editRecord);

      // Remove visible dropdown to prevent orphaning
      $("body > .bootstrap-select.dropdown").remove();
    },
    rowCallback(row, data) {
      $(row).attr("data-id", data);

      const cell = $(`td:eq(${endpoint === "hosts" ? 2 : 3})`, row);
      cell.empty();

      // The address and the domain of a local record can be corrected in place
      if (endpoint === "hosts") {
        const edit = document.createElement("button");
        edit.id = `edithosts${utils.hexEncode(data)}`;
        edit.classList.add("btn", "btn-default", "btn-xs");
        edit.dataset.type = endpoint;
        edit.dataset.tag = data;
        edit.disabled = setByEnv;
        edit.title = "Edit this record";
        const editIcon = document.createElement("span");
        editIcon.classList.add("far", "fa-pen-to-square");
        edit.append(editIcon);
        cell.append(edit, " ");
      }

      // Create delete button
      const button = document.createElement("button");

      // Set button ID and add CSS classes
      button.id = `delete${endpoint}${utils.hexEncode(data)}`;
      button.classList.add("btn", "btn-danger", "btn-xs");

      // Set data-* attributes
      button.dataset.type = endpoint;
      button.dataset.tag = data;

      // Disable the button if set by environment variables
      button.disabled = setByEnv;

      // Add a trash icon to the button
      const iconSpan = document.createElement("span");
      iconSpan.classList.add("far", "fa-trash-alt");
      button.append(iconSpan);

      // Add the button to the table row
      cell.append(button);
    },
    dom:
      "<'row'<'col-sm-5'l><'col-sm-7'f>>" +
      "<'row'<'col-sm-12'p>>" +
      "<'row'<'col-sm-12'<'table-responsive'tr>>>" +
      "<'row'<'col-sm-12'p>>" +
      "<'row'<'col-sm-12'i>>",
    lengthMenu: [
      [10, 25, 50, 100, -1],
      [10, 25, 50, 100, "All"],
    ],
    language: {
      emptyTable() {
        return endpoint === "hosts"
          ? "No local DNS records defined."
          : "No local CNAME records defined.";
      },
    },
    stateSave: true,
    stateDuration: 0,
    processing: true,
    stateSaveCallback(settings, data) {
      utils.stateSaveCallback(`${endpoint}-records-table`, data);
    },
    stateLoadCallback() {
      const data = utils.stateLoadCallback(`${endpoint}-records-table`);
      // Return if not available
      if (data === null) {
        return null;
      }

      // Apply loaded state to table
      return data;
    },
  });
}

function deleteRecord() {
  if ($(this).attr("data-type") === "hosts") delHosts($(this).attr("data-tag"));
  else delCNAME($(this).attr("data-tag"));
}

function editRecord() {
  if ($(this).attr("data-type") !== "hosts") return;
  editHosts($(this).closest("tr"), $(this).attr("data-tag"));
}

// Turn a listed record into two inputs with save and cancel buttons. Nothing is
// written until save is pressed, and the edited record is stored before the old
// one is removed, so a failed write cannot lose the entry.
function editHosts(row, record) {
  const table = $("#hosts-Table").DataTable();
  const fields = record.split(/[\t ]+/u).filter(Boolean);
  const cells = row.find("td");

  const names = document.createElement("input");
  names.type = "text";
  names.className = "form-control input-sm edit-host-names";
  names.value = fields.slice(1).join(" ");
  names.placeholder = "Domain";
  names.autocomplete = "off";
  names.spellcheck = false;

  const ip = document.createElement("input");
  ip.type = "text";
  ip.className = "form-control input-sm edit-host-ip";
  ip.value = fields[0] || "";
  ip.placeholder = "Associated IP";
  ip.autocomplete = "off";
  ip.spellcheck = false;

  const save = $(
    '<button type="button" class="btn btn-success btn-xs edit-save" title="Save">' +
      '<span class="fas fa-check"></span></button>'
  );
  const cancel = $(
    '<button type="button" class="btn btn-default btn-xs edit-cancel" title="Cancel">' +
      '<span class="fas fa-times"></span></button>'
  );

  cells.eq(0).empty().append(names);
  cells.eq(1).empty().append(ip);
  cells.eq(2).empty().append(save, " ", cancel);
  names.focus();

  const stop = () => table.ajax.reload(null, false);
  cancel.on("click", stop);

  const submit = () => {
    const newIp = ip.value.trim();
    const newNames = names.value.trim().replace(/[\t ]+/gu, " ");
    if (newIp.length === 0 || newNames.length === 0) {
      utils.showAlert("warning", "", "Nothing saved", "Enter both an IP address and a domain");
      return;
    }
    if (!isHostAddress(newIp)) {
      utils.showAlert("warning", "", "Nothing saved", "Enter a valid IPv4 or IPv6 address");
      return;
    }

    const updated = newIp + " " + newNames;
    if (updated === record) {
      stop();
      return;
    }

    const url = document.body.dataset.apiurl + "/config/dns/hosts/";
    utils.disableAll();
    utils.showAlert("info", "", "Saving DNS record...", updated);
    $.ajax({
      url: url + encodeURIComponent(updated),
      method: "PUT",
    })
      .done(() => {
        $.ajax({
          url: url + encodeURIComponent(record),
          method: "DELETE",
        })
          .done(() => {
            utils.enableAll();
            utils.showAlert(
              "success",
              "fas fa-pen-to-square",
              "Successfully edited DNS record",
              updated
            );
            stop();
          })
          .fail((data, exception) => {
            utils.enableAll();
            apiFailure(data);
            utils.showAlert(
              "error",
              "",
              "The edited record was saved but the old one could not be removed",
              data.responseText
            );
            console.log(exception); // eslint-disable-line no-console
            stop();
          });
      })
      .fail((data, exception) => {
        utils.enableAll();
        apiFailure(data);
        utils.showAlert("error", "", "Error while editing DNS record", data.responseText);
        console.log(exception); // eslint-disable-line no-console
        stop();
      });
  };

  save.on("click", submit);
  for (const input of [names, ip]) {
    input.addEventListener("keydown", event => {
      if (event.key === "Enter") submit();
      if (event.key === "Escape") stop();
    });
  }
}

function delHosts(elem) {
  utils.disableAll();
  utils.showAlert("info", "", "Deleting DNS record...", elem);
  const url = document.body.dataset.apiurl + "/config/dns/hosts/" + encodeURIComponent(elem);

  $.ajax({
    url,
    method: "DELETE",
  })
    .done(() => {
      utils.enableAll();
      utils.showAlert("success", "fas fa-trash-alt", "Successfully deleted DNS record", elem);
      $("#hosts-Table").DataTable().ajax.reload(null, false);
    })
    .fail((data, exception) => {
      utils.enableAll();
      apiFailure(data);
      utils.showAlert(
        "error",
        "",
        "Error while deleting DNS record: <code>" + elem + "</code>",
        data.responseText
      );
      console.log(exception); // eslint-disable-line no-console
    });
}

function delCNAME(elem) {
  utils.disableAll();
  utils.showAlert("info", "", "Deleting local CNAME record...", elem);
  const url = document.body.dataset.apiurl + "/config/dns/cnameRecords/" + encodeURIComponent(elem);

  $.ajax({
    url,
    method: "DELETE",
  })
    .done(() => {
      utils.enableAll();
      utils.showAlert(
        "success",
        "fas fa-trash-alt",
        "Successfully deleted local CNAME record",
        elem
      );
      // Show loading overlay
      utils.loadingOverlay(true);
      $("#cnameRecords-Table").DataTable().ajax.reload(null, false);
    })
    .fail((data, exception) => {
      utils.enableAll();
      apiFailure(data);
      utils.showAlert(
        "error",
        "",
        "Error while deleting CNAME record: <code>" + elem + "</code>",
        data.responseText
      );
      console.log(exception); // eslint-disable-line no-console
    });
}

$(() => {
  // A table that cannot be created must not take the add and delete buttons
  // with it: they are bound below and only the affected table stays empty
  for (const endpoint of ["hosts", "cnameRecords"]) {
    try {
      populateDataTable(endpoint);
    } catch (error) {
      console.error(error); // eslint-disable-line no-console
      utils.showAlert(
        "error",
        "",
        "Could not set up the local DNS records table",
        String(error)
      );
    }
  }

  $("#btnAdd-host").on("click", () => {
    const ip = $("#Hip").val().trim();
    const domain = $("#Hdomain").val().trim();
    if (ip.length === 0 || domain.length === 0) {
      utils.showAlert("warning", "", "Nothing added", "Enter both an IP address and a domain");
      return;
    }
    if (!isHostAddress(ip)) {
      utils.showAlert("warning", "", "Nothing added", "Enter a valid IPv4 or IPv6 address");
      return;
    }
    utils.disableAll();
    const elem = ip + " " + domain;
    const url = document.body.dataset.apiurl + "/config/dns/hosts/" + encodeURIComponent(elem);
    utils.showAlert("info", "", "Adding DNS record...", elem);
    $.ajax({
      url,
      method: "PUT",
    })
      .done(() => {
        utils.enableAll();
        utils.showAlert("success", "fas fa-plus", "Successfully added DNS record", elem);
        $("#Hdomain").val("");
        $("#Hip").val("");
        $("#hosts-Table").DataTable().ajax.reload(null, false);
      })
      .fail((data, exception) => {
        utils.enableAll();
        apiFailure(data);
        utils.showAlert("error", "", "Error while adding DNS record", data.responseText);
        console.log(exception); // eslint-disable-line no-console
      });
  });

  $("#btnAdd-cname").on("click", () => {
    const alias = $("#Cdomain").val().trim();
    const target = $("#Ctarget").val().trim();
    if (alias.length === 0 || target.length === 0) {
      utils.showAlert(
        "warning",
        "",
        "Nothing added",
        "Enter both a domain and a target domain"
      );
      return;
    }
    utils.disableAll();
    let elem = alias + "," + target;
    const ttlVal = Number.parseInt($("#Cttl").val(), 10);
    // TODO Fix eslint
    // eslint-disable-next-line unicorn/prefer-number-properties
    if (isFinite(ttlVal) && ttlVal >= 0) elem += "," + ttlVal;
    const url =
      document.body.dataset.apiurl + "/config/dns/cnameRecords/" + encodeURIComponent(elem);
    utils.showAlert("info", "", "Adding DNS record...", elem);
    $.ajax({
      url,
      method: "PUT",
    })
      .done(() => {
        utils.enableAll();
        utils.showAlert("success", "fas fa-plus", "Successfully added CNAME record", elem);
        // Show loading overlay
        utils.loadingOverlay(true);
        $("#Cdomain").val("");
        $("#Ctarget").val("");
        $("#cnameRecords-Table").DataTable().ajax.reload(null, false);
      })
      .fail((data, exception) => {
        utils.enableAll();
        apiFailure(data);
        utils.showAlert("error", "", "Error while adding CNAME record", data.responseText);
        console.log(exception); // eslint-disable-line no-console
      });
  });

  // Restart the DNS server without leaving the local DNS settings
  $("#restartdns").confirm({
    text:
      "Are you sure you want to restart your DNS server?<br><br>" +
      "This will clear the DNS cache and may temporarily interrupt your internet connection.",
    title: "Confirmation required",
    confirmButton: "Yes, restart DNS server",
    cancelButton: "No, go back",
    confirmButtonClass: "btn-danger",
    cancelButtonClass: "btn-default",
    dialogClass: "modal-dialog",
    confirm() {
      // Close the dialog right away: utils.disableAll() disables its own
      // confirm button before Bootstrap can handle the data-dismiss click
      $(".confirmation-modal").modal("hide");
      utils.disableAll();
      $.ajax({
        // Absolute like the restart button on the system settings page: this
        // endpoint lives next to the API root, not below a page-relative base
        url: "/api/action/restartdns",
        method: "POST",
      })
        .done(() => {
          utils.enableAll();
          utils.showAlert(
            "success",
            "fas fa-sync",
            "DNS server restarted",
            "The DNS cache was cleared."
          );
        })
        .fail(data => {
          utils.enableAll();
          apiFailure(data);
          utils.showAlert(
            "error",
            "",
            "Error while restarting the DNS server",
            data.responseText
          );
        });
    },
    cancel() {
      // nothing to do
    },
  });

  // Add a small legend below the CNAME table
  $("#cnameRecords-Table").after(
    "<small>* <strong>TTL</strong> in seconds <em>(optional)</em></small>"
  );
});
