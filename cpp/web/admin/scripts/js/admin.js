/* Zan-hole: A black hole for Internet advertisements
 *  (c) 2026 Pi-hole, LLC (https://pi-hole.net)
 *  Network-wide ad blocking via your own hardware.
 *
 *  This file is copyright under the latest version of the EUPL.
 *  Please see LICENSE file for your rights under this license. */

/* global utils:false, apiFailure:false */

"use strict";

// Saving new credentials ends every session on the server, so this page has to
// send the browser back to the login form afterwards.
function backToLogin() {
  globalThis.location.replace(document.body.dataset.webhome + "login");
}

function adminAlert(type, title, message) {
  const icon =
    type === "success"
      ? "fa-solid fa-fw fa-floppy-disk"
      : "fa-solid fa-fw fa-triangle-exclamation";
  utils.showAlert(type, icon, title, message);
}

function saveCredentials(values, successTitle, successMessage) {
  utils.disableAll();
  $.ajax({
    url: document.body.dataset.apiurl + "/config",
    method: "PATCH",
    dataType: "json",
    processData: false,
    contentType: "application/json; charset=utf-8",
    data: JSON.stringify({ config: { webserver: { api: values } } }),
  })
    .done(data => {
      utils.enableAll();
      $("#admin-password").val("");
      $("#admin-password-confirm").val("");
      adminAlert("success", successTitle, successMessage);
      if (data && data.reauth === true) {
        // The change revoked this session as well. Leave the page after the
        // alert had a moment to show why.
        setTimeout(backToLogin, 1500);
      }
    })
    .fail(data => {
      utils.enableAll();
      const error = data.responseJSON?.error?.message;
      adminAlert(
        "error",
        "Could not save the credentials",
        error || "The server rejected the change"
      );
      apiFailure(data);
    });
}

$(() => {
  // Show the username that is in use now
  $.ajax({ url: document.body.dataset.apiurl + "/config" })
    .done(data => {
      const username = data?.config?.webserver?.api?.username;
      $("#admin-username").val(typeof username === "string" ? username : "");
    })
    .fail(data => apiFailure(data));

  $("#username-form").on("submit", event => {
    event.preventDefault();
    const username = $("#admin-username").val().trim();
    if (username !== "" && !/^[A-Za-z0-9._-]{1,64}$/u.test(username)) {
      adminAlert(
        "error",
        "Invalid username",
        "Use up to 64 letters, digits, dots, underscores or hyphens."
      );
      return;
    }
    saveCredentials(
      { username },
      "Username saved",
      username === ""
        ? "The login page will only ask for the password"
        : "Log in as " + username
    );
  });

  $("#password-form").on("submit", event => {
    event.preventDefault();
    const password = $("#admin-password").val();
    if (password.length === 0) {
      adminAlert("error", "No password", "Enter the new password twice.");
      return;
    }
    if (password !== $("#admin-password-confirm").val()) {
      adminAlert("error", "Passwords do not match", "Enter the same password in both fields.");
      return;
    }
    saveCredentials(
      { password },
      "Password saved",
      "All sessions were signed out, please log in again"
    );
  });
});
