/* Zan-hole: A black hole for Internet advertisements
 *  (c) 2026 Pi-hole, LLC (https://pi-hole.net)
 *
 *  This file is copyright under the latest version of the EUPL.
 *  Please see LICENSE file for your rights under this license. */

"use strict";

// Each section runs one command on the Zan-hole host and prints its output. The
// host is the only input; the server validates it before it reaches a command.

function showToolOutput(section, text) {
  const output = section.querySelector(".tool-output");
  if (!output) return;
  // Keep the newest line in view, but do not fight a reader who scrolled up to
  // look at an earlier hop.
  const atBottom = output.scrollHeight - output.scrollTop - output.clientHeight < 24;
  output.textContent = text;
  output.hidden = false;
  if (atBottom) output.scrollTop = output.scrollHeight;
}

function csrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute("content") : "";
}

// ping, traceroute and netstat print while they run, so the server answers with
// a streamed body and every chunk is shown as it arrives. Closing the page (or
// starting the tool again) aborts the request, and the server then stops the
// command instead of leaving it running to its timeout.
function runStreamingTool(section, tool, host) {
  const controller = new AbortController();
  section.toolRequest = controller;

  return fetch(`${document.body.dataset.apiurl}/tools/stream`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
      "X-CSRF-TOKEN": csrfToken(),
    },
    body: new URLSearchParams({ tool, host }).toString(),
    signal: controller.signal,
  }).then(response => {
    if (!response.ok || !response.body || !response.body.getReader) {
      throw new Error("stream unavailable");
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let text = "";

    const pump = () =>
      reader.read().then(({ done, value }) => {
        if (done) {
          text += decoder.decode();
          showToolOutput(section, text === "" ? "(no output)" : text);
          return;
        }
        text += decoder.decode(value, { stream: true });
        showToolOutput(section, text);
        return pump();
      });

    return pump();
  });
}

// Whois is a single request/response lookup, so its answer arrives complete.
function runOneShotTool(section, tool, host) {
  return fetch(`${document.body.dataset.apiurl}/tools/${tool}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
      "X-CSRF-TOKEN": csrfToken(),
    },
    body: new URLSearchParams({ host }).toString(),
  })
    .then(response => response.json().then(body => ({ ok: response.ok, body })))
    .then(({ ok, body }) => {
      if (!ok) {
        showToolOutput(section, (body && body.error && body.error.message) || "The command failed.");
        return;
      }
      showToolOutput(section, body.output || "(no output)");
    });
}

function runTool(section) {
  const form = section.querySelector(".tool-form");
  const button = form.querySelector("button[type=submit]");
  const field = form.querySelector('input[name="host"]');
  const host = field ? field.value.trim() : "";
  const tool = form.dataset.tool;
  const streaming = tool === "ping" || tool === "tracert" || tool === "netstat";

  if (section.toolRequest) section.toolRequest.abort();
  button.disabled = true;
  showToolOutput(section, "Running\u2026");

  const work = streaming ? runStreamingTool(section, tool, host) : runOneShotTool(section, tool, host);

  work
    .catch(error => {
      if (error && error.name === "AbortError") return;
      showToolOutput(section, "Could not reach the Zan-hole API. Is FTL running?");
    })
    .finally(() => {
      button.disabled = false;
      section.toolRequest = null;
    });
}

$(function () {
  for (const section of document.querySelectorAll(".tool-box")) {
    const form = section.querySelector(".tool-form");
    if (!form) continue;
    form.addEventListener("submit", event => {
      event.preventDefault();
      runTool(section);
    });
  }
});
