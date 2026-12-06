// Hosted-login passkey sign-in (Decision #029). Served from 'self' so
// the page's CSP can forbid inline scripts.
(function () {
  "use strict";
  var button = document.getElementById("passkey-button");
  var errorBox = document.getElementById("passkey-error");
  if (!button || !window.PublicKeyCredential) {
    if (button) { button.hidden = true; }
    return;
  }
  function b64urlToBuffer(value) {
    var padded = value.replace(/-/g, "+").replace(/_/g, "/");
    while (padded.length % 4) { padded += "="; }
    var binary = atob(padded);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) { bytes[i] = binary.charCodeAt(i); }
    return bytes.buffer;
  }
  function bufferToB64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = "";
    for (var i = 0; i < bytes.length; i++) { binary += String.fromCharCode(bytes[i]); }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function showError(message) {
    errorBox.textContent = message;
    errorBox.hidden = false;
    button.disabled = false;
  }
  function post(path, body) {
    return fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      credentials: "same-origin"
    }).then(function (response) {
      return response.json().then(function (json) {
        if (!response.ok) { throw new Error((json.error && json.error.message) || "Sign-in failed."); }
        return json.data;
      });
    });
  }
  button.addEventListener("click", function () {
    var ctx = button.getAttribute("data-ctx");
    button.disabled = true;
    errorBox.hidden = true;
    post("/login/passkey/begin", { ctx: ctx }).then(function (started) {
      var options = started.options;
      options.challenge = b64urlToBuffer(options.challenge);
      (options.allowCredentials || []).forEach(function (c) { c.id = b64urlToBuffer(c.id); });
      return navigator.credentials.get({ publicKey: options }).then(function (cred) {
        var r = cred.response;
        var credential = {
          id: cred.id,
          rawId: bufferToB64url(cred.rawId),
          type: cred.type,
          response: {
            clientDataJSON: bufferToB64url(r.clientDataJSON),
            authenticatorData: bufferToB64url(r.authenticatorData),
            signature: bufferToB64url(r.signature),
            userHandle: r.userHandle ? bufferToB64url(r.userHandle) : null
          },
          clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}
        };
        return post("/login/passkey/complete", { ctx: ctx, state: started.state, credential: credential });
      });
    }).then(function (done) {
      window.location.assign(done.redirect);
    }).catch(function (err) {
      showError(err && err.name === "NotAllowedError" ? "Passkey sign-in was cancelled." : (err.message || "Passkey sign-in failed."));
    });
  });
})();
