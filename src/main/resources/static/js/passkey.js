"use strict";

// Passkeys (WebAuthn) through Spring Security's endpoints: confirming one on /login/passkey (second factor of the
// admin panel) and adding one on /account. The CSRF token comes from the <meta name="_csrf"> tags of the page.

function base64urlEncode(buffer) {
  const base64 = window.btoa(String.fromCharCode(...new Uint8Array(buffer)));
  return base64.replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function base64urlDecode(base64url) {
  const binary = window.atob(base64url.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0)).buffer;
}

async function postJson(url, body) {
  const token = document.querySelector('meta[name="_csrf"]');
  const header = document.querySelector('meta[name="_csrf_header"]');
  const headers = { "Content-Type": "application/json" };
  if (token && header) {
    headers[header.content] = token.content;
  }
  const response = await fetch(url, {
    method: "POST",
    headers,
    body: body ? JSON.stringify(body) : undefined,
    redirect: "error"
  });
  if (!response.ok) {
    throw new Error("HTTP " + response.status);
  }
  return response.json();
}

async function confirmPasskey() {
  const options = await postJson("/webauthn/authenticate/options");
  const credential = await navigator.credentials.get({
    publicKey: {
      ...options,
      challenge: base64urlDecode(options.challenge),
      allowCredentials: (options.allowCredentials || []).map((c) => ({ ...c, id: base64urlDecode(c.id) }))
    }
  });
  const response = credential.response;
  const result = await postJson("/login/webauthn", {
    id: credential.id,
    rawId: base64urlEncode(credential.rawId),
    response: {
      authenticatorData: base64urlEncode(response.authenticatorData),
      clientDataJSON: base64urlEncode(response.clientDataJSON),
      signature: base64urlEncode(response.signature),
      userHandle: response.userHandle ? base64urlEncode(response.userHandle) : undefined
    },
    type: credential.type,
    clientExtensionResults: credential.getClientExtensionResults(),
    authenticatorAttachment: credential.authenticatorAttachment
  });
  if (!result.authenticated || !result.redirectUrl) {
    throw new Error("Passkey not accepted");
  }
  return result.redirectUrl;
}

async function registerPasskey(label) {
  const options = await postJson("/webauthn/register/options");
  const credential = await navigator.credentials.create({
    publicKey: {
      ...options,
      user: { ...options.user, id: base64urlDecode(options.user.id) },
      challenge: base64urlDecode(options.challenge),
      excludeCredentials: (options.excludeCredentials || []).map((c) => ({ ...c, id: base64urlDecode(c.id) }))
    }
  });
  const response = credential.response;
  const result = await postJson("/webauthn/register", {
    publicKey: {
      credential: {
        id: credential.id,
        rawId: base64urlEncode(credential.rawId),
        response: {
          attestationObject: base64urlEncode(response.attestationObject),
          clientDataJSON: base64urlEncode(response.clientDataJSON),
          transports: response.getTransports ? response.getTransports() : []
        },
        type: credential.type,
        clientExtensionResults: credential.getClientExtensionResults(),
        authenticatorAttachment: credential.authenticatorAttachment
      },
      label
    }
  });
  if (!result.success) {
    throw new Error("Passkey not registered");
  }
}

function showError(element) {
  if (element) element.hidden = false;
}

function initPasskeyVerification() {
  const button = document.getElementById("passkey-verify");
  if (!button) return;
  const error = document.getElementById("passkey-error");
  if (!window.PublicKeyCredential) {
    button.disabled = true;
    showError(document.getElementById("passkey-unsupported"));
    return;
  }
  button.addEventListener("click", async () => {
    error.hidden = true;
    button.disabled = true;
    try {
      window.location.href = await confirmPasskey();
    } catch (err) {
      console.error(err);
      showError(error);
      button.disabled = false;
    }
  });
}

function initPasskeyRegistration() {
  const form = document.getElementById("passkey-register-form");
  if (!form) return;
  const label = document.getElementById("passkey-label");
  const submit = document.getElementById("passkey-register-submit");
  const error = document.getElementById("passkey-register-error");
  if (!window.PublicKeyCredential) {
    submit.disabled = true;
    showError(document.getElementById("passkey-unsupported"));
    return;
  }
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    error.hidden = true;
    submit.disabled = true;
    try {
      await registerPasskey(label.value.trim());
      window.location.href = form.dataset.successUrl;
    } catch (err) {
      console.error(err);
      showError(error);
      submit.disabled = false;
    }
  });
}

function startPasskeyScripts() {
  const init = () => {
    initPasskeyVerification();
    initPasskeyRegistration();
  };
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
}

startPasskeyScripts();
